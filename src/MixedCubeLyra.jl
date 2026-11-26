# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

# Overlap fixed Lyra2 scalar rounds with an independent CubeHash NEON stream.
# All input words are read before any result/matrix writes; output buffers distinct.
# Matrix memory order preserves aliases between selected/in/out rows.
function build_mixed_cube_lyra_ir(;fuse_skein::Bool=false)
    io=IOBuffer(); serial=Ref(0); loop_serial=Ref(0)
    vec_ty = "<4 x i32>"
    cube_serial=Ref(0)
    # SHL + SRI: measurably faster than LLVM's default SHL + USRA rotation here.
    function emit_rot!(name::AbstractString, src::AbstractString, lhs::Int, rhs::Int)
        lhs_vec = "<i32 $lhs, i32 $lhs, i32 $lhs, i32 $lhs>"
        println(io, "  %$(name)_shl = shl $vec_ty $src, $lhs_vec")
        println(io, "  %$name = call $vec_ty @llvm.aarch64.neon.vsri.v4i32($vec_ty %$(name)_shl, $vec_ty $src, i32 $rhs)")
    end

    function emit_shuffle!(name::AbstractString, src::AbstractString, idxs::NTuple{4,Int})
        mask = "<i32 $(idxs[1]), i32 $(idxs[2]), i32 $(idxs[3]), i32 $(idxs[4])>"
        println(io, "  %$name = shufflevector $vec_ty $src, $vec_ty undef, $vec_ty $mask")
    end

    function emit_cube_half1!(tag::AbstractString, state)
        for (dst, a, b) in ((4, 1, 5), (5, 2, 6), (6, 3, 7), (7, 4, 8))
            println(io, "  %$(tag)_add$(dst)_0 = add $vec_ty $(state[a]), $(state[b])")
        end

        emit_rot!("$(tag)_rol7_t0", state[3], 7, 25)
        emit_rot!("$(tag)_rol7_t1", state[4], 7, 25)
        emit_rot!("$(tag)_rol7_x2", state[1], 7, 25)
        emit_rot!("$(tag)_rol7_x3", state[2], 7, 25)

        println(io, "  %$(tag)_mid0 = xor $vec_ty %$(tag)_rol7_t0, %$(tag)_add4_0")
        println(io, "  %$(tag)_mid1 = xor $vec_ty %$(tag)_rol7_t1, %$(tag)_add5_0")
        println(io, "  %$(tag)_mid2 = xor $vec_ty %$(tag)_rol7_x2, %$(tag)_add6_0")
        println(io, "  %$(tag)_mid3 = xor $vec_ty %$(tag)_rol7_x3, %$(tag)_add7_0")

        emit_shuffle!("$(tag)_sw4", "%$(tag)_add4_0", (2, 3, 0, 1))
        emit_shuffle!("$(tag)_sw5", "%$(tag)_add5_0", (2, 3, 0, 1))
        emit_shuffle!("$(tag)_sw6", "%$(tag)_add6_0", (2, 3, 0, 1))
        emit_shuffle!("$(tag)_sw7", "%$(tag)_add7_0", (2, 3, 0, 1))

        return ["%$(tag)_mid0", "%$(tag)_mid1", "%$(tag)_mid2", "%$(tag)_mid3",
                "%$(tag)_sw4", "%$(tag)_sw5", "%$(tag)_sw6", "%$(tag)_sw7"]
    end

    function emit_cube_half2!(tag::AbstractString, state)
        for i in 1:4
            println(io, "  %$(tag)_add$(i+3)_1 = add $vec_ty $(state[i]), $(state[i+4])")
        end
        emit_rot!("$(tag)_rol11_t0", state[2], 11, 21)
        emit_rot!("$(tag)_rol11_x1", state[1], 11, 21)
        emit_rot!("$(tag)_rol11_t1", state[4], 11, 21)
        emit_rot!("$(tag)_rol11_x3", state[3], 11, 21)

        out = (
            "%$(tag)_x0",
            "%$(tag)_x1",
            "%$(tag)_x2",
            "%$(tag)_x3",
            "%$(tag)_x4",
            "%$(tag)_x5",
            "%$(tag)_x6",
            "%$(tag)_x7",
        )
        println(io, "  $(out[1]) = xor $vec_ty %$(tag)_rol11_t0, %$(tag)_add4_1")
        println(io, "  $(out[2]) = xor $vec_ty %$(tag)_rol11_x1, %$(tag)_add5_1")
        println(io, "  $(out[3]) = xor $vec_ty %$(tag)_rol11_t1, %$(tag)_add6_1")
        println(io, "  $(out[4]) = xor $vec_ty %$(tag)_rol11_x3, %$(tag)_add7_1")

        emit_shuffle!("$(tag)_x4", "%$(tag)_add4_1", (1, 0, 3, 2))
        emit_shuffle!("$(tag)_x5", "%$(tag)_add5_1", (1, 0, 3, 2))
        emit_shuffle!("$(tag)_x6", "%$(tag)_add6_1", (1, 0, 3, 2))
        emit_shuffle!("$(tag)_x7", "%$(tag)_add7_1", (1, 0, 3, 2))
        return collect(out)
    end
    function emit_roundpair!(tag::AbstractString, state)
        emit_cube_half2!(tag, emit_cube_half1!(tag, state))
    end

    fresh()=(serial[]+=1; "%s$(serial[])")
    function binary(op,a,b)
        name=fresh(); println(io,"  $name = $op i64 $a, $b"); name
    end
    function loadword(ptr,index)
        address=fresh(); value=fresh()
        println(io,"  $address = getelementptr inbounds i64, i64* $ptr, i64 $index")
        println(io,"  $value = load i64, i64* $address, align 8")
        value
    end
    function storeword(ptr,index,value)
        address=fresh()
        println(io,"  $address = getelementptr inbounds i64, i64* $ptr, i64 $index")
        println(io,"  store i64 $value, i64* $address, align 8")
    end
    function rotate(value,n)
        name=fresh()
        println(io,"  $name = call i64 @llvm.fshr.i64(i64 $value, i64 $value, i64 $n)")
        name
    end
    function round(state)
        st=copy(state)
        for (group,(a,b,c,d)) in enumerate(((1,5,9,13),(2,6,10,14),(3,7,11,15),(4,8,12,16),
                          (1,6,11,16),(2,7,12,13),(3,8,9,14),(4,5,10,15)))
            st[a]=binary("add",st[a],st[b])
            st[d]=rotate(binary("xor",st[d],st[a]),32)
            st[c]=binary("add",st[c],st[d])
            st[b]=rotate(binary("xor",st[b],st[c]),24)
            st[a]=binary("add",st[a],st[b])
            st[d]=rotate(binary("xor",st[d],st[a]),16)
            st[c]=binary("add",st[c],st[d])
            st[b]=rotate(binary("xor",st[b],st[c]),63)
            # Odd-G IR-order control: Cube halves follow G1, G3, G5 and G7.
            # All independent operands remain live until their required use;
            # final machine scheduling is still controlled by LLVM.
            if group == 1 || group == 5
                cube_serial[]+=1
                st[17:24]=emit_cube_half1!("mixed$(cube_serial[])",st[17:24])
            elseif group == 3 || group == 7
                st[17:24]=emit_cube_half2!("mixed$(cube_serial[])",st[17:24])
            end
        end
        st
    end
    # Twelve Cube rounds overlap each Skein block; skip every third group.
    function skein_phase(values,key,t0,t1,cube,phase)
        keys=vcat(copy(key),[reduce((a,b)->binary("xor",a,b),vcat([string(THREEFISH_C240)],key))])
        tweaks=[string(t0),string(t1),string(t0 ⊻ t1)]
        # Each tuple is (destination, rotated operand, rotation). Four
        # successive groups reproduce the existing even/odd Threefish macros.
        patterns=(
            ((0,1,46),(2,3,36),(4,5,19),(6,7,37),
             (2,1,33),(4,7,27),(6,5,14),(0,3,42),
             (4,1,17),(6,3,49),(0,5,36),(2,7,39),
             (6,1,44),(0,7,9),(2,5,54),(4,3,56)),
            ((0,1,39),(2,3,30),(4,5,34),(6,7,24),
             (2,1,13),(4,7,50),(6,5,10),(0,3,17),
             (4,1,25),(6,3,29),(0,5,39),(2,7,43),
             (6,1,8),(0,7,35),(2,5,56),(4,3,22)))
        x=copy(values)
        for group in 0:18
            for i in 0:7
                x[i+1]=binary("add",x[i+1],keys[mod(group+i,9)+1])
            end
            x[6]=binary("add",x[6],tweaks[mod(group,3)+1])
            x[7]=binary("add",x[7],tweaks[mod(group+1,3)+1])
            x[8]=binary("add",x[8],string(group))
            group==18 && break
            overlap_cube=mod(group,3)!=2
            for (mix,(a,b,n)) in enumerate(patterns[mod(group,2)+1])
                x[a+1]=binary("add",x[a+1],x[b+1])
                x[b+1]=binary("xor",rotate(x[b+1],64-n),x[a+1])
                # Keep one complete Cube round per enabled four-round group.
                if overlap_cube && mix==8
                    cube=emit_cube_half1!("skein$(phase)_cube$group",cube)
                elseif overlap_cube && mix==16
                    cube=emit_cube_half2!("skein$(phase)_cube$group",cube)
                end
            end
        end
        x,cube
    end
    function loop(name,count,initial,predecessor,body)
        metadata_id=loop_serial[]; loop_serial[]+=1
        println(io,"  br label %$(name)_loop\n$(name)_loop:")
        st=["%$(name)_v$i" for i in 1:24]
        nextst=["%$(name)_next_v$i" for i in 1:24]
        for i in 1:24
            ty=i<=16 ? "i64" : vec_ty
            println(io,"  $(st[i]) = phi $ty [ $(initial[i]), %$predecessor ], [ $(nextst[i]), %$(name)_loop ]")
        end
        col="%$(name)_i"; nextcol="%$(name)_next_i"
        println(io,"  $col = phi i64 [ 0, %$predecessor ], [ $nextcol, %$(name)_loop ]")
        updated=body(st,col)
        for i in 1:24
            if i<=16
                println(io,"  $(nextst[i]) = add i64 $(updated[i]), 0")
            else
                println(io,"  $(nextst[i]) = xor $vec_ty $(updated[i]), zeroinitializer")
            end
        end
        println(io,"  $nextcol = add i64 $col, 1")
        println(io,"  %$(name)_again = icmp ult i64 $nextcol, $count")
        println(io,"  br i1 %$(name)_again, label %$(name)_loop, label %$(name)_exit, !llvm.loop !$metadata_id\n$(name)_exit:")
        nextst,"$(name)_exit"
    end
    block(row,col)=binary("add",row,binary("mul",col,"12"))
    offset(base,j)=binary("add",base,string(j))
    function absorb(st,left,right=nothing)
        result=copy(st)
        for j in 0:11
            word=loadword("%matrix",offset(left,j))
            right===nothing || (word=binary("add",word,loadword("%matrix",offset(right,j))))
            result[j+1]=binary("xor",st[j+1],word)
        end
        result
    end
    function rotate_xor_row(base,st)
        for j in 0:11
            index=offset(base,j)
            word=loadword("%matrix",index)
            storeword("%matrix",index,binary("xor",word,st[j==0 ? 12 : j]))
        end
    end
    println(io,"declare i64 @llvm.fshr.i64(i64, i64, i64)")
    println(io,"declare <4 x i32> @llvm.aarch64.neon.vsri.v4i32(<4 x i32>, <4 x i32>, i32)")
    kernel_name=fuse_skein ? "mona_mixed_cube_lyra_skein" : "mona_mixed_cube_lyra"
    extra_argument=fuse_skein ? ", i64* %skeinout" : ""
    println(io,"define void @$kernel_name(i64* %out, i64* %input, i64* %matrix, i64* %cubeout, i64* %cubeinput$extra_argument) {\nentry:")
    x=[loadword("%input",string(i)) for i in 0:3]
    # Load all Cube input before Lyra matrix or result writes (aliases safe).
    println(io,"  %cubein = bitcast i64* %cubeinput to $vec_ty*")
    println(io,"  %cubem0 = load $vec_ty, $vec_ty* %cubein, align 8")
    println(io,"  %cubein1 = getelementptr inbounds $vec_ty, $vec_ty* %cubein, i64 1")
    println(io,"  %cubem1 = load $vec_ty, $vec_ty* %cubein1, align 8")
    literal(v)="<"*join(["i32 $(x.value)" for x in v],", ")*">"
    println(io,"  %cube0 = xor $vec_ty %cubem0, $(literal(CUBEHASH256_IV_LLVM_TUPLE[1]))")
    println(io,"  %cube1 = xor $vec_ty %cubem1, $(literal(CUBEHASH256_IV_LLVM_TUPLE[2]))")
    cube=vcat(["%cube0","%cube1"],[literal(CUBEHASH256_IV_LLVM_TUPLE[i]) for i in 3:8])
    for i in 1:16
        cube=emit_roundpair!("prefix$i",cube)
    end
    println(io,"  %cubepad = xor $vec_ty $(cube[1]), <i32 128, i32 0, i32 0, i32 0>")
    cube[1]="%cubepad"
    for i in 17:32
        cube=emit_roundpair!("prefix$i",cube)
    end
    println(io,"  %cubefin = xor $vec_ty $(cube[8]), <i32 0, i32 0, i32 0, i32 1>")
    cube[8]="%cubefin"
    parameters=string.((UInt64(32),UInt64(32),UInt64(32),UInt64(1),UInt64(4),UInt64(4),UInt64(0x80),UInt64(1)<<56))
    duplicated=vcat(x,x)
    st=vcat(duplicated,string.(LYRA2_BLAKE2B_IV),cube)
    st,pred=loop("full0",12,st,"entry",(v,i)->round(v))
    for i in 1:8
        st[i]=binary("xor",st[i],parameters[i])
    end
    st,pred=loop("full1",12,st,pred,(v,i)->round(v))
    st,pred=loop("squeeze",4,st,pred,(v,col)->begin
        dest=block("0",binary("sub","3",col))
        for j in 0:11
            storeword("%matrix",offset(dest,j),v[j+1])
        end
        round(v)
    end)
    st,pred=loop("row1",4,st,pred,(v,col)->begin
        source=block("0",col); dest=block("48",binary("sub","3",col))
        updated=round(absorb(v,source))
        for j in 0:11
            storeword("%matrix",offset(dest,j),binary("xor",loadword("%matrix",offset(source,j)),updated[j+1]))
        end
        updated
    end)
    for (name,inrow,inoutrow,outrow) in (("row2","48","0","96"),("row3","96","48","144"))
        st,pred=loop(name,4,st,pred,(v,col)->begin
            source=block(inrow,col); selected=block(inoutrow,col)
            dest=block(outrow,binary("sub","3",col))
            updated=round(absorb(v,source,selected))
            for j in 0:11
                storeword("%matrix",offset(dest,j),binary("xor",loadword("%matrix",offset(source,j)),updated[j+1]))
            end
            rotate_xor_row(selected,updated)
            updated
        end)
    end
    last_selected="0"
    for (number,inrow,outrow) in ((0,"144","0"),(1,"0","48"),(2,"48","96"),(3,"96","144"))
        selected_row=binary("mul",binary("and",st[1],"3"),"48")
        last_selected=selected_row
        if number == 3
            # Equivalence argument and independent checks: test/reference/README.md
            # and test/pow_correctness.jl. The readable oracle retains all writes.
            # Final absorption reads selected-row column zero only. Preserve its
            # complete ordered updates (including selected==dest aliasing).
            source=block(inrow,"0"); selected=block(selected_row,"0"); dest=block(outrow,"0")
            updated=round(absorb(st,source,selected))
            for j in 0:11
                index=offset(dest,j)
                storeword("%matrix",index,binary("xor",loadword("%matrix",index),updated[j+1]))
            end
            rotate_xor_row(selected,updated)
            st=updated
            # Column blocks are disjoint and row selection is fixed for this
            # whole row. Later columns still absorb+permute, but their writes
            # cannot affect the digest; the next invocation initializes rows.
            st,pred=loop("wander3",3,st,pred,(v,i)->begin
                col=binary("add",i,"1")
                round(absorb(v,block(inrow,col),block(selected_row,col)))
            end)
        else
            st,pred=loop("wander$number",4,st,pred,(v,col)->begin
                source=block(inrow,col); selected=block(selected_row,col); dest=block(outrow,col)
                updated=round(absorb(v,source,selected))
                # Finish the whole out-row XOR before selected-row update, preserving alias order.
                for j in 0:11
                    index=offset(dest,j)
                    storeword("%matrix",index,binary("xor",loadword("%matrix",index),updated[j+1]))
                end
                rotate_xor_row(selected,updated)
                updated
            end)
        end
    end
    st=absorb(st,last_selected)
    st,pred=loop("final",12,st,pred,(v,i)->round(v))
    for i in 0:3
        storeword("%out",string(i),st[i+1])
    end
    cube=st[17:24]
    if fuse_skein
        message=vcat(st[1:4],fill("0",4))
        key=string.(collect(SKEIN512_256_IV_WORDS))
        encrypted,cube=skein_phase(message,key,UInt64(32),SKEIN_MSG_FINAL_FIRST<<55,cube,0)
        chain=[binary("xor",encrypted[i],message[i]) for i in 1:8]
        result,cube=skein_phase(fill("0",8),chain,UInt64(8),SKEIN_OUT_FINAL_FIRST<<55,cube,1)
        for i in 0:3
            storeword("%skeinout",string(i),result[i+1])
        end
    else
        for i in 1:24
            cube=emit_roundpair!("tail$i",cube)
        end
    end
    println(io,"  %cubeout0 = bitcast i64* %cubeout to $vec_ty*")
    println(io,"  %cubeout1 = getelementptr inbounds $vec_ty, $vec_ty* %cubeout0, i64 1")
    println(io,"  store $vec_ty $(cube[1]), $vec_ty* %cubeout0, align 8")
    println(io,"  store $vec_ty $(cube[2]), $vec_ty* %cubeout1, align 8")
    println(io,"  ret void\n}")
    for id in 0:(loop_serial[]-1)
        println(io,"!$id = distinct !{!$id, !$(loop_serial[])}")
    end
    println(io,"!$(loop_serial[]) = !{!\"llvm.loop.unroll.disable\"}")
    String(take!(io))
end


const MIXED_CUBE_LYRA_IR=(build_mixed_cube_lyra_ir(),"mona_mixed_cube_lyra")
@noinline function mixed_cube_lyra_kernel!(out::Ptr{UInt64},input::Ptr{UInt64},matrix::Ptr{UInt64},cubeout::Ptr{UInt64},cubeinput::Ptr{UInt64})
    Base.llvmcall(MIXED_CUBE_LYRA_IR,Nothing,Tuple{Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64}},out,input,matrix,cubeout,cubeinput)
end
@inline function mixed_cube_lyra!(cubeout::Vector{UInt64},cubeinput::Vector{UInt64},out::Vector{UInt64},input::Vector{UInt64},scratch::HashScratch)
    matrix=scratch.lyra2_matrix.words
    length(cubeout)>=4 && length(cubeinput)>=4 && length(out)>=4 && length(input)>=4 && length(matrix)>=192 || throw(ArgumentError("mixed Cube/Lyra requires 4 input/output words and 192 matrix words"))
    GC.@preserve cubeout cubeinput out input matrix begin
        mixed_cube_lyra_kernel!(pointer(out),pointer(input),pointer(matrix),pointer(cubeout),pointer(cubeinput))
    end
    out
end

# Fuse the independent Cube tail with the two Skein Threefish blocks.
const MIXED_CUBE_LYRA_SKEIN_IR=(build_mixed_cube_lyra_ir(;fuse_skein=true),"mona_mixed_cube_lyra_skein")
@noinline function mixed_cube_lyra_skein_kernel!(lo::Ptr{UInt64},li::Ptr{UInt64},matrix::Ptr{UInt64},co::Ptr{UInt64},ci::Ptr{UInt64},so::Ptr{UInt64})
    Base.llvmcall(MIXED_CUBE_LYRA_SKEIN_IR,Nothing,Tuple{Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64}},lo,li,matrix,co,ci,so)
end
@inline function mixed_cube_lyra_skein!(co::Vector{UInt64},ci::Vector{UInt64},lo::Vector{UInt64},li::Vector{UInt64},so::Vector{UInt64},scratch::HashScratch)
    matrix=scratch.lyra2_matrix.words
    length(co)>=4 && length(ci)>=4 && length(lo)>=4 && length(li)>=4 && length(so)>=4 && length(matrix)>=192 || throw(ArgumentError("mixed Cube/Lyra/Skein requires four-word buffers and 192 matrix words"))
    GC.@preserve co ci lo li so matrix begin
        mixed_cube_lyra_skein_kernel!(pointer(lo),pointer(li),pointer(matrix),pointer(co),pointer(ci),pointer(so))
    end
    so
end
