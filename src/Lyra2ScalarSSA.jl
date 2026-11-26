# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

# Fixed 4x4 Lyra2 AArch64 kernel: scalar i64 state remains in SSA throughout.
# Matrix memory order preserves aliases between selected/in/out rows.
# Each invocation initializes its own SSA state and overwrites every matrix row
# before reading it. Only the digest and working matrix are published to scratch.
function build_lyra2_scalar_ssa_ir()
    io=IOBuffer(); serial=Ref(0); loop_serial=Ref(0)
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
        for (a,b,c,d) in ((1,5,9,13),(2,6,10,14),(3,7,11,15),(4,8,12,16),
                          (1,6,11,16),(2,7,12,13),(3,8,9,14),(4,5,10,15))
            st[a]=binary("add",st[a],st[b])
            st[d]=rotate(binary("xor",st[d],st[a]),32)
            st[c]=binary("add",st[c],st[d])
            st[b]=rotate(binary("xor",st[b],st[c]),24)
            st[a]=binary("add",st[a],st[b])
            st[d]=rotate(binary("xor",st[d],st[a]),16)
            st[c]=binary("add",st[c],st[d])
            st[b]=rotate(binary("xor",st[b],st[c]),63)
        end
        st
    end
    function loop(name,count,initial,predecessor,body)
        metadata_id=loop_serial[]; loop_serial[]+=1
        println(io,"  br label %$(name)_loop\n$(name)_loop:")
        st=["%$(name)_v$i" for i in 1:16]
        nextst=["%$(name)_next_v$i" for i in 1:16]
        for i in 1:16
            println(io,"  $(st[i]) = phi i64 [ $(initial[i]), %$predecessor ], [ $(nextst[i]), %$(name)_loop ]")
        end
        col="%$(name)_i"; nextcol="%$(name)_next_i"
        println(io,"  $col = phi i64 [ 0, %$predecessor ], [ $nextcol, %$(name)_loop ]")
        updated=body(st,col)
        for i in 1:16
            println(io,"  $(nextst[i]) = add i64 $(updated[i]), 0")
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
    println(io,"define void @mona_lyra2_scalar4(i64* %out, i64* %input, i64* %matrix) {\nentry:")
    x=[loadword("%input",string(i)) for i in 0:3]
    parameters=string.((UInt64(32),UInt64(32),UInt64(32),UInt64(1),UInt64(4),UInt64(4),UInt64(0x80),UInt64(1)<<56))
    duplicated=vcat(x,x)
    st=vcat(duplicated,string.(LYRA2_BLAKE2B_IV))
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
    st=absorb(st,last_selected)
    st,pred=loop("final",12,st,pred,(v,i)->round(v))
    for i in 0:3
        storeword("%out",string(i),st[i+1])
    end
    println(io,"  ret void\n}")
    for id in 0:(loop_serial[]-1)
        println(io,"!$id = distinct !{!$id, !$(loop_serial[])}")
    end
    println(io,"!$(loop_serial[]) = !{!\"llvm.loop.unroll.disable\"}")
    String(take!(io))
end

const LYRA2_SCALAR_SSA_IR=(build_lyra2_scalar_ssa_ir(),"mona_lyra2_scalar4")
@noinline function lyra2_scalar_ssa_kernel!(out::Ptr{UInt64},input::Ptr{UInt64},matrix::Ptr{UInt64})
    Base.llvmcall(LYRA2_SCALAR_SSA_IR,Nothing,Tuple{Ptr{UInt64},Ptr{UInt64},Ptr{UInt64}},out,input,matrix)
end
@inline function lyra2_core_scalar_ssa_u64x4!(out::Vector{UInt64},x::Vector{UInt64},scratch::HashScratch)
    matrix=scratch.lyra2_matrix.words
    length(out)>=4 && length(x)>=4 && length(matrix)>=192 || throw(ArgumentError("fixed Lyra2 SSA kernel requires 4 input/output and 192 matrix words"))
    GC.@preserve out x matrix begin
        lyra2_scalar_ssa_kernel!(pointer(out),pointer(x),pointer(matrix))
    end
    out
end
@inline lyra2_core_scalar_ssa_u64x4!(out::AbstractVector{UInt64},x::AbstractVector{UInt64},scratch::HashScratch)=lyra2_core_4x4_aarch64_fast_u64x4!(out,x,scratch)
