# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

# Overlap one complete CubeHash-256 NEON stream with an independent scalar
# Keccak-256 of another nonce. All inputs are read before any result writes.
function build_mixed_cube_keccak_ir()
    io=IOBuffer(); serial=Ref(0); cube_serial=Ref(0)
    vec_ty="<4 x i32>"
    fresh()=(serial[]+=1; "%k$(serial[])")
    function binary(op,a,b)
        name=fresh(); println(io,"  $name = $op i64 $a, $b"); name
    end
    function rotl(value,n)
        n==0 && return value
        name=fresh()
        println(io,"  $name = call i64 @llvm.fshl.i64(i64 $value, i64 $value, i64 $n)")
        name
    end
    # SHL + SRI: measurably faster than LLVM's default SHL + USRA rotation here.
    function emit_rot!(name,src,lhs,rhs)
        println(io,"  %$(name)_shl = shl $vec_ty $src, <i32 $lhs, i32 $lhs, i32 $lhs, i32 $lhs>")
        println(io,"  %$name = call $vec_ty @llvm.aarch64.neon.vsri.v4i32($vec_ty %$(name)_shl, $vec_ty $src, i32 $rhs)")
    end
    function emit_shuffle!(name,src,idxs)
        mask="<i32 $(idxs[1]), i32 $(idxs[2]), i32 $(idxs[3]), i32 $(idxs[4])>"
        println(io,"  %$name = shufflevector $vec_ty $src, $vec_ty undef, $vec_ty $mask")
    end
    function cube_half1(tag,state)
        for (dst,a,b) in ((4,1,5),(5,2,6),(6,3,7),(7,4,8))
            println(io,"  %$(tag)_add$(dst)_0 = add $vec_ty $(state[a]), $(state[b])")
        end
        for (name,i) in (("t0",3),("t1",4),("x2",1),("x3",2))
            emit_rot!("$(tag)_rol7_$name",state[i],7,25)
        end
        for (i,name) in enumerate(("t0","t1","x2","x3"))
            println(io,"  %$(tag)_mid$(i-1) = xor $vec_ty %$(tag)_rol7_$name, %$(tag)_add$(i+3)_0")
        end
        for i in 4:7
            emit_shuffle!("$(tag)_sw$i","%$(tag)_add$(i)_0",(2,3,0,1))
        end
        vcat(["%$(tag)_mid$i" for i in 0:3],["%$(tag)_sw$i" for i in 4:7])
    end
    function cube_half2(tag,state)
        for i in 1:4
            println(io,"  %$(tag)_add$(i+3)_1 = add $vec_ty $(state[i]), $(state[i+4])")
        end
        for (name,i) in (("t0",2),("x1",1),("t1",4),("x3",3))
            emit_rot!("$(tag)_rol11_$name",state[i],11,21)
        end
        for (i,name) in enumerate(("t0","x1","t1","x3"))
            println(io,"  %$(tag)_x$(i-1) = xor $vec_ty %$(tag)_rol11_$name, %$(tag)_add$(i+3)_1")
        end
        for i in 4:7
            emit_shuffle!("$(tag)_x$i","%$(tag)_add$(i)_1",(1,0,3,2))
        end
        ["%$(tag)_x$i" for i in 0:7]
    end
    function keccak_round(a,r)
        c=[reduce((u,v)->binary("xor",u,v),[a[x+5y+1] for y in 0:4]) for x in 0:4]
        d=[binary("xor",c[mod(x-1,5)+1],rotl(c[mod(x+1,5)+1],1)) for x in 0:4]
        a=[binary("xor",a[i+1],d[mod(i,5)+1]) for i in 0:24]
        b=copy(a); t=a[2]
        for i in 1:24
            j=KECCAKF_PILN[i]; tmp=b[j+1]; b[j+1]=rotl(t,KECCAKF_ROTC[i]); t=tmp
        end
        out=similar(b)
        for y in 0:4, x in 0:4
            notb=binary("xor",b[mod(x+1,5)+5y+1],"-1")
            out[x+5y+1]=binary("xor",b[x+5y+1],binary("and",notb,b[mod(x+2,5)+5y+1]))
        end
        out[1]=binary("xor",out[1],r)
        out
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
    literal(v)="<"*join(["i32 $(x.value)" for x in v],", ")*">"
    println(io,"declare i64 @llvm.fshl.i64(i64, i64, i64)")
    println(io,"declare <4 x i32> @llvm.aarch64.neon.vsri.v4i32(<4 x i32>, <4 x i32>, i32)")
    println(io,"@mona_keccak_rc = private unnamed_addr constant [24 x i64] [",join(["i64 $(reinterpret(Int64,c))" for c in KECCAKF_RNDC],", "),"]")
    println(io,"define void @mona_mixed_cube_keccak(i64* %cubeout, i64* %cubeinput, i64* %keccakout, i64* %keccakinput) {\nentry:")
    a=fill("0",25)
    for i in 0:3
        a[i+1]=loadword("%keccakinput",string(i))
    end
    a[5]="1"; a[17]=string(typemin(Int64))
    println(io,"  %cubein = bitcast i64* %cubeinput to $vec_ty*")
    println(io,"  %cubem0 = load $vec_ty, $vec_ty* %cubein, align 8")
    println(io,"  %cubein1 = getelementptr inbounds $vec_ty, $vec_ty* %cubein, i64 1")
    println(io,"  %cubem1 = load $vec_ty, $vec_ty* %cubein1, align 8")
    println(io,"  %cube0 = xor $vec_ty %cubem0, $(literal(CUBEHASH256_IV_LLVM_TUPLE[1]))")
    println(io,"  %cube1 = xor $vec_ty %cubem1, $(literal(CUBEHASH256_IV_LLVM_TUPLE[2]))")
    cube=vcat(["%cube0","%cube1"],[literal(CUBEHASH256_IV_LLVM_TUPLE[i]) for i in 3:8])
    # 24 iterations of one Keccak round and eight Cube rounds (192 total). The
    # Cube pad (after round 16) and finalization flag (after 32) are selected in.
    println(io,"  br label %loop\nloop:")
    ka=["%ka$i" for i in 1:25]; kc=["%kc$i" for i in 1:8]
    na=["%na$i" for i in 1:25]; nc=["%nc$i" for i in 1:8]
    for i in 1:25
        println(io,"  $(ka[i]) = phi i64 [ $(a[i]), %entry ], [ $(na[i]), %loop ]")
    end
    for i in 1:8
        println(io,"  $(kc[i]) = phi $vec_ty [ $(cube[i]), %entry ], [ $(nc[i]), %loop ]")
    end
    println(io,"  %round = phi i64 [ 0, %entry ], [ %nextround, %loop ]")
    println(io,"  %rcaddr = getelementptr inbounds [24 x i64], [24 x i64]* @mona_keccak_rc, i64 0, i64 %round")
    println(io,"  %rc = load i64, i64* %rcaddr, align 8")
    # LLVM's scheduler otherwise clusters the whole Keccak round ahead of the
    # Cube chain. Empty inline asm ties one Cube vector and one Keccak value
    # at each Cube half boundary, keeping the streams interleaved without
    # emitting any instruction.
    main_io=io
    io=IOBuffer(); a=keccak_round(ka,"%rc"); keccak_lines=split(String(take!(io)),'\n';keepempty=false)
    io=main_io
    halves=16
    cube=kc; k=0
    for h in 1:halves
        if isodd(h)
            cube_serial[]+=1
            cube=cube_half1("c$(cube_serial[])",cube)
        else
            cube=cube_half2("c$(cube_serial[])",cube)
        end
        stop=div(h*length(keccak_lines),halves)
        last=""
        while k<stop
            k+=1; println(io,keccak_lines[k])
            m=match(r"^\s*(%k\d+) = ",keccak_lines[k]); m===nothing || (last=m.captures[1])
        end
        if h<halves && !isempty(last)
            tie="%tie$(cube_serial[])_$h"
            println(io,"  $tie = call { $vec_ty, i64 } asm \"\", \"=w,=r,0,1\"($vec_ty $(cube[1]), i64 $last)")
            println(io,"  $(tie)v = extractvalue { $vec_ty, i64 } $tie, 0")
            println(io,"  $(tie)s = extractvalue { $vec_ty, i64 } $tie, 1")
            cube[1]="$(tie)v"
            pattern=Regex(last*"(?!\\d)")
            for j in k+1:length(keccak_lines)
                keccak_lines[j]=replace(keccak_lines[j],pattern=>"$(tie)s")
            end
            a=[x==last ? "$(tie)s" : x for x in a]
        end
    end
    println(io,"  %ispad = icmp eq i64 %round, 1")
    println(io,"  %isfin = icmp eq i64 %round, 3")
    println(io,"  %padv = select i1 %ispad, $vec_ty <i32 128, i32 0, i32 0, i32 0>, $vec_ty zeroinitializer")
    println(io,"  %finv = select i1 %isfin, $vec_ty <i32 0, i32 0, i32 0, i32 1>, $vec_ty zeroinitializer")
    println(io,"  %cubepad = xor $vec_ty $(cube[1]), %padv")
    println(io,"  %cubefin = xor $vec_ty $(cube[8]), %finv")
    cube[1]="%cubepad"; cube[8]="%cubefin"
    for i in 1:25
        println(io,"  $(na[i]) = add i64 $(a[i]), 0")
    end
    for i in 1:8
        println(io,"  $(nc[i]) = xor $vec_ty $(cube[i]), zeroinitializer")
    end
    println(io,"  %nextround = add i64 %round, 1")
    println(io,"  %again = icmp ult i64 %nextround, 24")
    println(io,"  br i1 %again, label %loop, label %exit\nexit:")
    a=na; cube=nc
    for i in 0:3
        storeword("%keccakout",string(i),a[i+1])
    end
    println(io,"  %cubeout0 = bitcast i64* %cubeout to $vec_ty*")
    println(io,"  %cubeout1 = getelementptr inbounds $vec_ty, $vec_ty* %cubeout0, i64 1")
    println(io,"  store $vec_ty $(cube[1]), $vec_ty* %cubeout0, align 8")
    println(io,"  store $vec_ty $(cube[2]), $vec_ty* %cubeout1, align 8")
    println(io,"  ret void\n}")
    String(take!(io))
end

const MIXED_CUBE_KECCAK_IR=(build_mixed_cube_keccak_ir(),"mona_mixed_cube_keccak")
@noinline function mixed_cube_keccak_kernel!(co::Ptr{UInt64},ci::Ptr{UInt64},ko::Ptr{UInt64},ki::Ptr{UInt64})
    Base.llvmcall(MIXED_CUBE_KECCAK_IR,Nothing,Tuple{Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64}},co,ci,ko,ki)
end
@inline function mixed_cube_keccak!(co::Vector{UInt64},ci::Vector{UInt64},ko::Vector{UInt64},ki::Vector{UInt64})
    length(co)>=4 && length(ci)>=4 && length(ko)>=4 && length(ki)>=4 || throw(ArgumentError("mixed Cube/Keccak requires four-word buffers"))
    GC.@preserve co ci ko ki begin
        mixed_cube_keccak_kernel!(pointer(co),pointer(ci),pointer(ko),pointer(ki))
    end
    ko
end
