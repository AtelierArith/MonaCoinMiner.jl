# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

# Prototype: SIMD lanes hold independent nonces, with no optional ARM ISA.
@inline blake_simd_broadcast(x::UInt32) = cubehash_llvm_u32x4(x,x,x,x)

# Byte-aligned rotations are one permute (REV32 / TBL), shortening the G chain.
@inline @generated function blake_simd_rotr(v::CubeHashLLVMU32x4, ::Val{N}) where {N}
    0 < N < 32 || error("unsupported rotation")
    if N == 16
        ir = """
            %h = bitcast <4 x i32> %0 to <8 x i16>
            %s = shufflevector <8 x i16> %h, <8 x i16> undef, <8 x i32> <i32 1, i32 0, i32 3, i32 2, i32 5, i32 4, i32 7, i32 6>
            %v = bitcast <8 x i16> %s to <4 x i32>
            ret <4 x i32> %v
            """
        return :(Base.llvmcall($ir, CubeHashLLVMU32x4, Tuple{CubeHashLLVMU32x4}, v))
    elseif N in (8,24)
        mask = join(["i32 $(4k + mod(j + N ÷ 8, 4))" for k in 0:3 for j in 0:3], ", ")
        ir = """
            %b = bitcast <4 x i32> %0 to <16 x i8>
            %s = shufflevector <16 x i8> %b, <16 x i8> undef, <16 x i32> <$mask>
            %v = bitcast <16 x i8> %s to <4 x i32>
            ret <4 x i32> %v
            """
        return :(Base.llvmcall($ir, CubeHashLLVMU32x4, Tuple{CubeHashLLVMU32x4}, v))
    end
    # Other rotations: SHL + SRI, faster here than LLVM's SHL + USRA.
    ir = ("""
        declare <4 x i32> @llvm.aarch64.neon.vsri.v4i32(<4 x i32>, <4 x i32>, i32)
        define <4 x i32> @rotr(<4 x i32> %x) #0 {
        %l = shl <4 x i32> %x, <i32 $(32-N), i32 $(32-N), i32 $(32-N), i32 $(32-N)>
        %v = call <4 x i32> @llvm.aarch64.neon.vsri.v4i32(<4 x i32> %l, <4 x i32> %x, i32 $N)
        ret <4 x i32> %v
        }
        attributes #0 = { alwaysinline }
        """, "rotr")
    return :(Base.llvmcall($ir, CubeHashLLVMU32x4, Tuple{CubeHashLLVMU32x4}, v))
end

function blake_simd_g_expr(a,b,c,d,m0,c0,m1,c1)
    va,vb,vc,vd = (Symbol(:v,i) for i in (a,b,c,d))
    mx0,mx1 = Symbol(:m,m0),Symbol(:m,m1)
    cx0,cx1 = BLAKE256_C_TUPLE[c0],BLAKE256_C_TUPLE[c1]
    return quote
        $va = cubehash_llvm_add32(cubehash_llvm_add32($va,$vb),cubehash_llvm_xor($mx0,blake_simd_broadcast($cx0)))
        $vd = blake_simd_rotr(cubehash_llvm_xor($vd,$va),Val(16))
        $vc = cubehash_llvm_add32($vc,$vd)
        $vb = blake_simd_rotr(cubehash_llvm_xor($vb,$vc),Val(12))
        $va = cubehash_llvm_add32(cubehash_llvm_add32($va,$vb),cubehash_llvm_xor($mx1,blake_simd_broadcast($cx1)))
        $vd = blake_simd_rotr(cubehash_llvm_xor($vd,$va),Val(8))
        $vc = cubehash_llvm_add32($vc,$vd)
        $vb = blake_simd_rotr(cubehash_llvm_xor($vb,$vc),Val(7))
    end
end

# Fixed final block of an 80-byte header: only its first four words vary.
# Four physical SIMD lanes are reusable for four distinct nonce/header states.
@inline @generated function blake256_midstate80_simd4(
    h::NTuple{8,CubeHashLLVMU32x4}, m::NTuple{4,CubeHashLLVMU32x4},
)
    exprs = Expr[]
    for i in 1:8
        push!(exprs,:($(Symbol(:h,i)) = h[$i]))
        push!(exprs,:($(Symbol(:v,i)) = $(Symbol(:h,i))))
        value = BLAKE256_C_TUPLE[i] ⊻ (i in (5,6) ? UInt32(640) : UInt32(0))
        push!(exprs,:($(Symbol(:v,i+8)) = blake_simd_broadcast($value)))
    end
    for i in 1:16
        if i <= 4
            push!(exprs,:($(Symbol(:m,i)) = m[$i]))
        else
            value = i == 5 ? UInt32(0x80000000) : i == 14 ? UInt32(1) : i == 16 ? UInt32(640) : UInt32(0)
            push!(exprs,:($(Symbol(:m,i)) = blake_simd_broadcast($value)))
        end
    end
    positions = ((1,5,9,13),(2,6,10,14),(3,7,11,15),(4,8,12,16),
                 (1,6,11,16),(2,7,12,13),(3,8,9,14),(4,5,10,15))
    for sigma in BLAKE256_SIGMA_TUPLES, (index,(a,b,c,d)) in enumerate(positions)
        j = 2index-1
        push!(exprs,blake_simd_g_expr(a,b,c,d,sigma[j],sigma[j+1],sigma[j+1],sigma[j]))
    end
    result = Expr(:tuple, [:(cubehash_llvm_xor($(Symbol(:h,i)),cubehash_llvm_xor($(Symbol(:v,i)),$(Symbol(:v,i+8))))) for i in 1:8]...)
    push!(exprs,:(return $result))
    return Expr(:block,exprs...)
end

@inline function blake256_80_to_u64x4_nonces_simd4!(
    outs::NTuple{4,Vector{UInt64}}, nonces::NTuple{4,UInt32}, lanes::NTuple{4,HashScratch},
)
    # The next batch reads only the prepared midstate/template and nonce args.
    # Scalar tails initialize blake_h and nonce themselves. Publish digests only.
    @inbounds begin
        h = ntuple(i -> cubehash_llvm_u32x4(lanes[1].blake_mid_h[i],lanes[2].blake_mid_h[i],
                                           lanes[3].blake_mid_h[i],lanes[4].blake_mid_h[i]),8)
        m = ntuple(i -> i == 4 ? cubehash_llvm_u32x4(nonces...) :
                      cubehash_llvm_u32x4(lanes[1].blake_m[i],lanes[2].blake_m[i],lanes[3].blake_m[i],lanes[4].blake_m[i]),4)
        hashes = blake256_midstate80_simd4(h,m)
        Base.Cartesian.@nexprs 4 lane -> begin
            Base.Cartesian.@nexprs 4 i -> begin
                outs[lane][i] = UInt64(bswap(hashes[2*i-1][lane].value)) |
                                (UInt64(bswap(hashes[2*i][lane].value)) << 32)
            end
        end
    end
    return outs[4]
end
