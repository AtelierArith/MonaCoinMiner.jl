# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

# Four independent nonce lanes, baseline integer SIMD; generic BMW is unchanged.
@inline bmw_rot32(x::Vec{N,UInt32}, n::Int) where {N} = (x << n) | (x >> (32-n))
# Byte-aligned left rotations are one permute (REV32 / TBL), others SHL + SRI.
@inline function bmw_rot32(x::Vec{4,UInt32}, n::Int)
    n == 16 && return Vec{4,UInt32}(blake_simd_rotr(x.data, Val(16)))
    n == 8 && return Vec{4,UInt32}(blake_simd_rotr(x.data, Val(24)))
    n == 24 && return Vec{4,UInt32}(blake_simd_rotr(x.data, Val(8)))
    return Vec{4,UInt32}(blake_simd_rotr(x.data, Val(32-n)))
end
@inline bmw_ss0(x::Vec{N,UInt32}) where {N} = (x>>1) ⊻ (x<<3) ⊻ bmw_rot32(x,4) ⊻ bmw_rot32(x,19)
@inline bmw_ss1(x::Vec{N,UInt32}) where {N} = (x>>1) ⊻ (x<<2) ⊻ bmw_rot32(x,8) ⊻ bmw_rot32(x,23)
@inline bmw_ss2(x::Vec{N,UInt32}) where {N} = (x>>2) ⊻ (x<<1) ⊻ bmw_rot32(x,12) ⊻ bmw_rot32(x,25)
@inline bmw_ss3(x::Vec{N,UInt32}) where {N} = (x>>2) ⊻ (x<<2) ⊻ bmw_rot32(x,15) ⊻ bmw_rot32(x,29)
@inline bmw_ss4(x::Vec{N,UInt32}) where {N} = (x>>1) ⊻ x
@inline bmw_ss5(x::Vec{N,UInt32}) where {N} = (x>>2) ⊻ x
@inline bmw_rs1(x::Vec{N,UInt32}) where {N} = bmw_rot32(x,3)
@inline bmw_rs2(x::Vec{N,UInt32}) where {N} = bmw_rot32(x,7)
@inline bmw_rs3(x::Vec{N,UInt32}) where {N} = bmw_rot32(x,13)
@inline bmw_rs4(x::Vec{N,UInt32}) where {N} = bmw_rot32(x,16)
@inline bmw_rs5(x::Vec{N,UInt32}) where {N} = bmw_rot32(x,19)
@inline bmw_rs6(x::Vec{N,UInt32}) where {N} = bmw_rot32(x,23)
@inline bmw_rs7(x::Vec{N,UInt32}) where {N} = bmw_rot32(x,27)

@inline @generated function bmw256_nonce_compress(m::NTuple{16,Vec{N,UInt32}}, H::NTuple{16,Vec{N,UInt32}}) where {N}
    body = bmw_local_compress_body_expr()
    # The existing expansion ends with sixteen output-array assignments.
    resize!(body.args, length(body.args)-16)
    push!(body.args, Expr(:tuple, [bmw_local_var(:o,i) for i=1:16]...))
    return body
end
const BMW256_NONCE_IV4 = Tuple(Vec{4,UInt32}(x) for x in BMW256_IV)
const BMW256_NONCE_FINAL4 = Tuple(Vec{4,UInt32}(x) for x in BMW256_FINAL)
# Gather every input before writing any output: in-place and cross-lane
# aliases are safe, provided output buffers are distinct from one another.
@inline function bmw256_nonce_lanes!(outputs::NTuple{N,Vector{UInt64}}, inputs::NTuple{N,Vector{UInt64}},
                                iv::NTuple{16,Vec{N,UInt32}}, final::NTuple{16,Vec{N,UInt32}}) where {N}
    m = ntuple(Val(16)) do i
        if i <= 8
            word = (i+1) >> 1
            shift = isodd(i) ? 0 : 32
            Vec{N,UInt32}(ntuple(lane -> (@inbounds UInt32((inputs[lane][word] >> shift) & 0xffffffff)), Val(N)))
        else
            Vec{N,UInt32}(UInt32(i == 9 ? 0x80 : i == 15 ? 256 : 0))
        end
    end
    h = bmw256_nonce_compress(m,iv)
    result = bmw256_nonce_compress(h,final)
    @inbounds for i=1:4
        lo,hi = result[7+2i],result[8+2i]
        for lane=1:N
            outputs[lane][i] = UInt64(lo[lane]) | (UInt64(hi[lane])<<32)
        end
    end
    return outputs[N]
end
@noinline function bmw256_u64x4_nonces4!(outputs::NTuple{4,Vector{UInt64}}, inputs::NTuple{4,Vector{UInt64}})
    bmw256_nonce_lanes!(outputs,inputs,BMW256_NONCE_IV4,BMW256_NONCE_FINAL4)
end
