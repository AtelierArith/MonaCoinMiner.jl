# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors
const THREEFISH_ROTATIONS = (
    (46, 36, 19, 37), (33, 27, 14, 42), (17, 49, 36, 39), (44, 9, 54, 56),
    (39, 30, 34, 24), (13, 50, 10, 17), (25, 29, 39, 43), (8, 35, 56, 22),
)

function threefish512(block, key, tweak)
    keys = vcat(key, foldl(xor, key; init = UInt64(0x1bd11bdaa9fc1a22)))
    tweaks = vcat(tweak, tweak[1] ⊻ tweak[2])
    state = copy(block)
    for round in 0:72
        if round % 4 == 0
            subkey = round ÷ 4
            state .+= [keys[mod(subkey+i, 9)+1] for i in 0:7]
            state[6] += tweaks[mod(subkey, 3)+1]
            state[7] += tweaks[mod(subkey+1, 3)+1]
            state[8] += UInt64(subkey)
        end
        round == 72 && break
        for (pair, rotation) in enumerate(THREEFISH_ROTATIONS[mod(round, 8)+1])
            a, b = 2pair-1, 2pair
            state[a] += state[b]
            state[b] = bitrotate(state[b], rotation) ⊻ state[a]
        end
        state = state[[3, 2, 5, 8, 7, 6, 1, 4]]
    end
    return state
end

function skein_ubi(key, bytes, kind, count)
    block = readwords(UInt64, bytes)
    flags = UInt64(kind) << 56 | UInt64(3) << 62 # first and final block
    return threefish512(block, key, UInt64[count, flags]) .⊻ block
end

function skein256(input)
    @assert length(input) == 32
    # Derive the Skein-512-256 IV from the configuration UBI, rather than a table.
    config = zeros(UInt8, 64)
    config[1:8] = UInt8[0x53, 0x48, 0x41, 0x33, 1, 0, 0, 0] # "SHA3", schema version 1
    config[9:16] = writewords(UInt64[256])
    key = skein_ubi(zeros(UInt64, 8), config, 4, 32)
    key = skein_ubi(key, vcat(input, zeros(UInt8, 32)), 48, 32)
    key = skein_ubi(key, zeros(UInt8, 64), 63, 8)
    return writewords(key)[1:32]
end

bmw_rot32(x::UInt32, n::Int) = bitrotate(x, n)
bmw_ss0(x::UInt32) = (x >> 1) ⊻ (x << 3) ⊻ bitrotate(x, 4) ⊻ bitrotate(x, 19)
bmw_ss1(x::UInt32) = (x >> 1) ⊻ (x << 2) ⊻ bitrotate(x, 8) ⊻ bitrotate(x, 23)
bmw_ss2(x::UInt32) = (x >> 2) ⊻ (x << 1) ⊻ bitrotate(x, 12) ⊻ bitrotate(x, 25)
bmw_ss3(x::UInt32) = (x >> 2) ⊻ (x << 2) ⊻ bitrotate(x, 15) ⊻ bitrotate(x, 29)
bmw_ss4(x::UInt32) = (x >> 1) ⊻ x
bmw_ss5(x::UInt32) = (x >> 2) ⊻ x

function bmw_add(m, h, j)
    base = j - 16
    a = bitrotate(m[mod(base, 16)+1], mod(base, 16)+1)
    b = bitrotate(m[mod(base+3, 16)+1], mod(base+3, 16)+1)
    c = bitrotate(m[mod(base+10, 16)+1], mod(base+10, 16)+1)
    return (a + b - c + UInt32(j)*UInt32(0x05555555)) ⊻ h[mod(base+7, 16)+1]
end

function bmw_expand1(q, m, h, j)
    transforms = (bmw_ss1, bmw_ss2, bmw_ss3, bmw_ss0)
    total = foldl(+, (transforms[mod(i, 4)+1](q[j-16+i+1]) for i in 0:15); init = UInt32(0))
    return total + bmw_add(m, h, j)
end

function bmw_expand2(q, m, h, j)
    rotations = (3, 7, 13, 16, 19, 23, 27)
    base = j - 16
    total = foldl(+, (q[base+2i+1] + bitrotate(q[base+2i+2], rotations[i+1]) for i in 0:6); init = UInt32(0))
    return total + bmw_ss4(q[base+15]) + bmw_ss5(q[base+16]) + bmw_add(m, h, j)
end

# Scalar BMW compression equations retained from the original Julia implementation;
# expansion above uses loops, and no production helper or generated body is called.
function bmw_compress(
    m::AbstractVector{UInt32},
    H::AbstractVector{UInt32},
)::Vector{UInt32}
    @assert length(m) == length(H) == 16

    Q = Vector{UInt32}(undef, 32)
    mx = UInt32[m[i] ⊻ H[i] for i = 1:16]
    Ws = UInt32[
        mx[6]-mx[8]+mx[11]+mx[14]+mx[15],
        mx[7]-mx[9]+mx[12]+mx[15]-mx[16],
        mx[1]+mx[8]+mx[10]-mx[13]+mx[16],
        mx[1]-mx[2]+mx[9]-mx[11]+mx[14],
        mx[2]+mx[3]+mx[10]-mx[12]-mx[15],
        mx[4]-mx[3]+mx[11]-mx[13]+mx[16],
        mx[5]-mx[1]-mx[4]-mx[12]+mx[14],
        mx[2]-mx[5]-mx[6]-mx[13]-mx[15],
        mx[3]-mx[6]-mx[7]+mx[14]-mx[16],
        mx[1]-mx[4]+mx[7]-mx[8]+mx[15],
        mx[9]-mx[2]-mx[5]-mx[8]+mx[16],
        mx[9]-mx[1]-mx[3]-mx[6]+mx[10],
        mx[2]+mx[4]-mx[7]-mx[10]+mx[11],
        mx[3]+mx[5]+mx[8]+mx[11]+mx[12],
        mx[4]-mx[6]+mx[9]-mx[12]-mx[13],
        mx[13]-mx[5]-mx[7]-mx[10]+mx[14],
    ]

    Q[1] = bmw_ss0(Ws[1]) + H[2]
    Q[2] = bmw_ss1(Ws[2]) + H[3]
    Q[3] = bmw_ss2(Ws[3]) + H[4]
    Q[4] = bmw_ss3(Ws[4]) + H[5]
    Q[5] = bmw_ss4(Ws[5]) + H[6]
    Q[6] = bmw_ss0(Ws[6]) + H[7]
    Q[7] = bmw_ss1(Ws[7]) + H[8]
    Q[8] = bmw_ss2(Ws[8]) + H[9]
    Q[9] = bmw_ss3(Ws[9]) + H[10]
    Q[10] = bmw_ss4(Ws[10]) + H[11]
    Q[11] = bmw_ss0(Ws[11]) + H[12]
    Q[12] = bmw_ss1(Ws[12]) + H[13]
    Q[13] = bmw_ss2(Ws[13]) + H[14]
    Q[14] = bmw_ss3(Ws[14]) + H[15]
    Q[15] = bmw_ss4(Ws[15]) + H[16]
    Q[16] = bmw_ss0(Ws[16]) + H[1]

    Q[17] = bmw_expand1(Q, m, H, 16)
    Q[18] = bmw_expand1(Q, m, H, 17)
    for j = 18:31
        Q[j+1] = bmw_expand2(Q, m, H, j)
    end

    xl = Q[17] ⊻ Q[18] ⊻ Q[19] ⊻ Q[20] ⊻ Q[21] ⊻ Q[22] ⊻ Q[23] ⊻ Q[24]
    xh = xl ⊻ Q[25] ⊻ Q[26] ⊻ Q[27] ⊻ Q[28] ⊻ Q[29] ⊻ Q[30] ⊻ Q[31] ⊻ Q[32]

    out = Vector{UInt32}(undef, 16)
    out[1] = ((xh << 5) ⊻ (Q[17] >> 5) ⊻ m[1]) + (xl ⊻ Q[25] ⊻ Q[1])
    out[2] = ((xh >> 7) ⊻ (Q[18] << 8) ⊻ m[2]) + (xl ⊻ Q[26] ⊻ Q[2])
    out[3] = ((xh >> 5) ⊻ (Q[19] << 5) ⊻ m[3]) + (xl ⊻ Q[27] ⊻ Q[3])
    out[4] = ((xh >> 1) ⊻ (Q[20] << 5) ⊻ m[4]) + (xl ⊻ Q[28] ⊻ Q[4])
    out[5] = ((xh >> 3) ⊻ (Q[21] << 0) ⊻ m[5]) + (xl ⊻ Q[29] ⊻ Q[5])
    out[6] = ((xh << 6) ⊻ (Q[22] >> 6) ⊻ m[6]) + (xl ⊻ Q[30] ⊻ Q[6])
    out[7] = ((xh >> 4) ⊻ (Q[23] << 6) ⊻ m[7]) + (xl ⊻ Q[31] ⊻ Q[7])
    out[8] = ((xh >> 11) ⊻ (Q[24] << 2) ⊻ m[8]) + (xl ⊻ Q[32] ⊻ Q[8])
    out[9] = bmw_rot32(out[5], 9) + (xh ⊻ Q[25] ⊻ m[9]) + ((xl << 8) ⊻ Q[24] ⊻ Q[9])
    out[10] = bmw_rot32(out[6], 10) + (xh ⊻ Q[26] ⊻ m[10]) + ((xl >> 6) ⊻ Q[17] ⊻ Q[10])
    out[11] = bmw_rot32(out[7], 11) + (xh ⊻ Q[27] ⊻ m[11]) + ((xl << 6) ⊻ Q[18] ⊻ Q[11])
    out[12] = bmw_rot32(out[8], 12) + (xh ⊻ Q[28] ⊻ m[12]) + ((xl << 4) ⊻ Q[19] ⊻ Q[12])
    out[13] = bmw_rot32(out[1], 13) + (xh ⊻ Q[29] ⊻ m[13]) + ((xl >> 3) ⊻ Q[20] ⊻ Q[13])
    out[14] = bmw_rot32(out[2], 14) + (xh ⊻ Q[30] ⊻ m[14]) + ((xl >> 4) ⊻ Q[21] ⊻ Q[14])
    out[15] = bmw_rot32(out[3], 15) + (xh ⊻ Q[31] ⊻ m[15]) + ((xl >> 7) ⊻ Q[22] ⊻ Q[15])
    out[16] = bmw_rot32(out[4], 16) + (xh ⊻ Q[32] ⊻ m[16]) + ((xl >> 2) ⊻ Q[23] ⊻ Q[16])

    return out
end

function bmw256(input)
    @assert length(input) == 32
    padded = vcat(input, zeros(UInt8, 32))
    padded[33] = 0x80
    padded[57:64] = writewords(UInt64[256])
    initial = [UInt32(0x40414243) + UInt32(i)*UInt32(0x04040404) for i in 0:15]
    final = [UInt32(0xaaaaaaa0) + UInt32(i) for i in 0:15]
    state = bmw_compress(readwords(UInt32, padded), initial)
    state = bmw_compress(state, final)
    return writewords(state[9:16])
end
