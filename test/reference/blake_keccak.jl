# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors
# Constants are frozen locally; never import them from the production module.
const BLAKE256_IV = UInt32[
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]

const BLAKE256_C = UInt32[
    0x243F6A88,
    0x85A308D3,
    0x13198A2E,
    0x03707344,
    0xA4093822,
    0x299F31D0,
    0x082EFA98,
    0xEC4E6C89,
    0x452821E6,
    0x38D01377,
    0xBE5466CF,
    0x34E90C6C,
    0xC0AC29B7,
    0xC97C50DD,
    0x3F84D5B5,
    0xB5470917,
]

const BLAKE256_SIGMA = UInt8[
    0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15;
    14 10 4 8 9 15 13 6 1 12 0 2 11 7 5 3;
    11 8 12 0 5 2 15 13 10 14 3 6 7 1 9 4;
    7 9 3 1 13 12 11 14 2 6 5 10 4 0 15 8;
    9 0 5 7 2 4 10 15 14 1 11 12 6 8 3 13;
    2 12 6 10 0 11 8 3 4 13 7 5 15 14 1 9;
    12 5 1 15 14 13 4 10 0 7 6 3 9 2 8 11;
    13 11 7 14 12 1 3 9 5 0 15 4 8 6 2 10;
    6 15 14 9 11 3 0 8 12 2 13 7 1 4 10 5;
    10 2 8 4 7 6 1 5 15 11 9 14 3 12 13 0;
    0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15;
    14 10 4 8 9 15 13 6 1 12 0 2 11 7 5 3;
    11 8 12 0 5 2 15 13 10 14 3 6 7 1 9 4;
    7 9 3 1 13 12 11 14 2 6 5 10 4 0 15 8;
]

const KECCAKF_RNDC = UInt64[
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
]

const KECCAKF_ROTC = Int[
    1,
    3,
    6,
    10,
    15,
    21,
    28,
    36,
    45,
    55,
    2,
    14,
    27,
    41,
    56,
    8,
    25,
    43,
    62,
    18,
    39,
    61,
    20,
    44,
]

const KECCAKF_PILN = Int[
    10,
    7,
    11,
    17,
    18,
    3,
    5,
    16,
    8,
    21,
    24,
    4,
    15,
    23,
    19,
    13,
    12,
    2,
    20,
    14,
    22,
    9,
    6,
    1,
]

# BLAKE-256, not BLAKE2. Only two compression blocks are needed for 80 bytes.
function blake_mix!(v, a, b, c, d, first, second)
    v[a] += v[b] + first
    v[d] = bitrotate(v[d] ⊻ v[a], -16)
    v[c] += v[d]
    v[b] = bitrotate(v[b] ⊻ v[c], -12)
    v[a] += v[b] + second
    v[d] = bitrotate(v[d] ⊻ v[a], -8)
    v[c] += v[d]
    v[b] = bitrotate(v[b] ⊻ v[c], -7)
end

function blake_compress(h, block, bits)
    m = readwords(UInt32, block; bigendian = true)
    v = vcat(h, BLAKE256_C[1:8])
    v[13] ⊻= UInt32(bits)
    v[14] ⊻= UInt32(bits)
    positions = ((1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), (4, 8, 12, 16),
                 (1, 6, 11, 16), (2, 7, 12, 13), (3, 8, 9, 14), (4, 5, 10, 15))
    for round in 1:14
        permutation = Int.(BLAKE256_SIGMA[round, :]) .+ 1
        for (i, (a, b, c, d)) in enumerate(positions)
            p, q = permutation[2i-1:2i]
            blake_mix!(v, a, b, c, d, m[p] ⊻ BLAKE256_C[q], m[q] ⊻ BLAKE256_C[p])
        end
    end
    return h .⊻ v[1:8] .⊻ v[9:16]
end

function blake256(header)
    @assert length(header) == 80
    h = blake_compress(copy(BLAKE256_IV), header[1:64], 512)
    tail = zeros(UInt8, 64)
    tail[1:16] = header[65:80]
    tail[17] = 0x80
    tail[56] = 0x01
    tail[57:64] = writewords(UInt64[640]; bigendian = true)
    return writewords(blake_compress(h, tail, 640); bigendian = true)
end

# Legacy Keccak padding (0x01), not SHA3's domain separator (0x06).
function keccak256(input)
    @assert length(input) == 32
    block = zeros(UInt8, 136) # rate = 1088 bits, capacity = 512 bits
    block[1:32] = input
    block[33] = 0x01
    block[end] |= 0x80
    state = vcat(readwords(UInt64, block), zeros(UInt64, 8))
    for constant in KECCAKF_RNDC
        parity = [xor(state[x], state[x+5], state[x+10], state[x+15], state[x+20]) for x in 1:5]
        for y in 0:4, x in 1:5
            state[5y+x] ⊻= parity[mod1(x-1, 5)] ⊻ bitrotate(parity[mod1(x+1, 5)], 1)
        end
        carried = state[2]
        for (position, rotation) in zip(KECCAKF_PILN, KECCAKF_ROTC)
            index = position + 1
            carried, state[index] = state[index], bitrotate(carried, rotation)
        end
        for y in 0:4
            row = state[5y+1:5y+5]
            for x in 1:5
                state[5y+x] = row[x] ⊻ (~row[mod1(x+1, 5)] & row[mod1(x+2, 5)])
            end
        end
        state[1] ⊻= constant
    end
    return writewords(state[1:4])
end
