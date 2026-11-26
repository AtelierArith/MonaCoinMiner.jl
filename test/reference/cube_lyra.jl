# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors
# CubeHash16/32-256: 16 rounds per 32-byte block, 160 initialization/final rounds.
function cube_rounds!(state, rounds)
    for _ in 1:rounds
        for (rotation, low_mask, high_mask) in ((7, 8, 2), (11, 4, 1))
            state[17:32] .+= state[1:16]
            low = bitrotate.(state[1:16], rotation)
            state[1:16] = [low[xor(i, low_mask)+1] for i in 0:15]
            state[1:16] .⊻= state[17:32]
            high = copy(state[17:32])
            state[17:32] = [high[xor(i, high_mask)+1] for i in 0:15]
        end
    end
    return state
end

function cubehash256(input)
    @assert length(input) == 32
    # Compute the IV, rather than trusting the production precomputed table.
    state = zeros(UInt32, 32)
    state[1:3] = UInt32[32, 32, 16]
    cube_rounds!(state, 160)
    state[1:8] .⊻= readwords(UInt32, input)
    cube_rounds!(state, 16)
    state[1] ⊻= UInt32(0x80)
    cube_rounds!(state, 16)
    state[32] ⊻= UInt32(1)
    cube_rounds!(state, 160)
    return writewords(state[1:8])
end

const BLAKE2B_IV = UInt64[
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
]

function lyra_mix!(state, a, b, c, d)
    for (first, second) in ((32, 24), (16, 63))
        state[a] += state[b]
        state[d] = bitrotate(state[d] ⊻ state[a], -first)
        state[c] += state[d]
        state[b] = bitrotate(state[b] ⊻ state[c], -second)
    end
end

function lyra_permute!(state, rounds)
    for _ in 1:rounds
        for indices in ((1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), (4, 8, 12, 16),
                        (1, 6, 11, 16), (2, 7, 12, 13), (3, 8, 9, 14), (4, 5, 10, 15))
            lyra_mix!(state, indices...)
        end
    end
end

"Lyra2 with password=salt=input, output=32 bytes, T=1, R=C=4."
function lyra2(input)
    @assert length(input) == 32
    state = vcat(zeros(UInt64, 8), BLAKE2B_IV)
    padded = vcat(input, input, writewords(UInt64[32, 32, 32, 1, 4, 4]), zeros(UInt8, 16))
    padded[113] = 0x80
    padded[128] = 0x01
    words = readwords(UInt64, padded)
    for start in (1, 9)
        state[1:8] .⊻= words[start:start+7]
        lyra_permute!(state, 12)
    end

    # M[word, column, row]. Columns and rows below use Julia's 1-based indices.
    matrix = zeros(UInt64, 12, 4, 4)
    for column in 4:-1:1
        matrix[:, column, 1] = state[1:12]
        lyra_permute!(state, 1)
    end
    for column in 1:4
        block = matrix[:, column, 1]
        state[1:12] .⊻= block
        lyra_permute!(state, 1)
        matrix[:, 5-column, 2] = block .⊻ state[1:12]
    end

    # Setup revisits rows 0 then 1 (1 then 2 here) for this fixed R=4 instance.
    for (previous, selected, destination) in ((2, 1, 3), (3, 2, 4))
        for column in 1:4
            block = matrix[:, column, previous]
            state[1:12] .⊻= block .+ matrix[:, column, selected]
            lyra_permute!(state, 1)
            matrix[:, 5-column, destination] = block .⊻ state[1:12]
            matrix[:, column, selected] .⊻= circshift(state[1:12], 1)
        end
    end

    previous = 4
    selected = 1
    for row in 1:4 # T=1 gives wandering step R/2-1 = 1.
        selected = Int(state[1] % UInt64(4)) + 1
        for column in 1:4
            state[1:12] .⊻= matrix[:, column, previous] .+ matrix[:, column, selected]
            lyra_permute!(state, 1)
            # Keep both writes, in order: selected can alias row or previous.
            matrix[:, column, row] .⊻= state[1:12]
            matrix[:, column, selected] .⊻= circshift(state[1:12], 1)
        end
        previous = row
    end
    # Unlike the fused kernel, keep every matrix update above for readability.
    state[1:12] .⊻= matrix[:, 1, selected]
    lyra_permute!(state, 12)
    return writewords(state[1:4])
end
