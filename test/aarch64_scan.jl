# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test
using MonaCoinMiner

@testset "unified scan lanes, tails, target order and nonce exhaustion" begin
    header = UInt8.(0:79)
    for init_scratch in (MonaCoinMiner.init_unified_scan_scratch_2way,
                         MonaCoinMiner.init_unified_scan_scratch_4way)
        scratch = init_scratch()
        reference = MonaCoinMiner.init_hash_scratch()
        for (start, count) in ((UInt32(0), 1), (UInt32(7), 7),
                               (typemax(UInt32) - UInt32(2), 7),
                               (typemax(UInt32), 3))
            available = min(count, Int(UInt64(typemax(UInt32)) - UInt64(start) + 1))
            nonces = [start + UInt32(i) for i in 0:(available - 1)]
            expected_hashes = Vector{UInt8}[]
            for nonce in nonces
                direct_header = copy(header)
                MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
                expected = zeros(UInt8, 32)
                MonaCoinMiner.pow_hash!(expected, direct_header, reference)
                push!(expected_hashes, expected)
            end
            # Independent BigInt comparisons test little-endian target filtering.
            values = [sum(BigInt(byte) << (8 * (i - 1)) for (i, byte) in enumerate(hash))
                      for hash in expected_hashes]
            middle = sort(values)[(length(values) + 1) ÷ 2]
            targets = (nothing, BigInt(0), (BigInt(1) << 256) - 1, middle)
            for target in targets
                matches = UInt32[123]  # The scan API clears previous matches.
                out = zeros(UInt8, 32)
                lo, hi = target === nothing ? (nothing, nothing) :
                         (UInt128(target & ((BigInt(1) << 128) - 1)), UInt128(target >> 128))
                done = MonaCoinMiner.scan_nonce_range!(matches, out, copy(header), scratch,
                    start, count; target_lo = lo, target_hi = hi)
                @test done == UInt64(available)
                @test out == expected_hashes[end]
                @test matches == (target === nothing ? UInt32[] :
                    [nonce for (nonce, value) in zip(nonces, values) if value <= target])
            end
        end
    end
end
