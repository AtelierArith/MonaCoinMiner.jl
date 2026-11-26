# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test
using MonaCoinMiner

# Bounded correctness of the production worker dispatch, including full SIMD
# batches and scalar tails. Independent full-header hashes need no native library.
@testset "production scan kernel" begin
    for (start, count) in ((UInt32(0), 7),
                            (typemax(UInt32)-UInt32(3), 7),
                            (typemax(UInt32)-UInt32(7), 11),
                            (typemax(UInt32)-UInt32(2), 7),
                            (typemax(UInt32), 3)),
        target in (nothing, typemax(UInt128))
        header = UInt8.(0:79)
        scratch = MonaCoinMiner.init_worker_scan_scratch()
        matches = UInt32[]
        out = zeros(UInt8,32)
        available = min(count, Int(UInt64(typemax(UInt32))-UInt64(start)+1))
        done = MonaCoinMiner.scan_nonce_range!(matches, out, header, scratch, start, count;
            target_lo=target, target_hi=target)
        @test done == UInt64(available)
        @test matches == (target === nothing ? UInt32[] : [start+UInt32(i) for i in 0:(available-1)])
        direct = copy(header)
        MonaCoinMiner.set_block_header_nonce!(direct, start+UInt32(available-1))
        reference = MonaCoinMiner.pow_hash!(zeros(UInt8,32), direct, MonaCoinMiner.init_hash_scratch())
        @test out == reference
    end
end
