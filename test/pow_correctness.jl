# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test, JSON, Random, MonaCoinMiner
include("reference/ReferencePoW.jl")

@testset "Lyra2REv2 external corpus" begin
    fixture = JSON.parsefile(joinpath(@__DIR__, "fixtures", "lyra2rev2.json"))
    @test fixture["source_sha256"] == "4eb5b154a0c42d3f0298eb5ca4dcaa1c81b85d8fd85efe1a9ba22701c9882964"
    @test length(fixture["cases"]) == 686
    scratch = MonaCoinMiner.init_hash_scratch()
    out = zeros(UInt8, 32)
    stages! = (
        MonaCoinMiner.blake256_80_to_32!,
        MonaCoinMiner.keccak256_32_to_32!,
        MonaCoinMiner.cubehash256_32_to_32!,
        MonaCoinMiner.lyra2_core_4x4_to_32!,
        MonaCoinMiner.skein256_32_to_32!,
        MonaCoinMiner.cubehash256_32_to_32!,
        MonaCoinMiner.bmw256_32_to_32!,
    )
    for case in fixture["cases"]
        @testset "$(case["name"])" begin
            header = hex2bytes(case["header"])
            original = copy(header)
            reference = ReferencePoW.trace(header)
            input = header
            for (name, stage!) in zip(ReferencePoW.STAGES, stages!)
                expected = hex2bytes(case["stages"][String(name)])
                @testset "$name" begin
                    @test getproperty(reference, name) == expected
                    stage!(out, input, scratch)
                    @test out == expected
                end
                # Each production stage receives an external input, so a failure
                # in one stage cannot hide or misattribute failures downstream.
                input = expected
            end
            MonaCoinMiner.pow_hash!(out, header, scratch)
            @test out == hex2bytes(case["stages"]["bmw"])
            @test header == original
        end
    end
end

# These helpers deliberately do not use production nonce or target conversions.
function reference_header_nonce(header, nonce)
    bytes = copy(header)
    # scan_nonce_range! uses the miner's big-endian nonce word convention.
    bytes[77:80] = ReferencePoW.writewords(UInt32[nonce]; bigendian = true)
    return bytes
end

reference_hash_integer(hash) = sum(BigInt(byte) << (8 * (i-1)) for (i, byte) in enumerate(hash))

@testset "production scans against readable reference" begin
    rng = MersenneTwister(0x4c595241)
    headers = [zeros(UInt8, 80), fill(UInt8(0xff), 80), rand(rng, UInt8, 80), rand(rng, UInt8, 80)]
    scratches = [MonaCoinMiner.init_worker_scan_scratch(), MonaCoinMiner.init_unified_scan_scratch_2way()]
    mask = (BigInt(1) << 128) - 1
    for (header_index, header) in enumerate(headers),
        start in (UInt32(0), UInt32(1), typemax(UInt32)-UInt32(2), typemax(UInt32)-UInt32(7)),
        count in (0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 37)
        available = Int(min(UInt64(count), UInt64(typemax(UInt32))-UInt64(start)+1))
        nonces = [start+UInt32(i) for i in 0:available-1]
        hashes = [ReferencePoW.hash(reference_header_nonce(header, n)) for n in nonces]
        values = [reference_hash_integer(hash) for hash in hashes]
        target = isempty(values) ? BigInt(0) : sort(values)[cld(length(values), 2)]
        # Alternate equality and just-below equality, using full-width BigInts.
        isodd(count) && (target = max(BigInt(0), target-1))
        expected_matches = [n for (n, value) in zip(nonces, values) if value <= target]
        for scratch in scratches
            @testset "header=$header_index start=$start count=$count $(typeof(scratch))" begin
                input = copy(header)
                out = fill(UInt8(0xa5), 32)
                matches = UInt32[]
                done = MonaCoinMiner.scan_nonce_range!(matches, out, input, scratch, start, count;
                    target_lo = UInt128(target & mask), target_hi = UInt128(target >> 128))
                @test done == UInt64(available)
                @test matches == expected_matches
                if available > 0
                    @test out == hashes[end]
                else
                    @test out == fill(UInt8(0xa5), 32)
                end
                # The scan may write its last nonce; the header prefix must survive.
                @test input[1:76] == header[1:76]

                # Reuse the same scratch for the no-target scan too.
                empty!(matches)
                fill!(out, 0xa5)
                done = MonaCoinMiner.scan_nonce_range!(matches, out, copy(header), scratch, start, count)
                @test done == UInt64(available)
                @test isempty(matches)
                @test out == (available > 0 ? hashes[end] : fill(UInt8(0xa5), 32))
            end
        end
    end
end
