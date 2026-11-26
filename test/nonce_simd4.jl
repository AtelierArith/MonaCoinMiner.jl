# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test, Random, MonaCoinMiner

if Sys.ARCH == :aarch64
    @testset "four independent Blake nonce/header lanes" begin
        rng = MersenneTwister(1904)
        lanes = ntuple(_ -> MonaCoinMiner.init_hash_scratch(), 4)
        outputs = ntuple(_ -> zeros(UInt64, 4), 4)
        for start in (UInt32(0), UInt32(13), typemax(UInt32)-UInt32(3))
            headers = ntuple(_ -> rand(rng, UInt8, 80), 4)
            nonces = ntuple(i -> start + UInt32(i-1), 4)
            refs = ntuple(4) do i
                direct = copy(headers[i])
                MonaCoinMiner.set_block_header_nonce!(direct, nonces[i])
                MonaCoinMiner.blake256_80_to_32(direct)
            end
            for i in 1:4
                MonaCoinMiner.prepare_blake256_scan_nonce_template!(lanes[i], headers[i])
            end
            @test MonaCoinMiner.blake256_80_to_u64x4_nonces_simd4!(outputs, nonces, lanes) === outputs[4]
            for i in 1:4
                bytes = zeros(UInt8, 32)
                MonaCoinMiner.u64x4_to_bytes32!(bytes, outputs[i])
                @test bytes == refs[i]
            end
            @test @allocated(MonaCoinMiner.blake256_80_to_u64x4_nonces_simd4!(outputs, nonces, lanes)) == 0
            # Reuse prepared headers with different nonce arguments, then the
            # next loop iteration prepares a new header on the same scratch.
            nextnonces = map(n -> n ⊻ UInt32(0x8000), nonces)
            MonaCoinMiner.blake256_80_to_u64x4_nonces_simd4!(outputs, nextnonces, lanes)
            for i in 1:4
                direct = copy(headers[i])
                MonaCoinMiner.set_block_header_nonce!(direct, nextnonces[i])
                @test MonaCoinMiner.u64x4_to_bytes32!(zeros(UInt8,32), outputs[i]) == MonaCoinMiner.blake256_80_to_32(direct)
            end

        end
    end

    @testset "four BMW lanes, independent byte reference and aliases" begin
        rng = MersenneTwister(1905)
        inputs = [zeros(UInt64,4), fill(typemax(UInt64),4)]
        append!(inputs, [rand(rng, UInt64,4) for _ in 1:62])
        tobytes(words) = MonaCoinMiner.u64x4_to_bytes32!(zeros(UInt8,32), words)
        refs = [MonaCoinMiner.bmw256_32_to_32(tobytes(x)) for x in inputs]
        for base in 1:4:length(inputs)
            source = ntuple(i -> inputs[base+i-1], 4)
            outputs = ntuple(_ -> zeros(UInt64,4), 4)
            MonaCoinMiner.bmw256_u64x4_nonces4!(outputs, source)
            for i in 1:4
                @test tobytes(outputs[i]) == refs[base+i-1]
            end
            inplace = map(copy, source)
            MonaCoinMiner.bmw256_u64x4_nonces4!(inplace, inplace)
            for i in 1:4
                @test tobytes(inplace[i]) == refs[base+i-1]
            end
            aliases = map(copy, source)
            rotated = ntuple(i -> aliases[mod1(i+1,4)], 4)
            MonaCoinMiner.bmw256_u64x4_nonces4!(rotated, aliases)
            for i in 1:4
                @test tobytes(rotated[i]) == refs[base+i-1]
            end
        end
        outputs = ntuple(_ -> zeros(UInt64,4), 4)
        source = ntuple(i -> inputs[i], 4)
        MonaCoinMiner.bmw256_u64x4_nonces4!(outputs, source)
        @test @allocated(MonaCoinMiner.bmw256_u64x4_nonces4!(outputs, source)) == 0
    end

    @testset "four-lane pipeline independent complete headers" begin
        rng = MersenneTwister(1906)
        for start in (UInt32(0), UInt32(13), typemax(UInt32)-UInt32(3))
            headers = ntuple(_ -> rand(rng,UInt8,80), 4)
            nonces = ntuple(i -> start + UInt32(i-1), 4)
            refs = ntuple(4) do i
                direct = copy(headers[i])
                MonaCoinMiner.set_block_header_nonce!(direct, nonces[i])
                MonaCoinMiner.pow_hash!(zeros(UInt8,32), direct, MonaCoinMiner.init_hash_scratch())
            end
            scratch = MonaCoinMiner.init_unified_scan_scratch_4way()
            lanes = (scratch.pair01.lane0, scratch.pair01.lane1, scratch.pair23.lane0, scratch.pair23.lane1)
            for i in 1:4
                MonaCoinMiner.prepare_blake256_scan_nonce_template!(lanes[i], headers[i])
            end
            MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified4_words!(nonces..., scratch)
            outputs = (scratch.pair01.lane0_u64_a, scratch.pair01.lane1_u64_a, scratch.pair23.lane0_u64_a, scratch.pair23.lane1_u64_a)
            for i in 1:4
                @test MonaCoinMiner.u64x4_to_bytes32!(zeros(UInt8,32), outputs[i]) == refs[i]
            end
        end
    end
end

# Exercise the actual production initializer on every architecture, including
# full 4/8 batches at UInt32 exhaustion and an ordinary odd tail.
include(joinpath(@__DIR__, "..", "scripts", "validate_scan_kernel.jl"))
