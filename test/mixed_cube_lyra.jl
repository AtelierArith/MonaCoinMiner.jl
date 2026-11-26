# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test, Random, MonaCoinMiner

if Sys.ARCH == :aarch64
    @testset "mixed Cube/Lyra independent digests, matrix, aliases and allocation" begin
        rng=MersenneTwister(1906)
        cases=map(1:20) do i
            cube=i==1 ? zeros(UInt64,4) : i==2 ? fill(typemax(UInt64),4) : rand(rng,UInt64,4)
            lyra=i==1 ? zeros(UInt64,4) : i==2 ? fill(typemax(UInt64),4) : rand(rng,UInt64,4)
            cr=zeros(UInt64,4);lr=zeros(UInt64,4);scratch=MonaCoinMiner.init_hash_scratch()
            MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused_generic!(cr,cube)
            MonaCoinMiner.lyra2_core_4x4_fixed_u64x4!(lr,lyra,scratch)
            (;cube,lyra,cr,lr,matrix=copy(scratch.lyra2_matrix.words))
        end
        scratch=MonaCoinMiner.init_hash_scratch()
        for c in cases
            fill!(scratch.lyra2_matrix.words,typemax(UInt64))
            fill!(scratch.lyra2_state,typemax(UInt64))
            fill!(scratch.lyra2_input_words,typemax(UInt64))
            co=zeros(UInt64,4);lo=zeros(UInt64,4)
            ci,li=copy(c.cube),copy(c.lyra)
            MonaCoinMiner.mixed_cube_lyra!(co,ci,lo,li,scratch)
            @test co==c.cr
            @test lo==c.lr
            # Only column zero remains observable after the final-row write
            # elision. Compare that complete block for every possible row.
            retained=[row*48+j for row in 0:3 for j in 1:12]
            @test scratch.lyra2_matrix.words[retained]==c.matrix[retained]
            @test ci==c.cube
            @test li==c.lyra
            MonaCoinMiner.mixed_cube_lyra!(ci,ci,li,li,scratch)
            @test ci==c.cr
            @test li==c.lr
            ci,li=copy(c.cube),copy(c.lyra)
            MonaCoinMiner.mixed_cube_lyra!(li,ci,ci,li,scratch)
            @test li==c.cr
            @test ci==c.lr
            @test @allocated(MonaCoinMiner.mixed_cube_lyra!(co,c.cube,lo,c.lyra,scratch))==0
        end
        @test_throws ArgumentError MonaCoinMiner.mixed_cube_lyra!(zeros(UInt64,3),zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,4),scratch)
        @test_throws ArgumentError MonaCoinMiner.mixed_cube_lyra!(zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,3),scratch)
        resize!(scratch.lyra2_matrix.words,191)
        @test_throws ArgumentError MonaCoinMiner.mixed_cube_lyra!(zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,4),scratch)
    end

    @testset "mixed pipeline consecutive independent complete headers" begin
        rng=MersenneTwister(1907)
        scratch=MonaCoinMiner.init_unified_scan_scratch_4way()
        lanes=(scratch.pair01.lane0,scratch.pair01.lane1,scratch.pair23.lane0,scratch.pair23.lane1)
        for nonces in ((UInt32(0),UInt32(1),UInt32(2),UInt32(3)),
                       (UInt32(13),UInt32(14),UInt32(15),UInt32(16)),
                       (typemax(UInt32)-UInt32(3),typemax(UInt32)-UInt32(2),typemax(UInt32)-UInt32(1),typemax(UInt32)),
                       (UInt32(0),UInt32(0x12345678),typemax(UInt32)-UInt32(1),typemax(UInt32)))
            headers=ntuple(_ -> rand(rng,UInt8,80),4)
            refs=ntuple(4) do i
                header=copy(headers[i])
                MonaCoinMiner.set_block_header_nonce!(header,nonces[i])
                MonaCoinMiner.pow_hash!(zeros(UInt8,32),header,MonaCoinMiner.init_hash_scratch())
            end
            for i in 1:4
                MonaCoinMiner.prepare_blake256_scan_nonce_template!(lanes[i],headers[i])
            end
            MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified4_words!(nonces...,scratch)
            outputs=(scratch.pair01.lane0_u64_a,scratch.pair01.lane1_u64_a,scratch.pair23.lane0_u64_a,scratch.pair23.lane1_u64_a)
            for i in 1:4
                @test MonaCoinMiner.u64x4_to_bytes32!(zeros(UInt8,32),outputs[i])==refs[i]
            end
        end
    end
end
