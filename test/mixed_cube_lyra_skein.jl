# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using MonaCoinMiner, Test, Random

if Sys.ARCH == :aarch64
    @testset "fused Cube Lyra Skein" begin
    tail_skein_bytes(x)=collect(reinterpret(UInt8,x))
    rng=MersenneTwister(1910)
    cases=map(1:20) do i
        ci=i==1 ? zeros(UInt64,4) : i==2 ? fill(typemax(UInt64),4) : rand(rng,UInt64,4)
        li=i==1 ? zeros(UInt64,4) : i==2 ? fill(typemax(UInt64),4) : rand(rng,UInt64,4)
        co=zeros(UInt64,4);lo=zeros(UInt64,4);scratch=MonaCoinMiner.init_hash_scratch()
        MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused_generic!(co,ci)
        MonaCoinMiner.lyra2_core_4x4_fixed_u64x4!(lo,li,scratch)
        so=MonaCoinMiner.skein256_32_to_32(tail_skein_bytes(lo))
        (;ci,li,co,lo,so,matrix=copy(scratch.lyra2_matrix.words))
    end
    @testset "mixed Cube tail Skein independent stages and aliases" begin
        scratch=MonaCoinMiner.init_hash_scratch();co=zeros(UInt64,4);lo=zeros(UInt64,4);so=zeros(UInt64,4)
        retained=[row*48+j for row in 0:3 for j in 1:12]
        for c in cases
            fill!(scratch.lyra2_matrix.words,typemax(UInt64));fill!(co,typemax(UInt64));fill!(lo,typemax(UInt64));fill!(so,typemax(UInt64))
            ci=copy(c.ci);li=copy(c.li)
            MonaCoinMiner.mixed_cube_lyra_skein!(co,ci,lo,li,so,scratch)
            @test co==c.co
            @test lo==c.lo
            @test tail_skein_bytes(so)==c.so
            @test ci==c.ci
            @test li==c.li
            @test scratch.lyra2_matrix.words[retained]==c.matrix[retained]
            MonaCoinMiner.mixed_cube_lyra_skein!(ci,ci,li,li,so,scratch)
            @test ci==c.co
            @test li==c.lo
            @test tail_skein_bytes(so)==c.so
            ci=copy(c.ci);li=copy(c.li)
            MonaCoinMiner.mixed_cube_lyra_skein!(li,ci,lo,li,ci,scratch)
            @test li==c.co
            @test lo==c.lo
            @test tail_skein_bytes(ci)==c.so
            @test @allocated(MonaCoinMiner.mixed_cube_lyra_skein!(co,c.ci,lo,c.li,so,scratch))==0
        end
        @test_throws ArgumentError MonaCoinMiner.mixed_cube_lyra_skein!(zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,3),scratch)
    end
end
end
