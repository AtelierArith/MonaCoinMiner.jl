# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test, Random, MonaCoinMiner
if Sys.ARCH == :aarch64
    let
        rng=MersenneTwister(4701)
        inputs=[zeros(UInt64,4),fill(typemax(UInt64),4),UInt64[0,1,UInt64(1)<<63,typemax(UInt64)],UInt64[1,2,3,4]]
        append!(inputs,[rand(rng,UInt64,4) for _ in 1:64])
        # Explicit generic implementation never enters the new architecture dispatch.
        references=map(inputs) do x
            scratch=MonaCoinMiner.init_hash_scratch(); out=zeros(UInt64,4)
            MonaCoinMiner.lyra2_core_4x4_fixed_u64x4!(out,x,scratch)
            (;out, matrix=copy(scratch.lyra2_matrix.words))
        end
        @testset "SSA Lyra2 digest, matrix aliases, reuse and allocation" begin
            scratch=MonaCoinMiner.init_hash_scratch()
            for (x,ref) in zip(inputs,references)
                fill!(scratch.lyra2_matrix.words,typemax(UInt64))
                fill!(scratch.lyra2_state,typemax(UInt64))
                fill!(scratch.lyra2_input_words,typemax(UInt64))
                original=copy(x); out=zeros(UInt64,4)
                @test MonaCoinMiner.lyra2_core_scalar_ssa_u64x4!(out,x,scratch) === out
                @test out == ref.out
                @test scratch.lyra2_matrix.words == ref.matrix
                @test x == original
                alias=copy(x)
                MonaCoinMiner.lyra2_core_scalar_ssa_u64x4!(alias,alias,scratch)
                @test alias == ref.out
                @test scratch.lyra2_matrix.words == ref.matrix
                @test @allocated(MonaCoinMiner.lyra2_core_scalar_ssa_u64x4!(out,x,scratch)) == 0
            end
            @test_throws ArgumentError MonaCoinMiner.lyra2_core_scalar_ssa_u64x4!(zeros(UInt64,3),zeros(UInt64,4),MonaCoinMiner.init_hash_scratch())
            @test_throws ArgumentError MonaCoinMiner.lyra2_core_scalar_ssa_u64x4!(zeros(UInt64,4),zeros(UInt64,3),MonaCoinMiner.init_hash_scratch())
            scratch=MonaCoinMiner.init_hash_scratch(); resize!(scratch.lyra2_matrix.words,191)
            @test_throws ArgumentError MonaCoinMiner.lyra2_core_scalar_ssa_u64x4!(zeros(UInt64,4),zeros(UInt64,4),scratch)
        end
    end
else
    @testset "Lyra2 scalar SSA architecture guard" begin
        @test !isdefined(MonaCoinMiner, :LYRA2_SCALAR_SSA_IR)
    end
end
