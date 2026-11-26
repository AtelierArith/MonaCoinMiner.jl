# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using MonaCoinMiner, Test, Random

if Sys.ARCH == :aarch64
    @testset "fused Cube Keccak" begin
    rng=MersenneTwister(2006)
    cases=map(1:20) do i
        ci=i==1 ? zeros(UInt64,4) : i==2 ? fill(typemax(UInt64),4) : rand(rng,UInt64,4)
        ki=i==1 ? zeros(UInt64,4) : i==2 ? fill(typemax(UInt64),4) : rand(rng,UInt64,4)
        co=zeros(UInt64,4);ko=zeros(UInt64,4)
        MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused_generic!(co,ci)
        MonaCoinMiner.keccak256_u64x4_to_u64x4!(ko,ki,MonaCoinMiner.init_hash_scratch())
        (;ci,ki,co,ko)
    end
    @testset "mixed Cube Keccak independent stages and aliases" begin
        co=zeros(UInt64,4);ko=zeros(UInt64,4)
        for c in cases
            fill!(co,typemax(UInt64));fill!(ko,typemax(UInt64))
            ci=copy(c.ci);ki=copy(c.ki)
            MonaCoinMiner.mixed_cube_keccak!(co,ci,ko,ki)
            @test co==c.co
            @test ko==c.ko
            @test ci==c.ci
            @test ki==c.ki
            MonaCoinMiner.mixed_cube_keccak!(ci,ci,ki,ki)
            @test ci==c.co
            @test ki==c.ko
            ci=copy(c.ci);ki=copy(c.ki)
            MonaCoinMiner.mixed_cube_keccak!(ki,ci,ci,ki)
            @test ki==c.co
            @test ci==c.ko
            @test @allocated(MonaCoinMiner.mixed_cube_keccak!(co,c.ci,ko,c.ki))==0
        end
        @test_throws ArgumentError MonaCoinMiner.mixed_cube_keccak!(zeros(UInt64,4),zeros(UInt64,4),zeros(UInt64,3),zeros(UInt64,4))
    end
    @testset "four-nonce batch matches scalar PoW per lane" begin
        scratch=MonaCoinMiner.init_unified_scan_scratch_4way()
        reference=MonaCoinMiner.init_hash_scratch()
        for trial in 1:4
            header=rand(rng,UInt8,80)
            MonaCoinMiner.prepare_unified_scan_scratch_4way!(scratch,header)
            nonce=rand(rng,UInt32(0):typemax(UInt32)-UInt32(4))
            nonces=nonce .+ UInt32.(0:3)
            MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified4_words!(nonces...,scratch)
            lanes=(scratch.pair01.lane0_u64_a,scratch.pair01.lane1_u64_a,
                   scratch.pair23.lane0_u64_a,scratch.pair23.lane1_u64_a)
            for (lane,n) in zip(lanes,nonces)
                h=copy(header);MonaCoinMiner.set_block_header_nonce!(h,n)
                expected=zeros(UInt8,32);MonaCoinMiner.pow_hash!(expected,h,reference)
                got=zeros(UInt8,32);MonaCoinMiner.u64x4_to_bytes32!(got,lane)
                @test got==expected
            end
        end
    end
    @testset "carried four-nonce batches match scalar PoW" begin
        scratch=MonaCoinMiner.init_unified_scan_scratch_4way()
        reference=MonaCoinMiner.init_hash_scratch()
        header=rand(rng,UInt8,80)
        for (start,count) in ((UInt32(5),37),(UInt32(0),8),(UInt32(1),12),
                              (typemax(UInt32)-UInt32(10),20),(typemax(UInt32)-UInt32(11),12))
            available=min(count,Int(UInt64(typemax(UInt32))-UInt64(start)+1))
            nonces=[start+UInt32(i) for i in 0:available-1]
            hashes=map(nonces) do n
                h=copy(header);MonaCoinMiner.set_block_header_nonce!(h,n)
                out=zeros(UInt8,32);MonaCoinMiner.pow_hash!(out,h,reference);out
            end
            values=[sum(BigInt(b)<<(8*(i-1)) for (i,b) in enumerate(h)) for h in hashes]
            target=sort(values)[(length(values)+1)÷2]
            matches=UInt32[];out=zeros(UInt8,32)
            done=MonaCoinMiner.scan_nonce_range!(matches,out,copy(header),scratch,start,count;
                target_lo=UInt128(target&((BigInt(1)<<128)-1)),target_hi=UInt128(target>>128))
            @test done==UInt64(available)
            @test out==hashes[end]
            @test matches==[n for (n,v) in zip(nonces,values) if v<=target]
            done=MonaCoinMiner.scan_nonce_range!(matches,out,copy(header),scratch,start,count)
            @test done==UInt64(available)
            @test out==hashes[end]
        end
    end
end
end
