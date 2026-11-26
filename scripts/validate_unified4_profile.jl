# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

# Bounded correctness validation for the instrumented stage diagnostic.
using Test, MonaCoinMiner
include(joinpath(@__DIR__,"..","benchmark","pow_stage_profile.jl"))
const P=PowStageProfile
const M=MonaCoinMiner
@testset "unified4 stage diagnostic counts and independent last hashes" begin
    @test P.parse_cli_args(["--pipeline","unified4"]).pipeline==:unified4
    @test P.scan_profile_warmup_count(UInt32(9),1)==1
    @test P.scan_profile_warmup_count(UInt32(9),3)==3
    @test P.scan_profile_warmup_count(UInt32(9),4)==4
    @test P.scan_profile_warmup_count(UInt32(9),20003)==1027
    @test P.scan_profile_warmup_count(typemax(UInt32)-UInt32(2),7)==3
    @test P.scan_profile_warmup_count(typemax(UInt32),7)==1
    header=P.make_header80()
    if Sys.ARCH==:aarch64
        P.verify_unified4_path(header,typemax(UInt32))
        for (start,count) in ((UInt32(9),0),(UInt32(9),1),(UInt32(9),3),
                              (UInt32(9),4),(UInt32(9),7),(UInt32(9),8),
                              (typemax(UInt32)-UInt32(3),7),
                              (typemax(UInt32)-UInt32(2),7),
                              (typemax(UInt32),7))
            s=M.init_unified_scan_scratch_4way()
            M.prepare_unified_scan_scratch_4way!(s,header)
            stats=P.profile_unified4_hash!(s,start,count)
            available=min(UInt64(count),UInt64(typemax(UInt32))-UInt64(start)+1)
            @test stats.iterations==available
            @test stats.total_ns>=stats.stage_total_ns
            if available>0
                direct=copy(header)
                M.set_block_header_nonce!(direct,UInt32(UInt64(start)+available-1))
                ref=zeros(UInt8,32)
                M.pow_hash!(ref,direct,M.init_hash_scratch())
                words=available%4==0 ? s.pair23.lane1_u64_a : s.pair01.lane0_u64_a
                out=zeros(UInt8,32)
                M.u64x4_to_bytes32!(out,words)
                @test out==ref
            end
        end
        stats=P.profile_julia_hash(header,UInt32(9),7,:unified4)
        io=IOBuffer();P.print_profile(io,"unified4",stats)
        report=String(take!(io))
        @test occursin("iterations=7",report)
        @test occursin("ns/hash",report)
        # This catches normalization by requested rather than processed count.
        scan=P.profile_scan_no_target(M.init_unified_scan_scratch_4way(),header,typemax(UInt32)-UInt32(2),7)
        @test scan.iterations==3
    else
        @test_throws ErrorException P.verify_unified4_path(header,UInt32(9))
    end
end
