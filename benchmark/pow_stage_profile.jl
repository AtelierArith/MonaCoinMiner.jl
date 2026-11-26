# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

module PowStageProfile

using MonaCoinMiner

Base.@kwdef struct ProfileConfig
    iterations::Int = 20_000
    start_nonce::UInt32 = UInt32(0x10000000)
    mode::Symbol = :stage_profile
    pipeline::Symbol = MonaCoinMiner.default_scan_pipeline()
end

const STAGE_FIELDS = (
    :blake_ns,
    :keccak_ns,
    :cubehash1_ns,
    :lyra2_ns,
    :skein_ns,
    :cubehash2_ns,
    :bmw_ns,
    :overhead_ns,
    :total_ns,
)

function parse_mode(value::AbstractString)::Symbol
    if value == "stage_profile" || value == "stages"
        return :stage_profile
    elseif value == "scan_no_target"
        return :scan_no_target
    end
    error("unsupported mode: $value")
end

function parse_pipeline(value::AbstractString)::Symbol
    if value == "default"
        return MonaCoinMiner.default_scan_pipeline()
    elseif value == "cpuminer_julia"
        return :cpuminer_julia
    elseif value == "unified"
        return :unified
    elseif value == "unified4"
        return :unified4
    elseif value == "word"
        return :word
    end
    error("unsupported pipeline: $value")
end

function parse_cli_args(args::AbstractVector{<:AbstractString})
    values = Dict{String,String}()
    i = 1
    while i <= length(args)
        key = args[i]
        if key == "--help"
            return nothing
        elseif startswith(key, "--")
            i == length(args) && error("missing value for $key")
            values[key[3:end]] = args[i+1]
            i += 2
        else
            error("unexpected argument: $key")
        end
    end

    MonaCoinMiner.reject_unknown_args(values, ("iterations", "start-nonce", "mode", "pipeline"))

    iterations = parse(Int, get(values, "iterations", "20000"))
    start_nonce = parse(UInt32, get(values, "start-nonce", string(UInt32(0x10000000))))
    mode = parse_mode(get(values, "mode", "stage_profile"))
    pipeline = parse_pipeline(
        get(values, "pipeline", string(MonaCoinMiner.default_scan_pipeline())),
    )
    iterations > 0 || error("iterations must be positive")
    return ProfileConfig(; iterations, start_nonce, mode, pipeline)
end

function make_header80()
    header = zeros(UInt8, 80)
    @inbounds for i = 1:80
        header[i] = UInt8((37 * i + 11) % 256)
    end
    return header
end

function print_profile(io::IO, label::AbstractString, stats)
    unit = label == "unified4" ? "ns/hash" : "ns/op"
    iterations = max(Int(stats.iterations), 1)
    println(io, "profile=$(label)")
    println(io, "iterations=$(stats.iterations)")
    for field in STAGE_FIELDS
        total_ns = getproperty(stats, field)
        ns_per_op = total_ns / iterations
        pct = stats.total_ns == 0 ? 0.0 : (100.0 * total_ns / stats.total_ns)
        println(
            io,
            "$(field)=$(round(ns_per_op; digits = 3)) $unit ($(round(pct; digits = 2))%)",
        )
    end
end

function print_scan_profile(io::IO, label::AbstractString, stats)
    println(io, "mode=$(stats.mode)")
    println(io, "profile=$(label)")
    println(io, "iterations=$(stats.iterations)")
    println(io, "ns/hash=$(round(stats.ns_per_hash; digits = 3))")
    println(io, "H/s=$(round(stats.hps; digits = 3))")
    println(io, "kH/s=$(round(stats.khs; digits = 3))")
end

function verify_cpuminer_path(header::AbstractVector{UInt8}, nonce::UInt32)
    cpuminer_scratch = MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    cpuminer_out = Vector{UInt8}(undef, 32)
    direct_out = Vector{UInt8}(undef, 32)

    MonaCoinMiner.prepare_cpuminer_julia_scan_scratch!(cpuminer_scratch, header)
    MonaCoinMiner.store_u32_be!(cpuminer_scratch.tail16, 13, nonce)
    MonaCoinMiner.cpuminer_julia_hash!(cpuminer_out, cpuminer_scratch.tail16, cpuminer_scratch)

    MonaCoinMiner.prepare_blake256_scan_nonce_template!(direct_scratch, header)
    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(direct_out, nonce, direct_scratch)

    cpuminer_out == direct_out || error("cpuminer_julia path mismatch at nonce=$nonce")
    return nothing
end

function verify_word_path(header::AbstractVector{UInt8}, nonce::UInt32)
    word_scratch = MonaCoinMiner.init_word_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    word_out = Vector{UInt8}(undef, 32)
    direct_out = Vector{UInt8}(undef, 32)
    nonce1 = nonce == typemax(UInt32) ? nonce : (nonce + UInt32(1))

    MonaCoinMiner.prepare_word_scan_scratch_2way!(word_scratch, header)
    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_word2_words!(
        word_scratch.lane0_u64_a,
        word_scratch.lane1_u64_a,
        nonce,
        nonce1,
        word_scratch,
    )
    MonaCoinMiner.u64x4_to_bytes32!(word_out, word_scratch.lane0_u64_a)

    MonaCoinMiner.prepare_blake256_scan_nonce_template!(direct_scratch, header)
    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(direct_out, nonce, direct_scratch)

    word_out == direct_out || error("word path mismatch at nonce=$nonce")
    return nothing
end

function verify_unified_path(header::AbstractVector{UInt8}, nonce::UInt32)
    unified_scratch = MonaCoinMiner.init_unified_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    unified_out = Vector{UInt8}(undef, 32)
    direct_out = Vector{UInt8}(undef, 32)
    nonce1 = nonce == typemax(UInt32) ? nonce : (nonce + UInt32(1))

    MonaCoinMiner.prepare_unified_scan_scratch_2way!(unified_scratch, header)
    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified2_words!(
        nonce,
        nonce1,
        unified_scratch,
    )
    MonaCoinMiner.u64x4_to_bytes32!(unified_out, unified_scratch.lane0_u64_a)

    MonaCoinMiner.prepare_blake256_scan_nonce_template!(direct_scratch, header)
    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(direct_out, nonce, direct_scratch)

    unified_out == direct_out || error("unified path mismatch at nonce=$nonce")
    return nothing
end

function verify_pipeline_path(
    header::AbstractVector{UInt8},
    nonce::UInt32,
    pipeline::Symbol,
)
    if pipeline == :cpuminer_julia
        return verify_cpuminer_path(header, nonce)
    elseif pipeline == :word
        return verify_word_path(header, nonce)
    elseif pipeline == :unified4
        return verify_unified4_path(header, nonce)
    elseif pipeline == :unified
        return verify_unified_path(header, nonce)
    end
    error("unsupported pipeline: $(pipeline)")
end

function profile_u64_julia_hash!(
    lane::MonaCoinMiner.HashScratch,
    out_words::AbstractVector{UInt64},
    tmp_words::AbstractVector{UInt64},
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 &&
        return MonaCoinMiner.profile_stats_namedtuple(
            MonaCoinMiner.CPUMinerStageProfileStats(ntuple(_ -> UInt64(0), 9)...),
        )

    blake_ns = UInt64(0)
    keccak_ns = UInt64(0)
    cubehash1_ns = UInt64(0)
    lyra2_ns = UInt64(0)
    skein_ns = UInt64(0)
    cubehash2_ns = UInt64(0)
    bmw_ns = UInt64(0)
    total_ns = UInt64(0)
    iterations = UInt64(0)
    nonce = start_nonce

    @inbounds for _ = 1:count
        total_t0 = time_ns()

        t0 = time_ns()
        MonaCoinMiner.blake256_80_to_u64x4_from_midstate_nonce!(out_words, nonce, lane)
        blake_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        MonaCoinMiner.keccak256_u64x4_to_u64x4!(tmp_words, out_words, lane)
        keccak_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused!(out_words, tmp_words)
        cubehash1_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        MonaCoinMiner.lyra2_core_4x4_dispatch_u64x4!(
            tmp_words,
            out_words,
            lane,
            Val(Sys.ARCH),
        )
        lyra2_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        MonaCoinMiner.skein256_u64x4_to_u64x4!(out_words, tmp_words, lane)
        skein_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused!(tmp_words, out_words)
        cubehash2_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        MonaCoinMiner.bmw256_u64x4_to_u64x4!(out_words, tmp_words, lane)
        bmw_ns += UInt64(time_ns() - t0)

        total_ns += UInt64(time_ns() - total_t0)
        iterations += UInt64(1)

        nonce == typemax(UInt32) && break
        nonce += UInt32(1)
    end

    return MonaCoinMiner.profile_stats_namedtuple(
        MonaCoinMiner.CPUMinerStageProfileStats(
            iterations,
            blake_ns,
            keccak_ns,
            cubehash1_ns,
            lyra2_ns,
            skein_ns,
            cubehash2_ns,
            bmw_ns,
            total_ns,
        ),
    )
end

# Diagnostic timestamps split the production prefix boundary and perturb codegen.
# They describe stage costs per processed hash, not official scan throughput.
function unified4_buffers(scratch::MonaCoinMiner.UnifiedScanScratch4Way)
    p,q=scratch.pair01,scratch.pair23
    return ((p.lane0_u64_a,p.lane1_u64_a,q.lane0_u64_a,q.lane1_u64_a),
            (p.lane0_u64_b,p.lane1_u64_b,q.lane0_u64_b,q.lane1_u64_b),
            (p.lane0,p.lane1,q.lane0,q.lane1))
end

@noinline function profile_unified4_batch!(scratch, nonces::NTuple{4,UInt32}, times::Vector{UInt64})
    Sys.ARCH == :aarch64 || error("unified4 stage profiling requires AArch64 nonce SIMD")
    a,b,lanes=unified4_buffers(scratch)
    total_start=time_ns()
    t=time_ns()
    MonaCoinMiner.blake256_80_to_u64x4_nonces_simd4!(a,nonces,lanes)
    times[1]+=UInt64(time_ns()-t)
    Base.Cartesian.@nexprs 4 i -> begin
        t=time_ns()
        MonaCoinMiner.keccak256_u64x4_to_u64x4!(b[i],a[i],lanes[i])
        times[2]+=UInt64(time_ns()-t)
        t=time_ns()
        MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused!(a[i],b[i])
        times[3]+=UInt64(time_ns()-t)
        t=time_ns()
        MonaCoinMiner.lyra2_core_4x4_dispatch_u64x4!(b[i],a[i],lanes[i],Val(Sys.ARCH))
        times[4]+=UInt64(time_ns()-t)
        t=time_ns()
        MonaCoinMiner.skein256_u64x4_to_u64x4!(a[i],b[i],lanes[i])
        times[5]+=UInt64(time_ns()-t)
        t=time_ns()
        MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused!(b[i],a[i])
        times[6]+=UInt64(time_ns()-t)
    end
    t=time_ns()
    MonaCoinMiner.bmw256_u64x4_nonces4!(a,b)
    times[7]+=UInt64(time_ns()-t)
    return UInt64(time_ns()-total_start)
end

function profile_unified4_hash!(scratch::MonaCoinMiner.UnifiedScanScratch4Way,
                                start_nonce::UInt32,count::Integer)
    Sys.ARCH == :aarch64 || error("unified4 stage profiling requires AArch64 nonce SIMD")
    times=zeros(UInt64,7)
    processed=UInt64(0)
    total=UInt64(0)
    available=count <= 0 ? UInt64(0) : min(UInt64(count),UInt64(typemax(UInt32))-UInt64(start_nonce)+1)
    while processed+4<=available
        nonce=UInt32(UInt64(start_nonce)+processed)
        nonces=(nonce,nonce+UInt32(1),nonce+UInt32(2),nonce+UInt32(3))
        total+=profile_unified4_batch!(scratch,nonces,times)
        processed+=4
    end
    if processed<available
        a,b,lanes=unified4_buffers(scratch)
        stats=profile_u64_julia_hash!(lanes[1],a[1],b[1],
            UInt32(UInt64(start_nonce)+processed),Int(available-processed))
        for (i,field) in enumerate(STAGE_FIELDS[1:7])
            times[i]+=getproperty(stats,field)
        end
        total+=stats.total_ns
        processed+=stats.iterations
    end
    return MonaCoinMiner.profile_stats_namedtuple(MonaCoinMiner.CPUMinerStageProfileStats(
        processed,times[1],times[2],times[3],times[4],times[5],times[6],times[7],total))
end

function verify_unified4_path(header::AbstractVector{UInt8},nonce::UInt32)
    Sys.ARCH == :aarch64 || error("unified4 stage profiling requires AArch64 nonce SIMD")
    # Always verify a complete four-lane batch, even for near-exhaustion requests.
    first=min(nonce,typemax(UInt32)-UInt32(3))
    nonces=ntuple(i->first+UInt32(i-1),4)
    scratch=MonaCoinMiner.init_unified_scan_scratch_4way()
    MonaCoinMiner.prepare_unified_scan_scratch_4way!(scratch,header)
    expected=map(nonces) do value
        direct=copy(header)
        MonaCoinMiner.set_block_header_nonce!(direct,value)
        out=zeros(UInt8,32)
        MonaCoinMiner.pow_hash!(out,direct,MonaCoinMiner.init_hash_scratch())
        out
    end
    function check_outputs()
        a,_,_=unified4_buffers(scratch)
        for i=1:4
            out=zeros(UInt8,32)
            MonaCoinMiner.u64x4_to_bytes32!(out,a[i])
            out==expected[i] || error("unified4 diagnostic mismatch at nonce=$(nonces[i])")
        end
    end
    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified4_words!(nonces...,scratch)
    check_outputs()
    profile_unified4_batch!(scratch,nonces,zeros(UInt64,7))
    check_outputs()
    return nothing
end

function profile_julia_hash(
    header::AbstractVector{UInt8},
    start_nonce::UInt32,
    count::Integer,
    pipeline::Symbol,
)
    if pipeline == :cpuminer_julia
        return MonaCoinMiner.profile_cpuminer_julia_hash(header, start_nonce, count)
    elseif pipeline == :word
        scratch = MonaCoinMiner.init_word_scan_scratch_2way(; n_rows = 4, n_cols = 4)
        MonaCoinMiner.prepare_word_scan_scratch_2way!(scratch, header)
        return profile_u64_julia_hash!(
            scratch.lane0,
            scratch.lane0_u64_a,
            scratch.lane0_u64_b,
            start_nonce,
            count,
        )
    elseif pipeline == :unified4
        scratch = MonaCoinMiner.init_unified_scan_scratch_4way()
        MonaCoinMiner.prepare_unified_scan_scratch_4way!(scratch, header)
        # Warm this exact instrumented path, including its scalar tail.
        profile_unified4_hash!(scratch, start_nonce, 4)
        profile_unified4_hash!(scratch, start_nonce, 3)
        return profile_unified4_hash!(scratch, start_nonce, count)
    elseif pipeline == :unified
        scratch = MonaCoinMiner.init_unified_scan_scratch_2way(; n_rows = 4, n_cols = 4)
        MonaCoinMiner.prepare_unified_scan_scratch_2way!(scratch, header)
        return profile_u64_julia_hash!(
            scratch.lane0,
            scratch.lane0_u64_a,
            scratch.lane0_u64_b,
            start_nonce,
            count,
        )
    end
    error("unsupported pipeline: $(pipeline)")
end

function init_scan_scratch(pipeline::Symbol)
    if pipeline == :cpuminer_julia
        return MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    elseif pipeline == :word
        return MonaCoinMiner.init_word_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    elseif pipeline == :unified4
        return MonaCoinMiner.init_unified_scan_scratch_4way()
    elseif pipeline == :unified
        return MonaCoinMiner.init_unified_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    end
    error("unsupported pipeline: $(pipeline)")
end

# Warm complete batches and the same remainder class, with bounded work.
function scan_profile_warmup_count(start_nonce::UInt32,iterations::Int)::Int
    available=min(UInt64(max(iterations,0)),UInt64(typemax(UInt32))-UInt64(start_nonce)+1)
    return Int(min(available,UInt64(1024)+available%UInt64(4)))
end

function profile_scan_no_target(
    scratch,
    header::AbstractVector{UInt8},
    start_nonce::UInt32,
    iterations::Int,
)
    out = Vector{UInt8}(undef, 32)
    matches = UInt32[]
    warmup_header = copy(header)
    bench_header = copy(header)

    MonaCoinMiner.scan_nonce_range!(
        matches,
        out,
        warmup_header,
        scratch,
        start_nonce,
        scan_profile_warmup_count(start_nonce,iterations),
    )

    processed = UInt64(0)
    elapsed = @elapsed begin
        processed = MonaCoinMiner.scan_nonce_range!(
            matches,
            out,
            bench_header,
            scratch,
            start_nonce,
            iterations,
        )
    end

    total_hashes = processed
    hps = total_hashes / elapsed
    return (
        mode = :scan_no_target,
        iterations = total_hashes,
        ns_per_hash = elapsed * 1.0e9 / total_hashes,
        hps = hps,
        khs = hps / 1.0e3,
    )
end

function main(args::AbstractVector{<:AbstractString} = ARGS)
    cfg = parse_cli_args(args)
    cfg === nothing && return usage()

    header = make_header80()
    verify_pipeline_path(header, cfg.start_nonce, cfg.pipeline)
    if cfg.mode == :stage_profile
        julia_stats = profile_julia_hash(
            header,
            cfg.start_nonce,
            cfg.iterations,
            cfg.pipeline,
        )
        if cfg.pipeline == :unified4
            println(stdout, "diagnostic=true")
            println(stdout, "timing_unit=ns/hash")
            println(stdout, "batch_width=4")
            println(stdout, "instrumentation_perturbs_pipeline=true")
            println(stdout, "stages_separate_fused_production=true")
            println(stdout, "production_cube_lyra_coupled=$(Sys.ARCH == :aarch64)")
        elseif cfg.pipeline == :unified
            println(stdout, "diagnostic=scalar_stages_two_way_scan_overhead")
            println(stdout, "production_cube_lyra_coupled=$(Sys.ARCH == :aarch64)")
        end
        print_profile(stdout, String(cfg.pipeline), julia_stats)
    elseif cfg.mode == :scan_no_target
        julia_scratch = init_scan_scratch(cfg.pipeline)
        julia_stats = profile_scan_no_target(
            julia_scratch,
            header,
            cfg.start_nonce,
            cfg.iterations,
        )
        print_scan_profile(stdout, String(cfg.pipeline), julia_stats)
    else
        error("unsupported mode: $(cfg.mode)")
    end

    return nothing
end

function usage(io::IO = stdout)
    println(
        io,
        "Usage: julia --project=. benchmark/pow_stage_profile.jl [--iterations N] [--start-nonce N] [--mode stage_profile|scan_no_target] [--pipeline default|cpuminer_julia|unified|unified4|word]",
    )
    return nothing
end

end

if abspath(PROGRAM_FILE) == @__FILE__
    using .PowStageProfile
    PowStageProfile.main()
end
