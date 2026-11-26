# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

module PowHashrateBenchmark

using MonaCoinMiner
using Base.Threads

Base.@kwdef struct BenchmarkConfig
    iterations::Int = 20_000
    warmup::Int = 5_000
    samples::Int = 1
    pipeline::Symbol = MonaCoinMiner.default_scan_pipeline()
end

function parse_pipeline(value::AbstractString)::Symbol
    if value == "default"
        return :default
    elseif value == "hybrid"
        return :hybrid
    elseif value == "cpuminer_julia"
        return :cpuminer_julia
    elseif value == "unified"
        return :unified
    elseif value == "unified2"
        return :unified2
    elseif value == "unified4"
        return :unified4
    elseif value == "word"
        return :word
    end
    error("unsupported pipeline: $value")
end

function init_scan_scratch(pipeline::Symbol)
    if pipeline == :default
        return MonaCoinMiner.init_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    elseif pipeline == :hybrid
        return MonaCoinMiner.init_hybrid_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    elseif pipeline == :cpuminer_julia
        return MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    elseif pipeline == :unified
        return MonaCoinMiner.init_worker_scan_scratch()
    elseif pipeline == :unified2
        return MonaCoinMiner.init_unified_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    elseif pipeline == :unified4
        return MonaCoinMiner.init_unified_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    elseif pipeline == :word
        return MonaCoinMiner.init_word_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    end
    error("unsupported pipeline: $(String(pipeline))")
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
    MonaCoinMiner.reject_unknown_args(values, ("iterations", "warmup", "samples", "pipeline"))

    iterations = parse(Int, get(values, "iterations", "20000"))
    warmup = parse(Int, get(values, "warmup", "5000"))
    samples = parse(Int, get(values, "samples", "1"))
    pipeline = parse_pipeline(get(values, "pipeline", string(MonaCoinMiner.default_scan_pipeline())))
    iterations > 0 || error("iterations must be positive")
    warmup >= 0 || error("warmup must be non-negative")
    samples > 0 || error("samples must be positive")

    return BenchmarkConfig(; iterations, warmup, samples, pipeline)
end

@noinline function run_scan_batch!(
    matches,
    outs,
    headers,
    scratches,
    count::Int,
    nonce_offset::UInt32,
)
    # Warm and timed calls compile the same threaded task body and argument types.
    Threads.@threads for tid = 1:length(headers)
        header = headers[tid]
        scratch = scratches[tid]
        out = outs[tid]
        nonce_hits = matches[tid]
        start_nonce = UInt32((tid - 1) * count + nonce_offset)
        MonaCoinMiner.scan_nonce_range!(
            nonce_hits,
            out,
            header,
            scratch,
            start_nonce,
            count,
        )
    end
    return nothing
end

function run_benchmark(cfg::BenchmarkConfig)
    ts = Threads.nthreads()
    headers = [fill(UInt8(0), 80) for _ = 1:ts]
    scratches = [init_scan_scratch(cfg.pipeline) for _ = 1:ts]
    outs = [Vector{UInt8}(undef, 32) for _ = 1:ts]
    matches = [UInt32[] for _ = 1:ts]

    for tid = 1:ts
        MonaCoinMiner.scan_nonce_range!(
            matches[tid],
            outs[tid],
            headers[tid],
            scratches[tid],
            UInt32(tid - 1),
            1,
        )
    end

    if cfg.warmup > 0
        run_scan_batch!(matches, outs, headers, scratches, cfg.warmup, UInt32(0))
    end

    elapsed = @elapsed run_scan_batch!(
        matches, outs, headers, scratches, cfg.iterations, UInt32(0x10000000),
    )

    total_hashes = ts * cfg.iterations
    hps = total_hashes / elapsed
    khs = hps / 1.0e3

    return (
        threads = ts,
        iterations = cfg.iterations,
        warmup = cfg.warmup,
        pipeline = cfg.pipeline,
        hps = hps,
        khs = khs,
    )
end

function summarize_benchmarks(results)
    sorted_hps = sort(getfield.(results, :hps))
    sorted_khs = sort(getfield.(results, :khs))
    n = length(results)
    mid = (n + 1) ÷ 2
    median_hps = isodd(n) ? sorted_hps[mid] : (sorted_hps[mid-1] + sorted_hps[mid]) / 2
    median_khs = isodd(n) ? sorted_khs[mid] : (sorted_khs[mid-1] + sorted_khs[mid]) / 2
    mean_hps = sum(sorted_hps) / n
    mean_khs = sum(sorted_khs) / n
    return (
        threads = results[end].threads,
        iterations = results[end].iterations,
        warmup = results[end].warmup,
        pipeline = results[end].pipeline,
        samples = n,
        hps = results[end].hps,
        khs = results[end].khs,
        median_hps = median_hps,
        median_khs = median_khs,
        mean_hps = mean_hps,
        mean_khs = mean_khs,
        min_hps = sorted_hps[1],
        min_khs = sorted_khs[1],
        max_hps = sorted_hps[end],
        max_khs = sorted_khs[end],
    )
end

function run_benchmarks(cfg::BenchmarkConfig)
    if cfg.samples == 1
        return run_benchmark(cfg)
    end
    results = [run_benchmark(cfg) for _ = 1:cfg.samples]
    return summarize_benchmarks(results)
end

function format_report(result)::String
    return sprint() do io
        println(io, "threads=$(result.threads)")
        println(io, "iterations=$(result.iterations)")
        println(io, "warmup=$(result.warmup)")
        println(io, "pipeline=$(result.pipeline)")
        if hasproperty(result, :samples) && result.samples > 1
            println(io, "samples=$(result.samples)")
            println(io, "median H/s=$(round(result.median_hps; digits = 3))")
            println(io, "median kH/s=$(round(result.median_khs; digits = 3))")
            println(io, "mean H/s=$(round(result.mean_hps; digits = 3))")
            println(io, "mean kH/s=$(round(result.mean_khs; digits = 3))")
            println(io, "min H/s=$(round(result.min_hps; digits = 3))")
            println(io, "min kH/s=$(round(result.min_khs; digits = 3))")
            println(io, "max H/s=$(round(result.max_hps; digits = 3))")
            println(io, "max kH/s=$(round(result.max_khs; digits = 3))")
        else
            println(io, "H/s=$(round(result.hps; digits = 3))")
            println(io, "kH/s=$(round(result.khs; digits = 3))")
        end
    end
end

function usage(io::IO = stdout)
    println(
        io,
        "Usage: julia -t auto --project=. benchmark/pow_hashrate.jl [--iterations N] [--warmup N] [--samples N] [--pipeline default|hybrid|cpuminer_julia|unified|unified2|unified4|word]",
    )
    return nothing
end

function main(args::AbstractVector{<:AbstractString} = ARGS)
    cfg = parse_cli_args(args)
    cfg === nothing && return usage()
    print(format_report(run_benchmarks(cfg)))
    return nothing
end

end

if abspath(PROGRAM_FILE) == @__FILE__
    using .PowHashrateBenchmark
    PowHashrateBenchmark.main()
end
