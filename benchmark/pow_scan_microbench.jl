# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

module PowScanMicrobenchmark

using MonaCoinMiner

Base.@kwdef struct MicrobenchConfig
    mode::Symbol = :byte_hash
    iterations::Int = 20_000
    warmup::Int = 0
    start_nonce::UInt32 = UInt32(0x10000000)
end

function parse_mode(value::AbstractString)::Symbol
    if value == "byte_hash"
        return :byte_hash
    elseif value == "words_hash"
        return :words_hash
    elseif value == "scan_no_target"
        return :scan_no_target
    end
    error("unsupported mode: $value")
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

    MonaCoinMiner.reject_unknown_args(values, ("mode", "iterations", "warmup", "start-nonce"))

    mode = parse_mode(get(values, "mode", "byte_hash"))
    iterations = parse(Int, get(values, "iterations", "20000"))
    warmup = parse(Int, get(values, "warmup", "0"))
    start_nonce = parse(UInt32, get(values, "start-nonce", string(UInt32(0x10000000))))
    iterations > 0 || error("iterations must be positive")
    warmup >= 0 || error("warmup must be non-negative")
    return MicrobenchConfig(; mode, iterations, warmup, start_nonce)
end

function make_header80()
    header = zeros(UInt8, 80)
    @inbounds for i = 1:80
        header[i] = UInt8((37 * i + 11) % 256)
    end
    return header
end

@inline function next_nonce(nonce::UInt32)
    return nonce + UInt32(1)
end

function benchmark_byte_hash(cfg::MicrobenchConfig)
    header = make_header80()
    scratch = MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)

    MonaCoinMiner.prepare_cpuminer_julia_scan_scratch!(scratch, header)

    nonce = cfg.start_nonce
    @inbounds for _ = 1:cfg.warmup
        MonaCoinMiner.cpuminer_julia_hash_from_nonce!(out, nonce, scratch)
        nonce = next_nonce(nonce)
    end

    nonce = cfg.start_nonce
    elapsed = @elapsed begin
        @inbounds for _ = 1:cfg.iterations
            MonaCoinMiner.cpuminer_julia_hash_from_nonce!(out, nonce, scratch)
            nonce = next_nonce(nonce)
        end
    end

    return finalize_result(cfg, elapsed, UInt64(cfg.iterations))
end

function benchmark_words_hash(cfg::MicrobenchConfig)
    header = make_header80()
    scratch = MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt64}(undef, 4)

    MonaCoinMiner.prepare_cpuminer_julia_scan_scratch!(scratch, header)

    nonce = cfg.start_nonce
    @inbounds for _ = 1:cfg.warmup
        MonaCoinMiner.cpuminer_julia_hash_words_from_nonce!(out, nonce, scratch)
        nonce = next_nonce(nonce)
    end

    nonce = cfg.start_nonce
    elapsed = @elapsed begin
        @inbounds for _ = 1:cfg.iterations
            MonaCoinMiner.cpuminer_julia_hash_words_from_nonce!(out, nonce, scratch)
            nonce = next_nonce(nonce)
        end
    end

    return finalize_result(cfg, elapsed, UInt64(cfg.iterations))
end

function benchmark_scan_no_target(cfg::MicrobenchConfig)
    warmup_header = make_header80()
    header = make_header80()
    scratch = MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    if cfg.warmup > 0
        MonaCoinMiner.scan_nonce_range_cpuminer_julia_no_target!(
            matches,
            out,
            warmup_header,
            scratch,
            cfg.start_nonce,
            cfg.warmup,
        )
    end

    hashes_done = UInt64(0)
    elapsed = @elapsed begin
        hashes_done = MonaCoinMiner.scan_nonce_range_cpuminer_julia_no_target!(
            matches,
            out,
            header,
            scratch,
            cfg.start_nonce,
            cfg.iterations,
        )
    end

    return finalize_result(cfg, elapsed, hashes_done)
end

function finalize_result(cfg::MicrobenchConfig, elapsed::Float64, hashes_done::UInt64)
    hps = hashes_done / elapsed
    return (
        mode = cfg.mode,
        iterations = hashes_done,
        warmup = cfg.warmup,
        ns_per_hash = elapsed * 1.0e9 / hashes_done,
        hps = hps,
        khs = hps / 1.0e3,
    )
end

function run_benchmark(cfg::MicrobenchConfig)
    if cfg.mode == :byte_hash
        return benchmark_byte_hash(cfg)
    elseif cfg.mode == :words_hash
        return benchmark_words_hash(cfg)
    elseif cfg.mode == :scan_no_target
        return benchmark_scan_no_target(cfg)
    end
    error("unsupported mode: $(cfg.mode)")
end

function format_report(result)::String
    return sprint() do io
        println(io, "mode=$(result.mode)")
        println(io, "iterations=$(result.iterations)")
        println(io, "warmup=$(result.warmup)")
        println(io, "ns/hash=$(round(result.ns_per_hash; digits = 3))")
        println(io, "H/s=$(round(result.hps; digits = 3))")
        println(io, "kH/s=$(round(result.khs; digits = 3))")
    end
end

function usage(io::IO = stdout)
    println(
        io,
        "Usage: julia --project=. benchmark/pow_scan_microbench.jl [--mode byte_hash|words_hash|scan_no_target] [--iterations N] [--warmup N] [--start-nonce N]",
    )
    return nothing
end

function main(args::AbstractVector{<:AbstractString} = ARGS)
    cfg = parse_cli_args(args)
    cfg === nothing && return usage()
    print(format_report(run_benchmark(cfg)))
    return nothing
end

end

if abspath(PROGRAM_FILE) == @__FILE__
    using .PowScanMicrobenchmark
    PowScanMicrobenchmark.main()
end
