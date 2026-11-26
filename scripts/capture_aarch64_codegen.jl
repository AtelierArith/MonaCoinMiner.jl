# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using MonaCoinMiner
using InteractiveUtils
using SHA

length(ARGS) == 1 || error("usage: julia -t 1 -C native --project=. scripts/capture_aarch64_codegen.jl OUTPUT_DIR")
output_dir = abspath(ARGS[1])
repo_root = normpath(joinpath(@__DIR__, ".."))
mkpath(output_dir)
expected_experiment = Sys.ARCH == :aarch64 && get(ENV, "MONA_EXPERIMENTAL_AARCH64_CUBEHASH", "0") == "1"
MonaCoinMiner.has_aarch64_cubehash_experiment() == expected_experiment ||
    error("CubeHash dispatch does not match this process's environment")
production_scratch = MonaCoinMiner.init_worker_scan_scratch()
open(joinpath(output_dir, "environment.txt"), "w") do io
    versioninfo(io; verbose = true)
    println(io, "julia_cpu_target=", Base.JLOptions().cpu_target == C_NULL ? "unset" : unsafe_string(Base.JLOptions().cpu_target))
    println(io, "julia_llvm_version=", Base.libllvm_version)
    println(io, "threads=", Threads.nthreads())
    println(io, "production_pipeline=", MonaCoinMiner.default_scan_pipeline())
    println(io, "production_scratch_type=", typeof(production_scratch))
    println(io, "production_batch_width=", production_scratch isa MonaCoinMiner.UnifiedScanScratch4Way ? 4 : 2)
    println(io, "experimental_cubehash=", get(ENV, "MONA_EXPERIMENTAL_AARCH64_CUBEHASH", "0"))
    println(io, "aarch64_fastpath=", MonaCoinMiner.has_aarch64_fastpath())
    println(io, "aarch64_lyra2_fastpath=", MonaCoinMiner.has_aarch64_lyra2_fastpath())
    println(io, "aarch64_cubehash_experiment=", MonaCoinMiner.has_aarch64_cubehash_experiment())
    println(io, "cpu_models=", join(unique(cpu.model for cpu in Sys.cpu_info()), "; "))
    println(io, "commit=", readchomp(`git -C $repo_root rev-parse HEAD`))
    println(io, "dirty=", !isempty(readchomp(`git -C $repo_root status --porcelain`)))
    println(io, "tracked_dirty=", !isempty(readchomp(`git -C $repo_root status --porcelain --untracked-files=no`)))
    println(io, "source_sha256=", bytes2hex(sha256(read(joinpath(repo_root, "src", "MonaCoinMiner.jl")))))
    println(io, "worktree_status_begin")
    println(io, readchomp(`git -C $repo_root status --porcelain`))
    println(io, "worktree_status_end")
end

# Capture both scan widths: AArch64 production uses four nonce lanes; the
# two-way helper remains a baseline and the fallback on other architectures.
functions = Any[
    ("unified4", MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified4_words!, Tuple{UInt32,UInt32,UInt32,UInt32,MonaCoinMiner.UnifiedScanScratch4Way}),
    ("unified2", MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified2_words!, Tuple{UInt32,UInt32,MonaCoinMiner.UnifiedScanScratch2Way}),
    ("cubehash_generic", MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused_generic!, Tuple{Vector{UInt64},Vector{UInt64}}),
    ("cubehash_aarch64", MonaCoinMiner.cubehash256_u64x4_to_u64x4_fused_aarch64!, Tuple{Vector{UInt64},Vector{UInt64}}),
    ("lyra2_generic", MonaCoinMiner.lyra2_core_4x4_fixed_u64x4!, Tuple{Vector{UInt64},Vector{UInt64},MonaCoinMiner.HashScratch}),
    ("lyra2_aarch64", MonaCoinMiner.lyra2_core_4x4_aarch64_fast_u64x4!, Tuple{Vector{UInt64},Vector{UInt64},MonaCoinMiner.HashScratch}),
]
if Sys.ARCH == :aarch64
    push!(functions, ("lyra2_scalar_ssa", MonaCoinMiner.lyra2_core_scalar_ssa_u64x4!, Tuple{Vector{UInt64},Vector{UInt64},MonaCoinMiner.HashScratch}))
    push!(functions, ("mixed_cube_lyra", MonaCoinMiner.mixed_cube_lyra_kernel!, Tuple{Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64}}))
    push!(functions, ("mixed_cube_lyra_skein", MonaCoinMiner.mixed_cube_lyra_skein_kernel!, Tuple{Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64}}))
    push!(functions, ("mixed_cube_keccak", MonaCoinMiner.mixed_cube_keccak_kernel!, Tuple{Ptr{UInt64},Ptr{UInt64},Ptr{UInt64},Ptr{UInt64}}))
    push!(functions, ("mixed_quad", MonaCoinMiner.mixed_quad_after_keccak!, Tuple{MonaCoinMiner.UnifiedScanScratch2Way,MonaCoinMiner.UnifiedScanScratch2Way,NTuple{4,Vector{UInt64}},Vector{UInt64},Bool}))
    push!(functions, ("unified4_batch", MonaCoinMiner.unified4_scan_batch!, Tuple{MonaCoinMiner.UnifiedScanScratch4Way,UInt32,Bool,Bool}))
    # Digest-only kernel ABI: output, input and working matrix.
    push!(functions, ("lyra2_scalar_ssa_kernel", MonaCoinMiner.lyra2_scalar_ssa_kernel!, Tuple{Ptr{UInt64},Ptr{UInt64},Ptr{UInt64}}))
    push!(functions, ("blake_nonce4", MonaCoinMiner.blake256_80_to_u64x4_nonces_simd4!, Tuple{NTuple{4,Vector{UInt64}},NTuple{4,UInt32},NTuple{4,MonaCoinMiner.HashScratch}}))
    push!(functions, ("bmw_nonce4", MonaCoinMiner.bmw256_u64x4_nonces4!, Tuple{NTuple{4,Vector{UInt64}},NTuple{4,Vector{UInt64}}}))
end
for (name, func, signature) in functions
    open(joinpath(output_dir, "$name.llvm.txt"), "w") do io
        code_llvm(io, func, signature; debuginfo = :none)
    end
    open(joinpath(output_dir, "$name.native.txt"), "w") do io
        code_native(io, func, signature; debuginfo = :none, syntax = :att)
    end
end
