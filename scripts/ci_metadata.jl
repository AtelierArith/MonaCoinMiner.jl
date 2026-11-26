# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using InteractiveUtils
using MonaCoinMiner

versioninfo(; verbose = true)
println("production_pipeline=", MonaCoinMiner.default_scan_pipeline())
production_scratch = MonaCoinMiner.init_worker_scan_scratch()
println("production_scratch_type=", typeof(production_scratch))
println("production_batch_width=", production_scratch isa MonaCoinMiner.UnifiedScanScratch4Way ? 4 : 2)
println("benchmark_script=benchmark/pow_hashrate.jl")
println("canonical_iterations=100000")
println("canonical_warmup=20000")
println("canonical_threads=1")
println("ci_throughput_measurement=false")
