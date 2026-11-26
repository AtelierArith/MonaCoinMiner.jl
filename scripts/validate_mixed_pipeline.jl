# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test, MonaCoinMiner
include(joinpath(@__DIR__,"..","test","mixed_cube_lyra.jl"))
include(joinpath(@__DIR__,"..","test","mixed_cube_lyra_skein.jl"))
include(joinpath(@__DIR__,"..","test","mixed_cube_keccak.jl"))
include(joinpath(@__DIR__,"..","test","nonce_simd4.jl"))
include(joinpath(@__DIR__,"..","test","aarch64_scan.jl"))
if "--benchmark" in ARGS
    include(joinpath(@__DIR__,"..","benchmark","pow_hashrate.jl"))
    PowHashrateBenchmark.main(["--iterations","100000","--warmup","20000","--samples","5","--pipeline","unified"])
end
