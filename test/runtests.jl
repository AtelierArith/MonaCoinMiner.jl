# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test
using MonaCoinMiner
using JSON
using Sockets

include("aqua.jl")
include("pow_correctness.jl")
include("runtime_helpers.jl")
include("stratum_validation.jl")
include("mining_lifecycle.jl")
include("stratum_job_validity.jl")
include(joinpath(dirname(@__FILE__), "..", "benchmark", "pow_hashrate.jl"))
include(joinpath(dirname(@__FILE__), "..", "benchmark", "pow_stage_profile.jl"))
include(joinpath(dirname(@__FILE__), "..", "benchmark", "pow_scan_microbench.jl"))
include("aarch64_fastpath.jl")
include("aarch64_scan.jl")
include("lyra_scalar_ssa.jl")
include("nonce_simd4.jl")
include("mixed_cube_lyra.jl")
include("mixed_cube_lyra_skein.jl")
include("mixed_cube_keccak.jl")

# Reference vector provenance:
# - BLAKE-256 vectors were obtained from Python package `blake256`
#   via `blake256.blake256.blake_hash(...)`.
# - Keccak-256 vectors were obtained from `pycryptodome`
#   via `Crypto.Hash.keccak`.
# - CubeHash-256 / LYRA2 / Skein-256 / BMW-256 vectors were obtained by
#   directly calling the reference `lyra2re2-hash-test` compiled extension
#   with Python `ctypes` (`sph_cubehash256_*`, `LYRA2`, `sph_skein256_*`,
#   `sph_bmw256_*`).
# - Full `lyra2rev2` vectors were obtained from `lyra2re2_hash.getPoWHash(...)`.

# Local helper behavior; no external reference implementation needed.
@testset "little-endian word helpers" begin
    bytes32 = UInt8[
        0x01,
        0x02,
        0x03,
        0x04,
        0x05,
        0x06,
        0x07,
        0x08,
        0x09,
        0x0a,
        0x0b,
        0x0c,
        0x0d,
        0x0e,
        0x0f,
        0x10,
    ]
    words32 = UInt32[0x04030201, 0x08070605, 0x0c0b0a09, 0x100f0e0d]

    @test MonaCoinMiner.load_le_words(UInt32, bytes32, 1, 4) == words32
    @test MonaCoinMiner.store_le_words(words32) == bytes32
    @test which(MonaCoinMiner.load_u32_le, (Vector{UInt8}, Int)).sig ==
          Tuple{typeof(MonaCoinMiner.load_u32_le), Vector{UInt8}, Int}
    @test which(MonaCoinMiner.store_u32_le!, (Vector{UInt8}, Int, UInt32)).sig ==
          Tuple{typeof(MonaCoinMiner.store_u32_le!), Vector{UInt8}, Int, UInt32}

    bytes64 = UInt8[
        0x01,
        0x02,
        0x03,
        0x04,
        0x05,
        0x06,
        0x07,
        0x08,
        0x09,
        0x0a,
        0x0b,
        0x0c,
        0x0d,
        0x0e,
        0x0f,
        0x10,
    ]
    words64 = UInt64[0x0807060504030201, 0x100f0e0d0c0b0a09]

    @test MonaCoinMiner.load_le_words(UInt64, bytes64, 1, 2) == words64
    @test MonaCoinMiner.store_le_words(words64) == bytes64
end

@testset "hash bigint helpers" begin
    bytes = UInt8[0x01, 0x02, 0x03, 0x04]
    @test MonaCoinMiner.hash_le_bytes_to_bigint(bytes) == BigInt(0x04030201)
    @test MonaCoinMiner.hash_be_bytes_to_bigint(bytes) == BigInt(0x01020304)
end

@testset "lyra2rev2 stratum share target factor" begin
    @test MonaCoinMiner.share_target_from_difficulty(1) ==
          MonaCoinMiner.DIFF1_TARGET * BigInt(256)
    @test MonaCoinMiner.share_target_from_difficulty(32768) ==
          MonaCoinMiner.DIFF1_TARGET ÷ BigInt(128)
end

@testset "UInt128 share comparison matches BigInt path" begin
    accepted_hash =
        hex2bytes("db4ced4bb04d734dac2acc7604ad1e08171f8fa3bdff76b02a5380e51c0a0000")
    rejected_hash =
        hex2bytes("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")

    target_lo, target_hi = MonaCoinMiner.share_target_words_from_difficulty(0.03125)
    hash_lo, hash_hi = MonaCoinMiner.hash_le_bytes_to_u256_words(accepted_hash)

    @test MonaCoinMiner.u256_leq(hash_lo, hash_hi, target_lo, target_hi)
    @test MonaCoinMiner.hash_meets_share_target(accepted_hash, target_lo, target_hi)
    @test !MonaCoinMiner.hash_meets_share_target(rejected_hash, target_lo, target_hi)
    @test MonaCoinMiner.hash_meets_share_target(accepted_hash, target_lo, target_hi) == (
        MonaCoinMiner.hash_le_bytes_to_bigint(accepted_hash) <=
        MonaCoinMiner.share_target_from_difficulty(0.03125)
    )
    @test MonaCoinMiner.hash_meets_share_target(rejected_hash, target_lo, target_hi) == (
        MonaCoinMiner.hash_le_bytes_to_bigint(rejected_hash) <=
        MonaCoinMiner.share_target_from_difficulty(0.03125)
    )
end

@testset "scratch-backed skein and bmw eliminate allocations" begin
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    input = UInt8.(collect(0x00:0x1f))
    skein_out = Vector{UInt8}(undef, 32)
    bmw_out = Vector{UInt8}(undef, 32)

    @test @allocated(MonaCoinMiner.skein256_32_to_32(input)) > 0
    @test @allocated(MonaCoinMiner.bmw256_32_to_32(input)) > 0

    @test MonaCoinMiner.skein256_32_to_32!(skein_out, input, scratch) === skein_out
    @test MonaCoinMiner.bmw256_32_to_32!(bmw_out, input, scratch) === bmw_out
    @test skein_out == MonaCoinMiner.skein256_32_to_32(input)
    @test bmw_out == MonaCoinMiner.bmw256_32_to_32(input)
    @test @allocated(MonaCoinMiner.skein256_32_to_32!(skein_out, input, scratch)) == 0
    @test @allocated(MonaCoinMiner.bmw256_32_to_32!(bmw_out, input, scratch)) == 0
end

@testset "scratch-backed blake eliminates allocations" begin
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    input = UInt8.(collect(0x00:0x4f))
    blake_out = Vector{UInt8}(undef, 32)

    @test @allocated(MonaCoinMiner.blake256_80_to_32(input)) > 0

    @test MonaCoinMiner.blake256_80_to_32!(blake_out, input, scratch) === blake_out
    @test blake_out == MonaCoinMiner.blake256_80_to_32(input)
    @test @allocated(MonaCoinMiner.blake256_80_to_32!(blake_out, input, scratch)) == 0
end

@testset "precomputed blake midstate matches direct path" begin
    input_a = UInt8.(collect(0x00:0x4f))
    input_b = copy(input_a)
    input_b[77:80] .= UInt8[0x12, 0x34, 0x56, 0x78]

    scratch_mid = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    scratch_direct = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out_mid = Vector{UInt8}(undef, 32)
    out_direct = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_blake256_midstate!(scratch_mid, input_a) === scratch_mid
    @test MonaCoinMiner.blake256_80_to_32_from_midstate!(out_mid, input_a, scratch_mid) ===
          out_mid
    @test out_mid == MonaCoinMiner.blake256_80_to_32!(out_direct, input_a, scratch_direct)

    @test MonaCoinMiner.prepare_blake256_midstate!(scratch_mid, input_a) === scratch_mid
    @test MonaCoinMiner.blake256_80_to_32_from_midstate!(out_mid, input_b, scratch_mid) ===
          out_mid
    @test out_mid == MonaCoinMiner.blake256_80_to_32!(out_direct, input_b, scratch_direct)
end

@testset "scan-specific blake nonce helper matches generic midstate path" begin
    header = UInt8.(collect(0x00:0x4f))
    generic_header = copy(header)
    scratch_fast = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    scratch_generic = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out_fast = Vector{UInt8}(undef, 32)
    out_generic = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_blake256_scan_nonce_template!(scratch_fast, header) ===
          scratch_fast
    @test MonaCoinMiner.prepare_blake256_midstate!(scratch_generic, generic_header) ===
          scratch_generic

    for nonce in UInt32[0x12345678, 0xaabbccdd, typemax(UInt32)]
        MonaCoinMiner.set_block_header_nonce!(generic_header, nonce)
        @test MonaCoinMiner.blake256_80_to_32_from_midstate_nonce!(
            out_fast,
            nonce,
            scratch_fast,
        ) === out_fast
        @test MonaCoinMiner.blake256_80_to_32_from_midstate!(
            out_generic,
            generic_header,
            scratch_generic,
        ) === out_generic
        @test out_fast == out_generic
    end
end

@testset "index-based lyra2 row helpers match view-based helpers" begin
    n_cols = 4
    row_words = MonaCoinMiner.LYRA2_RATE_WORDS * n_cols
    row_in = UInt64.(1:row_words)
    row_inout = UInt64.(101:(100+row_words))
    row_out = UInt64.(201:(200+row_words))
    words = vcat(row_in, row_inout, row_out)

    row_in_start = 1
    row_inout_start = row_words + 1
    row_out_start = 2 * row_words + 1

    st_base = UInt64.(1001:1016)

    st_old = copy(st_base)
    row_old = fill(UInt64(0), row_words)
    MonaCoinMiner.lyra2_squeeze_row_reduced!(st_old, row_old, n_cols)
    st_new = copy(st_base)
    row_new_words = fill(UInt64(0), row_words)
    MonaCoinMiner.lyra2_squeeze_row_reduced_idx!(st_new, row_new_words, 1, n_cols)
    @test st_new == st_old
    @test row_new_words == row_old

    st_old = copy(st_base)
    row1_old = fill(UInt64(0), row_words)
    MonaCoinMiner.lyra2_reduced_duplex_row1!(st_old, row_in, row1_old, n_cols)
    st_new = copy(st_base)
    row1_words = vcat(row_in, fill(UInt64(0), row_words))
    MonaCoinMiner.lyra2_reduced_duplex_row1_idx!(
        st_new,
        row1_words,
        1,
        row_words + 1,
        n_cols,
    )
    @test st_new == st_old
    @test row1_words[(row_words+1):end] == row1_old

    st_old = copy(st_base)
    row_inout_old = copy(row_inout)
    row_out_old = copy(row_out)
    MonaCoinMiner.lyra2_reduced_duplex_row_setup!(
        st_old,
        row_in,
        row_inout_old,
        row_out_old,
        n_cols,
    )
    st_new = copy(st_base)
    setup_words = copy(words)
    MonaCoinMiner.lyra2_reduced_duplex_row_setup_idx!(
        st_new,
        setup_words,
        row_in_start,
        row_inout_start,
        row_out_start,
        n_cols,
    )
    @test st_new == st_old
    @test setup_words[row_inout_start:(row_inout_start+row_words-1)] == row_inout_old
    @test setup_words[row_out_start:(row_out_start+row_words-1)] == row_out_old

    st_old = copy(st_base)
    row_inout_old = copy(row_inout)
    row_out_old = copy(row_out)
    MonaCoinMiner.lyra2_reduced_duplex_row!(
        st_old,
        row_in,
        row_inout_old,
        row_out_old,
        n_cols,
    )
    st_new = copy(st_base)
    duplex_words = copy(words)
    MonaCoinMiner.lyra2_reduced_duplex_row_idx!(
        st_new,
        duplex_words,
        row_in_start,
        row_inout_start,
        row_out_start,
        n_cols,
    )
    @test st_new == st_old
    @test duplex_words[row_inout_start:(row_inout_start+row_words-1)] == row_inout_old
    @test duplex_words[row_out_start:(row_out_start+row_words-1)] == row_out_old
end

@testset "specialized lyra2 4x4 helpers match idx helpers" begin
    words = UInt64.(1:192)
    st_base = UInt64.(1001:1016)

    let st_idx = copy(st_base), st_new = copy(st_base), words_idx = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_squeeze_row_reduced_idx!(st_idx, words_idx, 1, 4)
        MonaCoinMiner.lyra2_squeeze_row_reduced_4x4!(st_new, words_new, 1)
        @test st_new == st_idx
        @test words_new == words_idx
    end

    let st_idx = copy(st_base), st_new = copy(st_base), words_idx = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_reduced_duplex_row1_idx!(st_idx, words_idx, 1, 49, 4)
        MonaCoinMiner.lyra2_reduced_duplex_row1_4x4!(st_new, words_new, 1, 49)
        @test st_new == st_idx
        @test words_new == words_idx
    end

    let st_idx = copy(st_base), st_new = copy(st_base), words_idx = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_reduced_duplex_row_setup_idx!(st_idx, words_idx, 49, 1, 97, 4)
        MonaCoinMiner.lyra2_reduced_duplex_row_setup_4x4!(st_new, words_new, 49, 1, 97)
        @test st_new == st_idx
        @test words_new == words_idx
    end

    let st_idx = copy(st_base), st_new = copy(st_base), words_idx = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_reduced_duplex_row_idx!(st_idx, words_idx, 145, 1, 49, 4)
        MonaCoinMiner.lyra2_reduced_duplex_row_4x4!(st_new, words_new, 145, 1, 49)
        @test st_new == st_idx
        @test words_new == words_idx
    end
end

@testset "aarch64 lyra2 block helpers match scalar helpers" begin
    words = UInt64.(1:192)
    st_base = UInt64.(1001:1016)

    let st_scalar = copy(st_base), st_new = copy(st_base), words_scalar = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_xor_block12!(st_scalar, words_scalar, 49)
        MonaCoinMiner.lyra2_xor_block12_aarch64!(st_new, words_new, 49)
        @test st_new == st_scalar
        @test words_new == words_scalar
    end

    let st_scalar = copy(st_base), st_new = copy(st_base), words_scalar = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_xor_sum_block12!(st_scalar, words_scalar, 49, 97)
        MonaCoinMiner.lyra2_xor_sum_block12_aarch64!(st_new, words_new, 49, 97)
        @test st_new == st_scalar
        @test words_new == words_scalar
    end

    let st_scalar = copy(st_base), st_new = copy(st_base), words_scalar = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_store_state_block12!(words_scalar, 97, st_scalar)
        MonaCoinMiner.lyra2_store_state_block12_aarch64!(words_new, 97, st_new)
        @test st_new == st_scalar
        @test words_new == words_scalar
    end

    let st_scalar = copy(st_base), st_new = copy(st_base), words_scalar = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_store_input_xor_state_block12!(words_scalar, 49, 145, st_scalar)
        MonaCoinMiner.lyra2_store_input_xor_state_block12_aarch64!(words_new, 49, 145, st_new)
        @test st_new == st_scalar
        @test words_new == words_scalar
    end

    let st_scalar = copy(st_base), st_new = copy(st_base), words_scalar = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_xor_state_block12!(words_scalar, 145, st_scalar)
        MonaCoinMiner.lyra2_xor_state_block12_aarch64!(words_new, 145, st_new)
        @test st_new == st_scalar
        @test words_new == words_scalar
    end

    let st_scalar = copy(st_base), st_new = copy(st_base), words_scalar = copy(words), words_new = copy(words)
        MonaCoinMiner.lyra2_xor_rotated_state_block12!(words_scalar, 1, st_scalar)
        MonaCoinMiner.lyra2_xor_rotated_state_block12_aarch64!(words_new, 1, st_new)
        @test st_new == st_scalar
        @test words_new == words_scalar
    end
end

# Expected values obtained from `LYRA2(...)` in the `lyra2re2-hash-test` compiled extension via `ctypes`.
@testset "lyra2 core reference vector" begin
    msg = UInt8.(collect(0:31))
    expected = hex2bytes("6e30062cecbe4c53612da9305a36d7e89ca9983efcf86498596d1751e718aa73")
    @test MonaCoinMiner.lyra2_core_32_to_32(msg; time_cost = 1, n_rows = 4, n_cols = 4) ==
          expected

    zeros32 = fill(UInt8(0), 32)
    expected_zeros32 =
        hex2bytes("a7e79103b9c0bb08bbd13d8ceb3bca62e3efef67e35868d320379b00a4458a67")
    @test MonaCoinMiner.lyra2_core_32_to_32(
        zeros32;
        time_cost = 1,
        n_rows = 4,
        n_cols = 4,
    ) == expected_zeros32

    ff32 = fill(UInt8(0xff), 32)
    expected_ff32 =
        hex2bytes("9194d9689790482ae625ca820ec531804ccef47504ba9798dc0837ef4980ee33")
    @test MonaCoinMiner.lyra2_core_32_to_32(ff32; time_cost = 1, n_rows = 4, n_cols = 4) ==
          expected_ff32
end

@testset "specialized lyra2 4x4 core matches generic core" begin
    msgs = (
        UInt8.(collect(0:31)),
        fill(UInt8(0), 32),
        fill(UInt8(0xff), 32),
    )

    generic_out = Vector{UInt8}(undef, 32)
    fast_out = Vector{UInt8}(undef, 32)
    generic_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    fast_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    for msg in msgs
        MonaCoinMiner.lyra2_core_32_to_32!(
            generic_out,
            msg,
            generic_scratch;
            time_cost = 1,
            n_rows = 4,
            n_cols = 4,
        )
        MonaCoinMiner.lyra2_core_4x4_to_32!(fast_out, msg, fast_scratch)
        @test fast_out == generic_out
    end
end

@testset "fixed lyra2 4x4 helper matches specialized helper" begin
    msgs = (
        UInt8.(collect(0:31)),
        fill(UInt8(0), 32),
        fill(UInt8(0xff), 32),
    )

    fixed_out = Vector{UInt8}(undef, 32)
    specialized_out = Vector{UInt8}(undef, 32)
    fixed_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    specialized_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    for msg in msgs
        @test MonaCoinMiner.lyra2_core_4x4_fixed!(fixed_out, msg, fixed_scratch) === fixed_out
        @test MonaCoinMiner.lyra2_core_4x4_to_32!(
            specialized_out,
            msg,
            specialized_scratch,
        ) === specialized_out
        @test fixed_out == specialized_out
    end
end

@testset "lyra2 4x4 dispatch matches fixed reference" begin
    msgs = (
        UInt8.(collect(0:31)),
        fill(UInt8(0), 32),
        fill(UInt8(0xff), 32),
    )

    ref_out = Vector{UInt8}(undef, 32)
    dispatch_out = Vector{UInt8}(undef, 32)
    ref_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    dispatch_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    @test isdefined(MonaCoinMiner, :HAS_AARCH64_LYRA2_FASTPATH)
    @test isdefined(MonaCoinMiner, :lyra2_core_4x4_dispatch!)

    for msg in msgs
        @test MonaCoinMiner.lyra2_core_4x4_fixed!(ref_out, msg, ref_scratch) === ref_out
        @test MonaCoinMiner.lyra2_core_4x4_dispatch!(
            dispatch_out,
            msg,
            dispatch_scratch,
            Val(:aarch64),
        ) === dispatch_out
        @test dispatch_out == ref_out
    end
end

@testset "lyra2 aarch64 dispatch matches fixed reference on cpuminer intermediate" begin
    header = UInt8.(collect(0:79))
    lane = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    ref_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    dispatch_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    blake_out = Vector{UInt8}(undef, 32)
    keccak_out = Vector{UInt8}(undef, 32)
    cubehash_out = Vector{UInt8}(undef, 32)
    ref_out = Vector{UInt8}(undef, 32)
    dispatch_out = Vector{UInt8}(undef, 32)

    MonaCoinMiner.prepare_blake256_scan_nonce_template!(lane, header)
    MonaCoinMiner.blake256_80_to_32_from_midstate_nonce!(blake_out, UInt32(7), lane)
    MonaCoinMiner.keccak256_32_to_32!(keccak_out, blake_out, lane)
    MonaCoinMiner.cubehash256_32_to_32_fast!(cubehash_out, keccak_out, lane)

    MonaCoinMiner.lyra2_core_4x4_fixed!(ref_out, cubehash_out, ref_scratch)
    MonaCoinMiner.lyra2_core_4x4_dispatch!(
        dispatch_out,
        cubehash_out,
        dispatch_scratch,
        Val(:aarch64),
    )

    @test dispatch_out == ref_out
end

@testset "dedicated aarch64 lyra2 entry matches fixed reference" begin
    msgs = (
        UInt8.(collect(0:31)),
        fill(UInt8(0), 32),
        fill(UInt8(0xff), 32),
    )

    ref_out = Vector{UInt8}(undef, 32)
    fast_out = Vector{UInt8}(undef, 32)
    ref_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    fast_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    for msg in msgs
        MonaCoinMiner.lyra2_core_4x4_fixed!(ref_out, msg, ref_scratch)
        @test MonaCoinMiner.lyra2_core_4x4_aarch64_fast!(fast_out, msg, fast_scratch) ===
              fast_out
        @test fast_out == ref_out
    end
end

@testset "dedicated aarch64 lyra2 entry remains stable across scratch reuse" begin
    msgs = (
        UInt8.(collect(0:31)),
        fill(UInt8(0), 32),
        fill(UInt8(0xff), 32),
        UInt8[(17 * i + 3) % 256 for i = 0:31],
    )

    ref_out = Vector{UInt8}(undef, 32)
    fast_out = Vector{UInt8}(undef, 32)
    ref_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    fast_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    for msg in msgs
        MonaCoinMiner.lyra2_core_4x4_fixed!(ref_out, msg, ref_scratch)
        MonaCoinMiner.lyra2_core_4x4_aarch64_fast!(fast_out, msg, fast_scratch)
        @test fast_out == ref_out
    end
end

# Expected values obtained from `pycryptodome` (`Crypto.Hash.keccak`).
@testset "keccak256 reference vectors" begin
    zeros32 = fill(UInt8(0), 32)
    expected_zeros32 =
        hex2bytes("290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563")
    @test MonaCoinMiner.keccak256_32_to_32(zeros32) == expected_zeros32

    ff32 = fill(UInt8(0xff), 32)
    expected_ff32 =
        hex2bytes("a9c584056064687e149968cbab758a3376d22aedc6a55823d1b3ecbee81b8fb9")
    @test MonaCoinMiner.keccak256_32_to_32(ff32) == expected_ff32
end

@testset "keccak fast permutation matches generic permutation" begin
    state = UInt64[
        0x0001020304050607,
        0x08090a0b0c0d0e0f,
        0x1011121314151617,
        0x18191a1b1c1d1e1f,
        0x2021222324252627,
        0x28292a2b2c2d2e2f,
        0x3031323334353637,
        0x38393a3b3c3d3e3f,
        0x4041424344454647,
        0x48494a4b4c4d4e4f,
        0x5051525354555657,
        0x58595a5b5c5d5e5f,
        0x6061626364656667,
        0x68696a6b6c6d6e6f,
        0x7071727374757677,
        0x78797a7b7c7d7e7f,
        0x8081828384858687,
        0x88898a8b8c8d8e8f,
        0x9091929394959697,
        0x98999a9b9c9d9e9f,
        0xa0a1a2a3a4a5a6a7,
        0xa8a9aaabacadaeaf,
        0xb0b1b2b3b4b5b6b7,
        0xb8b9babbbcbdbebf,
        0xc0c1c2c3c4c5c6c7,
    ]
    generic_state = copy(state)
    fast_state = copy(state)
    generic_bc = fill(UInt64(0), 5)
    fast_bc = fill(UInt64(0), 5)

    MonaCoinMiner.keccak_f1600!(generic_state, generic_bc)
    MonaCoinMiner.keccak_f1600_fast!(fast_state, fast_bc)

    @test fast_state == generic_state
end

@testset "keccak lane-expanded permutation matches generic permutation" begin
    state = UInt64[
        0xdeadbeefcafebabe,
        0x0123456789abcdef,
        0xfedcba9876543210,
        0x0f1e2d3c4b5a6978,
        0x1122334455667788,
        0x99aabbccddeeff00,
        0x13579bdf2468ace0,
        0x55aa55aa55aa55aa,
        0xaa55aa55aa55aa55,
        0x0101010101010101,
        0x1010101010101010,
        0x89abcdef01234567,
        0x76543210fedcba98,
        0x2222222222222222,
        0x3333333333333333,
        0x4444444444444444,
        0x5555555555555555,
        0x6666666666666666,
        0x7777777777777777,
        0x8888888888888888,
        0x9999999999999999,
        0xaaaaaaaaaaaaaaaa,
        0xbbbbbbbbbbbbbbbb,
        0xcccccccccccccccc,
        0xdddddddddddddddd,
    ]
    generic_state = copy(state)
    lane_state = copy(state)
    generic_bc = fill(UInt64(0), 5)
    lane_bc = fill(UInt64(0), 5)

    MonaCoinMiner.keccak_f1600!(generic_state, generic_bc)
    MonaCoinMiner.keccak_f1600_lane_fast!(lane_state, lane_bc)

    @test lane_state == generic_state
end

@testset "lyra2 lane-expanded round matches generic round" begin
    generic_state = UInt64[
        0x0001020304050607,
        0x08090a0b0c0d0e0f,
        0x1011121314151617,
        0x18191a1b1c1d1e1f,
        0x2021222324252627,
        0x28292a2b2c2d2e2f,
        0x3031323334353637,
        0x38393a3b3c3d3e3f,
        0x4041424344454647,
        0x48494a4b4c4d4e4f,
        0x5051525354555657,
        0x58595a5b5c5d5e5f,
        0x6061626364656667,
        0x68696a6b6c6d6e6f,
        0x7071727374757677,
        0x78797a7b7c7d7e7f,
    ]
    fast_state = copy(generic_state)

    MonaCoinMiner.lyra2_round!(generic_state)
    MonaCoinMiner.lyra2_round_fast!(fast_state)

    @test fast_state == generic_state
end

# Expected values obtained from `sph_skein256_*` in the `lyra2re2-hash-test` compiled extension via `ctypes`.
@testset "skein256 reference vector" begin
    msg = UInt8.(collect(0:31))
    expected = hex2bytes("b221a456b69c944ae6f9361ec7f255cf09741b598f735e4b4fcb0cd582c397aa")
    @test MonaCoinMiner.skein256_32_to_32(msg) == expected

    zeros32 = fill(UInt8(0), 32)
    expected_zeros32 =
        hex2bytes("b6b2b39da27c6f701249207475608e1f80e857c637740de658a8be5faafaaec3")
    @test MonaCoinMiner.skein256_32_to_32(zeros32) == expected_zeros32

    ff32 = fill(UInt8(0xff), 32)
    expected_ff32 =
        hex2bytes("2941b4e241f08c2b8224664e88ef09c0ba19411bbe7b68eb793e08090e22b233")
    @test MonaCoinMiner.skein256_32_to_32(ff32) == expected_ff32
end

# Expected values obtained from `sph_bmw256_*` in the `lyra2re2-hash-test` compiled extension via `ctypes`.
@testset "bmw256 reference vector" begin
    msg = UInt8.(collect(0:31))
    expected = hex2bytes("05d15a40411b68a1d64e190f58a089178a014c25fd40f37f12fd84be3de07dc2")
    @test MonaCoinMiner.bmw256_32_to_32(msg) == expected

    zeros32 = fill(UInt8(0), 32)
    expected_zeros32 =
        hex2bytes("ba4756e7820d5ea2c42b662fb95ca1c5089b25b26026ab4c97f9e6634405cb2b")
    @test MonaCoinMiner.bmw256_32_to_32(zeros32) == expected_zeros32

    ff32 = fill(UInt8(0xff), 32)
    expected_ff32 =
        hex2bytes("9244cc903e22e76314a977f1be8a344cbee9f21b78b35106f4bc80dcb7c497ce")
    @test MonaCoinMiner.bmw256_32_to_32(ff32) == expected_ff32
end

@testset "specialized bmw 32-byte helper matches generic helper" begin
    msg = UInt8.(collect(0:31))
    generic_out = Vector{UInt8}(undef, 32)
    fast_out = Vector{UInt8}(undef, 32)
    generic_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    fast_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    MonaCoinMiner.bmw256_32_to_32!(generic_out, msg, generic_scratch)
    MonaCoinMiner.bmw256_32_to_32_fast!(fast_out, msg, fast_scratch)

    @test fast_out == generic_out
end

@testset "bmw u64 helper has concrete Vector specialization" begin
    sig = which(
        MonaCoinMiner.bmw256_u64x4_to_u64x4!,
        (Vector{UInt64}, Vector{UInt64}, MonaCoinMiner.HashScratch),
    ).sig
    @test sig ==
          Tuple{
              typeof(MonaCoinMiner.bmw256_u64x4_to_u64x4!),
              Vector{UInt64},
              Vector{UInt64},
              MonaCoinMiner.HashScratch,
          }

    msg = UInt8.(collect(0:31))
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    in_words = Vector{UInt64}(undef, 4)
    out_words = Vector{UInt64}(undef, 4)
    expected = MonaCoinMiner.bmw256_32_to_32(msg)
    MonaCoinMiner.bytes32_to_u64x4!(in_words, msg)
    MonaCoinMiner.bmw256_u64x4_to_u64x4!(out_words, in_words, scratch)
    @test MonaCoinMiner.store_le_words(out_words) == expected
end

# Expected values obtained from Python package `blake256` via `blake256.blake256.blake_hash(...)`.
@testset "blake256 reference vector" begin
    msg80 = UInt8.(collect(0:79))
    expected = hex2bytes("0e0825862e20f04262ceac23bd1ed7b954ec1a27eb8a25f9a9dd694f9db5b831")
    @test MonaCoinMiner.blake256_80_to_32(msg80) == expected

    zeros80 = fill(UInt8(0), 80)
    expected_zeros80 =
        hex2bytes("0c7b159452328517463db487df5e39b71322afaf14ed562ce9d18d7d9051b305")
    @test MonaCoinMiner.blake256_80_to_32(zeros80) == expected_zeros80

    ff80 = fill(UInt8(0xff), 80)
    expected_ff80 =
        hex2bytes("ffae2d68f390a4bf73fac39d335e205be06a290c67a70ab58db71ce8d4784679")
    @test MonaCoinMiner.blake256_80_to_32(ff80) == expected_ff80
end

# Expected state obtained from the reference `sph_cubehash` implementation bundled in `lyra2re2-hash-test`.
@testset "cubehash256 init state" begin
    expected = UInt32[
        0xEA2BD4B4,
        0xCCD6F29F,
        0x63117E71,
        0x35481EAE,
        0x22512D5B,
        0xE5D94E63,
        0x7E624131,
        0xF4CC12BE,
        0xC2D0B696,
        0x42AF2070,
        0xD0720C35,
        0x3361DA8C,
        0x28CCECA4,
        0x8EF8AD83,
        0x4680AC00,
        0x40E5FBAB,
        0xD89041C3,
        0x6107FBD5,
        0x6C859D41,
        0xF0B26679,
        0x09392549,
        0x5FA25603,
        0x65C892FD,
        0x93CB6285,
        0x2AF2B5AE,
        0x9E4B4E60,
        0x774ABFDD,
        0x85254725,
        0x15815AEB,
        0x4AB6AAD6,
        0x9CDAF8AF,
        0xD6032C0A,
    ]
    @test MonaCoinMiner.cubehash_init_state() == expected
end

# Expected values obtained from `sph_cubehash256_*` in the `lyra2re2-hash-test` compiled extension via `ctypes`.
@testset "cubehash256 reference vector" begin
    msg = UInt8.(collect(0:31))
    expected = hex2bytes("576c781c05c747adb52e68cab1ffe409c2a42e373cc3da2330e5d785529ee860")
    @test MonaCoinMiner.cubehash256_32_to_32(msg) == expected

    zeros32 = fill(UInt8(0), 32)
    expected_zeros32 =
        hex2bytes("e27007aa498dd2100ffc76ce4eff578e6eb89908967186156f065cf6a61f6855")
    @test MonaCoinMiner.cubehash256_32_to_32(zeros32) == expected_zeros32

    ff32 = fill(UInt8(0xff), 32)
    expected_ff32 =
        hex2bytes("ee795329625278907c462f8f29b8e770233fe4cd0d367ed9b02e6d9172820532")
    @test MonaCoinMiner.cubehash256_32_to_32(ff32) == expected_ff32
end

@testset "cubehash fast helper matches scratch helper" begin
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    msg = UInt8.(collect(0:31))
    fast_out = Vector{UInt8}(undef, 32)
    scratch_out = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.cubehash256_32_to_32_fast!(fast_out, msg, scratch) === fast_out
    @test MonaCoinMiner.cubehash256_32_to_32!(scratch_out, msg, scratch) === scratch_out
    @test fast_out == scratch_out
end

@testset "cubehash specialized helper matches fast helper" begin
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    specialized_out = Vector{UInt8}(undef, 32)
    fast_out = Vector{UInt8}(undef, 32)

    for msg in (
        UInt8.(collect(0:31)),
        fill(UInt8(0), 32),
        fill(UInt8(0xff), 32),
    )
        @test MonaCoinMiner.cubehash256_32_to_32_specialized!(specialized_out, msg) ===
              specialized_out
        @test MonaCoinMiner.cubehash256_32_to_32_fast!(fast_out, msg, scratch) === fast_out
        @test specialized_out == fast_out
    end
end

@testset "cubehash tuple-iv helper matches specialized helper" begin
    tuple_out = Vector{UInt8}(undef, 32)
    specialized_out = Vector{UInt8}(undef, 32)

    for msg in (
        UInt8.(collect(0:31)),
        fill(UInt8(0), 32),
        fill(UInt8(0xff), 32),
    )
        @test MonaCoinMiner.cubehash256_32_to_32_tuple_iv!(tuple_out, msg) === tuple_out
        @test MonaCoinMiner.cubehash256_32_to_32_specialized!(specialized_out, msg) ===
              specialized_out
        @test tuple_out == specialized_out
    end
end

@testset "cubehash fused helper matches specialized helper" begin
    fused_out = Vector{UInt8}(undef, 32)
    specialized_out = Vector{UInt8}(undef, 32)

    for msg in (
        UInt8.(collect(0:31)),
        fill(UInt8(0), 32),
        fill(UInt8(0xff), 32),
    )
        @test MonaCoinMiner.cubehash256_32_to_32_fused!(fused_out, msg) === fused_out
        @test MonaCoinMiner.cubehash256_32_to_32_specialized!(specialized_out, msg) ===
              specialized_out
        @test fused_out == specialized_out
    end
end

@testset "cubehash lane-expanded rounds match generic rounds" begin
    generic_state = UInt32[
        0x00010203,
        0x04050607,
        0x08090a0b,
        0x0c0d0e0f,
        0x10111213,
        0x14151617,
        0x18191a1b,
        0x1c1d1e1f,
        0x20212223,
        0x24252627,
        0x28292a2b,
        0x2c2d2e2f,
        0x30313233,
        0x34353637,
        0x38393a3b,
        0x3c3d3e3f,
        0x40414243,
        0x44454647,
        0x48494a4b,
        0x4c4d4e4f,
        0x50515253,
        0x54555657,
        0x58595a5b,
        0x5c5d5e5f,
        0x60616263,
        0x64656667,
        0x68696a6b,
        0x6c6d6e6f,
        0x70717273,
        0x74757677,
        0x78797a7b,
        0x7c7d7e7f,
    ]
    fast_state = copy(generic_state)

    MonaCoinMiner.cubehash_rounds!(generic_state)
    MonaCoinMiner.cubehash_rounds_fast!(fast_state)

    @test fast_state == generic_state
end

@testset "cubehash 2-way rounds match independent fast rounds" begin
    state0 = UInt32[
        0x00010203,
        0x04050607,
        0x08090a0b,
        0x0c0d0e0f,
        0x10111213,
        0x14151617,
        0x18191a1b,
        0x1c1d1e1f,
        0x20212223,
        0x24252627,
        0x28292a2b,
        0x2c2d2e2f,
        0x30313233,
        0x34353637,
        0x38393a3b,
        0x3c3d3e3f,
        0x40414243,
        0x44454647,
        0x48494a4b,
        0x4c4d4e4f,
        0x50515253,
        0x54555657,
        0x58595a5b,
        0x5c5d5e5f,
        0x60616263,
        0x64656667,
        0x68696a6b,
        0x6c6d6e6f,
        0x70717273,
        0x74757677,
        0x78797a7b,
        0x7c7d7e7f,
    ]
    state1 = UInt32[
        0x80818283,
        0x84858687,
        0x88898a8b,
        0x8c8d8e8f,
        0x90919293,
        0x94959697,
        0x98999a9b,
        0x9c9d9e9f,
        0xa0a1a2a3,
        0xa4a5a6a7,
        0xa8a9aaab,
        0xacadaeaf,
        0xb0b1b2b3,
        0xb4b5b6b7,
        0xb8b9babb,
        0xbcbdbebf,
        0xc0c1c2c3,
        0xc4c5c6c7,
        0xc8c9cacb,
        0xcccdcecf,
        0xd0d1d2d3,
        0xd4d5d6d7,
        0xd8d9dadb,
        0xdcdddedf,
        0xe0e1e2e3,
        0xe4e5e6e7,
        0xe8e9eaeb,
        0xecedeeef,
        0xf0f1f2f3,
        0xf4f5f6f7,
        0xf8f9fafb,
        0xfcfdfeff,
    ]
    fast0 = copy(state0)
    fast1 = copy(state1)
    twoway0 = copy(state0)
    twoway1 = copy(state1)

    MonaCoinMiner.cubehash_rounds_fast!(fast0)
    MonaCoinMiner.cubehash_rounds_fast!(fast1)
    MonaCoinMiner.cubehash_rounds_2way_fast!(twoway0, twoway1)

    @test twoway0 == fast0
    @test twoway1 == fast1
end

@testset "cubehash 2-way helper matches independent fast helper" begin
    scratch0 = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    scratch1 = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    msg0 = UInt8.(collect(0:31))
    msg1 = fill(UInt8(0xff), 32)
    out0 = Vector{UInt8}(undef, 32)
    out1 = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.cubehash256_2way_32_to_32_fast!(
        out0,
        out1,
        msg0,
        msg1,
        scratch0,
        scratch1,
    ) === out1

    @test MonaCoinMiner.cubehash256_32_to_32_fast!(expected0, msg0, scratch0) === expected0
    @test MonaCoinMiner.cubehash256_32_to_32_fast!(expected1, msg1, scratch1) === expected1
    @test out0 == expected0
    @test out1 == expected1
end

# Expected values obtained from `lyra2re2_hash.getPoWHash(...)`.
@testset "lyra2rev2 reference vectors" begin
    header1 = UInt8.(collect(0:79))
    expected1 =
        hex2bytes("2246faafca15a01a35c81a3f801fe8338942565bdb75a505517372aa0c7afdd0")
    @test MonaCoinMiner.lyra2rev2(header1) == expected1

    header2 = hex2bytes(
        "000000203a297b4b7685170d7644b43e5a6056234cc2414edde454a87580e196" *
        "7d14c1078c13ea916117b0608732f3f65c2e03b81322efc0a62bcee77d8a9371" *
        "261970a58a5a715da80e031b02560ad8",
    )
    expected2 =
        hex2bytes("74a88f79cf96bea82ba3ef04f327f62bdf6d24cd9540f4dfb365ba7a7aa83800")
    @test MonaCoinMiner.lyra2rev2(header2) == expected2

    zeros80 = fill(UInt8(0), 80)
    expected_zeros80 =
        hex2bytes("a297c8d991274c8727f515d4b129e18ddb1c61b31c552c963efce71095baa90c")
    @test MonaCoinMiner.lyra2rev2(zeros80) == expected_zeros80

    ff80 = fill(UInt8(0xff), 80)
    expected_ff80 =
        hex2bytes("147d0e0cb1522cd29c501844019d2171b7eabb21cd9a413403ce6a897f0ef6ae")
    @test MonaCoinMiner.lyra2rev2(ff80) == expected_ff80
end

@testset "scratch-backed hashing matches reference vectors" begin
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    header1 = UInt8.(collect(0:79))
    header2 = fill(UInt8(0xff), 80)
    out = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.lyra2rev2!(out, header1, scratch) === out
    @test out == MonaCoinMiner.lyra2rev2(header1)

    @test MonaCoinMiner.lyra2rev2!(out, header2, scratch) === out
    @test out == MonaCoinMiner.lyra2rev2(header2)

    msg = UInt8.(collect(0:31))
    zeros32 = fill(UInt8(0), 32)
    core_out = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.lyra2_core_32_to_32!(
        core_out,
        msg,
        scratch;
        time_cost = 1,
        n_rows = 4,
        n_cols = 4,
    ) === core_out
    @test core_out ==
          MonaCoinMiner.lyra2_core_32_to_32(msg; time_cost = 1, n_rows = 4, n_cols = 4)

    @test MonaCoinMiner.lyra2_core_32_to_32!(
        core_out,
        zeros32,
        scratch;
        time_cost = 1,
        n_rows = 4,
        n_cols = 4,
    ) === core_out
    @test core_out ==
          MonaCoinMiner.lyra2_core_32_to_32(zeros32; time_cost = 1, n_rows = 4, n_cols = 4)
end

@testset "scratch-backed keccak and cubehash match reference vectors" begin
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)

    msg = UInt8.(collect(0:31))
    zeros32 = fill(UInt8(0), 32)

    @test MonaCoinMiner.keccak256_32_to_32!(out, msg, scratch) === out
    @test out == MonaCoinMiner.keccak256_32_to_32(msg)
    @test MonaCoinMiner.keccak256_32_to_32!(out, zeros32, scratch) === out
    @test out == MonaCoinMiner.keccak256_32_to_32(zeros32)

    @test MonaCoinMiner.cubehash256_32_to_32!(out, msg, scratch) === out
    @test out == MonaCoinMiner.cubehash256_32_to_32(msg)
    @test MonaCoinMiner.cubehash256_32_to_32!(out, zeros32, scratch) === out
    @test out == MonaCoinMiner.cubehash256_32_to_32(zeros32)
end

@testset "pow hash backend selection" begin
    header = fill(UInt8(0), 80)
    @test MonaCoinMiner.pow_hash(header) == MonaCoinMiner.lyra2rev2(header)
end

@testset "block header bytes follow cpuminer layout" begin
    job = runtime_test_job(
        prevhash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        version = "20000000",
        nbits = "1b44dfdb",
        ntime = "66112233",
    )
    merkle_root = UInt8.(collect(0x00:0x1f))
    out = Vector{UInt8}(undef, 80)

    @test MonaCoinMiner.build_block_header_bytes!(
        out,
        job,
        merkle_root,
        UInt32(0x12345678);
        ntime = "66554433",
    ) === out
    @test out == MonaCoinMiner.hex2bytes_vec(
        "00000020" *
        "67452301efcdab8967452301efcdab8967452301efcdab8967452301efcdab89" *
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" *
        "33445566" *
        "dbdf441b" *
        "12345678",
    )
end

@testset "block header prefix helpers match full builder" begin
    job = runtime_test_job(
        prevhash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        version = "20000000",
        nbits = "1b44dfdb",
        ntime = "66112233",
    )
    merkle_root = UInt8.(collect(0x00:0x1f))
    prefix = Vector{UInt8}(undef, 80)
    full = Vector{UInt8}(undef, 80)

    @test MonaCoinMiner.build_block_header_prefix!(
        prefix,
        job,
        merkle_root;
        ntime = "66554433",
    ) === prefix
    @test MonaCoinMiner.set_block_header_nonce!(prefix, UInt32(0x12345678)) === prefix
    @test MonaCoinMiner.build_block_header_bytes!(
        full,
        job,
        merkle_root,
        UInt32(0x12345678);
        ntime = "66554433",
    ) === full
    @test prefix == full
end

@testset "direct coinbase and merkle bytes match expected assembly" begin
    st = runtime_test_state(extranonce1 = "a1b2c3d4", extranonce2_size = 4)
    job = runtime_test_job(
        coinb1 = "01020304aabbccdd",
        coinb2 = "11223344deadbeef",
        merkle_branch = [
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "f0e0d0c0b0a09080706050403020100000112233445566778899aabbccddeeff",
        ],
    )
    extranonce2 = "01020304"
    coinbase_bytes = Vector{UInt8}(undef, MonaCoinMiner.coinbase_bytes_length(st, job))

    @test MonaCoinMiner.build_coinbase_bytes!(coinbase_bytes, st, job, extranonce2) ===
          coinbase_bytes
    @test coinbase_bytes ==
          MonaCoinMiner.hex2bytes_vec("01020304aabbccdda1b2c3d40102030411223344deadbeef")

    coinbase_hash = MonaCoinMiner.dsha256(coinbase_bytes)
    merkle_out = Vector{UInt8}(undef, 32)
    branch_buf = Vector{UInt8}(undef, 32)
    concat_buf = Vector{UInt8}(undef, 64)

    @test MonaCoinMiner.merkle_root_from_coinbase!(
        merkle_out,
        job,
        coinbase_hash,
        branch_buf,
        concat_buf,
    ) === merkle_out
    @test merkle_out == MonaCoinMiner.merkle_root_from_coinbase(job, coinbase_hash)
end

@testset "MinerConfig precedence" begin
    withenv(
        "MONA_MINER_HOST" => "env-host",
        "MONA_MINER_PORT" => "1234",
        "MONA_MINER_USERNAME" => "env-user",
        "MONA_MINER_PASSWORD" => "env-pass",
    ) do
        cfg = MonaCoinMiner.load_config([
            "--host",
            "cli-host",
            "--port",
            "4321",
            "--username",
            "cli-user",
            "--password",
            "cli-pass",
        ])
        @test cfg.host == "cli-host"
        @test cfg.port == 4321
        @test cfg.username == "cli-user"
        @test cfg.password == "cli-pass"
    end

    withenv(
        "MONA_MINER_HOST" => "env-host-2",
        "MONA_MINER_PORT" => "2233",
        "MONA_MINER_USERNAME" => "env-user-2",
        "MONA_MINER_PASSWORD" => "env-pass-2",
    ) do
        cfg = MonaCoinMiner.load_config(
            String[];
            default_host = "fallback-host",
            default_port = "9999",
            default_username = "fallback-user",
            default_password = "fallback-pass",
        )
        @test cfg.host == "env-host-2"
        @test cfg.port == 2233
        @test cfg.username == "env-user-2"
        @test cfg.password == "env-pass-2"
    end

    withenv(
        "MONA_MINER_HOST" => nothing,
        "MONA_MINER_PORT" => nothing,
        "MONA_MINER_USERNAME" => nothing,
        "MONA_MINER_PASSWORD" => nothing,
    ) do
        err = @test_throws ErrorException MonaCoinMiner.load_config(String[])
        @test occursin("missing value for --host", sprint(showerror, err.value))

        cfg = MonaCoinMiner.load_config(
            String[];
            default_host = "fallback-host",
            default_port = "9999",
            default_username = "fallback-user",
            default_password = "fallback-pass",
        )
        @test cfg.host == "fallback-host"
        @test cfg.port == 9999
        @test cfg.username == "fallback-user"
        @test cfg.password == "fallback-pass"
    end
end

@testset "legacy pow backend config is rejected" begin
    err = @test_throws ErrorException MonaCoinMiner.load_config(["--pow-backend", "pure_julia"])
    @test occursin("unexpected argument: --pow-backend", sprint(showerror, err.value))
end

@testset "main_with_c launcher script is removed" begin
    script_path = joinpath(dirname(@__DIR__), "main_with_c.sh")
    @test !isfile(script_path)
end

@testset "handle_message! updates job and tracks submit errors" begin
    st = runtime_test_state()

    msg = JSON.parse(
        """
{"id":null,"method":"mining.notify","params":["job-1","$(repeat("00", 32))","01000000","ffffffff",[],"20000000","1b44dfdb","66112233",true]}
""",
    )
    MonaCoinMiner.handle_message!(st, msg)
    @test st.job_seq == 1
    @test st.current_job !== nothing
    @test st.current_job.job_id == "job-1"

    st.pending[7] = "mining.submit"
    reject =
        JSON.parse("""{"id":7,"result":false,"error":[23,"low difficulty share",null]}""")
    MonaCoinMiner.handle_message!(st, reject)
    @test st.last_submit_error == "low difficulty share"

    unknown = JSON.parse("""{"id":999,"result":true,"error":null}""")
    MonaCoinMiner.handle_message!(st, unknown)
    @test !haskey(st.pending, 999)
end

@testset "mining runtime rolls ntime and stops stale jobs" begin
    st = runtime_test_state(extranonce2_size = 1)
    st.current_job = runtime_test_job()
    st.job_seq = 3

    state = MonaCoinMiner.init_job_mining_state(st, st.current_job)
    state.extranonce2_counter = UInt128(0xff)
    next_state = MonaCoinMiner.advance_job_mining_state(st, st.current_job, state)

    @test next_state.ntime_hex != st.current_job.ntime
    @test next_state.extranonce2_counter == 0
    @test MonaCoinMiner.should_stop_mining(st, 2)
    @test !MonaCoinMiner.should_stop_mining(st, 3)
end

@testset "worker nonce ranges and extranonce stepping" begin
    st = runtime_test_state(extranonce2_size = 1)
    job = runtime_test_job()

    ranges = [MonaCoinMiner.worker_nonce_range(i, 4) for i = 1:4]
    @test first(ranges[1]) == UInt32(0)
    @test last(ranges[4]) == typemax(UInt32)
    @test last(ranges[1]) + UInt32(1) == first(ranges[2])
    @test last(ranges[2]) + UInt32(1) == first(ranges[3])
    @test last(ranges[3]) + UInt32(1) == first(ranges[4])
    @test sum(UInt64(last(r)) - UInt64(first(r)) + UInt64(1) for r in ranges) ==
          (UInt64(1) << 32)

    worker2 = MonaCoinMiner.init_job_mining_state(st, job; worker_id = 2, nworkers = 4)
    @test worker2.extranonce2_counter == UInt128(1)

    next_worker2 = MonaCoinMiner.advance_job_mining_state(st, job, worker2)
    @test next_worker2.extranonce2_counter == UInt128(5)

    worker2.extranonce2_counter = UInt128(253)
    rollover = MonaCoinMiner.advance_job_mining_state(st, job, worker2)
    @test rollover.extranonce2_counter == UInt128(1)
    @test rollover.ntime == worker2.ntime + UInt32(1)
end

@testset "scan nonce range matches per-nonce hashing" begin
    job = runtime_test_job()
    merkle_root =
        hex2bytes("88776655443322110123456789abcdeffedcba98765432100102030405060708")
    header = Vector{UInt8}(undef, 80)
    direct_header = Vector{UInt8}(undef, 80)
    scan_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    MonaCoinMiner.build_block_header_prefix!(header, job, merkle_root; ntime = job.ntime)
    MonaCoinMiner.build_block_header_prefix!(
        direct_header,
        job,
        merkle_root;
        ntime = job.ntime,
    )

    hashes_done = MonaCoinMiner.scan_nonce_range!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(7),
        5;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test hashes_done == UInt64(5)
    @test matches == UInt32[7, 8, 9, 10, 11]

    for nonce = UInt32(7):UInt32(11)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "2-way scan nonce range matches per-nonce hashing" begin
    job = runtime_test_job()
    merkle_root =
        hex2bytes("88776655443322110123456789abcdeffedcba98765432100102030405060708")
    header = Vector{UInt8}(undef, 80)
    direct_header = Vector{UInt8}(undef, 80)
    scan_scratch = MonaCoinMiner.init_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    MonaCoinMiner.build_block_header_prefix!(header, job, merkle_root; ntime = job.ntime)
    MonaCoinMiner.build_block_header_prefix!(
        direct_header,
        job,
        merkle_root;
        ntime = job.ntime,
    )

    hashes_done = MonaCoinMiner.scan_nonce_range_2way!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(7),
        5;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test hashes_done == UInt64(5)
    @test matches == UInt32[7, 8, 9, 10, 11]

    for nonce = UInt32(7):UInt32(11)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "2-way scan handles odd counts and UInt32 boundary" begin
    job = runtime_test_job()
    merkle_root =
        hex2bytes("88776655443322110123456789abcdeffedcba98765432100102030405060708")
    header = Vector{UInt8}(undef, 80)
    direct_header = Vector{UInt8}(undef, 80)
    scan_scratch = MonaCoinMiner.init_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    MonaCoinMiner.build_block_header_prefix!(header, job, merkle_root; ntime = job.ntime)
    MonaCoinMiner.build_block_header_prefix!(
        direct_header,
        job,
        merkle_root;
        ntime = job.ntime,
    )

    start_nonce = typemax(UInt32) - UInt32(1)
    hashes_done = MonaCoinMiner.scan_nonce_range_2way!(
        matches,
        out,
        header,
        scan_scratch,
        start_nonce,
        5;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test hashes_done == UInt64(2)
    @test matches == UInt32[start_nonce, typemax(UInt32)]

    for nonce in (start_nonce, typemax(UInt32))
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "2-way nonce helper matches independent per-lane hashing" begin
    header = UInt8.(collect(0:79))
    scan_scratch = MonaCoinMiner.init_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    out0 = Vector{UInt8}(undef, 32)
    out1 = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_scan_scratch_2way!(scan_scratch, header) === scan_scratch

    nonce0 = UInt32(0x12345678)
    nonce1 = UInt32(0x12345679)
    @test MonaCoinMiner.lyra2rev2_2way_from_blake_midstate_nonce!(
        out0,
        out1,
        nonce0,
        nonce1,
        scan_scratch,
    ) === out1

    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce!(
        expected0,
        nonce0,
        scan_scratch.lane0,
    ) === expected0
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce!(
        expected1,
        nonce1,
        scan_scratch.lane1,
    ) === expected1
    @test out0 == expected0
    @test out1 == expected1
end

@testset "4-way nonce helper matches independent per-lane hashing" begin
    header = UInt8.(collect(0:79))
    scan_scratch = MonaCoinMiner.init_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    out0 = Vector{UInt8}(undef, 32)
    out1 = Vector{UInt8}(undef, 32)
    out2 = Vector{UInt8}(undef, 32)
    out3 = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)
    expected2 = Vector{UInt8}(undef, 32)
    expected3 = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_scan_scratch_4way!(scan_scratch, header) === scan_scratch

    nonce0 = UInt32(0x12345678)
    nonce1 = UInt32(0x12345679)
    nonce2 = UInt32(0x1234567a)
    nonce3 = UInt32(0x1234567b)
    @test MonaCoinMiner.lyra2rev2_4way_from_blake_midstate_nonce!(
        out0,
        out1,
        out2,
        out3,
        nonce0,
        nonce1,
        nonce2,
        nonce3,
        scan_scratch,
    ) === out3

    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected0,
        nonce0,
        scan_scratch.lane0,
    ) === expected0
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected1,
        nonce1,
        scan_scratch.lane1,
    ) === expected1
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected2,
        nonce2,
        scan_scratch.lane2,
    ) === expected2
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected3,
        nonce3,
        scan_scratch.lane3,
    ) === expected3
    @test out0 == expected0
    @test out1 == expected1
    @test out2 == expected2
    @test out3 == expected3
end

@testset "mixed word adapters match byte interpretation" begin
    bytes = UInt8.(collect(0:31))
    words32 = [MonaCoinMiner.load_u32_le(bytes, 4 * i + 1) for i = 0:7]
    lanes64 = fill(UInt64(0), 4)
    roundtrip32 = fill(UInt32(0), 8)

    @test MonaCoinMiner.u32x8_to_u64x4!(lanes64, words32) === lanes64
    @test lanes64 == [MonaCoinMiner.load_u64_le(bytes, 8 * i + 1) for i = 0:3]

    @test MonaCoinMiner.u64x4_to_u32x8!(roundtrip32, lanes64) === roundtrip32
    @test roundtrip32 == words32
end

@testset "mixed word 2-way helper matches fixed per-lane hashing" begin
    header = UInt8.(collect(0:79))
    word_scratch = MonaCoinMiner.init_word_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    out0 = Vector{UInt8}(undef, 32)
    out1 = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_word_scan_scratch_2way!(word_scratch, header) === word_scratch

    nonce0 = UInt32(0x89abcdef)
    nonce1 = UInt32(0x89abcdf0)
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_word2!(
        out0,
        out1,
        nonce0,
        nonce1,
        word_scratch,
    ) === out1

    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected0,
        nonce0,
        word_scratch.lane0,
    ) === expected0
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected1,
        nonce1,
        word_scratch.lane1,
    ) === expected1
    @test out0 == expected0
    @test out1 == expected1
end

@testset "mixed word 2-way words helper matches fixed per-lane hashing" begin
    header = UInt8.(collect(0:79))
    word_scratch = MonaCoinMiner.init_word_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    out0_words = Vector{UInt64}(undef, 4)
    out1_words = Vector{UInt64}(undef, 4)
    out0 = Vector{UInt8}(undef, 32)
    out1 = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_word_scan_scratch_2way!(word_scratch, header) === word_scratch

    nonce0 = UInt32(0x89abcdef)
    nonce1 = UInt32(0x89abcdf0)
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_word2_words!(
        out0_words,
        out1_words,
        nonce0,
        nonce1,
        word_scratch,
    ) === out1_words

    @test MonaCoinMiner.u64x4_to_bytes32!(out0, out0_words) === out0
    @test MonaCoinMiner.u64x4_to_bytes32!(out1, out1_words) === out1
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected0,
        nonce0,
        word_scratch.lane0,
    ) === expected0
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected1,
        nonce1,
        word_scratch.lane1,
    ) === expected1
    @test out0 == expected0
    @test out1 == expected1
end

@testset "mixed word 2-way no-target scan helper matches scalar reference" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    word_scratch = MonaCoinMiner.init_word_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_word_2way_no_target!(
        matches,
        out,
        header,
        word_scratch,
        UInt32(5),
        7,
    )

    @test hashes_done == UInt64(7)
    @test isempty(matches)

    for nonce = UInt32(5):UInt32(11)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected

    boundary_done = MonaCoinMiner.scan_nonce_range_word_2way_no_target!(
        matches,
        out,
        header,
        word_scratch,
        typemax(UInt32) - UInt32(1),
        5,
    )

    @test boundary_done == UInt64(2)

    MonaCoinMiner.set_block_header_nonce!(direct_header, typemax(UInt32))
    MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    @test out == expected
end

@testset "unified 2-way helper matches fixed per-lane hashing" begin
    header = UInt8.(collect(0:79))
    unified_scratch = MonaCoinMiner.init_unified_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    out0 = Vector{UInt8}(undef, 32)
    out1 = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_unified_scan_scratch_2way!(unified_scratch, header) ===
          unified_scratch

    nonce0 = UInt32(0x89abcdef)
    nonce1 = UInt32(0x89abcdf0)
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified2!(
        out0,
        out1,
        nonce0,
        nonce1,
        unified_scratch,
    ) === out1

    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected0,
        nonce0,
        unified_scratch.lane0,
    ) === expected0
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected1,
        nonce1,
        unified_scratch.lane1,
    ) === expected1
    @test out0 == expected0
    @test out1 == expected1
end

@testset "unified 2-way no-target scan helper matches scalar reference" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    unified_scratch = MonaCoinMiner.init_unified_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_unified_2way_no_target!(
        matches,
        out,
        header,
        unified_scratch,
        UInt32(5),
        7,
    )

    @test hashes_done == UInt64(7)
    @test isempty(matches)

    for nonce = UInt32(5):UInt32(11)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "u64 Lyra2 dispatch matches fixed reference" begin
    msgs = (
        UInt64[
            0x0706050403020100,
            0x0f0e0d0c0b0a0908,
            0x1716151413121110,
            0x1f1e1d1c1b1a1918,
        ],
        fill(UInt64(0), 4),
        fill(typemax(UInt64), 4),
    )

    ref_out = Vector{UInt64}(undef, 4)
    dispatch_out = Vector{UInt64}(undef, 4)
    ref_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    dispatch_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    @test isdefined(MonaCoinMiner, :lyra2_core_4x4_dispatch_u64x4!)

    for msg in msgs
        @test MonaCoinMiner.lyra2_core_4x4_fixed_u64x4!(ref_out, msg, ref_scratch) === ref_out
        @test MonaCoinMiner.lyra2_core_4x4_dispatch_u64x4!(
            dispatch_out,
            msg,
            dispatch_scratch,
            Val(:aarch64),
        ) === dispatch_out
        @test dispatch_out == ref_out
    end
end

@testset "u64 Lyra2 aarch64 fast entry matches fixed reference" begin
    msgs = (
        UInt64[
            0x0706050403020100,
            0x0f0e0d0c0b0a0908,
            0x1716151413121110,
            0x1f1e1d1c1b1a1918,
        ],
        fill(UInt64(0), 4),
        fill(typemax(UInt64), 4),
    )

    ref_out = Vector{UInt64}(undef, 4)
    fast_out = Vector{UInt64}(undef, 4)
    ref_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    fast_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    @test isdefined(MonaCoinMiner, :lyra2_core_4x4_aarch64_fast_u64x4!)

    for msg in msgs
        MonaCoinMiner.lyra2_core_4x4_fixed_u64x4!(ref_out, msg, ref_scratch)
        @test MonaCoinMiner.lyra2_core_4x4_aarch64_fast_u64x4!(fast_out, msg, fast_scratch) ===
              fast_out
        @test fast_out == ref_out
    end
end

@testset "u64 Lyra2 hot helper preserves unified pipeline parity" begin
    header = UInt8.(collect(0:79))
    unified_scratch = MonaCoinMiner.init_unified_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct0_words = Vector{UInt64}(undef, 4)
    direct1_words = Vector{UInt64}(undef, 4)
    tmp0_words = Vector{UInt64}(undef, 4)
    tmp1_words = Vector{UInt64}(undef, 4)
    direct0_bytes = Vector{UInt8}(undef, 32)
    direct1_bytes = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)

    MonaCoinMiner.prepare_unified_scan_scratch_2way!(unified_scratch, header)

    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_u64!(
        direct0_words,
        tmp0_words,
        UInt32(5),
        unified_scratch.lane0,
    )
    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_u64!(
        direct1_words,
        tmp1_words,
        UInt32(6),
        unified_scratch.lane1,
    )
    MonaCoinMiner.u64x4_to_bytes32!(direct0_bytes, direct0_words)
    MonaCoinMiner.u64x4_to_bytes32!(direct1_bytes, direct1_words)

    MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_unified2!(
        expected0,
        expected1,
        UInt32(5),
        UInt32(6),
        unified_scratch,
    )

    @test direct0_bytes == expected0
    @test direct1_bytes == expected1
end

@testset "cpuminer Julia helper matches fixed hash path" begin
    header = UInt8.(collect(0:79))
    cpuminer_scratch = MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    tail16 = Vector{UInt8}(undef, 16)
    nonce = UInt32(0x89abcdef)

    @test MonaCoinMiner.prepare_cpuminer_julia_scan_scratch!(cpuminer_scratch, header) ===
          cpuminer_scratch
    copyto!(tail16, 1, header, 65, 16)
    MonaCoinMiner.store_u32_be!(tail16, 13, nonce)

    @test MonaCoinMiner.cpuminer_julia_hash!(out, tail16, cpuminer_scratch) === out

    @test MonaCoinMiner.prepare_blake256_scan_nonce_template!(direct_scratch, header) ===
          direct_scratch
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected,
        nonce,
        direct_scratch,
    ) === expected
    @test out == expected
end

@testset "cpuminer Julia u64 helper matches fixed hash path" begin
    header = UInt8.(collect(0:79))
    cpuminer_scratch = MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out_words = Vector{UInt64}(undef, 4)
    expected = Vector{UInt8}(undef, 32)
    nonce = UInt32(0x89abcdef)

    @test MonaCoinMiner.prepare_cpuminer_julia_scan_scratch!(cpuminer_scratch, header) ===
          cpuminer_scratch
    @test MonaCoinMiner.cpuminer_julia_hash_words_from_nonce!(
        out_words,
        nonce,
        cpuminer_scratch,
    ) === out_words

    @test MonaCoinMiner.prepare_blake256_scan_nonce_template!(direct_scratch, header) ===
          direct_scratch
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected,
        nonce,
        direct_scratch,
    ) === expected
    @test MonaCoinMiner.u64x4_to_bytes32!(expected, out_words) === expected
end

@testset "cpuminer Julia no-target scan helper matches scalar reference" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    cpuminer_scratch = MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_cpuminer_julia_no_target!(
        matches,
        out,
        header,
        cpuminer_scratch,
        UInt32(5),
        7,
    )

    @test hashes_done == UInt64(7)
    @test isempty(matches)

    for nonce = UInt32(5):UInt32(11)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "cpuminer Julia target scan helper tracks matches and last hash" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    cpuminer_scratch = MonaCoinMiner.init_cpuminer_julia_scan_scratch(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_cpuminer_julia!(
        matches,
        out,
        header,
        cpuminer_scratch,
        UInt32(5),
        4;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test hashes_done == UInt64(4)
    @test matches == UInt32[5, 6, 7, 8]

    MonaCoinMiner.set_block_header_nonce!(direct_header, UInt32(8))
    MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    @test out == expected
end

@testset "aarch64 4-way words helper matches byte helper" begin
    header = UInt8.(collect(0:79))
    scratch = MonaCoinMiner.init_aarch64_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    out0 = Vector{UInt8}(undef, 32)
    out1 = Vector{UInt8}(undef, 32)
    out2 = Vector{UInt8}(undef, 32)
    out3 = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)
    expected2 = Vector{UInt8}(undef, 32)
    expected3 = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_scan_scratch_4way!(scratch, header) === scratch

    nonce0 = UInt32(0x89abcdef)
    nonce1 = UInt32(0x89abcdf0)
    nonce2 = UInt32(0x89abcdf1)
    nonce3 = UInt32(0x89abcdf2)

    @test MonaCoinMiner.lyra2rev2_aarch64_4way_from_blake_midstate_nonce_words!(
        nonce0,
        nonce1,
        nonce2,
        nonce3,
        scratch,
    ) === scratch.lane3_u64_out

    MonaCoinMiner.lyra2rev2_aarch64_4way_from_blake_midstate_nonce!(
        out0,
        out1,
        out2,
        out3,
        nonce0,
        nonce1,
        nonce2,
        nonce3,
        scratch,
    )

    @test MonaCoinMiner.u64x4_to_bytes32!(expected0, scratch.lane0_u64_out) === expected0
    @test MonaCoinMiner.u64x4_to_bytes32!(expected1, scratch.lane1_u64_out) === expected1
    @test MonaCoinMiner.u64x4_to_bytes32!(expected2, scratch.lane2_u64_out) === expected2
    @test MonaCoinMiner.u64x4_to_bytes32!(expected3, scratch.lane3_u64_out) === expected3
    @test out0 == expected0
    @test out1 == expected1
    @test out2 == expected2
    @test out3 == expected3
end

@testset "cpuminer Julia profiler returns sane totals" begin
    header = UInt8.(collect(0:79))
    stats = MonaCoinMiner.profile_cpuminer_julia_hash(header, UInt32(7), 8)

    @test stats.iterations == UInt64(8)
    @test stats.total_ns >= stats.stage_total_ns
    @test stats.stage_total_ns >= stats.blake_ns
    @test stats.stage_total_ns >= stats.cubehash1_ns + stats.cubehash2_ns
end

@testset "unified stage profiler returns sane totals" begin
    header = UInt8.(collect(0:79))
    stats = PowStageProfile.profile_julia_hash(header, UInt32(7), 8, :unified)

    @test stats.iterations == UInt64(8)
    @test stats.total_ns >= stats.stage_total_ns
    @test stats.stage_total_ns >= stats.blake_ns
    @test stats.stage_total_ns >= stats.cubehash1_ns + stats.cubehash2_ns
end

@testset "hybrid 2-way helper matches fixed per-lane hashing" begin
    header = UInt8.(collect(0:79))
    hybrid_scratch = MonaCoinMiner.init_hybrid_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    out0 = Vector{UInt8}(undef, 32)
    out1 = Vector{UInt8}(undef, 32)
    expected0 = Vector{UInt8}(undef, 32)
    expected1 = Vector{UInt8}(undef, 32)

    @test MonaCoinMiner.prepare_hybrid_scan_scratch_2way!(hybrid_scratch, header) === hybrid_scratch

    nonce0 = UInt32(0x89abcdef)
    nonce1 = UInt32(0x89abcdf0)
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_hybrid2!(
        out0,
        out1,
        nonce0,
        nonce1,
        hybrid_scratch,
    ) === out1

    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected0,
        nonce0,
        hybrid_scratch.lane0,
    ) === expected0
    @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(
        expected1,
        nonce1,
        hybrid_scratch.lane1,
    ) === expected1
    @test out0 == expected0
    @test out1 == expected1
end

@testset "hybrid 2-way no-target scan helper matches scalar reference" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    hybrid_scratch = MonaCoinMiner.init_hybrid_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_hybrid_2way_no_target!(
        matches,
        out,
        header,
        hybrid_scratch,
        UInt32(5),
        7,
    )

    @test hashes_done == UInt64(7)
    @test isempty(matches)

    for nonce = UInt32(5):UInt32(11)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected

    boundary_done = MonaCoinMiner.scan_nonce_range_hybrid_2way_no_target!(
        matches,
        out,
        header,
        hybrid_scratch,
        typemax(UInt32) - UInt32(1),
        5,
    )

    @test boundary_done == UInt64(2)

    MonaCoinMiner.set_block_header_nonce!(direct_header, typemax(UInt32))
    MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    @test out == expected
end

@testset "fixed nonce helper matches specialized nonce helper" begin
    header = UInt8.(collect(0:79))
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)

    MonaCoinMiner.prepare_blake256_midstate!(scratch, header)

    for nonce in (UInt32(0), UInt32(1), UInt32(0x12345678))
        @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce, scratch) ===
              out
        @test MonaCoinMiner.lyra2rev2_from_blake_midstate_nonce!(expected, nonce, scratch) ===
              expected
        @test out == expected
    end
end

@testset "2-way no-target scan helper leaves matches empty and tracks last hash" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    scan_scratch = MonaCoinMiner.init_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_2way_no_target!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(3),
        6,
    )

    @test hashes_done == UInt64(6)
    @test isempty(matches)

    for nonce = UInt32(3):UInt32(8)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "4-way no-target scan helper leaves matches empty and tracks last hash" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    scan_scratch = MonaCoinMiner.init_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_4way_no_target!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(3),
        7,
    )

    @test hashes_done == UInt64(7)
    @test isempty(matches)

    for nonce = UInt32(3):UInt32(9)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected

    boundary_done = MonaCoinMiner.scan_nonce_range_4way_no_target!(
        matches,
        out,
        header,
        scan_scratch,
        typemax(UInt32) - UInt32(2),
        7,
    )

    @test boundary_done == UInt64(3)

    MonaCoinMiner.set_block_header_nonce!(direct_header, typemax(UInt32))
    MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    @test out == expected
end

@testset "2-way pair-loop no-target helper matches scalar reference" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    scan_scratch = MonaCoinMiner.init_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_2way_no_target_pairs!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(3),
        6,
    )

    @test hashes_done == UInt64(6)
    @test isempty(matches)

    for nonce = UInt32(3):UInt32(8)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected

    boundary_done = MonaCoinMiner.scan_nonce_range_2way_no_target_pairs!(
        matches,
        out,
        header,
        scan_scratch,
        typemax(UInt32) - UInt32(1),
        5,
    )
    @test boundary_done == UInt64(2)

    MonaCoinMiner.set_block_header_nonce!(direct_header, typemax(UInt32))
    MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    @test out == expected
end

@testset "2-way no-boundary pair helper matches scalar reference" begin
    header = UInt8.(collect(0:79))
    direct_header = copy(header)
    scan_scratch = MonaCoinMiner.init_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    hashes_done = MonaCoinMiner.scan_nonce_range_2way_no_target_pairs_noboundary!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(3),
        6,
    )

    @test hashes_done == UInt64(6)
    @test isempty(matches)

    for nonce = UInt32(3):UInt32(8)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "generic scan dispatch accepts 2-way scratch" begin
    job = runtime_test_job()
    merkle_root =
        hex2bytes("88776655443322110123456789abcdeffedcba98765432100102030405060708")
    header = Vector{UInt8}(undef, 80)
    direct_header = Vector{UInt8}(undef, 80)
    scan_scratch = MonaCoinMiner.init_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    MonaCoinMiner.build_block_header_prefix!(header, job, merkle_root; ntime = job.ntime)
    MonaCoinMiner.build_block_header_prefix!(
        direct_header,
        job,
        merkle_root;
        ntime = job.ntime,
    )

    hashes_done = MonaCoinMiner.scan_nonce_range!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(9),
        4;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test hashes_done == UInt64(4)
    @test matches == UInt32[9, 10, 11, 12]

    for nonce = UInt32(9):UInt32(12)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "generic scan dispatch accepts 4-way scratch" begin
    job = runtime_test_job()
    merkle_root =
        hex2bytes("88776655443322110123456789abcdeffedcba98765432100102030405060708")
    header = Vector{UInt8}(undef, 80)
    direct_header = Vector{UInt8}(undef, 80)
    scan_scratch = MonaCoinMiner.init_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    MonaCoinMiner.build_block_header_prefix!(header, job, merkle_root; ntime = job.ntime)
    MonaCoinMiner.build_block_header_prefix!(
        direct_header,
        job,
        merkle_root;
        ntime = job.ntime,
    )

    hashes_done = MonaCoinMiner.scan_nonce_range!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(9),
        6;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test hashes_done == UInt64(6)
    @test matches == UInt32[9, 10, 11, 12, 13, 14]

    for nonce = UInt32(9):UInt32(14)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "generic scan dispatch accepts hybrid scratch" begin
    job = runtime_test_job()
    merkle_root =
        hex2bytes("88776655443322110123456789abcdeffedcba98765432100102030405060708")
    header = Vector{UInt8}(undef, 80)
    direct_header = Vector{UInt8}(undef, 80)
    scan_scratch = MonaCoinMiner.init_hybrid_scan_scratch_2way(; n_rows = 4, n_cols = 4)
    direct_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    out = Vector{UInt8}(undef, 32)
    expected = Vector{UInt8}(undef, 32)
    matches = UInt32[]

    MonaCoinMiner.build_block_header_prefix!(header, job, merkle_root; ntime = job.ntime)
    MonaCoinMiner.build_block_header_prefix!(
        direct_header,
        job,
        merkle_root;
        ntime = job.ntime,
    )

    hashes_done = MonaCoinMiner.scan_nonce_range!(
        matches,
        out,
        header,
        scan_scratch,
        UInt32(9),
        4;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test hashes_done == UInt64(4)
    @test matches == UInt32[9, 10, 11, 12]

    for nonce = UInt32(9):UInt32(12)
        MonaCoinMiner.set_block_header_nonce!(direct_header, nonce)
        MonaCoinMiner.pow_hash!(expected, direct_header, direct_scratch)
    end
    @test out == expected
end

@testset "maybe_restart_mining! gating" begin
    st = runtime_test_state()

    @test MonaCoinMiner.maybe_restart_mining!(st) === nothing

    st.authorized = true
    st.current_job = runtime_test_job()
    before_seq = st.job_seq
    @test MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false, nworkers = 4) ===
          nothing
    @test st.job_seq == before_seq
    @test st.active_job_seq == before_seq

    MonaCoinMiner.prepare_worker_hash_counts!(st, 1)
    st.worker_hash_counts[1][] = UInt64(100)
    @test MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false, nworkers = 4) ===
          nothing
    @test st.active_job_seq == before_seq
    @test st.worker_hash_counts[1][] == UInt64(100)
end

@testset "mining progress helpers" begin
    @test MonaCoinMiner.should_report_progress(UInt32(0))
    @test !MonaCoinMiner.should_report_progress(UInt32(1))
    @test MonaCoinMiner.should_report_progress(UInt32(0x00100000))
    @test !MonaCoinMiner.should_report_summary_progress(1, UInt32(0))
    @test !MonaCoinMiner.should_report_summary_progress(2, UInt32(0x00400000))
    @test MonaCoinMiner.should_report_summary_progress(1, UInt32(0x00400000))

    @test MonaCoinMiner.hashrate_khs(1_000_000, 1_000_000_000) ≈ 1000.0
    @test MonaCoinMiner.hashrate_khs(500_000, 250_000_000) ≈ 2000.0
    @test MonaCoinMiner.hashrate_khs(100, 0) == 0.0
    @test MonaCoinMiner.format_hashrate_label(0.456) == "456.0 H/s"
    @test MonaCoinMiner.format_hashrate_label(240.727) == "240.727 kH/s"
    @test MonaCoinMiner.format_hashrate_label(1240.727) == "1.241 MH/s"
end

@testset "aggregate mining rate helpers" begin
    st = runtime_test_state()
    st.mining_started_ns = 1_000_000_000
    MonaCoinMiner.prepare_worker_hash_counts!(st, 2)

    MonaCoinMiner.update_worker_hash_count!(st, 1, UInt64(1_000_000))
    MonaCoinMiner.update_worker_hash_count!(st, 2, UInt64(2_000_000))

    @test MonaCoinMiner.total_hashes(st) == UInt64(3_000_000)
    @test MonaCoinMiner.total_hashrate_khs(st, 4_000_000_000) ≈ 1000.0
end

@testset "worker hash count storage helpers" begin
    st = runtime_test_state()

    MonaCoinMiner.prepare_worker_hash_counts!(st, 3)
    @test length(st.worker_hash_counts) == 3
    @test MonaCoinMiner.total_hashes(st) == UInt64(0)

    MonaCoinMiner.update_worker_hash_count!(st, 2, UInt64(7))
    MonaCoinMiner.update_worker_hash_count!(st, 3, UInt64(11))
    @test MonaCoinMiner.total_hashes(st) == UInt64(18)

    MonaCoinMiner.prepare_worker_hash_counts!(st, 2)
    @test length(st.worker_hash_counts) == 2
    @test MonaCoinMiner.total_hashes(st) == UInt64(0)
end

@testset "worker stats sync helpers" begin
    @test MonaCoinMiner.should_sync_worker_stats(UInt64(1))
    @test !MonaCoinMiner.should_sync_worker_stats(UInt64(2))
    @test MonaCoinMiner.should_sync_worker_stats(UInt64(0x4000))
end

@testset "startup thread warning" begin
    @test MonaCoinMiner.startup_thread_warning(1) ==
          "Julia threads=1; run with `julia -t auto --project=. -e 'using MonaCoinMiner; MonaCoinMiner.main()'` to use all CPU threads for mining."
    @test MonaCoinMiner.startup_thread_warning(4) === nothing
end

@testset "submit_share! sends nonce in header byte order" begin
    server = listen(ip"127.0.0.1", 0)
    _, port = Sockets.getsockname(server)
    received = Channel{String}(1)

    accept_task = @async begin
        sock = accept(server)
        try
            put!(received, readline(sock))
        finally
            close(sock)
        end
    end

    client = connect(ip"127.0.0.1", port)
    try
        st = MonaCoinMiner.StratumState("user.worker", "pass"; sock = client)
        job = runtime_test_job(job_id = "job-submit")

        MonaCoinMiner.submit_share!(
            st,
            job,
            "aabbccdd",
            UInt32(0x12345678);
            ntime = "66112233",
        )

        payload = JSON.parse(take!(received))
        @test payload.method == "mining.submit"
        @test payload.params[1] == "user.worker"
        @test payload.params[2] == "job-submit"
        @test payload.params[3] == "aabbccdd"
        @test payload.params[4] == "66112233"
        @test payload.params[5] == "78563412"
    finally
        close(client)
        close(server)
        wait(accept_task)
    end
end

@testset "pow hashrate benchmark helpers" begin
    default_cfg = PowHashrateBenchmark.parse_cli_args(String[])
    @test default_cfg.pipeline == MonaCoinMiner.default_scan_pipeline()

    cfg = PowHashrateBenchmark.parse_cli_args([
        "--iterations",
        "123",
        "--warmup",
        "45",
        "--samples",
        "3",
        "--pipeline",
        "word",
    ])
    @test cfg.iterations == 123
    @test cfg.warmup == 45
    @test cfg.samples == 3
    @test cfg.pipeline == :word

    cpuminer_cfg = PowHashrateBenchmark.parse_cli_args([
        "--pipeline",
        "cpuminer_julia",
    ])
    @test cpuminer_cfg.pipeline == :cpuminer_julia

    @test PowHashrateBenchmark.init_scan_scratch(:default) isa MonaCoinMiner.ScanScratch2Way
    @test PowHashrateBenchmark.init_scan_scratch(:hybrid) isa MonaCoinMiner.HybridScanScratch2Way
    @test PowHashrateBenchmark.init_scan_scratch(:cpuminer_julia) isa MonaCoinMiner.CPUMinerJuliaScanScratch
    @test PowHashrateBenchmark.init_scan_scratch(:word) isa MonaCoinMiner.WordScanScratch2Way

    err = @test_throws ErrorException PowHashrateBenchmark.parse_cli_args([
        "--backend",
        "pure_julia",
    ])
    @test occursin("unexpected argument: --backend", sprint(showerror, err.value))

    err = @test_throws ErrorException PowHashrateBenchmark.parse_cli_args([
        "--pipeline",
        "bogus",
    ])
    @test occursin("unsupported pipeline: bogus", sprint(showerror, err.value))

    report = PowHashrateBenchmark.format_report((
        threads = 4,
        iterations = 123,
        warmup = 45,
        pipeline = :word,
        samples = 3,
        hps = 123456.789,
        khs = 123.456789,
        median_hps = 122222.222,
        median_khs = 122.222222,
        mean_hps = 123456.789,
        mean_khs = 123.456789,
        min_hps = 120000.0,
        min_khs = 120.0,
        max_hps = 125000.0,
        max_khs = 125.0,
    ))

    @test occursin("threads=4", report)
    @test occursin("iterations=123", report)
    @test occursin("warmup=45", report)
    @test occursin("pipeline=word", report)
    @test occursin("samples=3", report)
    @test occursin("median H/s=122222.222", report)
    @test occursin("median kH/s=122.222", report)
    @test occursin("mean H/s=123456.789", report)
    @test occursin("mean kH/s=123.457", report)
    @test occursin("min kH/s=120.0", report)
    @test occursin("max kH/s=125.0", report)
end

@testset "pow stage profile benchmark helpers" begin
    default_cfg = PowStageProfile.parse_cli_args(String[])
    @test default_cfg.mode == :stage_profile
    @test default_cfg.pipeline == MonaCoinMiner.default_scan_pipeline()

    cfg = PowStageProfile.parse_cli_args([
        "--mode",
        "scan_no_target",
        "--iterations",
        "123",
        "--start-nonce",
        "42",
        "--pipeline",
        "unified",
    ])
    @test cfg.mode == :scan_no_target
    @test cfg.iterations == 123
    @test cfg.start_nonce == UInt32(42)
    @test cfg.pipeline == :unified

    err = @test_throws ErrorException PowStageProfile.parse_cli_args([
        "--mode",
        "bogus",
    ])
    @test occursin("unsupported mode: bogus", sprint(showerror, err.value))

    err = @test_throws ErrorException PowStageProfile.parse_cli_args([
        "--pipeline",
        "bogus",
    ])
    @test occursin("unsupported pipeline: bogus", sprint(showerror, err.value))
end

@testset "pow scan microbenchmark helpers" begin
    default_cfg = PowScanMicrobenchmark.parse_cli_args(String[])
    @test default_cfg.mode == :byte_hash

    cfg = PowScanMicrobenchmark.parse_cli_args([
        "--mode",
        "words_hash",
        "--iterations",
        "123",
        "--warmup",
        "45",
        "--start-nonce",
        "42",
    ])
    @test cfg.mode == :words_hash
    @test cfg.iterations == 123
    @test cfg.warmup == 45
    @test cfg.start_nonce == UInt32(42)

    err = @test_throws ErrorException PowScanMicrobenchmark.parse_cli_args([
        "--mode",
        "bogus",
    ])
    @test occursin("unsupported mode: bogus", sprint(showerror, err.value))

    report = PowScanMicrobenchmark.format_report((
        mode = :scan_no_target,
        iterations = UInt64(123),
        warmup = 45,
        ns_per_hash = 1234.567,
        hps = 123456.789,
        khs = 123.456789,
    ))
    @test occursin("mode=scan_no_target", report)
    @test occursin("iterations=123", report)
    @test occursin("warmup=45", report)
    @test occursin("ns/hash=1234.567", report)
end

@testset "runtime worker scratch selection" begin
    scratch = MonaCoinMiner.init_worker_scan_scratch()
    expected = Sys.ARCH == :aarch64 ? MonaCoinMiner.UnifiedScanScratch4Way : MonaCoinMiner.UnifiedScanScratch2Way
    @test scratch isa expected
    @test PowHashrateBenchmark.init_scan_scratch(:unified) isa expected
    @test PowHashrateBenchmark.init_scan_scratch(:unified2) isa MonaCoinMiner.UnifiedScanScratch2Way
    @test PowHashrateBenchmark.parse_pipeline("unified2") == :unified2
end
