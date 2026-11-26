# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

@testset "AArch64 experimental dispatch uses the current process environment" begin
    @test MonaCoinMiner.has_aarch64_cubehash_experiment() ==
        (Sys.ARCH == :aarch64 && get(ENV, "MONA_EXPERIMENTAL_AARCH64_CUBEHASH", "0") == "1")
end

@testset "AArch64 vector byte helpers round-trip lanes" begin
    bytes = UInt8[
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
    lanes = MonaCoinMiner.aarch64_load_u64x2_le(bytes, 1)
    out = fill(UInt8(0), 16)

    @test MonaCoinMiner.aarch64_extract_u64x2(lanes) == (
        0x0807060504030201,
        0x100f0e0d0c0b0a09,
    )
    @test MonaCoinMiner.aarch64_store_u64x2_le!(out, 1, lanes) === out
    @test out == bytes
end

@testset "AArch64 rotate helpers match scalar bitrotate" begin
    lanes = MonaCoinMiner.aarch64_u64x2(
        0x0123456789abcdef,
        0xfedcba9876543210,
    )
    rotated = MonaCoinMiner.aarch64_rotl_u64x2(lanes, 19)

    @test MonaCoinMiner.aarch64_extract_u64x2(rotated) == (
        bitrotate(UInt64(0x0123456789abcdef), 19),
        bitrotate(UInt64(0xfedcba9876543210), 19),
    )
end

@testset "AArch64 nonce expansion follows BLAKE scan lane order" begin
    header = UInt8.(collect(0x00:0x4f))
    scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)

    @test MonaCoinMiner.prepare_blake256_scan_nonce_template!(scratch, header) === scratch
    @test MonaCoinMiner.aarch64_extract_u32x4(
        MonaCoinMiner.aarch64_expand_blake_midstate_nonce_4way(
            scratch,
            UInt32(0x12345678),
        ),
    ) == (
        UInt32(0x12345678),
        UInt32(0x12345679),
        UInt32(0x1234567a),
        UInt32(0x1234567b),
    )
end

@testset "AArch64 fast scan matches generic scan" begin
    header = UInt8.(collect(0x00:0x4f))
    generic_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    aarch64_scratch = MonaCoinMiner.init_aarch64_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    generic_matches = UInt32[]
    aarch64_matches = UInt32[]
    generic_out = Vector{UInt8}(undef, 32)
    aarch64_out = Vector{UInt8}(undef, 32)

    generic_done = MonaCoinMiner.scan_nonce_range!(
        generic_matches,
        generic_out,
        header,
        generic_scratch,
        UInt32(0x1000),
        37,
    )
    aarch64_done = MonaCoinMiner.scan_nonce_range_aarch64_4way!(
        aarch64_matches,
        aarch64_out,
        header,
        aarch64_scratch,
        UInt32(0x1000),
        37,
    )

    @test aarch64_done == generic_done
    @test aarch64_out == generic_out
    @test aarch64_matches == generic_matches
end

@testset "AArch64 fast scan matches generic matches with target" begin
    header = UInt8.(collect(0x10:0x5f))
    generic_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    aarch64_scratch = MonaCoinMiner.init_aarch64_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    generic_matches = UInt32[]
    aarch64_matches = UInt32[]
    generic_out = Vector{UInt8}(undef, 32)
    aarch64_out = Vector{UInt8}(undef, 32)

    generic_done = MonaCoinMiner.scan_nonce_range!(
        generic_matches,
        generic_out,
        header,
        generic_scratch,
        UInt32(0x2000),
        13;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )
    aarch64_done = MonaCoinMiner.scan_nonce_range_aarch64_4way!(
        aarch64_matches,
        aarch64_out,
        header,
        aarch64_scratch,
        UInt32(0x2000),
        13;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test aarch64_done == generic_done
    @test aarch64_out == generic_out
    @test aarch64_matches == generic_matches
end

@testset "AArch64 fast scan handles range tail and UInt32 boundary" begin
    header = UInt8.(collect(0x20:0x6f))
    generic_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    aarch64_scratch = MonaCoinMiner.init_aarch64_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    generic_matches = UInt32[]
    aarch64_matches = UInt32[]
    generic_out = Vector{UInt8}(undef, 32)
    aarch64_out = Vector{UInt8}(undef, 32)

    generic_done = MonaCoinMiner.scan_nonce_range!(
        generic_matches,
        generic_out,
        header,
        generic_scratch,
        typemax(UInt32) - UInt32(2),
        7;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )
    aarch64_done = MonaCoinMiner.scan_nonce_range_aarch64_4way!(
        aarch64_matches,
        aarch64_out,
        header,
        aarch64_scratch,
        typemax(UInt32) - UInt32(2),
        7;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test aarch64_done == generic_done
    @test aarch64_out == generic_out
    @test aarch64_matches == generic_matches
end

@testset "AArch64 fast scan handles count below vector width" begin
    header = UInt8.(collect(0x30:0x7f))
    generic_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    aarch64_scratch = MonaCoinMiner.init_aarch64_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    generic_matches = UInt32[]
    aarch64_matches = UInt32[]
    generic_out = Vector{UInt8}(undef, 32)
    aarch64_out = Vector{UInt8}(undef, 32)

    generic_done = MonaCoinMiner.scan_nonce_range!(
        generic_matches,
        generic_out,
        header,
        generic_scratch,
        UInt32(0x3000),
        3,
    )
    aarch64_done = MonaCoinMiner.scan_nonce_range_aarch64_4way!(
        aarch64_matches,
        aarch64_out,
        header,
        aarch64_scratch,
        UInt32(0x3000),
        3,
    )

    @test aarch64_done == generic_done
    @test aarch64_out == generic_out
    @test aarch64_matches == generic_matches
end

@testset "AArch64 fast scan handles odd tails and target hit or miss" begin
    header = UInt8.(collect(0x40:0x8f))
    generic_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    aarch64_scratch = MonaCoinMiner.init_aarch64_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    generic_matches = UInt32[]
    aarch64_matches = UInt32[]
    generic_out = Vector{UInt8}(undef, 32)
    aarch64_out = Vector{UInt8}(undef, 32)

    generic_done = MonaCoinMiner.scan_nonce_range!(
        generic_matches,
        generic_out,
        header,
        generic_scratch,
        UInt32(0x4000),
        10;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )
    aarch64_done = MonaCoinMiner.scan_nonce_range_aarch64_4way!(
        aarch64_matches,
        aarch64_out,
        header,
        aarch64_scratch,
        UInt32(0x4000),
        10;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test aarch64_done == generic_done
    @test aarch64_out == generic_out
    @test aarch64_matches == generic_matches

    generic_done = MonaCoinMiner.scan_nonce_range!(
        generic_matches,
        generic_out,
        header,
        generic_scratch,
        UInt32(0x4000),
        10;
        target_lo = UInt128(0),
        target_hi = UInt128(0),
    )
    aarch64_done = MonaCoinMiner.scan_nonce_range_aarch64_4way!(
        aarch64_matches,
        aarch64_out,
        header,
        aarch64_scratch,
        UInt32(0x4000),
        10;
        target_lo = UInt128(0),
        target_hi = UInt128(0),
    )

    @test aarch64_done == generic_done
    @test aarch64_out == generic_out
    @test aarch64_matches == generic_matches
end

@testset "AArch64 fast scan handles typemax-minus-three start nonce" begin
    header = UInt8.(collect(0x50:0x9f))
    generic_scratch = MonaCoinMiner.init_hash_scratch(; n_rows = 4, n_cols = 4)
    aarch64_scratch = MonaCoinMiner.init_aarch64_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    generic_matches = UInt32[]
    aarch64_matches = UInt32[]
    generic_out = Vector{UInt8}(undef, 32)
    aarch64_out = Vector{UInt8}(undef, 32)

    generic_done = MonaCoinMiner.scan_nonce_range!(
        generic_matches,
        generic_out,
        header,
        generic_scratch,
        typemax(UInt32) - UInt32(3),
        8;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )
    aarch64_done = MonaCoinMiner.scan_nonce_range_aarch64_4way!(
        aarch64_matches,
        aarch64_out,
        header,
        aarch64_scratch,
        typemax(UInt32) - UInt32(3),
        8;
        target_lo = typemax(UInt128),
        target_hi = typemax(UInt128),
    )

    @test aarch64_done == generic_done
    @test aarch64_out == generic_out
    @test aarch64_matches == generic_matches
end
