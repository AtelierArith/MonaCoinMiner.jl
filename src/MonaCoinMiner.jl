# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

"""
Monacoin Lyra2REv2 Stratum miner: connects to VIP Pool (e.g. stratum1.vippool.net), receives jobs via `mining.notify`, and searches for valid shares.
"""
module MonaCoinMiner

using JSON: JSON
using Sockets: TCPSocket
using Sockets: connect
using Base.Threads: @spawn
using SHA
using SIMD: Vec
using StaticArrays: MVector

const HAS_AARCH64_FASTPATH = Sys.ARCH == :aarch64
const HAS_AARCH64_LYRA2_FASTPATH = Sys.ARCH == :aarch64
const HAS_AARCH64_CUBEHASH_EXPERIMENT = Ref(false)

function __init__()
    # ENV belongs to this process, not the process that built the precompile cache.
    HAS_AARCH64_CUBEHASH_EXPERIMENT[] =
        Sys.ARCH == :aarch64 && get(ENV, "MONA_EXPERIMENTAL_AARCH64_CUBEHASH", "0") == "1"
end
const AArch64U32x4 = Vec{4,UInt32}
const AArch64U64x2 = Vec{2,UInt64}
const AArch64LLVMU64x2 = NTuple{2,VecElement{UInt64}}
const CubeHashU32x2 = Vec{2,UInt32}
const CubeHashLLVMU32x4 = NTuple{4,VecElement{UInt32}}

@inline has_aarch64_fastpath() = HAS_AARCH64_FASTPATH
@inline has_aarch64_lyra2_fastpath() = HAS_AARCH64_LYRA2_FASTPATH
@inline has_aarch64_cubehash_experiment() = HAS_AARCH64_CUBEHASH_EXPERIMENT[]

@inline aarch64_u32x4(a::UInt32, b::UInt32, c::UInt32, d::UInt32) =
    AArch64U32x4((a, b, c, d))
@inline aarch64_u64x2(a::UInt64, b::UInt64) = AArch64U64x2((a, b))
@inline aarch64_llvm_u64x2(a::UInt64, b::UInt64) =
    AArch64LLVMU64x2((VecElement(a), VecElement(b)))
@inline aarch64_extract_u32x4(v::AArch64U32x4) = (v[1], v[2], v[3], v[4])
@inline aarch64_extract_u64x2(v::AArch64U64x2) = (v[1], v[2])
@inline aarch64_llvm_extract_u64x2(v::AArch64LLVMU64x2) =
    (getfield(v, 1).value, getfield(v, 2).value)

@inline default_scan_pipeline() = :unified

struct CPUMinerStageProfileStats
    iterations::UInt64
    blake_ns::UInt64
    keccak_ns::UInt64
    cubehash1_ns::UInt64
    lyra2_ns::UInt64
    skein_ns::UInt64
    cubehash2_ns::UInt64
    bmw_ns::UInt64
    total_ns::UInt64
end

@inline function profile_stage_total_ns(stats::CPUMinerStageProfileStats)::UInt64
    return stats.blake_ns + stats.keccak_ns + stats.cubehash1_ns + stats.lyra2_ns +
           stats.skein_ns + stats.cubehash2_ns + stats.bmw_ns
end

@inline function profile_stats_namedtuple(stats::CPUMinerStageProfileStats)
    stage_total = profile_stage_total_ns(stats)
    overhead_ns = stats.total_ns >= stage_total ? (stats.total_ns - stage_total) : UInt64(0)
    return (
        iterations = stats.iterations,
        blake_ns = stats.blake_ns,
        keccak_ns = stats.keccak_ns,
        cubehash1_ns = stats.cubehash1_ns,
        lyra2_ns = stats.lyra2_ns,
        skein_ns = stats.skein_ns,
        cubehash2_ns = stats.cubehash2_ns,
        bmw_ns = stats.bmw_ns,
        stage_total_ns = stage_total,
        overhead_ns = overhead_ns,
        total_ns = stats.total_ns,
    )
end

Base.@kwdef struct MinerConfig
    host::String
    port::Int
    username::String
    password::String
    reconnect_delay_sec::Float64 = 5.0
end

@kwdef struct MiningJob
    job_id::String
    prevhash::String
    coinb1::String
    coinb2::String
    merkle_branch::Vector{String}
    version::String
    nbits::String
    ntime::String
    clean_jobs::Bool
end

include("StratumClient.jl")

# ----------------------------
# Utility
# ----------------------------

function hex2bytes_vec(s::AbstractString)
    validate_hex(s)
    n = div(length(s), 2)
    out = Vector{UInt8}(undef, n)
    for i = 1:n
        out[i] = parse(UInt8, s[(2i-1):(2i)], base = 16)
    end
    return out
end

function validate_hex(s; width = nothing, maxbytes = 1_048_576)
    s isa AbstractString || throw(ArgumentError("hex field must be a string"))
    n = ncodeunits(s)
    iseven(n) || throw(ArgumentError("hex field must have even length"))
    n ÷ 2 <= maxbytes || throw(ArgumentError("hex field exceeds size limit"))
    width === nothing || n == 2width || throw(ArgumentError("incorrect hex field width"))
    for b in codeunits(s)
        (0x30 <= b <= 0x39 || 0x61 <= b <= 0x66 || 0x41 <= b <= 0x46) ||
            throw(ArgumentError("hex field contains a non-ASCII hex digit"))
    end
    return s
end

function check_hex_destination(out, pos, s)
    validate_hex(s)
    Base.require_one_based_indexing(out)
    n = ncodeunits(s) ÷ 2
    1 <= pos <= length(out) + 1 && n <= length(out) - (pos - 1) ||
        throw(ArgumentError("hex destination is too short or position is invalid"))
    return n
end

function hex_nibble(b::UInt8)::UInt8
    if UInt8('0') <= b <= UInt8('9')
        return b - UInt8('0')
    elseif UInt8('a') <= b <= UInt8('f')
        return b - UInt8('a') + 0x0a
    elseif UInt8('A') <= b <= UInt8('F')
        return b - UInt8('A') + 0x0a
    end
    error("invalid hex digit: $(Char(b))")
end

function hex2bytes_into!(out::AbstractVector{UInt8}, pos::Int, s::AbstractString)
    check_hex_destination(out, pos, s)
    bytes = codeunits(s)
    # @assert iseven(length(bytes))
    n = div(length(bytes), 2)
    @inbounds for i = 1:n
        hi = hex_nibble(bytes[2i-1])
        lo = hex_nibble(bytes[2i])
        out[pos+i-1] = UInt8((hi << 4) | lo)
    end
    return out
end

function hex2bytes_reversed_into!(out::AbstractVector{UInt8}, pos::Int, s::AbstractString)
    check_hex_destination(out, pos, s)
    bytes = codeunits(s)
    # @assert iseven(length(bytes))
    n = div(length(bytes), 2)
    @inbounds for i = 1:n
        src = 2 * (n - i) + 1
        hi = hex_nibble(bytes[src])
        lo = hex_nibble(bytes[src+1])
        out[pos+i-1] = UInt8((hi << 4) | lo)
    end
    return out
end

function hex2bytes_swab32_into!(out::AbstractVector{UInt8}, pos::Int, s::AbstractString)
    count = check_hex_destination(out, pos, s)
    count % 4 == 0 || throw(ArgumentError("swab32 requires complete 4-byte words"))
    bytes = codeunits(s)
    # @assert iseven(length(bytes))
    n = div(length(bytes), 2)
    # @assert n % 4 == 0

    @inbounds for block = 0:(div(n, 4)-1)
        src_base = 8 * block
        dst_base = pos + 4 * block
        for j = 0:3
            src = src_base + 2 * (3 - j) + 1
            hi = hex_nibble(bytes[src])
            lo = hex_nibble(bytes[src+1])
            out[dst_base+j] = UInt8((hi << 4) | lo)
        end
    end
    return out
end

function reverse_copy_bytes!(
    out::AbstractVector{UInt8},
    pos::Int,
    bytes::AbstractVector{UInt8},
)
    Base.require_one_based_indexing(out, bytes)
    1 <= pos <= length(out) + 1 && length(bytes) <= length(out) - (pos - 1) ||
        throw(ArgumentError("reverse-copy destination is too short"))
    @inbounds for i in eachindex(bytes)
        out[pos+i-1] = bytes[end-i+1]
    end
    return out
end

function bytes2hex_lower(xs::AbstractVector{UInt8})
    return lowercase(join(string(b, base = 16, pad = 2) for b in xs))
end

function dsha256(bytes::AbstractVector{UInt8})
    return sha256(sha256(bytes))
end

function hex_le_u32(x::UInt32)
    bytes = reinterpret(UInt8, [x])
    return lowercase(join(string(b, base = 16, pad = 2) for b in bytes))
end

function make_extranonce2(counter::Integer, size::Integer)
    nhex = 2 * size
    return lowercase(string(counter, base = 16, pad = nhex))
end

function hash_le_bytes_to_bigint(h::AbstractVector{UInt8})
    x = BigInt(0)
    for (i, b) in enumerate(h)
        x += BigInt(b) << (8 * (i - 1))
    end
    return x
end

function hash_be_bytes_to_bigint(h::AbstractVector{UInt8})
    x = BigInt(0)
    for b in h
        x = (x << 8) + BigInt(b)
    end
    return x
end

function load_u128_le(bytes::AbstractVector{UInt8}, pos::Int)::UInt128
    x = UInt128(0)
    @inbounds for i = 0:15
        x |= UInt128(bytes[pos+i]) << (8 * i)
    end
    return x
end

function hash_le_bytes_to_u256_words(h::AbstractVector{UInt8})
    # @assert length(h) == 32
    return load_u128_le(h, 1), load_u128_le(h, 17)
end

@inline function u64x4_to_u256_words_le(h::AbstractVector{UInt64})
    return UInt128(h[1]) | (UInt128(h[2]) << 64), UInt128(h[3]) | (UInt128(h[4]) << 64)
end

const U128_MASK_BIGINT = (BigInt(1) << 128) - BigInt(1)

function bigint_to_u256_words_le(x::BigInt)
    x < 0 && error("u256 value must be non-negative")
    hi = x >> 128
    return UInt128(x & U128_MASK_BIGINT), UInt128(hi & U128_MASK_BIGINT)
end

@inline function u256_leq(a_lo::UInt128, a_hi::UInt128, b_lo::UInt128, b_hi::UInt128)
    a_hi < b_hi && return true
    a_hi > b_hi && return false
    return a_lo <= b_lo
end

@inline function hash_meets_share_target(
    hash_bytes::AbstractVector{UInt8},
    target_lo::UInt128,
    target_hi::UInt128,
)
    hash_lo, hash_hi = hash_le_bytes_to_u256_words(hash_bytes)
    return u256_leq(hash_lo, hash_hi, target_lo, target_hi)
end

@inline function hash_meets_share_target(
    hash_words::AbstractVector{UInt64},
    target_lo::UInt128,
    target_hi::UInt128,
)
    hash_lo, hash_hi = u64x4_to_u256_words_le(hash_words)
    return u256_leq(hash_lo, hash_hi, target_lo, target_hi)
end

function compact_to_target(nbits_hex::AbstractString)
    b = hex2bytes_vec(nbits_hex)
    # @assert length(b) == 4

    exponent = Int(b[1])
    mantissa = (BigInt(b[2]) << 16) | (BigInt(b[3]) << 8) | BigInt(b[4])

    if exponent <= 3
        return mantissa >> (8 * (3 - exponent))
    else
        return mantissa << (8 * (exponent - 3))
    end
end

const DIFF1_TARGET = parse(
    BigInt,
    "00000000ffff0000000000000000000000000000000000000000000000000000",
    base = 16,
)
const LYRA2REV2_STRATUM_TARGET_FACTOR = 256

function share_target_from_difficulty(diff::Real)
    isfinite(diff) && diff > 0 || throw(ArgumentError("difficulty must be finite and positive"))
    return floor(BigInt, (DIFF1_TARGET * LYRA2REV2_STRATUM_TARGET_FACTOR) / diff)
end

function share_target_words_from_difficulty(diff::Real)
    # Targets above the hash space accept every hash; do not wrap to 256 bits.
    target = min(share_target_from_difficulty(diff), (BigInt(1) << 256) - 1)
    return bigint_to_u256_words_le(target)
end

# ----------------------------
# Coinbase / Merkle / Header
# ----------------------------

function coinbase_bytes_length(st::Union{StratumState,MiningContext}, job::MiningJob)
    # @assert st.extranonce1 !== nothing
    # @assert st.extranonce2_size !== nothing
    return div(
        length(job.coinb1) +
        length(st.extranonce1) +
        2 * st.extranonce2_size +
        length(job.coinb2),
        2,
    )
end

function build_coinbase_bytes!(
    out::AbstractVector{UInt8},
    st::Union{StratumState,MiningContext},
    job::MiningJob,
    extranonce2::AbstractString,
)
    st.extranonce2_size === nothing && throw(ArgumentError("missing extranonce2 size"))
    validate_hex(extranonce2; width = st.extranonce2_size)
    # @assert st.extranonce1 !== nothing
    # @assert st.extranonce2_size !== nothing
    # @assert length(extranonce2) == 2 * st.extranonce2_size
    # @assert length(out) == coinbase_bytes_length(st, job)

    pos = 1
    hex2bytes_into!(out, pos, job.coinb1)
    pos += div(length(job.coinb1), 2)
    hex2bytes_into!(out, pos, st.extranonce1)
    pos += div(length(st.extranonce1), 2)
    hex2bytes_into!(out, pos, extranonce2)
    pos += div(length(extranonce2), 2)
    hex2bytes_into!(out, pos, job.coinb2)
    return out
end

function merkle_root_from_coinbase(job::MiningJob, coinbase_hash::Vector{UInt8})
    # @assert length(coinbase_hash) == 32

    h = copy(coinbase_hash)
    for branch_hex in job.merkle_branch
        branch = hex2bytes_vec(branch_hex)
        # @assert length(branch) == 32
        h = dsha256(vcat(h, branch))
    end
    return h
end

function merkle_root_from_coinbase!(
    out::AbstractVector{UInt8},
    job::MiningJob,
    coinbase_hash::AbstractVector{UInt8},
    branch_buf::AbstractVector{UInt8},
    concat_buf::AbstractVector{UInt8},
)
    length(out) == 32 && length(coinbase_hash) == 32 && length(branch_buf) == 32 && length(concat_buf) == 64 ||
        throw(ArgumentError("incorrect Merkle buffer lengths"))
    for branch in job.merkle_branch
        validate_hex(branch; width = 32)
    end
    # @assert length(out) == 32
    # @assert length(coinbase_hash) == 32
    # @assert length(branch_buf) == 32
    # @assert length(concat_buf) == 64

    copyto!(out, coinbase_hash)
    for branch_hex in job.merkle_branch
        hex2bytes_into!(branch_buf, 1, branch_hex)
        copyto!(concat_buf, 1, out, 1, 32)
        copyto!(concat_buf, 33, branch_buf, 1, 32)
        copyto!(out, dsha256(concat_buf))
    end
    return out
end

function build_block_header_bytes!(
    out::AbstractVector{UInt8},
    job::MiningJob,
    merkle_root_internal::AbstractVector{UInt8},
    nonce::UInt32,
    ;
    ntime::AbstractString = job.ntime,
)
    # @assert length(out) == 80
    # @assert length(merkle_root_internal) == 32

    build_block_header_prefix!(out, job, merkle_root_internal; ntime)
    return set_block_header_nonce!(out, nonce)
end

function build_block_header_prefix!(
    out::AbstractVector{UInt8},
    job::MiningJob,
    merkle_root_internal::AbstractVector{UInt8};
    ntime::AbstractString = job.ntime,
)
    length(out) == 80 && length(merkle_root_internal) == 32 ||
        throw(ArgumentError("incorrect block header buffer lengths"))
    validate_hex(job.version; width = 4)
    validate_hex(job.prevhash; width = 32)
    validate_hex(ntime; width = 4)
    validate_hex(job.nbits; width = 4)
    # @assert length(out) == 80
    # @assert length(merkle_root_internal) == 32

    hex2bytes_swab32_into!(out, 1, job.version)
    hex2bytes_swab32_into!(out, 5, job.prevhash)
    copyto!(out, 37, merkle_root_internal, 1, 32)
    hex2bytes_swab32_into!(out, 69, ntime)
    hex2bytes_swab32_into!(out, 73, job.nbits)
    return out
end

function set_block_header_nonce!(out::AbstractVector{UInt8}, nonce::UInt32)
    store_u32_be!(out, 77, nonce)
    return out
end

# =========================
# Lyra2REv2 interface
# =========================

function lyra2rev2(header_bytes::AbstractVector{UInt8})::Vector{UInt8}
    # @assert length(header_bytes) == 80
    out = Vector{UInt8}(undef, 32)
    lyra2rev2!(out, header_bytes)
    return out
end

function lyra2rev2!(out::AbstractVector{UInt8}, header_bytes::AbstractVector{UInt8})
    # @assert length(out) == 32
    # @assert length(header_bytes) == 80
    scratch = init_hash_scratch(; n_rows = 4, n_cols = 4)
    return lyra2rev2!(out, header_bytes, scratch)
end

pow_hash(header_bytes::AbstractVector{UInt8}) = lyra2rev2(header_bytes)

include("MinerRuntime.jl")

const BLAKE256_IV = UInt32[
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]

const BLAKE256_C = UInt32[
    0x243F6A88,
    0x85A308D3,
    0x13198A2E,
    0x03707344,
    0xA4093822,
    0x299F31D0,
    0x082EFA98,
    0xEC4E6C89,
    0x452821E6,
    0x38D01377,
    0xBE5466CF,
    0x34E90C6C,
    0xC0AC29B7,
    0xC97C50DD,
    0x3F84D5B5,
    0xB5470917,
]

const BLAKE256_C_TUPLE = (
    UInt32(0x243F6A88),
    UInt32(0x85A308D3),
    UInt32(0x13198A2E),
    UInt32(0x03707344),
    UInt32(0xA4093822),
    UInt32(0x299F31D0),
    UInt32(0x082EFA98),
    UInt32(0xEC4E6C89),
    UInt32(0x452821E6),
    UInt32(0x38D01377),
    UInt32(0xBE5466CF),
    UInt32(0x34E90C6C),
    UInt32(0xC0AC29B7),
    UInt32(0xC97C50DD),
    UInt32(0x3F84D5B5),
    UInt32(0xB5470917),
)

const BLAKE256_SIGMA = UInt8[
    0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15;
    14 10 4 8 9 15 13 6 1 12 0 2 11 7 5 3;
    11 8 12 0 5 2 15 13 10 14 3 6 7 1 9 4;
    7 9 3 1 13 12 11 14 2 6 5 10 4 0 15 8;
    9 0 5 7 2 4 10 15 14 1 11 12 6 8 3 13;
    2 12 6 10 0 11 8 3 4 13 7 5 15 14 1 9;
    12 5 1 15 14 13 4 10 0 7 6 3 9 2 8 11;
    13 11 7 14 12 1 3 9 5 0 15 4 8 6 2 10;
    6 15 14 9 11 3 0 8 12 2 13 7 1 4 10 5;
    10 2 8 4 7 6 1 5 15 11 9 14 3 12 13 0;
    0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15;
    14 10 4 8 9 15 13 6 1 12 0 2 11 7 5 3;
    11 8 12 0 5 2 15 13 10 14 3 6 7 1 9 4;
    7 9 3 1 13 12 11 14 2 6 5 10 4 0 15 8;
]

const BLAKE256_SIGMA_TUPLES = (
    (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16),
    (15, 11, 5, 9, 10, 16, 14, 7, 2, 13, 1, 3, 12, 8, 6, 4),
    (12, 9, 13, 1, 6, 3, 16, 14, 11, 15, 4, 7, 8, 2, 10, 5),
    (8, 10, 4, 2, 14, 13, 12, 15, 3, 7, 6, 11, 5, 1, 16, 9),
    (10, 1, 6, 8, 3, 5, 11, 16, 15, 2, 12, 13, 7, 9, 4, 14),
    (3, 13, 7, 11, 1, 12, 9, 4, 5, 14, 8, 6, 16, 15, 2, 10),
    (13, 6, 2, 16, 15, 14, 5, 11, 1, 8, 7, 4, 10, 3, 9, 12),
    (14, 12, 8, 15, 13, 2, 4, 10, 6, 1, 16, 5, 9, 7, 3, 11),
    (7, 16, 15, 10, 12, 4, 1, 9, 13, 3, 14, 8, 2, 5, 11, 6),
    (11, 3, 9, 5, 8, 7, 2, 6, 16, 12, 10, 15, 4, 13, 14, 1),
    (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16),
    (15, 11, 5, 9, 10, 16, 14, 7, 2, 13, 1, 3, 12, 8, 6, 4),
    (12, 9, 13, 1, 6, 3, 16, 14, 11, 15, 4, 7, 8, 2, 10, 5),
    (8, 10, 4, 2, 14, 13, 12, 15, 3, 7, 6, 11, 5, 1, 16, 9),
)


@inline rotr32(x::UInt32, n::Int) = bitrotate(x, -n)

function blake256_words_be(block::AbstractVector{UInt8})
    # @assert length(block) == 64
    m = Vector{UInt32}(undef, 16)
    @inbounds for i = 1:16
        j = 4(i - 1) + 1
        m[i] =
            (UInt32(block[j]) << 24) | (UInt32(block[j+1]) << 16) |
            (UInt32(block[j+2]) << 8) | UInt32(block[j+3])
    end
    return m
end

function blake256_words_be!(
    out::AbstractVector{UInt32},
    bytes::AbstractVector{UInt8},
    pos::Int = 1,
)
    # @assert length(out) == 16
    @inbounds for i = 1:16
        out[i] = load_u32_be(bytes, pos + 4 * (i - 1))
    end
    return out
end

Base.@propagate_inbounds @inline function blake256_G!(
    v::Vector{UInt32},
    a::Int,
    b::Int,
    c::Int,
    d::Int,
    mx0::UInt32,
    cx0::UInt32,
    mx1::UInt32,
    cx1::UInt32,
)
    @inbounds begin
        v[a] = v[a] + v[b] + (mx0 ⊻ cx0)
        v[d] = rotr32(v[d] ⊻ v[a], 16)
        v[c] = v[c] + v[d]
        v[b] = rotr32(v[b] ⊻ v[c], 12)
        v[a] = v[a] + v[b] + (mx1 ⊻ cx1)
        v[d] = rotr32(v[d] ⊻ v[a], 8)
        v[c] = v[c] + v[d]
        v[b] = rotr32(v[b] ⊻ v[c], 7)
    end
    return nothing
end

Base.@propagate_inbounds @inline function blake256_round!(
    v::AbstractVector{UInt32},
    m::AbstractVector{UInt32},
    s::NTuple{16,Int},
)
    @inbounds begin
        blake256_G!(v, 1, 5, 9, 13, m[s[1]], BLAKE256_C_TUPLE[s[2]], m[s[2]], BLAKE256_C_TUPLE[s[1]])
        blake256_G!(v, 2, 6, 10, 14, m[s[3]], BLAKE256_C_TUPLE[s[4]], m[s[4]], BLAKE256_C_TUPLE[s[3]])
        blake256_G!(v, 3, 7, 11, 15, m[s[5]], BLAKE256_C_TUPLE[s[6]], m[s[6]], BLAKE256_C_TUPLE[s[5]])
        blake256_G!(v, 4, 8, 12, 16, m[s[7]], BLAKE256_C_TUPLE[s[8]], m[s[8]], BLAKE256_C_TUPLE[s[7]])
        blake256_G!(v, 1, 6, 11, 16, m[s[9]], BLAKE256_C_TUPLE[s[10]], m[s[10]], BLAKE256_C_TUPLE[s[9]])
        blake256_G!(v, 2, 7, 12, 13, m[s[11]], BLAKE256_C_TUPLE[s[12]], m[s[12]], BLAKE256_C_TUPLE[s[11]])
        blake256_G!(v, 3, 8, 9, 14, m[s[13]], BLAKE256_C_TUPLE[s[14]], m[s[14]], BLAKE256_C_TUPLE[s[13]])
        blake256_G!(v, 4, 5, 10, 15, m[s[15]], BLAKE256_C_TUPLE[s[16]], m[s[16]], BLAKE256_C_TUPLE[s[15]])
    end
    return nothing
end

blake_local_var(prefix::Symbol, i::Int) = Symbol(prefix, i)

function blake_g_local_expr(
    a::Int,
    b::Int,
    c::Int,
    d::Int,
    mx0_idx::Int,
    cx0_idx::Int,
    mx1_idx::Int,
    cx1_idx::Int,
)
    va = blake_local_var(:v, a)
    vb = blake_local_var(:v, b)
    vc = blake_local_var(:v, c)
    vd = blake_local_var(:v, d)
    mx0 = blake_local_var(:m, mx0_idx)
    mx1 = blake_local_var(:m, mx1_idx)
    cx0 = BLAKE256_C_TUPLE[cx0_idx]
    cx1 = BLAKE256_C_TUPLE[cx1_idx]
    return Expr(
        :block,
        :($va = $va + $vb + ($mx0 ⊻ $cx0)),
        :($vd = rotr32($vd ⊻ $va, 16)),
        :($vc = $vc + $vd),
        :($vb = rotr32($vb ⊻ $vc, 12)),
        :($va = $va + $vb + ($mx1 ⊻ $cx1)),
        :($vd = rotr32($vd ⊻ $va, 8)),
        :($vc = $vc + $vd),
        :($vb = rotr32($vb ⊻ $vc, 7)),
    )
end

function blake_round_local_expr(s::NTuple{16,Int})
    return Expr(
        :block,
        blake_g_local_expr(1, 5, 9, 13, s[1], s[2], s[2], s[1]),
        blake_g_local_expr(2, 6, 10, 14, s[3], s[4], s[4], s[3]),
        blake_g_local_expr(3, 7, 11, 15, s[5], s[6], s[6], s[5]),
        blake_g_local_expr(4, 8, 12, 16, s[7], s[8], s[8], s[7]),
        blake_g_local_expr(1, 6, 11, 16, s[9], s[10], s[10], s[9]),
        blake_g_local_expr(2, 7, 12, 13, s[11], s[12], s[12], s[11]),
        blake_g_local_expr(3, 8, 9, 14, s[13], s[14], s[14], s[13]),
        blake_g_local_expr(4, 5, 10, 15, s[15], s[16], s[16], s[15]),
    )
end

function blake_compress_local_body_expr()
    exprs = Expr[]
    for i = 1:8
        push!(exprs, :($(blake_local_var(:h, i)) = h[$i]))
    end
    for i = 1:16
        push!(exprs, :($(blake_local_var(:m, i)) = m[$i]))
    end
    for i = 1:8
        push!(exprs, :($(blake_local_var(:v, i)) = $(blake_local_var(:h, i))))
        push!(exprs, :($(blake_local_var(:v, i + 8)) = $(BLAKE256_C_TUPLE[i])))
    end
    push!(exprs, :(t_u = UInt64(t)))
    push!(exprs, :(t0 = UInt32(t_u & 0xffff_ffff)))
    push!(exprs, :(t1 = UInt32((t_u >> 32) & 0xffff_ffff)))
    push!(exprs, :(v13 = v13 ⊻ t0))
    push!(exprs, :(v14 = v14 ⊻ t0))
    push!(exprs, :(v15 = v15 ⊻ t1))
    push!(exprs, :(v16 = v16 ⊻ t1))
    for sigma in BLAKE256_SIGMA_TUPLES
        push!(exprs, blake_round_local_expr(sigma))
    end
    for i = 1:8
        push!(
            exprs,
            :(h[$i] = $(blake_local_var(:h, i)) ⊻ $(blake_local_var(:v, i)) ⊻ $(blake_local_var(:v, i + 8))),
        )
    end
    return Expr(:block, exprs...)
end

macro blake_local_compress_body()
    return esc(blake_compress_local_body_expr())
end

@inline function blake256_compress_local!(
    h::Vector{UInt32},
    m::Vector{UInt32},
    t::Int64,
)
    @inbounds begin
        @blake_local_compress_body
    end
    return h
end

function blake256_compress(
    h::Vector{UInt32},
    block::AbstractVector{UInt8},
    t::Int64;
    nullt::Bool = false,
)
    m = blake256_words_be(block)

    v = Vector{UInt32}(undef, 16)
    copyto!(v, 1, h, 1, 8)
    copyto!(v, 9, BLAKE256_C, 1, 8)

    if !nullt
        t_u = reinterpret(UInt64, [t])[1]
        t0 = UInt32(t_u & 0xffffffff)
        t1 = UInt32((t_u >> 32) & 0xffffffff)
        v[13] = v[13] ⊻ t0
        v[14] = v[14] ⊻ t0
        v[15] = v[15] ⊻ t1
        v[16] = v[16] ⊻ t1
    end

    @inbounds for r = 1:14
        s = BLAKE256_SIGMA[r, :] .+ 1

        blake256_G!(v, 1, 5, 9, 13, m[s[1]], BLAKE256_C[s[2]], m[s[2]], BLAKE256_C[s[1]])
        blake256_G!(v, 2, 6, 10, 14, m[s[3]], BLAKE256_C[s[4]], m[s[4]], BLAKE256_C[s[3]])
        blake256_G!(v, 3, 7, 11, 15, m[s[5]], BLAKE256_C[s[6]], m[s[6]], BLAKE256_C[s[5]])
        blake256_G!(v, 4, 8, 12, 16, m[s[7]], BLAKE256_C[s[8]], m[s[8]], BLAKE256_C[s[7]])
        blake256_G!(v, 1, 6, 11, 16, m[s[9]], BLAKE256_C[s[10]], m[s[10]], BLAKE256_C[s[9]])
        blake256_G!(
            v,
            2,
            7,
            12,
            13,
            m[s[11]],
            BLAKE256_C[s[12]],
            m[s[12]],
            BLAKE256_C[s[11]],
        )
        blake256_G!(
            v,
            3,
            8,
            9,
            14,
            m[s[13]],
            BLAKE256_C[s[14]],
            m[s[14]],
            BLAKE256_C[s[13]],
        )
        blake256_G!(
            v,
            4,
            5,
            10,
            15,
            m[s[15]],
            BLAKE256_C[s[16]],
            m[s[16]],
            BLAKE256_C[s[15]],
        )
    end

    out = similar(h)
    @inbounds for i = 1:8
        out[i] = h[i] ⊻ v[i] ⊻ v[i+8]
    end
    return out
end

@inline function blake256_compress!(
    h::Vector{UInt32},
    m::Vector{UInt32},
    v::Vector{UInt32},
    t::Int64;
    nullt::Bool = false,
)
    # @assert length(h) == 8
    # @assert length(m) == 16
    # @assert length(v) == 16

    nullt || return blake256_compress_local!(h, m, t)

    @inbounds begin
        v[1] = h[1]
        v[2] = h[2]
        v[3] = h[3]
        v[4] = h[4]
        v[5] = h[5]
        v[6] = h[6]
        v[7] = h[7]
        v[8] = h[8]
        v[9] = BLAKE256_C_TUPLE[1]
        v[10] = BLAKE256_C_TUPLE[2]
        v[11] = BLAKE256_C_TUPLE[3]
        v[12] = BLAKE256_C_TUPLE[4]
        v[13] = BLAKE256_C_TUPLE[5]
        v[14] = BLAKE256_C_TUPLE[6]
        v[15] = BLAKE256_C_TUPLE[7]
        v[16] = BLAKE256_C_TUPLE[8]
    end

    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[1])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[2])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[3])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[4])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[5])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[6])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[7])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[8])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[9])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[10])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[11])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[12])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[13])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[14])

    @inbounds begin
        h[1] = h[1] ⊻ v[1] ⊻ v[9]
        h[2] = h[2] ⊻ v[2] ⊻ v[10]
        h[3] = h[3] ⊻ v[3] ⊻ v[11]
        h[4] = h[4] ⊻ v[4] ⊻ v[12]
        h[5] = h[5] ⊻ v[5] ⊻ v[13]
        h[6] = h[6] ⊻ v[6] ⊻ v[14]
        h[7] = h[7] ⊻ v[7] ⊻ v[15]
        h[8] = h[8] ⊻ v[8] ⊻ v[16]
    end
    return h
end

@inline function blake256_compress!(
    h::AbstractVector{UInt32},
    m::AbstractVector{UInt32},
    v::AbstractVector{UInt32},
    t::Int64;
    nullt::Bool = false,
)
    @inbounds begin
        copyto!(v, 1, h, 1, 8)
        copyto!(v, 9, BLAKE256_C, 1, 8)
    end

    if !nullt
        t_u = UInt64(t)
        t0 = UInt32(t_u & 0xffffffff)
        t1 = UInt32((t_u >> 32) & 0xffffffff)
        @inbounds begin
            v[13] = v[13] ⊻ t0
            v[14] = v[14] ⊻ t0
            v[15] = v[15] ⊻ t1
            v[16] = v[16] ⊻ t1
        end
    end

    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[1])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[2])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[3])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[4])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[5])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[6])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[7])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[8])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[9])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[10])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[11])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[12])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[13])
    blake256_round!(v, m, BLAKE256_SIGMA_TUPLES[14])

    @inbounds for i = 1:8
        h[i] = h[i] ⊻ v[i] ⊻ v[i+8]
    end
    return h
end

function blake256_state_to_bytes(h::AbstractVector{UInt32})::Vector{UInt8}
    # @assert length(h) == 8
    out = Vector{UInt8}(undef, 32)
    @inbounds for i = 1:8
        w = h[i]
        j = 4(i - 1) + 1
        out[j] = UInt8((w >> 24) & 0xff)
        out[j+1] = UInt8((w >> 16) & 0xff)
        out[j+2] = UInt8((w >> 8) & 0xff)
        out[j+3] = UInt8(w & 0xff)
    end
    return out
end

function blake256_state_to_bytes!(out::Vector{UInt8}, h::Vector{UInt32})
    # @assert length(out) == 32
    # @assert length(h) == 8
    @inbounds begin
        w = h[1]
        out[1] = UInt8((w >> 24) & 0xff)
        out[2] = UInt8((w >> 16) & 0xff)
        out[3] = UInt8((w >> 8) & 0xff)
        out[4] = UInt8(w & 0xff)
        w = h[2]
        out[5] = UInt8((w >> 24) & 0xff)
        out[6] = UInt8((w >> 16) & 0xff)
        out[7] = UInt8((w >> 8) & 0xff)
        out[8] = UInt8(w & 0xff)
        w = h[3]
        out[9] = UInt8((w >> 24) & 0xff)
        out[10] = UInt8((w >> 16) & 0xff)
        out[11] = UInt8((w >> 8) & 0xff)
        out[12] = UInt8(w & 0xff)
        w = h[4]
        out[13] = UInt8((w >> 24) & 0xff)
        out[14] = UInt8((w >> 16) & 0xff)
        out[15] = UInt8((w >> 8) & 0xff)
        out[16] = UInt8(w & 0xff)
        w = h[5]
        out[17] = UInt8((w >> 24) & 0xff)
        out[18] = UInt8((w >> 16) & 0xff)
        out[19] = UInt8((w >> 8) & 0xff)
        out[20] = UInt8(w & 0xff)
        w = h[6]
        out[21] = UInt8((w >> 24) & 0xff)
        out[22] = UInt8((w >> 16) & 0xff)
        out[23] = UInt8((w >> 8) & 0xff)
        out[24] = UInt8(w & 0xff)
        w = h[7]
        out[25] = UInt8((w >> 24) & 0xff)
        out[26] = UInt8((w >> 16) & 0xff)
        out[27] = UInt8((w >> 8) & 0xff)
        out[28] = UInt8(w & 0xff)
        w = h[8]
        out[29] = UInt8((w >> 24) & 0xff)
        out[30] = UInt8((w >> 16) & 0xff)
        out[31] = UInt8((w >> 8) & 0xff)
        out[32] = UInt8(w & 0xff)
    end
    return out
end

function blake256_state_to_bytes!(out::AbstractVector{UInt8}, h::AbstractVector{UInt32})
    @inbounds for i = 1:8
        w = h[i]
        j = 4(i - 1) + 1
        out[j] = UInt8((w >> 24) & 0xff)
        out[j+1] = UInt8((w >> 16) & 0xff)
        out[j+2] = UInt8((w >> 8) & 0xff)
        out[j+3] = UInt8(w & 0xff)
    end
    return out
end

mutable struct Blake256State
    h::Vector{UInt32}
    t::Int64
    cache::Vector{UInt8}
    nullt::Bool
end

function Blake256State()
    return Blake256State(copy(BLAKE256_IV), 0, UInt8[], false)
end

function blake256_update!(st::Blake256State, data::AbstractVector{UInt8})
    isempty(data) && return st

    append!(st.cache, data)
    while length(st.cache) >= 64
        st.t += 512
        block = st.cache[1:64]
        st.h = blake256_compress(st.h, block, st.t; nullt = st.nullt)
        deleteat!(st.cache, 1:64)
    end
    return st
end

function blake256_final!(st::Blake256State)::Vector{UInt8}
    padded = fill(UInt8(0), 129)
    padded[1] = 0x80

    total_bits = st.t + (length(st.cache) << 3)
    msglen = Vector{UInt8}(undef, 8)
    for i = 1:8
        shift = 8 * (8 - i)
        msglen[i] = UInt8((UInt64(total_bits) >> shift) & 0xff)
    end

    sizewithout = 55
    if length(st.cache) == sizewithout
        st.t -= 8
        blake256_update!(st, UInt8[0x81])
    else
        if length(st.cache) < sizewithout
            if isempty(st.cache)
                st.nullt = true
            end
            st.t -= ((sizewithout - length(st.cache)) << 3)
            blake256_update!(st, padded[1:(sizewithout-length(st.cache))])
        else
            st.t -= ((64 - length(st.cache)) << 3)
            blake256_update!(st, padded[1:(64-length(st.cache))])
            st.t -= ((sizewithout + 1) << 3)
            blake256_update!(st, fill(UInt8(0), sizewithout + 1))
            st.nullt = true
        end
        blake256_update!(st, UInt8[0x01])
        st.t -= 8
    end

    st.t -= 64
    blake256_update!(st, msglen)
    return blake256_state_to_bytes(st.h)
end

function blake256_80_to_32(x::AbstractVector{UInt8})::Vector{UInt8}
    # @assert length(x) == 80
    out = Vector{UInt8}(undef, 32)
    scratch = init_hash_scratch(; n_rows = 4, n_cols = 4)
    return blake256_80_to_32!(out, x, scratch)
end

function blake256_80_to_32!(out::AbstractVector{UInt8}, x::AbstractVector{UInt8}, scratch)
    # @assert length(out) == 32
    # @assert length(x) == 80

    prepare_blake256_midstate!(scratch, x)
    return blake256_80_to_32_from_midstate!(out, x, scratch)
end

function prepare_blake256_midstate!(scratch, x::AbstractVector{UInt8})
    h = scratch.blake_mid_h
    m = scratch.blake_m
    v = scratch.blake_v

    copyto!(h, 1, BLAKE256_IV, 1, 8)
    blake256_words_be!(m, x, 1)
    blake256_compress!(h, m, v, 512)
    return scratch
end

function prepare_blake256_scan_nonce_template!(scratch, x::AbstractVector{UInt8})
    prepare_blake256_midstate!(scratch, x)

    m = scratch.blake_m
    block = scratch.blake_block

    fill!(block, 0x00)
    copyto!(block, 1, x, 65, 12)
    block[17] = 0x80
    block[56] = 0x01

    total_bits = UInt64(640)
    @inbounds for i = 1:8
        shift = 8 * (8 - i)
        block[56+i] = UInt8((total_bits >> shift) & 0xff)
    end

    blake256_words_be!(m, block, 1)
    return scratch
end

function blake256_80_to_32_from_midstate!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch,
)
    # @assert length(out) == 32
    # @assert length(x) == 80

    h = scratch.blake_h
    m = scratch.blake_m
    v = scratch.blake_v
    block = scratch.blake_block

    copyto!(h, 1, scratch.blake_mid_h, 1, 8)

    fill!(block, 0x00)
    copyto!(block, 1, x, 65, 16)
    block[17] = 0x80
    block[56] = 0x01
    total_bits = UInt64(640)
    @inbounds for i = 1:8
        shift = 8 * (8 - i)
        block[56+i] = UInt8((total_bits >> shift) & 0xff)
    end

    blake256_words_be!(m, block, 1)
    blake256_compress!(h, m, v, 640)
    return blake256_state_to_bytes!(out, h)
end

@inline function blake256_80_to_32_from_midstate_nonce!(
    out::AbstractVector{UInt8},
    nonce::UInt32,
    scratch,
)
    h = scratch.blake_h
    m = scratch.blake_m
    v = scratch.blake_v

    @inbounds begin
        h[1] = scratch.blake_mid_h[1]
        h[2] = scratch.blake_mid_h[2]
        h[3] = scratch.blake_mid_h[3]
        h[4] = scratch.blake_mid_h[4]
        h[5] = scratch.blake_mid_h[5]
        h[6] = scratch.blake_mid_h[6]
        h[7] = scratch.blake_mid_h[7]
        h[8] = scratch.blake_mid_h[8]
    end
    @inbounds m[4] = nonce
    blake256_compress!(h, m, v, 640)
    return blake256_state_to_bytes!(out, h)
end

@inline function blake256_80_to_u32x8_from_midstate_nonce!(
    out::AbstractVector{UInt32},
    nonce::UInt32,
    scratch,
)
    h = scratch.blake_h
    m = scratch.blake_m
    v = scratch.blake_v

    copyto!(h, 1, scratch.blake_mid_h, 1, 8)
    m[4] = nonce
    blake256_compress!(h, m, v, 640)

    @inbounds for i = 1:8
        out[i] = bswap(h[i])
    end
    return out
end

@inline function blake256_80_to_u64x4_from_midstate_nonce!(
    out::AbstractVector{UInt64},
    nonce::UInt32,
    scratch,
)
    h = scratch.blake_h
    m = scratch.blake_m
    v = scratch.blake_v

    copyto!(h, 1, scratch.blake_mid_h, 1, 8)
    m[4] = nonce
    blake256_compress!(h, m, v, 640)

    @inbounds for i = 0:3
        lo = UInt64(bswap(h[2 * i + 1]))
        hi = UInt64(bswap(h[2 * i + 2])) << 32
        out[i+1] = lo | hi
    end
    return out
end

@inline rotl64(x::UInt64, n::Int) = bitrotate(x, n)

const KECCAKF_RNDC = UInt64[
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
]

const KECCAKF_ROTC = Int[
    1,
    3,
    6,
    10,
    15,
    21,
    28,
    36,
    45,
    55,
    2,
    14,
    27,
    41,
    56,
    8,
    25,
    43,
    62,
    18,
    39,
    61,
    20,
    44,
]

const KECCAKF_PILN = Int[
    10,
    7,
    11,
    17,
    18,
    3,
    5,
    16,
    8,
    21,
    24,
    4,
    15,
    23,
    19,
    13,
    12,
    2,
    20,
    14,
    22,
    9,
    6,
    1,
]

function keccak_f1600!(st::AbstractVector{UInt64}, bc::AbstractVector{UInt64})
    # @assert length(st) == 25
    # @assert length(bc) == 5

    @inbounds for round = 1:24
        # θ
        for i = 1:5
            bc[i] = st[i] ⊻ st[i+5] ⊻ st[i+10] ⊻ st[i+15] ⊻ st[i+20]
        end
        for i = 1:5
            t = bc[mod1(i - 1, 5)] ⊻ rotl64(bc[mod1(i + 1, 5)], 1)
            st[i] ⊻= t
            st[i+5] ⊻= t
            st[i+10] ⊻= t
            st[i+15] ⊻= t
            st[i+20] ⊻= t
        end

        # ρ and π
        t = st[2]
        for i = 1:24
            j = KECCAKF_PILN[i] + 1
            bc[1] = st[j]
            st[j] = rotl64(t, KECCAKF_ROTC[i])
            t = bc[1]
        end

        # χ
        for j = 0:4
            idx = 5j + 1
            for i = 1:5
                bc[i] = st[idx+i-1]
            end
            for i = 1:5
                st[idx+i-1] = bc[i] ⊻ ((~bc[mod1(i + 1, 5)]) & bc[mod1(i + 2, 5)])
            end
        end

        # ι
        st[1] ⊻= KECCAKF_RNDC[round]
    end

    return st
end

function keccak_f1600_fast!(st::AbstractVector{UInt64}, bc::AbstractVector{UInt64})
    # @assert length(st) == 25
    # @assert length(bc) == 5

    @inbounds for round = 1:24
        c1 = st[1] ⊻ st[6] ⊻ st[11] ⊻ st[16] ⊻ st[21]
        c2 = st[2] ⊻ st[7] ⊻ st[12] ⊻ st[17] ⊻ st[22]
        c3 = st[3] ⊻ st[8] ⊻ st[13] ⊻ st[18] ⊻ st[23]
        c4 = st[4] ⊻ st[9] ⊻ st[14] ⊻ st[19] ⊻ st[24]
        c5 = st[5] ⊻ st[10] ⊻ st[15] ⊻ st[20] ⊻ st[25]

        d1 = c5 ⊻ rotl64(c2, 1)
        d2 = c1 ⊻ rotl64(c3, 1)
        d3 = c2 ⊻ rotl64(c4, 1)
        d4 = c3 ⊻ rotl64(c5, 1)
        d5 = c4 ⊻ rotl64(c1, 1)

        st[1] ⊻= d1;
        st[6] ⊻= d1;
        st[11] ⊻= d1;
        st[16] ⊻= d1;
        st[21] ⊻= d1
        st[2] ⊻= d2;
        st[7] ⊻= d2;
        st[12] ⊻= d2;
        st[17] ⊻= d2;
        st[22] ⊻= d2
        st[3] ⊻= d3;
        st[8] ⊻= d3;
        st[13] ⊻= d3;
        st[18] ⊻= d3;
        st[23] ⊻= d3
        st[4] ⊻= d4;
        st[9] ⊻= d4;
        st[14] ⊻= d4;
        st[19] ⊻= d4;
        st[24] ⊻= d4
        st[5] ⊻= d5;
        st[10] ⊻= d5;
        st[15] ⊻= d5;
        st[20] ⊻= d5;
        st[25] ⊻= d5

        t = st[2]
        for i = 1:24
            j = KECCAKF_PILN[i] + 1
            tmp = st[j]
            st[j] = rotl64(t, KECCAKF_ROTC[i])
            t = tmp
        end

        r1 = st[1];
        r2 = st[2];
        r3 = st[3];
        r4 = st[4];
        r5 = st[5]
        st[1] = r1 ⊻ ((~r2) & r3)
        st[2] = r2 ⊻ ((~r3) & r4)
        st[3] = r3 ⊻ ((~r4) & r5)
        st[4] = r4 ⊻ ((~r5) & r1)
        st[5] = r5 ⊻ ((~r1) & r2)

        r1 = st[6];
        r2 = st[7];
        r3 = st[8];
        r4 = st[9];
        r5 = st[10]
        st[6] = r1 ⊻ ((~r2) & r3)
        st[7] = r2 ⊻ ((~r3) & r4)
        st[8] = r3 ⊻ ((~r4) & r5)
        st[9] = r4 ⊻ ((~r5) & r1)
        st[10] = r5 ⊻ ((~r1) & r2)

        r1 = st[11];
        r2 = st[12];
        r3 = st[13];
        r4 = st[14];
        r5 = st[15]
        st[11] = r1 ⊻ ((~r2) & r3)
        st[12] = r2 ⊻ ((~r3) & r4)
        st[13] = r3 ⊻ ((~r4) & r5)
        st[14] = r4 ⊻ ((~r5) & r1)
        st[15] = r5 ⊻ ((~r1) & r2)

        r1 = st[16];
        r2 = st[17];
        r3 = st[18];
        r4 = st[19];
        r5 = st[20]
        st[16] = r1 ⊻ ((~r2) & r3)
        st[17] = r2 ⊻ ((~r3) & r4)
        st[18] = r3 ⊻ ((~r4) & r5)
        st[19] = r4 ⊻ ((~r5) & r1)
        st[20] = r5 ⊻ ((~r1) & r2)

        r1 = st[21];
        r2 = st[22];
        r3 = st[23];
        r4 = st[24];
        r5 = st[25]
        st[21] = r1 ⊻ ((~r2) & r3)
        st[22] = r2 ⊻ ((~r3) & r4)
        st[23] = r3 ⊻ ((~r4) & r5)
        st[24] = r4 ⊻ ((~r5) & r1)
        st[25] = r5 ⊻ ((~r1) & r2)

        st[1] ⊻= KECCAKF_RNDC[round]
    end

    return st
end

function keccak_f1600_lane_fast!(st::AbstractVector{UInt64}, bc::AbstractVector{UInt64})
    @assert length(st) == 25
    @assert length(bc) == 5

    @inbounds begin
        Aba = st[1];
        Abe = st[2];
        Abi = st[3];
        Abo = st[4];
        Abu = st[5]
        Aga = st[6];
        Age = st[7];
        Agi = st[8];
        Ago = st[9];
        Agu = st[10]
        Aka = st[11];
        Ake = st[12];
        Aki = st[13];
        Ako = st[14];
        Aku = st[15]
        Ama = st[16];
        Ame = st[17];
        Ami = st[18];
        Amo = st[19];
        Amu = st[20]
        Asa = st[21];
        Ase = st[22];
        Asi = st[23];
        Aso = st[24];
        Asu = st[25]

        for round = 1:2:24
            BCa = Aba ⊻ Aga ⊻ Aka ⊻ Ama ⊻ Asa
            BCe = Abe ⊻ Age ⊻ Ake ⊻ Ame ⊻ Ase
            BCi = Abi ⊻ Agi ⊻ Aki ⊻ Ami ⊻ Asi
            BCo = Abo ⊻ Ago ⊻ Ako ⊻ Amo ⊻ Aso
            BCu = Abu ⊻ Agu ⊻ Aku ⊻ Amu ⊻ Asu

            Da = BCu ⊻ rotl64(BCe, 1)
            De = BCa ⊻ rotl64(BCi, 1)
            Di = BCe ⊻ rotl64(BCo, 1)
            Do = BCi ⊻ rotl64(BCu, 1)
            Du = BCo ⊻ rotl64(BCa, 1)

            Aba ⊻= Da
            BCa = Aba
            Age ⊻= De
            BCe = rotl64(Age, 44)
            Aki ⊻= Di
            BCi = rotl64(Aki, 43)
            Amo ⊻= Do
            BCo = rotl64(Amo, 21)
            Asu ⊻= Du
            BCu = rotl64(Asu, 14)
            Eba = BCa ⊻ ((~BCe) & BCi)
            Eba ⊻= KECCAKF_RNDC[round]
            Ebe = BCe ⊻ ((~BCi) & BCo)
            Ebi = BCi ⊻ ((~BCo) & BCu)
            Ebo = BCo ⊻ ((~BCu) & BCa)
            Ebu = BCu ⊻ ((~BCa) & BCe)

            Abo ⊻= Do
            BCa = rotl64(Abo, 28)
            Agu ⊻= Du
            BCe = rotl64(Agu, 20)
            Aka ⊻= Da
            BCi = rotl64(Aka, 3)
            Ame ⊻= De
            BCo = rotl64(Ame, 45)
            Asi ⊻= Di
            BCu = rotl64(Asi, 61)
            Ega = BCa ⊻ ((~BCe) & BCi)
            Ege = BCe ⊻ ((~BCi) & BCo)
            Egi = BCi ⊻ ((~BCo) & BCu)
            Ego = BCo ⊻ ((~BCu) & BCa)
            Egu = BCu ⊻ ((~BCa) & BCe)

            Abe ⊻= De
            BCa = rotl64(Abe, 1)
            Agi ⊻= Di
            BCe = rotl64(Agi, 6)
            Ako ⊻= Do
            BCi = rotl64(Ako, 25)
            Amu ⊻= Du
            BCo = rotl64(Amu, 8)
            Asa ⊻= Da
            BCu = rotl64(Asa, 18)
            Eka = BCa ⊻ ((~BCe) & BCi)
            Eke = BCe ⊻ ((~BCi) & BCo)
            Eki = BCi ⊻ ((~BCo) & BCu)
            Eko = BCo ⊻ ((~BCu) & BCa)
            Eku = BCu ⊻ ((~BCa) & BCe)

            Abu ⊻= Du
            BCa = rotl64(Abu, 27)
            Aga ⊻= Da
            BCe = rotl64(Aga, 36)
            Ake ⊻= De
            BCi = rotl64(Ake, 10)
            Ami ⊻= Di
            BCo = rotl64(Ami, 15)
            Aso ⊻= Do
            BCu = rotl64(Aso, 56)
            Ema = BCa ⊻ ((~BCe) & BCi)
            Eme = BCe ⊻ ((~BCi) & BCo)
            Emi = BCi ⊻ ((~BCo) & BCu)
            Emo = BCo ⊻ ((~BCu) & BCa)
            Emu = BCu ⊻ ((~BCa) & BCe)

            Abi ⊻= Di
            BCa = rotl64(Abi, 62)
            Ago ⊻= Do
            BCe = rotl64(Ago, 55)
            Aku ⊻= Du
            BCi = rotl64(Aku, 39)
            Ama ⊻= Da
            BCo = rotl64(Ama, 41)
            Ase ⊻= De
            BCu = rotl64(Ase, 2)
            Esa = BCa ⊻ ((~BCe) & BCi)
            Ese = BCe ⊻ ((~BCi) & BCo)
            Esi = BCi ⊻ ((~BCo) & BCu)
            Eso = BCo ⊻ ((~BCu) & BCa)
            Esu = BCu ⊻ ((~BCa) & BCe)

            BCa = Eba ⊻ Ega ⊻ Eka ⊻ Ema ⊻ Esa
            BCe = Ebe ⊻ Ege ⊻ Eke ⊻ Eme ⊻ Ese
            BCi = Ebi ⊻ Egi ⊻ Eki ⊻ Emi ⊻ Esi
            BCo = Ebo ⊻ Ego ⊻ Eko ⊻ Emo ⊻ Eso
            BCu = Ebu ⊻ Egu ⊻ Eku ⊻ Emu ⊻ Esu

            Da = BCu ⊻ rotl64(BCe, 1)
            De = BCa ⊻ rotl64(BCi, 1)
            Di = BCe ⊻ rotl64(BCo, 1)
            Do = BCi ⊻ rotl64(BCu, 1)
            Du = BCo ⊻ rotl64(BCa, 1)

            Eba ⊻= Da
            BCa = Eba
            Ege ⊻= De
            BCe = rotl64(Ege, 44)
            Eki ⊻= Di
            BCi = rotl64(Eki, 43)
            Emo ⊻= Do
            BCo = rotl64(Emo, 21)
            Esu ⊻= Du
            BCu = rotl64(Esu, 14)
            Aba = BCa ⊻ ((~BCe) & BCi)
            Aba ⊻= KECCAKF_RNDC[round+1]
            Abe = BCe ⊻ ((~BCi) & BCo)
            Abi = BCi ⊻ ((~BCo) & BCu)
            Abo = BCo ⊻ ((~BCu) & BCa)
            Abu = BCu ⊻ ((~BCa) & BCe)

            Ebo ⊻= Do
            BCa = rotl64(Ebo, 28)
            Egu ⊻= Du
            BCe = rotl64(Egu, 20)
            Eka ⊻= Da
            BCi = rotl64(Eka, 3)
            Eme ⊻= De
            BCo = rotl64(Eme, 45)
            Esi ⊻= Di
            BCu = rotl64(Esi, 61)
            Aga = BCa ⊻ ((~BCe) & BCi)
            Age = BCe ⊻ ((~BCi) & BCo)
            Agi = BCi ⊻ ((~BCo) & BCu)
            Ago = BCo ⊻ ((~BCu) & BCa)
            Agu = BCu ⊻ ((~BCa) & BCe)

            Ebe ⊻= De
            BCa = rotl64(Ebe, 1)
            Egi ⊻= Di
            BCe = rotl64(Egi, 6)
            Eko ⊻= Do
            BCi = rotl64(Eko, 25)
            Emu ⊻= Du
            BCo = rotl64(Emu, 8)
            Esa ⊻= Da
            BCu = rotl64(Esa, 18)
            Aka = BCa ⊻ ((~BCe) & BCi)
            Ake = BCe ⊻ ((~BCi) & BCo)
            Aki = BCi ⊻ ((~BCo) & BCu)
            Ako = BCo ⊻ ((~BCu) & BCa)
            Aku = BCu ⊻ ((~BCa) & BCe)

            Ebu ⊻= Du
            BCa = rotl64(Ebu, 27)
            Ega ⊻= Da
            BCe = rotl64(Ega, 36)
            Eke ⊻= De
            BCi = rotl64(Eke, 10)
            Emi ⊻= Di
            BCo = rotl64(Emi, 15)
            Eso ⊻= Do
            BCu = rotl64(Eso, 56)
            Ama = BCa ⊻ ((~BCe) & BCi)
            Ame = BCe ⊻ ((~BCi) & BCo)
            Ami = BCi ⊻ ((~BCo) & BCu)
            Amo = BCo ⊻ ((~BCu) & BCa)
            Amu = BCu ⊻ ((~BCa) & BCe)

            Ebi ⊻= Di
            BCa = rotl64(Ebi, 62)
            Ego ⊻= Do
            BCe = rotl64(Ego, 55)
            Eku ⊻= Du
            BCi = rotl64(Eku, 39)
            Ema ⊻= Da
            BCo = rotl64(Ema, 41)
            Ese ⊻= De
            BCu = rotl64(Ese, 2)
            Asa = BCa ⊻ ((~BCe) & BCi)
            Ase = BCe ⊻ ((~BCi) & BCo)
            Asi = BCi ⊻ ((~BCo) & BCu)
            Aso = BCo ⊻ ((~BCu) & BCa)
            Asu = BCu ⊻ ((~BCa) & BCe)
        end

        st[1] = Aba;
        st[2] = Abe;
        st[3] = Abi;
        st[4] = Abo;
        st[5] = Abu
        st[6] = Aga;
        st[7] = Age;
        st[8] = Agi;
        st[9] = Ago;
        st[10] = Agu
        st[11] = Aka;
        st[12] = Ake;
        st[13] = Aki;
        st[14] = Ako;
        st[15] = Aku
        st[16] = Ama;
        st[17] = Ame;
        st[18] = Ami;
        st[19] = Amo;
        st[20] = Amu
        st[21] = Asa;
        st[22] = Ase;
        st[23] = Asi;
        st[24] = Aso;
        st[25] = Asu
    end

    return st
end

function keccak_f1600!(st::AbstractVector{UInt64})
    bc = Vector{UInt64}(undef, 5)
    return keccak_f1600!(st, bc)
end

Base.@propagate_inbounds @inline function load_u64_le(
    bytes::AbstractVector{UInt8},
    pos::Int,
)::UInt64
    @inbounds return UInt64(bytes[pos]) | (UInt64(bytes[pos+1]) << 8) | (UInt64(bytes[pos+2]) << 16) |
                     (UInt64(bytes[pos+3]) << 24) | (UInt64(bytes[pos+4]) << 32) |
                     (UInt64(bytes[pos+5]) << 40) | (UInt64(bytes[pos+6]) << 48) |
                     (UInt64(bytes[pos+7]) << 56)
end

Base.@propagate_inbounds @inline function load_u64_le(
    bytes::Vector{UInt8},
    pos::Int,
)::UInt64
    GC.@preserve bytes begin
        return Base.ltoh(unsafe_load(Ptr{UInt64}(pointer(bytes, pos))))
    end
end

Base.@propagate_inbounds @inline function store_u64_le!(
    out::AbstractVector{UInt8},
    pos::Int,
    x::UInt64,
)
    @inbounds begin
        out[pos] = UInt8(x & 0xff)
        out[pos+1] = UInt8((x >> 8) & 0xff)
        out[pos+2] = UInt8((x >> 16) & 0xff)
        out[pos+3] = UInt8((x >> 24) & 0xff)
        out[pos+4] = UInt8((x >> 32) & 0xff)
        out[pos+5] = UInt8((x >> 40) & 0xff)
        out[pos+6] = UInt8((x >> 48) & 0xff)
        out[pos+7] = UInt8((x >> 56) & 0xff)
    end
    return out
end

Base.@propagate_inbounds @inline function store_u64_le!(
    out::Vector{UInt8},
    pos::Int,
    x::UInt64,
)
    GC.@preserve out begin
        unsafe_store!(Ptr{UInt64}(pointer(out, pos)), Base.htol(x))
    end
    return out
end

@inline function aarch64_load_u64x2_le(bytes::AbstractVector{UInt8}, pos::Int)
    return aarch64_u64x2(load_u64_le(bytes, pos), load_u64_le(bytes, pos + 8))
end

@inline function aarch64_store_u64x2_le!(
    out::AbstractVector{UInt8},
    pos::Int,
    v::AArch64U64x2,
)
    store_u64_le!(out, pos, v[1])
    store_u64_le!(out, pos + 8, v[2])
    return out
end

@inline function aarch64_load_u32x4_le(bytes::AbstractVector{UInt8}, pos::Int)
    return aarch64_u32x4(
        load_u32_le(bytes, pos),
        load_u32_le(bytes, pos + 4),
        load_u32_le(bytes, pos + 8),
        load_u32_le(bytes, pos + 12),
    )
end

@inline function aarch64_store_u32x4_le!(
    out::AbstractVector{UInt8},
    pos::Int,
    v::AArch64U32x4,
)
    store_u32_le!(out, pos, v[1])
    store_u32_le!(out, pos + 4, v[2])
    store_u32_le!(out, pos + 8, v[3])
    store_u32_le!(out, pos + 12, v[4])
    return out
end

@inline function aarch64_rotl_u64x2(v::AArch64U64x2, n::Int)
    return aarch64_u64x2(bitrotate(v[1], n), bitrotate(v[2], n))
end

@inline function aarch64_llvm_add64(
    a::AArch64LLVMU64x2,
    b::AArch64LLVMU64x2,
)::AArch64LLVMU64x2
    return Base.llvmcall(
        """
        %res = add <2 x i64> %0, %1
        ret <2 x i64> %res
        """,
        AArch64LLVMU64x2,
        Tuple{AArch64LLVMU64x2,AArch64LLVMU64x2},
        a,
        b,
    )
end

@inline function aarch64_llvm_xor64(
    a::AArch64LLVMU64x2,
    b::AArch64LLVMU64x2,
)::AArch64LLVMU64x2
    return Base.llvmcall(
        """
        %res = xor <2 x i64> %0, %1
        ret <2 x i64> %res
        """,
        AArch64LLVMU64x2,
        Tuple{AArch64LLVMU64x2,AArch64LLVMU64x2},
        a,
        b,
    )
end

@inline function aarch64_llvm_load64(
    words::Vector{UInt64},
    pos::Int,
)::AArch64LLVMU64x2
    GC.@preserve words begin
        return unsafe_load(Ptr{AArch64LLVMU64x2}(pointer(words, pos)))
    end
end

@inline function aarch64_llvm_load64(
    words::AbstractVector{UInt64},
    pos::Int,
)::AArch64LLVMU64x2
    return aarch64_llvm_u64x2(words[pos], words[pos + 1])
end

@inline function aarch64_llvm_store64!(
    out::Vector{UInt64},
    pos::Int,
    v::AArch64LLVMU64x2,
)
    GC.@preserve out begin
        unsafe_store!(Ptr{AArch64LLVMU64x2}(pointer(out, pos)), v)
    end
    return out
end

@inline function aarch64_llvm_store64!(
    out::AbstractVector{UInt64},
    pos::Int,
    v::AArch64LLVMU64x2,
)
    a, b = aarch64_llvm_extract_u64x2(v)
    @inbounds begin
        out[pos] = a
        out[pos + 1] = b
    end
    return out
end

@inline function aarch64_expand_blake_midstate_nonce_4way(
    scratch,
    start_nonce::UInt32,
)
    scratch.blake_m[4]
    return aarch64_u32x4(
        start_nonce,
        start_nonce + UInt32(1),
        start_nonce + UInt32(2),
        start_nonce + UInt32(3),
    )
end

@inline function u32x8_to_u64x4!(
    out::AbstractVector{UInt64},
    words::AbstractVector{UInt32},
)
    @inbounds for i = 0:3
        lo = UInt64(words[2 * i + 1])
        hi = UInt64(words[2 * i + 2]) << 32
        out[i+1] = lo | hi
    end
    return out
end

@inline function u64x4_to_u32x8!(
    out::AbstractVector{UInt32},
    lanes::AbstractVector{UInt64},
)
    @inbounds for i = 0:3
        lane = lanes[i+1]
        out[2 * i + 1] = UInt32(lane & UInt64(0xffff_ffff))
        out[2 * i + 2] = UInt32((lane >> 32) & UInt64(0xffff_ffff))
    end
    return out
end

@inline function u32x8_to_bytes32!(
    out::AbstractVector{UInt8},
    words::AbstractVector{UInt32},
)
    @inbounds for i = 0:7
        store_u32_le!(out, 4 * i + 1, words[i+1])
    end
    return out
end

@inline function u64x4_to_bytes32!(
    out::AbstractVector{UInt8},
    words::AbstractVector{UInt64},
)
    return store_first32_u64_le!(out, words)
end

@inline function u64x4_to_bytes32!(
    out::Vector{UInt8},
    words::Vector{UInt64},
)
    GC.@preserve out words begin
        unsafe_copyto!(pointer(out), Ptr{UInt8}(pointer(words)), 32)
    end
    return out
end

function load_le_words(
    ::Type{T},
    bytes::AbstractVector{UInt8},
    pos::Int,
    count::Int,
)::Vector{T} where {T<:Unsigned}
    word_bytes = sizeof(T)
    out = Vector{T}(undef, count)
    @inbounds for i in eachindex(out)
        base = pos + word_bytes * (i - 1)
        x = zero(T)
        for j = 0:(word_bytes-1)
            x |= T(bytes[base+j]) << (8 * j)
        end
        out[i] = x
    end
    return out
end

@inline function bytes32_to_u64x4!(
    out_words::AbstractVector{UInt64},
    bytes::AbstractVector{UInt8},
)
    @inbounds begin
        out_words[1] = load_u64_le(bytes, 1)
        out_words[2] = load_u64_le(bytes, 9)
        out_words[3] = load_u64_le(bytes, 17)
        out_words[4] = load_u64_le(bytes, 25)
    end
    return out_words
end

@inline function bytes32_to_u64x4!(
    out_words::Vector{UInt64},
    bytes::Vector{UInt8},
)
    GC.@preserve out_words bytes begin
        unsafe_copyto!(Ptr{UInt8}(pointer(out_words)), pointer(bytes), 32)
    end
    return out_words
end

function store_le_words(words::AbstractVector{T})::Vector{UInt8} where {T<:Unsigned}
    word_bytes = sizeof(T)
    out = Vector{UInt8}(undef, word_bytes * length(words))
    @inbounds for i in eachindex(words)
        x = words[i]
        base = word_bytes * (i - 1) + 1
        for j = 0:(word_bytes-1)
            out[base+j] = UInt8((x >> (8 * j)) & 0xff)
        end
    end
    return out
end

function keccak256_32_to_32(x::AbstractVector{UInt8})::Vector{UInt8}
    # @assert length(x) == 32

    # Keccak-256: capacity = 512, rate = 1088 bits = 136 bytes
    rate_bytes = 136
    st = fill(UInt64(0), 25)

    block = fill(UInt8(0), rate_bytes)
    copyto!(block, 1, x, 1, 32)

    # Keccak-256 domain suffix is 0x01, not SHA3's 0x06
    block[33] ⊻= 0x01
    block[136] ⊻= 0x80

    for lane = 0:16
        pos = 8 * lane + 1
        st[lane+1] ⊻= load_u64_le(block, pos)
    end

    keccak_f1600!(st)

    out = Vector{UInt8}(undef, 32)
    store_u64_le!(out, 1, st[1])
    store_u64_le!(out, 9, st[2])
    store_u64_le!(out, 17, st[3])
    store_u64_le!(out, 25, st[4])
    return out
end

function keccak256_32_to_32!(out::AbstractVector{UInt8}, x::AbstractVector{UInt8}, scratch)
    # @assert length(out) == 32
    # @assert length(x) == 32

    st = scratch.keccak_state
    bc = scratch.keccak_bc
    fill!(st, UInt64(0))

    @inbounds for lane = 0:3
        pos = 8 * lane + 1
        st[lane+1] = load_u64_le(x, pos)
    end
    st[5] ⊻= UInt64(0x01)
    st[17] ⊻= UInt64(0x80) << 56

    keccak_f1600_lane_fast!(st, bc)

    store_u64_le!(out, 1, st[1])
    store_u64_le!(out, 9, st[2])
    store_u64_le!(out, 17, st[3])
    store_u64_le!(out, 25, st[4])
    return out
end

@inline function keccak256_u64x4_to_u64x4!(
    out::AbstractVector{UInt64},
    x::AbstractVector{UInt64},
    scratch,
)
    st = scratch.keccak_state
    bc = scratch.keccak_bc
    fill!(st, UInt64(0))

    @inbounds begin
        st[1] = x[1]
        st[2] = x[2]
        st[3] = x[3]
        st[4] = x[4]
    end
    st[5] ⊻= UInt64(0x01)
    st[17] ⊻= UInt64(0x80) << 56

    keccak_f1600_lane_fast!(st, bc)

    @inbounds for i = 1:4
        out[i] = st[i]
    end
    return out
end

@inline function rotl32(x::UInt32, n::Int)
    return bitrotate(x, n)
end

@inline function rotl32(x::CubeHashU32x2, n::Int)
    return bitrotate(x, n)
end

@inline function cubehash_llvm_u32x4(
    a::UInt32,
    b::UInt32,
    c::UInt32,
    d::UInt32,
)::CubeHashLLVMU32x4
    return (
        VecElement(a),
        VecElement(b),
        VecElement(c),
        VecElement(d),
    )
end

@inline function cubehash_llvm_add32(
    a::CubeHashLLVMU32x4,
    b::CubeHashLLVMU32x4,
)::CubeHashLLVMU32x4
    return Base.llvmcall(
        """
        %res = add <4 x i32> %0, %1
        ret <4 x i32> %res
        """,
        CubeHashLLVMU32x4,
        Tuple{CubeHashLLVMU32x4,CubeHashLLVMU32x4},
        a,
        b,
    )
end

@inline function cubehash_llvm_xor(
    a::CubeHashLLVMU32x4,
    b::CubeHashLLVMU32x4,
)::CubeHashLLVMU32x4
    return Base.llvmcall(
        """
        %res = xor <4 x i32> %0, %1
        ret <4 x i32> %res
        """,
        CubeHashLLVMU32x4,
        Tuple{CubeHashLLVMU32x4,CubeHashLLVMU32x4},
        a,
        b,
    )
end

@inline function cubehash_llvm_rol7(v::CubeHashLLVMU32x4)::CubeHashLLVMU32x4
    return Base.llvmcall(
        """
        %shl = shl <4 x i32> %0, <i32 7, i32 7, i32 7, i32 7>
        %shr = lshr <4 x i32> %0, <i32 25, i32 25, i32 25, i32 25>
        %res = or <4 x i32> %shl, %shr
        ret <4 x i32> %res
        """,
        CubeHashLLVMU32x4,
        Tuple{CubeHashLLVMU32x4},
        v,
    )
end

@inline function cubehash_llvm_rol11(v::CubeHashLLVMU32x4)::CubeHashLLVMU32x4
    return Base.llvmcall(
        """
        %shl = shl <4 x i32> %0, <i32 11, i32 11, i32 11, i32 11>
        %shr = lshr <4 x i32> %0, <i32 21, i32 21, i32 21, i32 21>
        %res = or <4 x i32> %shl, %shr
        ret <4 x i32> %res
        """,
        CubeHashLLVMU32x4,
        Tuple{CubeHashLLVMU32x4},
        v,
    )
end

@inline function cubehash_llvm_swap64(v::CubeHashLLVMU32x4)::CubeHashLLVMU32x4
    return Base.llvmcall(
        """
        %res = shufflevector <4 x i32> %0, <4 x i32> undef,
                             <4 x i32> <i32 2, i32 3, i32 0, i32 1>
        ret <4 x i32> %res
        """,
        CubeHashLLVMU32x4,
        Tuple{CubeHashLLVMU32x4},
        v,
    )
end

@inline function cubehash_llvm_swap64_32(v::CubeHashLLVMU32x4)::CubeHashLLVMU32x4
    return Base.llvmcall(
        """
        %res = shufflevector <4 x i32> %0, <4 x i32> undef,
                             <4 x i32> <i32 1, i32 0, i32 3, i32 2>
        ret <4 x i32> %res
        """,
        CubeHashLLVMU32x4,
        Tuple{CubeHashLLVMU32x4},
        v,
    )
end

@inline function cubehash_llvm_store32!(
    out::Vector{UInt8},
    pos::Int,
    v::CubeHashLLVMU32x4,
)
    GC.@preserve out begin
        unsafe_store!(Ptr{CubeHashLLVMU32x4}(pointer(out, pos)), v)
    end
    return out
end

@inline function cubehash_llvm_words_to_u64pair(v::CubeHashLLVMU32x4)
    return (
        UInt64(getfield(v, 1).value) | (UInt64(getfield(v, 2).value) << 32),
        UInt64(getfield(v, 3).value) | (UInt64(getfield(v, 4).value) << 32),
    )
end

@inline function cubehash_llvm_load32(
    bytes::Vector{UInt8},
    pos::Int,
)::CubeHashLLVMU32x4
    GC.@preserve bytes begin
        return unsafe_load(Ptr{CubeHashLLVMU32x4}(pointer(bytes, pos)))
    end
end

@inline function cubehash_llvm_load32(
    bytes::AbstractVector{UInt8},
    pos::Int,
)::CubeHashLLVMU32x4
    return cubehash_llvm_u32x4(
        load_u32_le(bytes, pos),
        load_u32_le(bytes, pos + 4),
        load_u32_le(bytes, pos + 8),
        load_u32_le(bytes, pos + 12),
    )
end

@inline function cubehash_llvm_load64(
    words::Vector{UInt64},
    pos::Int,
)::CubeHashLLVMU32x4
    GC.@preserve words begin
        return unsafe_load(Ptr{CubeHashLLVMU32x4}(pointer(words, pos)))
    end
end

@inline function cubehash_llvm_load64(
    words::AbstractVector{UInt64},
    pos::Int,
)::CubeHashLLVMU32x4
    m0 = words[pos]
    m1 = words[pos + 1]
    return cubehash_llvm_u32x4(
        UInt32(m0 & UInt64(0xffff_ffff)),
        UInt32((m0 >> 32) & UInt64(0xffff_ffff)),
        UInt32(m1 & UInt64(0xffff_ffff)),
        UInt32((m1 >> 32) & UInt64(0xffff_ffff)),
    )
end

@inline function cubehash_llvm_store64!(
    out::Vector{UInt64},
    pos::Int,
    v::CubeHashLLVMU32x4,
)
    GC.@preserve out begin
        unsafe_store!(Ptr{CubeHashLLVMU32x4}(pointer(out, pos)), v)
    end
    return out
end

function build_cubehash_u64x4_fused_aarch64_kernel_ir()
    vec_ty = "<4 x i32>"
    io = IOBuffer()

    function emit_rot!(name::AbstractString, src::AbstractString, lhs::Int, rhs::Int)
        lhs_vec = "<i32 $lhs, i32 $lhs, i32 $lhs, i32 $lhs>"
        rhs_vec = "<i32 $rhs, i32 $rhs, i32 $rhs, i32 $rhs>"
        println(io, "  %$(name)_shl = shl $vec_ty $src, $lhs_vec")
        println(io, "  %$(name)_shr = lshr $vec_ty $src, $rhs_vec")
        println(io, "  %$name = or $vec_ty %$(name)_shl, %$(name)_shr")
    end

    function emit_shuffle!(name::AbstractString, src::AbstractString, idxs::NTuple{4,Int})
        mask = "<i32 $(idxs[1]), i32 $(idxs[2]), i32 $(idxs[3]), i32 $(idxs[4])>"
        println(io, "  %$name = shufflevector $vec_ty $src, $vec_ty undef, $vec_ty $mask")
    end

    function emit_roundpair!(tag::AbstractString, state::NTuple{8,String})
        for (dst, a, b) in ((4, 1, 5), (5, 2, 6), (6, 3, 7), (7, 4, 8))
            println(io, "  %$(tag)_add$(dst)_0 = add $vec_ty $(state[a]), $(state[b])")
        end

        emit_rot!("$(tag)_rol7_t0", state[3], 7, 25)
        emit_rot!("$(tag)_rol7_t1", state[4], 7, 25)
        emit_rot!("$(tag)_rol7_x2", state[1], 7, 25)
        emit_rot!("$(tag)_rol7_x3", state[2], 7, 25)

        println(io, "  %$(tag)_mid0 = xor $vec_ty %$(tag)_rol7_t0, %$(tag)_add4_0")
        println(io, "  %$(tag)_mid1 = xor $vec_ty %$(tag)_rol7_t1, %$(tag)_add5_0")
        println(io, "  %$(tag)_mid2 = xor $vec_ty %$(tag)_rol7_x2, %$(tag)_add6_0")
        println(io, "  %$(tag)_mid3 = xor $vec_ty %$(tag)_rol7_x3, %$(tag)_add7_0")

        emit_shuffle!("$(tag)_sw4", "%$(tag)_add4_0", (2, 3, 0, 1))
        emit_shuffle!("$(tag)_sw5", "%$(tag)_add5_0", (2, 3, 0, 1))
        emit_shuffle!("$(tag)_sw6", "%$(tag)_add6_0", (2, 3, 0, 1))
        emit_shuffle!("$(tag)_sw7", "%$(tag)_add7_0", (2, 3, 0, 1))

        for (dst, a, b) in (
            ("$(tag)_add4_1", "$(tag)_mid0", "$(tag)_sw4"),
            ("$(tag)_add5_1", "$(tag)_mid1", "$(tag)_sw5"),
            ("$(tag)_add6_1", "$(tag)_mid2", "$(tag)_sw6"),
            ("$(tag)_add7_1", "$(tag)_mid3", "$(tag)_sw7"),
        )
            println(io, "  %$dst = add $vec_ty %$a, %$b")
        end

        emit_rot!("$(tag)_rol11_t0", "%$(tag)_mid1", 11, 21)
        emit_rot!("$(tag)_rol11_x1", "%$(tag)_mid0", 11, 21)
        emit_rot!("$(tag)_rol11_t1", "%$(tag)_mid3", 11, 21)
        emit_rot!("$(tag)_rol11_x3", "%$(tag)_mid2", 11, 21)

        out = (
            "%$(tag)_x0",
            "%$(tag)_x1",
            "%$(tag)_x2",
            "%$(tag)_x3",
            "%$(tag)_x4",
            "%$(tag)_x5",
            "%$(tag)_x6",
            "%$(tag)_x7",
        )
        println(io, "  $(out[1]) = xor $vec_ty %$(tag)_rol11_t0, %$(tag)_add4_1")
        println(io, "  $(out[2]) = xor $vec_ty %$(tag)_rol11_x1, %$(tag)_add5_1")
        println(io, "  $(out[3]) = xor $vec_ty %$(tag)_rol11_t1, %$(tag)_add6_1")
        println(io, "  $(out[4]) = xor $vec_ty %$(tag)_rol11_x3, %$(tag)_add7_1")

        emit_shuffle!("$(tag)_x4", "%$(tag)_add4_1", (1, 0, 3, 2))
        emit_shuffle!("$(tag)_x5", "%$(tag)_add5_1", (1, 0, 3, 2))
        emit_shuffle!("$(tag)_x6", "%$(tag)_add6_1", (1, 0, 3, 2))
        emit_shuffle!("$(tag)_x7", "%$(tag)_add7_1", (1, 0, 3, 2))
        return out
    end

    state = ("%1", "%2", "%3", "%4", "%5", "%6", "%7", "%8")
    for round = 1:16
        state = emit_roundpair!("r" * lpad(string(round), 3, '0'), state)
    end
    println(io, "  %pad_x0 = xor $vec_ty $(state[1]), <i32 128, i32 0, i32 0, i32 0>")
    state = ("%pad_x0", state[2], state[3], state[4], state[5], state[6], state[7], state[8])
    for round = 17:32
        state = emit_roundpair!("r" * lpad(string(round), 3, '0'), state)
    end
    println(io, "  %fin_x7 = xor $vec_ty $(state[8]), <i32 0, i32 0, i32 0, i32 1>")
    state = (state[1], state[2], state[3], state[4], state[5], state[6], state[7], "%fin_x7")
    for round = 33:192
        state = emit_roundpair!("r" * lpad(string(round), 3, '0'), state)
    end

    println(io, "  %out4 = bitcast i64* %0 to $vec_ty*")
    println(io, "  store $vec_ty $(state[1]), $vec_ty* %out4")
    println(io, "  %out4_1 = getelementptr inbounds $vec_ty, $vec_ty* %out4, i64 1")
    println(io, "  store $vec_ty $(state[2]), $vec_ty* %out4_1")
    println(io, "  ret void")

    return String(take!(io))
end

const CUBEHASH_U64X4_FUSED_AARCH64_KERNEL_IR = build_cubehash_u64x4_fused_aarch64_kernel_ir()

@generated function cubehash256_u64x4_fused_aarch64_kernel!(
    out::Ptr{UInt64},
    x0::CubeHashLLVMU32x4,
    x1::CubeHashLLVMU32x4,
    x2::CubeHashLLVMU32x4,
    x3::CubeHashLLVMU32x4,
    x4::CubeHashLLVMU32x4,
    x5::CubeHashLLVMU32x4,
    x6::CubeHashLLVMU32x4,
    x7::CubeHashLLVMU32x4,
)
    ir = QuoteNode(CUBEHASH_U64X4_FUSED_AARCH64_KERNEL_IR)
    return quote
        Base.llvmcall(
            $ir,
            Cvoid,
            Tuple{
                Ptr{UInt64},
                CubeHashLLVMU32x4,
                CubeHashLLVMU32x4,
                CubeHashLLVMU32x4,
                CubeHashLLVMU32x4,
                CubeHashLLVMU32x4,
                CubeHashLLVMU32x4,
                CubeHashLLVMU32x4,
                CubeHashLLVMU32x4,
            },
            out,
            x0,
            x1,
            x2,
            x3,
            x4,
            x5,
            x6,
            x7,
        )
        out
    end
end

@inline function cubehash_transform_llvm(
    x0::CubeHashLLVMU32x4,
    x1::CubeHashLLVMU32x4,
    x2::CubeHashLLVMU32x4,
    x3::CubeHashLLVMU32x4,
    x4::CubeHashLLVMU32x4,
    x5::CubeHashLLVMU32x4,
    x6::CubeHashLLVMU32x4,
    x7::CubeHashLLVMU32x4,
)
    Base.Cartesian.@nexprs 16 _ -> begin
        x4 = cubehash_llvm_add32(x0, x4)
        x5 = cubehash_llvm_add32(x1, x5)
        x6 = cubehash_llvm_add32(x2, x6)
        x7 = cubehash_llvm_add32(x3, x7)
        t0 = cubehash_llvm_rol7(x2)
        t1 = cubehash_llvm_rol7(x3)
        x2 = cubehash_llvm_rol7(x0)
        x3 = cubehash_llvm_rol7(x1)
        x0 = cubehash_llvm_xor(t0, x4)
        x1 = cubehash_llvm_xor(t1, x5)
        x2 = cubehash_llvm_xor(x2, x6)
        x3 = cubehash_llvm_xor(x3, x7)
        x4 = cubehash_llvm_swap64(x4)
        x5 = cubehash_llvm_swap64(x5)
        x6 = cubehash_llvm_swap64(x6)
        x7 = cubehash_llvm_swap64(x7)

        x4 = cubehash_llvm_add32(x0, x4)
        x5 = cubehash_llvm_add32(x1, x5)
        x6 = cubehash_llvm_add32(x2, x6)
        x7 = cubehash_llvm_add32(x3, x7)
        t0 = cubehash_llvm_rol11(x1)
        x1 = cubehash_llvm_rol11(x0)
        t1 = cubehash_llvm_rol11(x3)
        x3 = cubehash_llvm_rol11(x2)
        x0 = cubehash_llvm_xor(t0, x4)
        x1 = cubehash_llvm_xor(x1, x5)
        x2 = cubehash_llvm_xor(t1, x6)
        x3 = cubehash_llvm_xor(x3, x7)
        x4 = cubehash_llvm_swap64_32(x4)
        x5 = cubehash_llvm_swap64_32(x5)
        x6 = cubehash_llvm_swap64_32(x6)
        x7 = cubehash_llvm_swap64_32(x7)
    end

    return (x0, x1, x2, x3, x4, x5, x6, x7)
end

function cubehash_rounds!(x::AbstractVector{UInt32})
    # @assert length(x) == 32

    x0,
    x1,
    x2,
    x3,
    x4,
    x5,
    x6,
    x7,
    x8,
    x9,
    xa,
    xb,
    xc,
    xd,
    xe,
    xf,
    xg,
    xh,
    xi,
    xj,
    xk,
    xl,
    xm,
    xn,
    xo,
    xp,
    xq,
    xr,
    xs,
    xt,
    xu,
    xv = x

    @inbounds for _ = 1:8
        xg += x0;
        x0 = rotl32(x0, 7)
        xh += x1;
        x1 = rotl32(x1, 7)
        xi += x2;
        x2 = rotl32(x2, 7)
        xj += x3;
        x3 = rotl32(x3, 7)
        xk += x4;
        x4 = rotl32(x4, 7)
        xl += x5;
        x5 = rotl32(x5, 7)
        xm += x6;
        x6 = rotl32(x6, 7)
        xn += x7;
        x7 = rotl32(x7, 7)
        xo += x8;
        x8 = rotl32(x8, 7)
        xp += x9;
        x9 = rotl32(x9, 7)
        xq += xa;
        xa = rotl32(xa, 7)
        xr += xb;
        xb = rotl32(xb, 7)
        xs += xc;
        xc = rotl32(xc, 7)
        xt += xd;
        xd = rotl32(xd, 7)
        xu += xe;
        xe = rotl32(xe, 7)
        xv += xf;
        xf = rotl32(xf, 7)

        x8 ⊻= xg;
        x9 ⊻= xh;
        xa ⊻= xi;
        xb ⊻= xj
        xc ⊻= xk;
        xd ⊻= xl;
        xe ⊻= xm;
        xf ⊻= xn
        x0 ⊻= xo;
        x1 ⊻= xp;
        x2 ⊻= xq;
        x3 ⊻= xr
        x4 ⊻= xs;
        x5 ⊻= xt;
        x6 ⊻= xu;
        x7 ⊻= xv

        xi += x8;
        x8 = rotl32(x8, 11)
        xj += x9;
        x9 = rotl32(x9, 11)
        xg += xa;
        xa = rotl32(xa, 11)
        xh += xb;
        xb = rotl32(xb, 11)
        xm += xc;
        xc = rotl32(xc, 11)
        xn += xd;
        xd = rotl32(xd, 11)
        xk += xe;
        xe = rotl32(xe, 11)
        xl += xf;
        xf = rotl32(xf, 11)
        xq += x0;
        x0 = rotl32(x0, 11)
        xr += x1;
        x1 = rotl32(x1, 11)
        xo += x2;
        x2 = rotl32(x2, 11)
        xp += x3;
        x3 = rotl32(x3, 11)
        xu += x4;
        x4 = rotl32(x4, 11)
        xv += x5;
        x5 = rotl32(x5, 11)
        xs += x6;
        x6 = rotl32(x6, 11)
        xt += x7;
        x7 = rotl32(x7, 11)

        xc ⊻= xi;
        xd ⊻= xj;
        xe ⊻= xg;
        xf ⊻= xh
        x8 ⊻= xm;
        x9 ⊻= xn;
        xa ⊻= xk;
        xb ⊻= xl
        x4 ⊻= xq;
        x5 ⊻= xr;
        x6 ⊻= xo;
        x7 ⊻= xp
        x0 ⊻= xu;
        x1 ⊻= xv;
        x2 ⊻= xs;
        x3 ⊻= xt

        xj += xc;
        xc = rotl32(xc, 7)
        xi += xd;
        xd = rotl32(xd, 7)
        xh += xe;
        xe = rotl32(xe, 7)
        xg += xf;
        xf = rotl32(xf, 7)
        xn += x8;
        x8 = rotl32(x8, 7)
        xm += x9;
        x9 = rotl32(x9, 7)
        xl += xa;
        xa = rotl32(xa, 7)
        xk += xb;
        xb = rotl32(xb, 7)
        xr += x4;
        x4 = rotl32(x4, 7)
        xq += x5;
        x5 = rotl32(x5, 7)
        xp += x6;
        x6 = rotl32(x6, 7)
        xo += x7;
        x7 = rotl32(x7, 7)
        xv += x0;
        x0 = rotl32(x0, 7)
        xu += x1;
        x1 = rotl32(x1, 7)
        xt += x2;
        x2 = rotl32(x2, 7)
        xs += x3;
        x3 = rotl32(x3, 7)

        x4 ⊻= xj;
        x5 ⊻= xi;
        x6 ⊻= xh;
        x7 ⊻= xg
        x0 ⊻= xn;
        x1 ⊻= xm;
        x2 ⊻= xl;
        x3 ⊻= xk
        xc ⊻= xr;
        xd ⊻= xq;
        xe ⊻= xp;
        xf ⊻= xo
        x8 ⊻= xv;
        x9 ⊻= xu;
        xa ⊻= xt;
        xb ⊻= xs

        xh += x4;
        x4 = rotl32(x4, 11)
        xg += x5;
        x5 = rotl32(x5, 11)
        xj += x6;
        x6 = rotl32(x6, 11)
        xi += x7;
        x7 = rotl32(x7, 11)
        xl += x0;
        x0 = rotl32(x0, 11)
        xk += x1;
        x1 = rotl32(x1, 11)
        xn += x2;
        x2 = rotl32(x2, 11)
        xm += x3;
        x3 = rotl32(x3, 11)
        xp += xc;
        xc = rotl32(xc, 11)
        xo += xd;
        xd = rotl32(xd, 11)
        xr += xe;
        xe = rotl32(xe, 11)
        xq += xf;
        xf = rotl32(xf, 11)
        xt += x8;
        x8 = rotl32(x8, 11)
        xs += x9;
        x9 = rotl32(x9, 11)
        xv += xa;
        xa = rotl32(xa, 11)
        xu += xb;
        xb = rotl32(xb, 11)

        x0 ⊻= xh;
        x1 ⊻= xg;
        x2 ⊻= xj;
        x3 ⊻= xi
        x4 ⊻= xl;
        x5 ⊻= xk;
        x6 ⊻= xn;
        x7 ⊻= xm
        x8 ⊻= xp;
        x9 ⊻= xo;
        xa ⊻= xr;
        xb ⊻= xq
        xc ⊻= xt;
        xd ⊻= xs;
        xe ⊻= xv;
        xf ⊻= xu
    end

    @inbounds begin
        x[1] = x0;
        x[2] = x1;
        x[3] = x2;
        x[4] = x3
        x[5] = x4;
        x[6] = x5;
        x[7] = x6;
        x[8] = x7
        x[9] = x8;
        x[10] = x9;
        x[11] = xa;
        x[12] = xb
        x[13] = xc;
        x[14] = xd;
        x[15] = xe;
        x[16] = xf
        x[17] = xg;
        x[18] = xh;
        x[19] = xi;
        x[20] = xj
        x[21] = xk;
        x[22] = xl;
        x[23] = xm;
        x[24] = xn
        x[25] = xo;
        x[26] = xp;
        x[27] = xq;
        x[28] = xr
        x[29] = xs;
        x[30] = xt;
        x[31] = xu;
        x[32] = xv
    end
    return x
end

function cubehash_rounds_fast!(x::AbstractVector{UInt32})
    # @assert length(x) == 32

    x0,
    x1,
    x2,
    x3,
    x4,
    x5,
    x6,
    x7,
    x8,
    x9,
    xa,
    xb,
    xc,
    xd,
    xe,
    xf,
    xg,
    xh,
    xi,
    xj,
    xk,
    xl,
    xm,
    xn,
    xo,
    xp,
    xq,
    xr,
    xs,
    xt,
    xu,
    xv = x

    Base.Cartesian.@nexprs 8 _ -> begin
        xg += x0;
        x0 = rotl32(x0, 7)
        xh += x1;
        x1 = rotl32(x1, 7)
        xi += x2;
        x2 = rotl32(x2, 7)
        xj += x3;
        x3 = rotl32(x3, 7)
        xk += x4;
        x4 = rotl32(x4, 7)
        xl += x5;
        x5 = rotl32(x5, 7)
        xm += x6;
        x6 = rotl32(x6, 7)
        xn += x7;
        x7 = rotl32(x7, 7)
        xo += x8;
        x8 = rotl32(x8, 7)
        xp += x9;
        x9 = rotl32(x9, 7)
        xq += xa;
        xa = rotl32(xa, 7)
        xr += xb;
        xb = rotl32(xb, 7)
        xs += xc;
        xc = rotl32(xc, 7)
        xt += xd;
        xd = rotl32(xd, 7)
        xu += xe;
        xe = rotl32(xe, 7)
        xv += xf;
        xf = rotl32(xf, 7)

        x8 ⊻= xg;
        x9 ⊻= xh;
        xa ⊻= xi;
        xb ⊻= xj
        xc ⊻= xk;
        xd ⊻= xl;
        xe ⊻= xm;
        xf ⊻= xn
        x0 ⊻= xo;
        x1 ⊻= xp;
        x2 ⊻= xq;
        x3 ⊻= xr
        x4 ⊻= xs;
        x5 ⊻= xt;
        x6 ⊻= xu;
        x7 ⊻= xv

        xi += x8;
        x8 = rotl32(x8, 11)
        xj += x9;
        x9 = rotl32(x9, 11)
        xg += xa;
        xa = rotl32(xa, 11)
        xh += xb;
        xb = rotl32(xb, 11)
        xm += xc;
        xc = rotl32(xc, 11)
        xn += xd;
        xd = rotl32(xd, 11)
        xk += xe;
        xe = rotl32(xe, 11)
        xl += xf;
        xf = rotl32(xf, 11)
        xq += x0;
        x0 = rotl32(x0, 11)
        xr += x1;
        x1 = rotl32(x1, 11)
        xo += x2;
        x2 = rotl32(x2, 11)
        xp += x3;
        x3 = rotl32(x3, 11)
        xu += x4;
        x4 = rotl32(x4, 11)
        xv += x5;
        x5 = rotl32(x5, 11)
        xs += x6;
        x6 = rotl32(x6, 11)
        xt += x7;
        x7 = rotl32(x7, 11)

        xc ⊻= xi;
        xd ⊻= xj;
        xe ⊻= xg;
        xf ⊻= xh
        x8 ⊻= xm;
        x9 ⊻= xn;
        xa ⊻= xk;
        xb ⊻= xl
        x4 ⊻= xq;
        x5 ⊻= xr;
        x6 ⊻= xo;
        x7 ⊻= xp
        x0 ⊻= xu;
        x1 ⊻= xv;
        x2 ⊻= xs;
        x3 ⊻= xt

        xj += xc;
        xc = rotl32(xc, 7)
        xi += xd;
        xd = rotl32(xd, 7)
        xh += xe;
        xe = rotl32(xe, 7)
        xg += xf;
        xf = rotl32(xf, 7)
        xn += x8;
        x8 = rotl32(x8, 7)
        xm += x9;
        x9 = rotl32(x9, 7)
        xl += xa;
        xa = rotl32(xa, 7)
        xk += xb;
        xb = rotl32(xb, 7)
        xr += x4;
        x4 = rotl32(x4, 7)
        xq += x5;
        x5 = rotl32(x5, 7)
        xp += x6;
        x6 = rotl32(x6, 7)
        xo += x7;
        x7 = rotl32(x7, 7)
        xv += x0;
        x0 = rotl32(x0, 7)
        xu += x1;
        x1 = rotl32(x1, 7)
        xt += x2;
        x2 = rotl32(x2, 7)
        xs += x3;
        x3 = rotl32(x3, 7)

        x4 ⊻= xj;
        x5 ⊻= xi;
        x6 ⊻= xh;
        x7 ⊻= xg
        x0 ⊻= xn;
        x1 ⊻= xm;
        x2 ⊻= xl;
        x3 ⊻= xk
        xc ⊻= xr;
        xd ⊻= xq;
        xe ⊻= xp;
        xf ⊻= xo
        x8 ⊻= xv;
        x9 ⊻= xu;
        xa ⊻= xt;
        xb ⊻= xs

        xh += x4;
        x4 = rotl32(x4, 11)
        xg += x5;
        x5 = rotl32(x5, 11)
        xj += x6;
        x6 = rotl32(x6, 11)
        xi += x7;
        x7 = rotl32(x7, 11)
        xl += x0;
        x0 = rotl32(x0, 11)
        xk += x1;
        x1 = rotl32(x1, 11)
        xn += x2;
        x2 = rotl32(x2, 11)
        xm += x3;
        x3 = rotl32(x3, 11)
        xp += xc;
        xc = rotl32(xc, 11)
        xo += xd;
        xd = rotl32(xd, 11)
        xr += xe;
        xe = rotl32(xe, 11)
        xq += xf;
        xf = rotl32(xf, 11)
        xt += x8;
        x8 = rotl32(x8, 11)
        xs += x9;
        x9 = rotl32(x9, 11)
        xv += xa;
        xa = rotl32(xa, 11)
        xu += xb;
        xb = rotl32(xb, 11)

        x0 ⊻= xh;
        x1 ⊻= xg;
        x2 ⊻= xj;
        x3 ⊻= xi
        x4 ⊻= xl;
        x5 ⊻= xk;
        x6 ⊻= xn;
        x7 ⊻= xm
        x8 ⊻= xp;
        x9 ⊻= xo;
        xa ⊻= xr;
        xb ⊻= xq
        xc ⊻= xt;
        xd ⊻= xs;
        xe ⊻= xv;
        xf ⊻= xu
    end

    @inbounds begin
        x[1] = x0;
        x[2] = x1;
        x[3] = x2;
        x[4] = x3
        x[5] = x4;
        x[6] = x5;
        x[7] = x6;
        x[8] = x7
        x[9] = x8;
        x[10] = x9;
        x[11] = xa;
        x[12] = xb
        x[13] = xc;
        x[14] = xd;
        x[15] = xe;
        x[16] = xf
        x[17] = xg;
        x[18] = xh;
        x[19] = xi;
        x[20] = xj
        x[21] = xk;
        x[22] = xl;
        x[23] = xm;
        x[24] = xn
        x[25] = xo;
        x[26] = xp;
        x[27] = xq;
        x[28] = xr
        x[29] = xs;
        x[30] = xt;
        x[31] = xu;
        x[32] = xv
    end
    return x
end

function _cubehash_rounds_fast_words_step_expr()
    return quote
        xg += x0;
        x0 = rotl32(x0, 7)
        xh += x1;
        x1 = rotl32(x1, 7)
        xi += x2;
        x2 = rotl32(x2, 7)
        xj += x3;
        x3 = rotl32(x3, 7)
        xk += x4;
        x4 = rotl32(x4, 7)
        xl += x5;
        x5 = rotl32(x5, 7)
        xm += x6;
        x6 = rotl32(x6, 7)
        xn += x7;
        x7 = rotl32(x7, 7)
        xo += x8;
        x8 = rotl32(x8, 7)
        xp += x9;
        x9 = rotl32(x9, 7)
        xq += xa;
        xa = rotl32(xa, 7)
        xr += xb;
        xb = rotl32(xb, 7)
        xs += xc;
        xc = rotl32(xc, 7)
        xt += xd;
        xd = rotl32(xd, 7)
        xu += xe;
        xe = rotl32(xe, 7)
        xv += xf;
        xf = rotl32(xf, 7)

        x8 ⊻= xg;
        x9 ⊻= xh;
        xa ⊻= xi;
        xb ⊻= xj
        xc ⊻= xk;
        xd ⊻= xl;
        xe ⊻= xm;
        xf ⊻= xn
        x0 ⊻= xo;
        x1 ⊻= xp;
        x2 ⊻= xq;
        x3 ⊻= xr
        x4 ⊻= xs;
        x5 ⊻= xt;
        x6 ⊻= xu;
        x7 ⊻= xv

        xi += x8;
        x8 = rotl32(x8, 11)
        xj += x9;
        x9 = rotl32(x9, 11)
        xg += xa;
        xa = rotl32(xa, 11)
        xh += xb;
        xb = rotl32(xb, 11)
        xm += xc;
        xc = rotl32(xc, 11)
        xn += xd;
        xd = rotl32(xd, 11)
        xk += xe;
        xe = rotl32(xe, 11)
        xl += xf;
        xf = rotl32(xf, 11)
        xq += x0;
        x0 = rotl32(x0, 11)
        xr += x1;
        x1 = rotl32(x1, 11)
        xo += x2;
        x2 = rotl32(x2, 11)
        xp += x3;
        x3 = rotl32(x3, 11)
        xu += x4;
        x4 = rotl32(x4, 11)
        xv += x5;
        x5 = rotl32(x5, 11)
        xs += x6;
        x6 = rotl32(x6, 11)
        xt += x7;
        x7 = rotl32(x7, 11)

        xc ⊻= xi;
        xd ⊻= xj;
        xe ⊻= xg;
        xf ⊻= xh
        x8 ⊻= xm;
        x9 ⊻= xn;
        xa ⊻= xk;
        xb ⊻= xl
        x4 ⊻= xq;
        x5 ⊻= xr;
        x6 ⊻= xo;
        x7 ⊻= xp
        x0 ⊻= xu;
        x1 ⊻= xv;
        x2 ⊻= xs;
        x3 ⊻= xt

        xj += xc;
        xc = rotl32(xc, 7)
        xi += xd;
        xd = rotl32(xd, 7)
        xh += xe;
        xe = rotl32(xe, 7)
        xg += xf;
        xf = rotl32(xf, 7)
        xn += x8;
        x8 = rotl32(x8, 7)
        xm += x9;
        x9 = rotl32(x9, 7)
        xl += xa;
        xa = rotl32(xa, 7)
        xk += xb;
        xb = rotl32(xb, 7)
        xr += x4;
        x4 = rotl32(x4, 7)
        xq += x5;
        x5 = rotl32(x5, 7)
        xp += x6;
        x6 = rotl32(x6, 7)
        xo += x7;
        x7 = rotl32(x7, 7)
        xv += x0;
        x0 = rotl32(x0, 7)
        xu += x1;
        x1 = rotl32(x1, 7)
        xt += x2;
        x2 = rotl32(x2, 7)
        xs += x3;
        x3 = rotl32(x3, 7)

        x4 ⊻= xj;
        x5 ⊻= xi;
        x6 ⊻= xh;
        x7 ⊻= xg
        x0 ⊻= xn;
        x1 ⊻= xm;
        x2 ⊻= xl;
        x3 ⊻= xk
        xc ⊻= xr;
        xd ⊻= xq;
        xe ⊻= xp;
        xf ⊻= xo
        x8 ⊻= xv;
        x9 ⊻= xu;
        xa ⊻= xt;
        xb ⊻= xs

        xh += x4;
        x4 = rotl32(x4, 11)
        xg += x5;
        x5 = rotl32(x5, 11)
        xj += x6;
        x6 = rotl32(x6, 11)
        xi += x7;
        x7 = rotl32(x7, 11)
        xl += x0;
        x0 = rotl32(x0, 11)
        xk += x1;
        x1 = rotl32(x1, 11)
        xn += x2;
        x2 = rotl32(x2, 11)
        xm += x3;
        x3 = rotl32(x3, 11)
        xp += xc;
        xc = rotl32(xc, 11)
        xo += xd;
        xd = rotl32(xd, 11)
        xr += xe;
        xe = rotl32(xe, 11)
        xq += xf;
        xf = rotl32(xf, 11)
        xt += x8;
        x8 = rotl32(x8, 11)
        xs += x9;
        x9 = rotl32(x9, 11)
        xv += xa;
        xa = rotl32(xa, 11)
        xu += xb;
        xb = rotl32(xb, 11)

        x0 ⊻= xh;
        x1 ⊻= xg;
        x2 ⊻= xj;
        x3 ⊻= xi
        x4 ⊻= xl;
        x5 ⊻= xk;
        x6 ⊻= xn;
        x7 ⊻= xm
        x8 ⊻= xp;
        x9 ⊻= xo;
        xa ⊻= xr;
        xb ⊻= xq
        xc ⊻= xt;
        xd ⊻= xs;
        xe ⊻= xv;
        xf ⊻= xu
    end
end

function _cubehash_replace_symbols(ex, mapping::Dict{Symbol,Symbol})
    if ex isa Symbol
        return get(mapping, ex, ex)
    elseif ex isa Expr
        return Expr(ex.head, map(arg -> _cubehash_replace_symbols(arg, mapping), ex.args)...)
    else
        return ex
    end
end

function _cubehash_rounds_fast_words_prefixed_step_expr(prefix::Symbol)
    mapping = Dict{Symbol,Symbol}(
        Symbol("x", suffix) => Symbol(prefix, suffix) for
        suffix in (
            "0",
            "1",
            "2",
            "3",
            "4",
            "5",
            "6",
            "7",
            "8",
            "9",
            "a",
            "b",
            "c",
            "d",
            "e",
            "f",
            "g",
            "h",
            "i",
            "j",
            "k",
            "l",
            "m",
            "n",
            "o",
            "p",
            "q",
            "r",
            "s",
            "t",
            "u",
            "v",
        )
    )
    return _cubehash_replace_symbols(_cubehash_rounds_fast_words_step_expr(), mapping)
end

function _cubehash_rounds_2way_fast_words_step_expr()
    return quote
        $(_cubehash_rounds_fast_words_prefixed_step_expr(:a))
        $(_cubehash_rounds_fast_words_prefixed_step_expr(:b))
    end
end

macro cubehash_rounds_fast_words_batch()
    return esc(Expr(:block, (_cubehash_rounds_fast_words_step_expr() for _ = 1:8)...))
end

macro cubehash_rounds_2way_fast_words_batch()
    return esc(Expr(:block, (_cubehash_rounds_2way_fast_words_step_expr() for _ = 1:8)...))
end

@inline function cubehash_rounds_fast_words(
    x0::UInt32,
    x1::UInt32,
    x2::UInt32,
    x3::UInt32,
    x4::UInt32,
    x5::UInt32,
    x6::UInt32,
    x7::UInt32,
    x8::UInt32,
    x9::UInt32,
    xa::UInt32,
    xb::UInt32,
    xc::UInt32,
    xd::UInt32,
    xe::UInt32,
    xf::UInt32,
    xg::UInt32,
    xh::UInt32,
    xi::UInt32,
    xj::UInt32,
    xk::UInt32,
    xl::UInt32,
    xm::UInt32,
    xn::UInt32,
    xo::UInt32,
    xp::UInt32,
    xq::UInt32,
    xr::UInt32,
    xs::UInt32,
    xt::UInt32,
    xu::UInt32,
    xv::UInt32,
)
    Base.Cartesian.@nexprs 8 _ -> begin
        xg += x0;
        x0 = rotl32(x0, 7)
        xh += x1;
        x1 = rotl32(x1, 7)
        xi += x2;
        x2 = rotl32(x2, 7)
        xj += x3;
        x3 = rotl32(x3, 7)
        xk += x4;
        x4 = rotl32(x4, 7)
        xl += x5;
        x5 = rotl32(x5, 7)
        xm += x6;
        x6 = rotl32(x6, 7)
        xn += x7;
        x7 = rotl32(x7, 7)
        xo += x8;
        x8 = rotl32(x8, 7)
        xp += x9;
        x9 = rotl32(x9, 7)
        xq += xa;
        xa = rotl32(xa, 7)
        xr += xb;
        xb = rotl32(xb, 7)
        xs += xc;
        xc = rotl32(xc, 7)
        xt += xd;
        xd = rotl32(xd, 7)
        xu += xe;
        xe = rotl32(xe, 7)
        xv += xf;
        xf = rotl32(xf, 7)

        x8 ⊻= xg;
        x9 ⊻= xh;
        xa ⊻= xi;
        xb ⊻= xj
        xc ⊻= xk;
        xd ⊻= xl;
        xe ⊻= xm;
        xf ⊻= xn
        x0 ⊻= xo;
        x1 ⊻= xp;
        x2 ⊻= xq;
        x3 ⊻= xr
        x4 ⊻= xs;
        x5 ⊻= xt;
        x6 ⊻= xu;
        x7 ⊻= xv

        xi += x8;
        x8 = rotl32(x8, 11)
        xj += x9;
        x9 = rotl32(x9, 11)
        xg += xa;
        xa = rotl32(xa, 11)
        xh += xb;
        xb = rotl32(xb, 11)
        xm += xc;
        xc = rotl32(xc, 11)
        xn += xd;
        xd = rotl32(xd, 11)
        xk += xe;
        xe = rotl32(xe, 11)
        xl += xf;
        xf = rotl32(xf, 11)
        xq += x0;
        x0 = rotl32(x0, 11)
        xr += x1;
        x1 = rotl32(x1, 11)
        xo += x2;
        x2 = rotl32(x2, 11)
        xp += x3;
        x3 = rotl32(x3, 11)
        xu += x4;
        x4 = rotl32(x4, 11)
        xv += x5;
        x5 = rotl32(x5, 11)
        xs += x6;
        x6 = rotl32(x6, 11)
        xt += x7;
        x7 = rotl32(x7, 11)

        xc ⊻= xi;
        xd ⊻= xj;
        xe ⊻= xg;
        xf ⊻= xh
        x8 ⊻= xm;
        x9 ⊻= xn;
        xa ⊻= xk;
        xb ⊻= xl
        x4 ⊻= xq;
        x5 ⊻= xr;
        x6 ⊻= xo;
        x7 ⊻= xp
        x0 ⊻= xu;
        x1 ⊻= xv;
        x2 ⊻= xs;
        x3 ⊻= xt

        xj += xc;
        xc = rotl32(xc, 7)
        xi += xd;
        xd = rotl32(xd, 7)
        xh += xe;
        xe = rotl32(xe, 7)
        xg += xf;
        xf = rotl32(xf, 7)
        xn += x8;
        x8 = rotl32(x8, 7)
        xm += x9;
        x9 = rotl32(x9, 7)
        xl += xa;
        xa = rotl32(xa, 7)
        xk += xb;
        xb = rotl32(xb, 7)
        xr += x4;
        x4 = rotl32(x4, 7)
        xq += x5;
        x5 = rotl32(x5, 7)
        xp += x6;
        x6 = rotl32(x6, 7)
        xo += x7;
        x7 = rotl32(x7, 7)
        xv += x0;
        x0 = rotl32(x0, 7)
        xu += x1;
        x1 = rotl32(x1, 7)
        xt += x2;
        x2 = rotl32(x2, 7)
        xs += x3;
        x3 = rotl32(x3, 7)

        x4 ⊻= xj;
        x5 ⊻= xi;
        x6 ⊻= xh;
        x7 ⊻= xg
        x0 ⊻= xn;
        x1 ⊻= xm;
        x2 ⊻= xl;
        x3 ⊻= xk
        xc ⊻= xr;
        xd ⊻= xq;
        xe ⊻= xp;
        xf ⊻= xo
        x8 ⊻= xv;
        x9 ⊻= xu;
        xa ⊻= xt;
        xb ⊻= xs

        xh += x4;
        x4 = rotl32(x4, 11)
        xg += x5;
        x5 = rotl32(x5, 11)
        xj += x6;
        x6 = rotl32(x6, 11)
        xi += x7;
        x7 = rotl32(x7, 11)
        xl += x0;
        x0 = rotl32(x0, 11)
        xk += x1;
        x1 = rotl32(x1, 11)
        xn += x2;
        x2 = rotl32(x2, 11)
        xm += x3;
        x3 = rotl32(x3, 11)
        xp += xc;
        xc = rotl32(xc, 11)
        xo += xd;
        xd = rotl32(xd, 11)
        xr += xe;
        xe = rotl32(xe, 11)
        xq += xf;
        xf = rotl32(xf, 11)
        xt += x8;
        x8 = rotl32(x8, 11)
        xs += x9;
        x9 = rotl32(x9, 11)
        xv += xa;
        xa = rotl32(xa, 11)
        xu += xb;
        xb = rotl32(xb, 11)

        x0 ⊻= xh;
        x1 ⊻= xg;
        x2 ⊻= xj;
        x3 ⊻= xi
        x4 ⊻= xl;
        x5 ⊻= xk;
        x6 ⊻= xn;
        x7 ⊻= xm
        x8 ⊻= xp;
        x9 ⊻= xo;
        xa ⊻= xr;
        xb ⊻= xq
        xc ⊻= xt;
        xd ⊻= xs;
        xe ⊻= xv;
        xf ⊻= xu
    end

    return (
        x0,
        x1,
        x2,
        x3,
        x4,
        x5,
        x6,
        x7,
        x8,
        x9,
        xa,
        xb,
        xc,
        xd,
        xe,
        xf,
        xg,
        xh,
        xi,
        xj,
        xk,
        xl,
        xm,
        xn,
        xo,
        xp,
        xq,
        xr,
        xs,
        xt,
        xu,
        xv,
    )
end

function cubehash_rounds_2way_fast!(x0::AbstractVector{UInt32}, x1::AbstractVector{UInt32})
    a0,
    a1,
    a2,
    a3,
    a4,
    a5,
    a6,
    a7,
    a8,
    a9,
    aa,
    ab,
    ac,
    ad,
    ae,
    af,
    ag,
    ah,
    ai,
    aj,
    ak,
    al,
    am,
    an,
    ao,
    ap,
    aq,
    ar,
    as,
    at,
    au,
    av = x0

    b0,
    b1,
    b2,
    b3,
    b4,
    b5,
    b6,
    b7,
    b8,
    b9,
    ba,
    bb,
    bc,
    bd,
    be,
    bf,
    bg,
    bh,
    bi,
    bj,
    bk,
    bl,
    bm,
    bn,
    bo,
    bp,
    bq,
    br,
    bs,
    bt,
    bu,
    bv = x1

    @inbounds for _ = 1:8
        ag += a0;
        bg += b0;
        a0 = rotl32(a0, 7)
        b0 = rotl32(b0, 7)
        ah += a1;
        bh += b1;
        a1 = rotl32(a1, 7)
        b1 = rotl32(b1, 7)
        ai += a2;
        bi += b2;
        a2 = rotl32(a2, 7)
        b2 = rotl32(b2, 7)
        aj += a3;
        bj += b3;
        a3 = rotl32(a3, 7)
        b3 = rotl32(b3, 7)
        ak += a4;
        bk += b4;
        a4 = rotl32(a4, 7)
        b4 = rotl32(b4, 7)
        al += a5;
        bl += b5;
        a5 = rotl32(a5, 7)
        b5 = rotl32(b5, 7)
        am += a6;
        bm += b6;
        a6 = rotl32(a6, 7)
        b6 = rotl32(b6, 7)
        an += a7;
        bn += b7;
        a7 = rotl32(a7, 7)
        b7 = rotl32(b7, 7)
        ao += a8;
        bo += b8;
        a8 = rotl32(a8, 7)
        b8 = rotl32(b8, 7)
        ap += a9;
        bp += b9;
        a9 = rotl32(a9, 7)
        b9 = rotl32(b9, 7)
        aq += aa;
        bq += ba;
        aa = rotl32(aa, 7)
        ba = rotl32(ba, 7)
        ar += ab;
        br += bb;
        ab = rotl32(ab, 7)
        bb = rotl32(bb, 7)
        as += ac;
        bs += bc;
        ac = rotl32(ac, 7)
        bc = rotl32(bc, 7)
        at += ad;
        bt += bd;
        ad = rotl32(ad, 7)
        bd = rotl32(bd, 7)
        au += ae;
        bu += be;
        ae = rotl32(ae, 7)
        be = rotl32(be, 7)
        av += af;
        bv += bf;
        af = rotl32(af, 7)
        bf = rotl32(bf, 7)

        a8 ⊻= ag;
        b8 ⊻= bg;
        a9 ⊻= ah;
        b9 ⊻= bh;
        aa ⊻= ai;
        ba ⊻= bi;
        ab ⊻= aj
        bb ⊻= bj
        ac ⊻= ak;
        bc ⊻= bk;
        ad ⊻= al;
        bd ⊻= bl;
        ae ⊻= am;
        be ⊻= bm;
        af ⊻= an
        bf ⊻= bn
        a0 ⊻= ao;
        b0 ⊻= bo;
        a1 ⊻= ap;
        b1 ⊻= bp;
        a2 ⊻= aq;
        b2 ⊻= bq;
        a3 ⊻= ar
        b3 ⊻= br
        a4 ⊻= as;
        b4 ⊻= bs;
        a5 ⊻= at;
        b5 ⊻= bt;
        a6 ⊻= au;
        b6 ⊻= bu;
        a7 ⊻= av
        b7 ⊻= bv

        ai += a8;
        bi += b8;
        a8 = rotl32(a8, 11)
        b8 = rotl32(b8, 11)
        aj += a9;
        bj += b9;
        a9 = rotl32(a9, 11)
        b9 = rotl32(b9, 11)
        ag += aa;
        bg += ba;
        aa = rotl32(aa, 11)
        ba = rotl32(ba, 11)
        ah += ab;
        bh += bb;
        ab = rotl32(ab, 11)
        bb = rotl32(bb, 11)
        am += ac;
        bm += bc;
        ac = rotl32(ac, 11)
        bc = rotl32(bc, 11)
        an += ad;
        bn += bd;
        ad = rotl32(ad, 11)
        bd = rotl32(bd, 11)
        ak += ae;
        bk += be;
        ae = rotl32(ae, 11)
        be = rotl32(be, 11)
        al += af;
        bl += bf;
        af = rotl32(af, 11)
        bf = rotl32(bf, 11)
        aq += a0;
        bq += b0;
        a0 = rotl32(a0, 11)
        b0 = rotl32(b0, 11)
        ar += a1;
        br += b1;
        a1 = rotl32(a1, 11)
        b1 = rotl32(b1, 11)
        ao += a2;
        bo += b2;
        a2 = rotl32(a2, 11)
        b2 = rotl32(b2, 11)
        ap += a3;
        bp += b3;
        a3 = rotl32(a3, 11)
        b3 = rotl32(b3, 11)
        au += a4;
        bu += b4;
        a4 = rotl32(a4, 11)
        b4 = rotl32(b4, 11)
        av += a5;
        bv += b5;
        a5 = rotl32(a5, 11)
        b5 = rotl32(b5, 11)
        as += a6;
        bs += b6;
        a6 = rotl32(a6, 11)
        b6 = rotl32(b6, 11)
        at += a7;
        bt += b7;
        a7 = rotl32(a7, 11)
        b7 = rotl32(b7, 11)

        ac ⊻= ai;
        bc ⊻= bi;
        ad ⊻= aj;
        bd ⊻= bj;
        ae ⊻= ag;
        be ⊻= bg;
        af ⊻= ah
        bf ⊻= bh
        a8 ⊻= am;
        b8 ⊻= bm;
        a9 ⊻= an;
        b9 ⊻= bn;
        aa ⊻= ak;
        ba ⊻= bk;
        ab ⊻= al
        bb ⊻= bl
        a4 ⊻= aq;
        b4 ⊻= bq;
        a5 ⊻= ar;
        b5 ⊻= br;
        a6 ⊻= ao;
        b6 ⊻= bo;
        a7 ⊻= ap
        b7 ⊻= bp
        a0 ⊻= au;
        b0 ⊻= bu;
        a1 ⊻= av;
        b1 ⊻= bv;
        a2 ⊻= as;
        b2 ⊻= bs;
        a3 ⊻= at
        b3 ⊻= bt

        aj += ac;
        bj += bc;
        ac = rotl32(ac, 7)
        bc = rotl32(bc, 7)
        ai += ad;
        bi += bd;
        ad = rotl32(ad, 7)
        bd = rotl32(bd, 7)
        ah += ae;
        bh += be;
        ae = rotl32(ae, 7)
        be = rotl32(be, 7)
        ag += af;
        bg += bf;
        af = rotl32(af, 7)
        bf = rotl32(bf, 7)
        an += a8;
        bn += b8;
        a8 = rotl32(a8, 7)
        b8 = rotl32(b8, 7)
        am += a9;
        bm += b9;
        a9 = rotl32(a9, 7)
        b9 = rotl32(b9, 7)
        al += aa;
        bl += ba;
        aa = rotl32(aa, 7)
        ba = rotl32(ba, 7)
        ak += ab;
        bk += bb;
        ab = rotl32(ab, 7)
        bb = rotl32(bb, 7)
        ar += a4;
        br += b4;
        a4 = rotl32(a4, 7)
        b4 = rotl32(b4, 7)
        aq += a5;
        bq += b5;
        a5 = rotl32(a5, 7)
        b5 = rotl32(b5, 7)
        ap += a6;
        bp += b6;
        a6 = rotl32(a6, 7)
        b6 = rotl32(b6, 7)
        ao += a7;
        bo += b7;
        a7 = rotl32(a7, 7)
        b7 = rotl32(b7, 7)
        av += a0;
        bv += b0;
        a0 = rotl32(a0, 7)
        b0 = rotl32(b0, 7)
        au += a1;
        bu += b1;
        a1 = rotl32(a1, 7)
        b1 = rotl32(b1, 7)
        at += a2;
        bt += b2;
        a2 = rotl32(a2, 7)
        b2 = rotl32(b2, 7)
        as += a3;
        bs += b3;
        a3 = rotl32(a3, 7)
        b3 = rotl32(b3, 7)

        a4 ⊻= aj;
        b4 ⊻= bj;
        a5 ⊻= ai;
        b5 ⊻= bi;
        a6 ⊻= ah;
        b6 ⊻= bh;
        a7 ⊻= ag
        b7 ⊻= bg
        a0 ⊻= an;
        b0 ⊻= bn;
        a1 ⊻= am;
        b1 ⊻= bm;
        a2 ⊻= al;
        b2 ⊻= bl;
        a3 ⊻= ak
        b3 ⊻= bk
        ac ⊻= ar;
        bc ⊻= br;
        ad ⊻= aq;
        bd ⊻= bq;
        ae ⊻= ap;
        be ⊻= bp;
        af ⊻= ao
        bf ⊻= bo
        a8 ⊻= av;
        b8 ⊻= bv;
        a9 ⊻= au;
        b9 ⊻= bu;
        aa ⊻= at;
        ba ⊻= bt;
        ab ⊻= as
        bb ⊻= bs

        ah += a4;
        bh += b4;
        a4 = rotl32(a4, 11)
        b4 = rotl32(b4, 11)
        ag += a5;
        bg += b5;
        a5 = rotl32(a5, 11)
        b5 = rotl32(b5, 11)
        aj += a6;
        bj += b6;
        a6 = rotl32(a6, 11)
        b6 = rotl32(b6, 11)
        ai += a7;
        bi += b7;
        a7 = rotl32(a7, 11)
        b7 = rotl32(b7, 11)
        al += a0;
        bl += b0;
        a0 = rotl32(a0, 11)
        b0 = rotl32(b0, 11)
        ak += a1;
        bk += b1;
        a1 = rotl32(a1, 11)
        b1 = rotl32(b1, 11)
        an += a2;
        bn += b2;
        a2 = rotl32(a2, 11)
        b2 = rotl32(b2, 11)
        am += a3;
        bm += b3;
        a3 = rotl32(a3, 11)
        b3 = rotl32(b3, 11)
        ap += ac;
        bp += bc;
        ac = rotl32(ac, 11)
        bc = rotl32(bc, 11)
        ao += ad;
        bo += bd;
        ad = rotl32(ad, 11)
        bd = rotl32(bd, 11)
        ar += ae;
        br += be;
        ae = rotl32(ae, 11)
        be = rotl32(be, 11)
        aq += af;
        bq += bf;
        af = rotl32(af, 11)
        bf = rotl32(bf, 11)
        at += a8;
        bt += b8;
        a8 = rotl32(a8, 11)
        b8 = rotl32(b8, 11)
        as += a9;
        bs += b9;
        a9 = rotl32(a9, 11)
        b9 = rotl32(b9, 11)
        av += aa;
        bv += ba;
        aa = rotl32(aa, 11)
        ba = rotl32(ba, 11)
        au += ab;
        bu += bb;
        ab = rotl32(ab, 11)
        bb = rotl32(bb, 11)

        a0 ⊻= ah;
        b0 ⊻= bh;
        a1 ⊻= ag;
        b1 ⊻= bg;
        a2 ⊻= aj;
        b2 ⊻= bj;
        a3 ⊻= ai
        b3 ⊻= bi
        a4 ⊻= al;
        b4 ⊻= bl;
        a5 ⊻= ak;
        b5 ⊻= bk;
        a6 ⊻= an;
        b6 ⊻= bn;
        a7 ⊻= am
        b7 ⊻= bm
        a8 ⊻= ap;
        b8 ⊻= bp;
        a9 ⊻= ao;
        b9 ⊻= bo;
        aa ⊻= ar;
        ba ⊻= br;
        ab ⊻= aq
        bb ⊻= bq
        ac ⊻= at;
        bc ⊻= bt;
        ad ⊻= as;
        bd ⊻= bs;
        ae ⊻= av;
        be ⊻= bv;
        af ⊻= au
        bf ⊻= bu
    end

    @inbounds begin
        x0[1] = a0;
        x0[2] = a1;
        x0[3] = a2;
        x0[4] = a3
        x0[5] = a4;
        x0[6] = a5;
        x0[7] = a6;
        x0[8] = a7
        x0[9] = a8;
        x0[10] = a9;
        x0[11] = aa;
        x0[12] = ab
        x0[13] = ac;
        x0[14] = ad;
        x0[15] = ae;
        x0[16] = af
        x0[17] = ag;
        x0[18] = ah;
        x0[19] = ai;
        x0[20] = aj
        x0[21] = ak;
        x0[22] = al;
        x0[23] = am;
        x0[24] = an
        x0[25] = ao;
        x0[26] = ap;
        x0[27] = aq;
        x0[28] = ar
        x0[29] = as;
        x0[30] = at;
        x0[31] = au;
        x0[32] = av

        x1[1] = b0;
        x1[2] = b1;
        x1[3] = b2;
        x1[4] = b3
        x1[5] = b4;
        x1[6] = b5;
        x1[7] = b6;
        x1[8] = b7
        x1[9] = b8;
        x1[10] = b9;
        x1[11] = ba;
        x1[12] = bb
        x1[13] = bc;
        x1[14] = bd;
        x1[15] = be;
        x1[16] = bf
        x1[17] = bg;
        x1[18] = bh;
        x1[19] = bi;
        x1[20] = bj
        x1[21] = bk;
        x1[22] = bl;
        x1[23] = bm;
        x1[24] = bn
        x1[25] = bo;
        x1[26] = bp;
        x1[27] = bq;
        x1[28] = br
        x1[29] = bs;
        x1[30] = bt;
        x1[31] = bu;
        x1[32] = bv
    end
    return x1
end

const CUBEHASH256_IV = UInt32[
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
const CUBEHASH256_IV_TUPLE = Tuple(CUBEHASH256_IV)
const CUBEHASH256_IV_LLVM_TUPLE = ntuple(
    i -> cubehash_llvm_u32x4(
        CUBEHASH256_IV_TUPLE[4 * i - 3],
        CUBEHASH256_IV_TUPLE[4 * i - 2],
        CUBEHASH256_IV_TUPLE[4 * i - 1],
        CUBEHASH256_IV_TUPLE[4 * i],
    ),
    8,
)
const CUBEHASH256_PAD_LLVM = cubehash_llvm_u32x4(UInt32(0x80), UInt32(0), UInt32(0), UInt32(0))
const CUBEHASH256_FIN_LLVM = cubehash_llvm_u32x4(UInt32(0), UInt32(0), UInt32(0), UInt32(1))
const CUBEHASH256_IV_U32X2_TUPLE = ntuple(
    i -> CubeHashU32x2((CUBEHASH256_IV_TUPLE[i], CUBEHASH256_IV_TUPLE[i])),
    32,
)
const CUBEHASH256_PAD_U32X2 = CubeHashU32x2((UInt32(0x80), UInt32(0x80)))
const CUBEHASH256_FIN_U32X2 = CubeHashU32x2((UInt32(1), UInt32(1)))

function cubehash_init_state()
    return copy(CUBEHASH256_IV)
end

function cubehash_init_state!(x::AbstractVector{UInt32})
    # @assert length(x) == 32
    @inbounds for i = 1:32
        x[i] = CUBEHASH256_IV[i]
    end
    return x
end

function load_u32_le(bytes::AbstractVector{UInt8}, pos::Int)::UInt32
    return UInt32(bytes[pos]) | (UInt32(bytes[pos+1]) << 8) | (UInt32(bytes[pos+2]) << 16) |
           (UInt32(bytes[pos+3]) << 24)
end

@inline function load_u32_le(bytes::Vector{UInt8}, pos::Int)::UInt32
    GC.@preserve bytes begin
        return Base.ltoh(unsafe_load(Ptr{UInt32}(pointer(bytes, pos))))
    end
end

function store_u32_le!(out::AbstractVector{UInt8}, pos::Int, x::UInt32)
    out[pos] = UInt8(x & 0xff)
    out[pos+1] = UInt8((x >> 8) & 0xff)
    out[pos+2] = UInt8((x >> 16) & 0xff)
    out[pos+3] = UInt8((x >> 24) & 0xff)
    return out
end

@inline function store_u32_le!(out::Vector{UInt8}, pos::Int, x::UInt32)
    GC.@preserve out begin
        unsafe_store!(Ptr{UInt32}(pointer(out, pos)), Base.htol(x))
    end
    return out
end

function store_u32_be!(out::AbstractVector{UInt8}, pos::Int, x::UInt32)
    out[pos] = UInt8((x >> 24) & 0xff)
    out[pos+1] = UInt8((x >> 16) & 0xff)
    out[pos+2] = UInt8((x >> 8) & 0xff)
    out[pos+3] = UInt8(x & 0xff)
    return out
end

function cubehash256_32_to_32(msg::AbstractVector{UInt8})::Vector{UInt8}
    # @assert length(msg) == 32

    x = cubehash_init_state()

    # absorb one 32-byte block
    @inbounds for i = 0:7
        x[i+1] ⊻= load_u32_le(msg, 4i + 1)
    end
    cubehash_rounds!(x)

    # final block: 0x80 then zeros
    finalblk = fill(UInt8(0), 32)
    finalblk[1] = 0x80
    @inbounds for i = 0:7
        x[i+1] ⊻= load_u32_le(finalblk, 4i + 1)
    end
    cubehash_rounds!(x)

    # finalization
    x[32] ⊻= UInt32(1)
    for _ = 1:10
        cubehash_rounds!(x)
    end

    out = Vector{UInt8}(undef, 32)
    @inbounds for i = 0:7
        store_u32_le!(out, 4i + 1, x[i+1])
    end
    return out
end

@inline function cubehash256_32_to_32_fast!(
    out::Vector{UInt8},
    msg::Vector{UInt8},
    scratch,
)
    return cubehash256_32_to_32_llvm!(out, msg)
end

@inline function cubehash256_32_to_32_fast!(
    out::AbstractVector{UInt8},
    msg::AbstractVector{UInt8},
    scratch,
)
    return cubehash256_32_to_32_tuple_iv!(out, msg)
end

@inline function cubehash256_32_to_32_llvm!(
    out::Vector{UInt8},
    msg::Vector{UInt8},
)
    @inbounds begin
        x0 = cubehash_llvm_xor(
            CUBEHASH256_IV_LLVM_TUPLE[1],
            cubehash_llvm_load32(msg, 1),
        )
        x1 = cubehash_llvm_xor(
            CUBEHASH256_IV_LLVM_TUPLE[2],
            cubehash_llvm_load32(msg, 17),
        )
        x2 = CUBEHASH256_IV_LLVM_TUPLE[3]
        x3 = CUBEHASH256_IV_LLVM_TUPLE[4]
        x4 = CUBEHASH256_IV_LLVM_TUPLE[5]
        x5 = CUBEHASH256_IV_LLVM_TUPLE[6]
        x6 = CUBEHASH256_IV_LLVM_TUPLE[7]
        x7 = CUBEHASH256_IV_LLVM_TUPLE[8]

        x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(x0, x1, x2, x3, x4, x5, x6, x7)
        x0 = cubehash_llvm_xor(x0, CUBEHASH256_PAD_LLVM)
        x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(x0, x1, x2, x3, x4, x5, x6, x7)
        x7 = cubehash_llvm_xor(x7, CUBEHASH256_FIN_LLVM)
        Base.Cartesian.@nexprs 10 _ -> begin
            x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(
                x0,
                x1,
                x2,
                x3,
                x4,
                x5,
                x6,
                x7,
            )
        end

        cubehash_llvm_store32!(out, 1, x0)
        cubehash_llvm_store32!(out, 17, x1)
    end
    return out
end

@inline function cubehash256_32_to_32_tuple_iv!(
    out::AbstractVector{UInt8},
    msg::AbstractVector{UInt8},
)
    x0 = CUBEHASH256_IV_TUPLE[1] ⊻ load_u32_le(msg, 1)
    x1 = CUBEHASH256_IV_TUPLE[2] ⊻ load_u32_le(msg, 5)
    x2 = CUBEHASH256_IV_TUPLE[3] ⊻ load_u32_le(msg, 9)
    x3 = CUBEHASH256_IV_TUPLE[4] ⊻ load_u32_le(msg, 13)
    x4 = CUBEHASH256_IV_TUPLE[5] ⊻ load_u32_le(msg, 17)
    x5 = CUBEHASH256_IV_TUPLE[6] ⊻ load_u32_le(msg, 21)
    x6 = CUBEHASH256_IV_TUPLE[7] ⊻ load_u32_le(msg, 25)
    x7 = CUBEHASH256_IV_TUPLE[8] ⊻ load_u32_le(msg, 29)
    x8 = CUBEHASH256_IV_TUPLE[9]
    x9 = CUBEHASH256_IV_TUPLE[10]
    xa = CUBEHASH256_IV_TUPLE[11]
    xb = CUBEHASH256_IV_TUPLE[12]
    xc = CUBEHASH256_IV_TUPLE[13]
    xd = CUBEHASH256_IV_TUPLE[14]
    xe = CUBEHASH256_IV_TUPLE[15]
    xf = CUBEHASH256_IV_TUPLE[16]
    xg = CUBEHASH256_IV_TUPLE[17]
    xh = CUBEHASH256_IV_TUPLE[18]
    xi = CUBEHASH256_IV_TUPLE[19]
    xj = CUBEHASH256_IV_TUPLE[20]
    xk = CUBEHASH256_IV_TUPLE[21]
    xl = CUBEHASH256_IV_TUPLE[22]
    xm = CUBEHASH256_IV_TUPLE[23]
    xn = CUBEHASH256_IV_TUPLE[24]
    xo = CUBEHASH256_IV_TUPLE[25]
    xp = CUBEHASH256_IV_TUPLE[26]
    xq = CUBEHASH256_IV_TUPLE[27]
    xr = CUBEHASH256_IV_TUPLE[28]
    xs = CUBEHASH256_IV_TUPLE[29]
    xt = CUBEHASH256_IV_TUPLE[30]
    xu = CUBEHASH256_IV_TUPLE[31]
    xv = CUBEHASH256_IV_TUPLE[32]

    x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, xa, xb, xc, xd, xe, xf, xg, xh, xi, xj, xk, xl, xm, xn, xo, xp, xq, xr, xs, xt, xu, xv =
        cubehash_rounds_fast_words(
            x0,
            x1,
            x2,
            x3,
            x4,
            x5,
            x6,
            x7,
            x8,
            x9,
            xa,
            xb,
            xc,
            xd,
            xe,
            xf,
            xg,
            xh,
            xi,
            xj,
            xk,
            xl,
            xm,
            xn,
            xo,
            xp,
            xq,
            xr,
            xs,
            xt,
            xu,
            xv,
        )

    x0 ⊻= UInt32(0x80)
    x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, xa, xb, xc, xd, xe, xf, xg, xh, xi, xj, xk, xl, xm, xn, xo, xp, xq, xr, xs, xt, xu, xv =
        cubehash_rounds_fast_words(
            x0,
            x1,
            x2,
            x3,
            x4,
            x5,
            x6,
            x7,
            x8,
            x9,
            xa,
            xb,
            xc,
            xd,
            xe,
            xf,
            xg,
            xh,
            xi,
            xj,
            xk,
            xl,
            xm,
            xn,
            xo,
            xp,
            xq,
            xr,
            xs,
            xt,
            xu,
            xv,
        )

    xv ⊻= UInt32(1)
    Base.Cartesian.@nexprs 10 _ -> begin
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, xa, xb, xc, xd, xe, xf, xg, xh, xi, xj, xk, xl, xm, xn, xo, xp, xq, xr, xs, xt, xu, xv =
            cubehash_rounds_fast_words(
                x0,
                x1,
                x2,
                x3,
                x4,
                x5,
                x6,
                x7,
                x8,
                x9,
                xa,
                xb,
                xc,
                xd,
                xe,
                xf,
                xg,
                xh,
                xi,
                xj,
                xk,
                xl,
                xm,
                xn,
                xo,
                xp,
                xq,
                xr,
                xs,
                xt,
                xu,
                xv,
            )
    end

    @inbounds begin
        store_u32_le!(out, 1, x0)
        store_u32_le!(out, 5, x1)
        store_u32_le!(out, 9, x2)
        store_u32_le!(out, 13, x3)
        store_u32_le!(out, 17, x4)
        store_u32_le!(out, 21, x5)
        store_u32_le!(out, 25, x6)
        store_u32_le!(out, 29, x7)
    end
    return out
end

@inline function cubehash256_32_to_32_specialized!(
    out::AbstractVector{UInt8},
    msg::AbstractVector{UInt8},
)
    return cubehash256_32_to_32_tuple_iv!(out, msg)
end

@inline function cubehash256_words8_to_words8!(
    out::AbstractVector{UInt32},
    msg::AbstractVector{UInt32},
)
    x0 = CUBEHASH256_IV[1] ⊻ msg[1]
    x1 = CUBEHASH256_IV[2] ⊻ msg[2]
    x2 = CUBEHASH256_IV[3] ⊻ msg[3]
    x3 = CUBEHASH256_IV[4] ⊻ msg[4]
    x4 = CUBEHASH256_IV[5] ⊻ msg[5]
    x5 = CUBEHASH256_IV[6] ⊻ msg[6]
    x6 = CUBEHASH256_IV[7] ⊻ msg[7]
    x7 = CUBEHASH256_IV[8] ⊻ msg[8]
    x8 = CUBEHASH256_IV[9]
    x9 = CUBEHASH256_IV[10]
    xa = CUBEHASH256_IV[11]
    xb = CUBEHASH256_IV[12]
    xc = CUBEHASH256_IV[13]
    xd = CUBEHASH256_IV[14]
    xe = CUBEHASH256_IV[15]
    xf = CUBEHASH256_IV[16]
    xg = CUBEHASH256_IV[17]
    xh = CUBEHASH256_IV[18]
    xi = CUBEHASH256_IV[19]
    xj = CUBEHASH256_IV[20]
    xk = CUBEHASH256_IV[21]
    xl = CUBEHASH256_IV[22]
    xm = CUBEHASH256_IV[23]
    xn = CUBEHASH256_IV[24]
    xo = CUBEHASH256_IV[25]
    xp = CUBEHASH256_IV[26]
    xq = CUBEHASH256_IV[27]
    xr = CUBEHASH256_IV[28]
    xs = CUBEHASH256_IV[29]
    xt = CUBEHASH256_IV[30]
    xu = CUBEHASH256_IV[31]
    xv = CUBEHASH256_IV[32]

    x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, xa, xb, xc, xd, xe, xf, xg, xh, xi, xj, xk, xl, xm, xn, xo, xp, xq, xr, xs, xt, xu, xv =
        cubehash_rounds_fast_words(
            x0, x1, x2, x3, x4, x5, x6, x7,
            x8, x9, xa, xb, xc, xd, xe, xf,
            xg, xh, xi, xj, xk, xl, xm, xn,
            xo, xp, xq, xr, xs, xt, xu, xv,
        )

    x0 ⊻= UInt32(0x80)
    x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, xa, xb, xc, xd, xe, xf, xg, xh, xi, xj, xk, xl, xm, xn, xo, xp, xq, xr, xs, xt, xu, xv =
        cubehash_rounds_fast_words(
            x0, x1, x2, x3, x4, x5, x6, x7,
            x8, x9, xa, xb, xc, xd, xe, xf,
            xg, xh, xi, xj, xk, xl, xm, xn,
            xo, xp, xq, xr, xs, xt, xu, xv,
        )

    xv ⊻= UInt32(1)
    Base.Cartesian.@nexprs 10 _ -> begin
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, xa, xb, xc, xd, xe, xf, xg, xh, xi, xj, xk, xl, xm, xn, xo, xp, xq, xr, xs, xt, xu, xv =
            cubehash_rounds_fast_words(
                x0, x1, x2, x3, x4, x5, x6, x7,
                x8, x9, xa, xb, xc, xd, xe, xf,
                xg, xh, xi, xj, xk, xl, xm, xn,
                xo, xp, xq, xr, xs, xt, xu, xv,
            )
    end

    @inbounds begin
        out[1] = x0
        out[2] = x1
        out[3] = x2
        out[4] = x3
        out[5] = x4
        out[6] = x5
        out[7] = x6
        out[8] = x7
    end
    return out
end

@inline function cubehash256_words8_to_words8_fused!(
    out::AbstractVector{UInt32},
    msg::AbstractVector{UInt32},
)
    x0 = CUBEHASH256_IV[1] ⊻ msg[1]
    x1 = CUBEHASH256_IV[2] ⊻ msg[2]
    x2 = CUBEHASH256_IV[3] ⊻ msg[3]
    x3 = CUBEHASH256_IV[4] ⊻ msg[4]
    x4 = CUBEHASH256_IV[5] ⊻ msg[5]
    x5 = CUBEHASH256_IV[6] ⊻ msg[6]
    x6 = CUBEHASH256_IV[7] ⊻ msg[7]
    x7 = CUBEHASH256_IV[8] ⊻ msg[8]
    x8 = CUBEHASH256_IV[9]
    x9 = CUBEHASH256_IV[10]
    xa = CUBEHASH256_IV[11]
    xb = CUBEHASH256_IV[12]
    xc = CUBEHASH256_IV[13]
    xd = CUBEHASH256_IV[14]
    xe = CUBEHASH256_IV[15]
    xf = CUBEHASH256_IV[16]
    xg = CUBEHASH256_IV[17]
    xh = CUBEHASH256_IV[18]
    xi = CUBEHASH256_IV[19]
    xj = CUBEHASH256_IV[20]
    xk = CUBEHASH256_IV[21]
    xl = CUBEHASH256_IV[22]
    xm = CUBEHASH256_IV[23]
    xn = CUBEHASH256_IV[24]
    xo = CUBEHASH256_IV[25]
    xp = CUBEHASH256_IV[26]
    xq = CUBEHASH256_IV[27]
    xr = CUBEHASH256_IV[28]
    xs = CUBEHASH256_IV[29]
    xt = CUBEHASH256_IV[30]
    xu = CUBEHASH256_IV[31]
    xv = CUBEHASH256_IV[32]

    @cubehash_rounds_fast_words_batch
    x0 ⊻= UInt32(0x80)
    @cubehash_rounds_fast_words_batch
    xv ⊻= UInt32(1)
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch

    @inbounds begin
        out[1] = x0
        out[2] = x1
        out[3] = x2
        out[4] = x3
        out[5] = x4
        out[6] = x5
        out[7] = x6
        out[8] = x7
    end
    return out
end

@inline function cubehash256_u64x4_to_u64x4_fused_generic!(
    out::Vector{UInt64},
    msg::Vector{UInt64},
)
    @inbounds begin
        x0 = cubehash_llvm_xor(
            CUBEHASH256_IV_LLVM_TUPLE[1],
            cubehash_llvm_load64(msg, 1),
        )
        x1 = cubehash_llvm_xor(
            CUBEHASH256_IV_LLVM_TUPLE[2],
            cubehash_llvm_load64(msg, 3),
        )
        x2 = CUBEHASH256_IV_LLVM_TUPLE[3]
        x3 = CUBEHASH256_IV_LLVM_TUPLE[4]
        x4 = CUBEHASH256_IV_LLVM_TUPLE[5]
        x5 = CUBEHASH256_IV_LLVM_TUPLE[6]
        x6 = CUBEHASH256_IV_LLVM_TUPLE[7]
        x7 = CUBEHASH256_IV_LLVM_TUPLE[8]

        x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(x0, x1, x2, x3, x4, x5, x6, x7)
        x0 = cubehash_llvm_xor(x0, CUBEHASH256_PAD_LLVM)
        x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(x0, x1, x2, x3, x4, x5, x6, x7)
        x7 = cubehash_llvm_xor(x7, CUBEHASH256_FIN_LLVM)
        Base.Cartesian.@nexprs 10 _ -> begin
            x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(
                x0,
                x1,
                x2,
                x3,
                x4,
                x5,
                x6,
                x7,
            )
        end

        cubehash_llvm_store64!(out, 1, x0)
        cubehash_llvm_store64!(out, 3, x1)
    end
    return out
end

@inline function cubehash256_u64x4_to_u64x4_fused_aarch64!(
    out::Vector{UInt64},
    msg::Vector{UInt64},
)
    @inbounds begin
        x0 = cubehash_llvm_xor(
            CUBEHASH256_IV_LLVM_TUPLE[1],
            cubehash_llvm_load64(msg, 1),
        )
        x1 = cubehash_llvm_xor(
            CUBEHASH256_IV_LLVM_TUPLE[2],
            cubehash_llvm_load64(msg, 3),
        )
        x2 = CUBEHASH256_IV_LLVM_TUPLE[3]
        x3 = CUBEHASH256_IV_LLVM_TUPLE[4]
        x4 = CUBEHASH256_IV_LLVM_TUPLE[5]
        x5 = CUBEHASH256_IV_LLVM_TUPLE[6]
        x6 = CUBEHASH256_IV_LLVM_TUPLE[7]
        x7 = CUBEHASH256_IV_LLVM_TUPLE[8]
    end
    GC.@preserve out begin
        cubehash256_u64x4_fused_aarch64_kernel!(pointer(out), x0, x1, x2, x3, x4, x5, x6, x7)
    end
    return out
end

@inline function cubehash256_u64x4_to_u64x4_fused_dispatch!(
    out::Vector{UInt64},
    msg::Vector{UInt64},
    ::Val{:aarch64},
)
    return has_aarch64_cubehash_experiment() ?
        cubehash256_u64x4_to_u64x4_fused_aarch64!(out, msg) :
        cubehash256_u64x4_to_u64x4_fused_generic!(out, msg)
end

@inline function cubehash256_u64x4_to_u64x4_fused_dispatch!(
    out::Vector{UInt64},
    msg::Vector{UInt64},
    ::Val,
)
    return cubehash256_u64x4_to_u64x4_fused_generic!(out, msg)
end

@inline function cubehash256_u64x4_to_u64x4_fused!(
    out::Vector{UInt64},
    msg::Vector{UInt64},
)
    return cubehash256_u64x4_to_u64x4_fused_dispatch!(out, msg, Val(Sys.ARCH))
end

@inline function cubehash256_u64x4_to_u64x4_fused!(
    out::AbstractVector{UInt64},
    msg::AbstractVector{UInt64},
)
    @inbounds begin
        x0 = cubehash_llvm_xor(
            CUBEHASH256_IV_LLVM_TUPLE[1],
            cubehash_llvm_load64(msg, 1),
        )
        x1 = cubehash_llvm_xor(
            CUBEHASH256_IV_LLVM_TUPLE[2],
            cubehash_llvm_load64(msg, 3),
        )
        x2 = CUBEHASH256_IV_LLVM_TUPLE[3]
        x3 = CUBEHASH256_IV_LLVM_TUPLE[4]
        x4 = CUBEHASH256_IV_LLVM_TUPLE[5]
        x5 = CUBEHASH256_IV_LLVM_TUPLE[6]
        x6 = CUBEHASH256_IV_LLVM_TUPLE[7]
        x7 = CUBEHASH256_IV_LLVM_TUPLE[8]

        x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(x0, x1, x2, x3, x4, x5, x6, x7)
        x0 = cubehash_llvm_xor(x0, CUBEHASH256_PAD_LLVM)
        x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(x0, x1, x2, x3, x4, x5, x6, x7)
        x7 = cubehash_llvm_xor(x7, CUBEHASH256_FIN_LLVM)
        Base.Cartesian.@nexprs 10 _ -> begin
            x0, x1, x2, x3, x4, x5, x6, x7 = cubehash_transform_llvm(
                x0,
                x1,
                x2,
                x3,
                x4,
                x5,
                x6,
                x7,
            )
        end

        cubehash_llvm_store64!(out, 1, x0)
        cubehash_llvm_store64!(out, 3, x1)
    end
    return out
end

@inline function cubehash256_u64x4_to_words8_fused!(
    out::AbstractVector{UInt32},
    msg::AbstractVector{UInt64},
)
    m0 = msg[1]
    m1 = msg[2]
    m2 = msg[3]
    m3 = msg[4]

    x0 = CUBEHASH256_IV[1] ⊻ UInt32(m0 & UInt64(0xffff_ffff))
    x1 = CUBEHASH256_IV[2] ⊻ UInt32((m0 >> 32) & UInt64(0xffff_ffff))
    x2 = CUBEHASH256_IV[3] ⊻ UInt32(m1 & UInt64(0xffff_ffff))
    x3 = CUBEHASH256_IV[4] ⊻ UInt32((m1 >> 32) & UInt64(0xffff_ffff))
    x4 = CUBEHASH256_IV[5] ⊻ UInt32(m2 & UInt64(0xffff_ffff))
    x5 = CUBEHASH256_IV[6] ⊻ UInt32((m2 >> 32) & UInt64(0xffff_ffff))
    x6 = CUBEHASH256_IV[7] ⊻ UInt32(m3 & UInt64(0xffff_ffff))
    x7 = CUBEHASH256_IV[8] ⊻ UInt32((m3 >> 32) & UInt64(0xffff_ffff))
    x8 = CUBEHASH256_IV[9]
    x9 = CUBEHASH256_IV[10]
    xa = CUBEHASH256_IV[11]
    xb = CUBEHASH256_IV[12]
    xc = CUBEHASH256_IV[13]
    xd = CUBEHASH256_IV[14]
    xe = CUBEHASH256_IV[15]
    xf = CUBEHASH256_IV[16]
    xg = CUBEHASH256_IV[17]
    xh = CUBEHASH256_IV[18]
    xi = CUBEHASH256_IV[19]
    xj = CUBEHASH256_IV[20]
    xk = CUBEHASH256_IV[21]
    xl = CUBEHASH256_IV[22]
    xm = CUBEHASH256_IV[23]
    xn = CUBEHASH256_IV[24]
    xo = CUBEHASH256_IV[25]
    xp = CUBEHASH256_IV[26]
    xq = CUBEHASH256_IV[27]
    xr = CUBEHASH256_IV[28]
    xs = CUBEHASH256_IV[29]
    xt = CUBEHASH256_IV[30]
    xu = CUBEHASH256_IV[31]
    xv = CUBEHASH256_IV[32]

    @cubehash_rounds_fast_words_batch
    x0 ⊻= UInt32(0x80)
    @cubehash_rounds_fast_words_batch
    xv ⊻= UInt32(1)
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch

    @inbounds begin
        out[1] = x0
        out[2] = x1
        out[3] = x2
        out[4] = x3
        out[5] = x4
        out[6] = x5
        out[7] = x6
        out[8] = x7
    end
    return out
end

@inline function cubehash256_32_to_32_fused!(
    out::AbstractVector{UInt8},
    msg::AbstractVector{UInt8},
)
    x0 = CUBEHASH256_IV[1] ⊻ load_u32_le(msg, 1)
    x1 = CUBEHASH256_IV[2] ⊻ load_u32_le(msg, 5)
    x2 = CUBEHASH256_IV[3] ⊻ load_u32_le(msg, 9)
    x3 = CUBEHASH256_IV[4] ⊻ load_u32_le(msg, 13)
    x4 = CUBEHASH256_IV[5] ⊻ load_u32_le(msg, 17)
    x5 = CUBEHASH256_IV[6] ⊻ load_u32_le(msg, 21)
    x6 = CUBEHASH256_IV[7] ⊻ load_u32_le(msg, 25)
    x7 = CUBEHASH256_IV[8] ⊻ load_u32_le(msg, 29)
    x8 = CUBEHASH256_IV[9]
    x9 = CUBEHASH256_IV[10]
    xa = CUBEHASH256_IV[11]
    xb = CUBEHASH256_IV[12]
    xc = CUBEHASH256_IV[13]
    xd = CUBEHASH256_IV[14]
    xe = CUBEHASH256_IV[15]
    xf = CUBEHASH256_IV[16]
    xg = CUBEHASH256_IV[17]
    xh = CUBEHASH256_IV[18]
    xi = CUBEHASH256_IV[19]
    xj = CUBEHASH256_IV[20]
    xk = CUBEHASH256_IV[21]
    xl = CUBEHASH256_IV[22]
    xm = CUBEHASH256_IV[23]
    xn = CUBEHASH256_IV[24]
    xo = CUBEHASH256_IV[25]
    xp = CUBEHASH256_IV[26]
    xq = CUBEHASH256_IV[27]
    xr = CUBEHASH256_IV[28]
    xs = CUBEHASH256_IV[29]
    xt = CUBEHASH256_IV[30]
    xu = CUBEHASH256_IV[31]
    xv = CUBEHASH256_IV[32]

    @cubehash_rounds_fast_words_batch
    x0 ⊻= UInt32(0x80)
    @cubehash_rounds_fast_words_batch
    xv ⊻= UInt32(1)
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch

    @inbounds begin
        store_u32_le!(out, 1, x0)
        store_u32_le!(out, 5, x1)
        store_u32_le!(out, 9, x2)
        store_u32_le!(out, 13, x3)
        store_u32_le!(out, 17, x4)
        store_u32_le!(out, 21, x5)
        store_u32_le!(out, 25, x6)
        store_u32_le!(out, 29, x7)
    end
    return out
end

function cubehash256_32_to_32!(
    out::Vector{UInt8},
    msg::Vector{UInt8},
    scratch,
)
    return cubehash256_32_to_32_fast!(out, msg, scratch)
end

function cubehash256_32_to_32!(
    out::AbstractVector{UInt8},
    msg::AbstractVector{UInt8},
    scratch,
)
    return cubehash256_32_to_32_fast!(out, msg, scratch)
end

@inline function cubehash256_words8_2way_to_words8_fused!(
    out0::AbstractVector{UInt32},
    out1::AbstractVector{UInt32},
    msg0::AbstractVector{UInt32},
    msg1::AbstractVector{UInt32},
)
    @inbounds begin
    iv0 = CUBEHASH256_IV_U32X2_TUPLE[1]
    iv1 = CUBEHASH256_IV_U32X2_TUPLE[2]
    iv2 = CUBEHASH256_IV_U32X2_TUPLE[3]
    iv3 = CUBEHASH256_IV_U32X2_TUPLE[4]
    iv4 = CUBEHASH256_IV_U32X2_TUPLE[5]
    iv5 = CUBEHASH256_IV_U32X2_TUPLE[6]
    iv6 = CUBEHASH256_IV_U32X2_TUPLE[7]
    iv7 = CUBEHASH256_IV_U32X2_TUPLE[8]
    x0 = iv0 ⊻ CubeHashU32x2((msg0[1], msg1[1]))
    x1 = iv1 ⊻ CubeHashU32x2((msg0[2], msg1[2]))
    x2 = iv2 ⊻ CubeHashU32x2((msg0[3], msg1[3]))
    x3 = iv3 ⊻ CubeHashU32x2((msg0[4], msg1[4]))
    x4 = iv4 ⊻ CubeHashU32x2((msg0[5], msg1[5]))
    x5 = iv5 ⊻ CubeHashU32x2((msg0[6], msg1[6]))
    x6 = iv6 ⊻ CubeHashU32x2((msg0[7], msg1[7]))
    x7 = iv7 ⊻ CubeHashU32x2((msg0[8], msg1[8]))
    x8 = CUBEHASH256_IV_U32X2_TUPLE[9]
    x9 = CUBEHASH256_IV_U32X2_TUPLE[10]
    xa = CUBEHASH256_IV_U32X2_TUPLE[11]
    xb = CUBEHASH256_IV_U32X2_TUPLE[12]
    xc = CUBEHASH256_IV_U32X2_TUPLE[13]
    xd = CUBEHASH256_IV_U32X2_TUPLE[14]
    xe = CUBEHASH256_IV_U32X2_TUPLE[15]
    xf = CUBEHASH256_IV_U32X2_TUPLE[16]
    xg = CUBEHASH256_IV_U32X2_TUPLE[17]
    xh = CUBEHASH256_IV_U32X2_TUPLE[18]
    xi = CUBEHASH256_IV_U32X2_TUPLE[19]
    xj = CUBEHASH256_IV_U32X2_TUPLE[20]
    xk = CUBEHASH256_IV_U32X2_TUPLE[21]
    xl = CUBEHASH256_IV_U32X2_TUPLE[22]
    xm = CUBEHASH256_IV_U32X2_TUPLE[23]
    xn = CUBEHASH256_IV_U32X2_TUPLE[24]
    xo = CUBEHASH256_IV_U32X2_TUPLE[25]
    xp = CUBEHASH256_IV_U32X2_TUPLE[26]
    xq = CUBEHASH256_IV_U32X2_TUPLE[27]
    xr = CUBEHASH256_IV_U32X2_TUPLE[28]
    xs = CUBEHASH256_IV_U32X2_TUPLE[29]
    xt = CUBEHASH256_IV_U32X2_TUPLE[30]
    xu = CUBEHASH256_IV_U32X2_TUPLE[31]
    xv = CUBEHASH256_IV_U32X2_TUPLE[32]

    @cubehash_rounds_fast_words_batch
    x0 ⊻= CUBEHASH256_PAD_U32X2
    @cubehash_rounds_fast_words_batch
    xv ⊻= CUBEHASH256_FIN_U32X2
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch

    @inbounds begin
        out0[1] = x0[1]
        out0[2] = x1[1]
        out0[3] = x2[1]
        out0[4] = x3[1]
        out0[5] = x4[1]
        out0[6] = x5[1]
        out0[7] = x6[1]
        out0[8] = x7[1]

        out1[1] = x0[2]
        out1[2] = x1[2]
        out1[3] = x2[2]
        out1[4] = x3[2]
        out1[5] = x4[2]
        out1[6] = x5[2]
        out1[7] = x6[2]
        out1[8] = x7[2]
    end
    end
    return out1
end

function cubehash256_2way_32_to_32_fast!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    msg0::AbstractVector{UInt8},
    msg1::AbstractVector{UInt8},
    scratch0,
    scratch1,
)
    @inbounds begin
    iv0 = CUBEHASH256_IV_U32X2_TUPLE[1]
    iv1 = CUBEHASH256_IV_U32X2_TUPLE[2]
    iv2 = CUBEHASH256_IV_U32X2_TUPLE[3]
    iv3 = CUBEHASH256_IV_U32X2_TUPLE[4]
    iv4 = CUBEHASH256_IV_U32X2_TUPLE[5]
    iv5 = CUBEHASH256_IV_U32X2_TUPLE[6]
    iv6 = CUBEHASH256_IV_U32X2_TUPLE[7]
    iv7 = CUBEHASH256_IV_U32X2_TUPLE[8]
    x0 = iv0 ⊻ CubeHashU32x2((load_u32_le(msg0, 1), load_u32_le(msg1, 1)))
    x1 = iv1 ⊻ CubeHashU32x2((load_u32_le(msg0, 5), load_u32_le(msg1, 5)))
    x2 = iv2 ⊻ CubeHashU32x2((load_u32_le(msg0, 9), load_u32_le(msg1, 9)))
    x3 = iv3 ⊻ CubeHashU32x2((load_u32_le(msg0, 13), load_u32_le(msg1, 13)))
    x4 = iv4 ⊻ CubeHashU32x2((load_u32_le(msg0, 17), load_u32_le(msg1, 17)))
    x5 = iv5 ⊻ CubeHashU32x2((load_u32_le(msg0, 21), load_u32_le(msg1, 21)))
    x6 = iv6 ⊻ CubeHashU32x2((load_u32_le(msg0, 25), load_u32_le(msg1, 25)))
    x7 = iv7 ⊻ CubeHashU32x2((load_u32_le(msg0, 29), load_u32_le(msg1, 29)))
    x8 = CUBEHASH256_IV_U32X2_TUPLE[9]
    x9 = CUBEHASH256_IV_U32X2_TUPLE[10]
    xa = CUBEHASH256_IV_U32X2_TUPLE[11]
    xb = CUBEHASH256_IV_U32X2_TUPLE[12]
    xc = CUBEHASH256_IV_U32X2_TUPLE[13]
    xd = CUBEHASH256_IV_U32X2_TUPLE[14]
    xe = CUBEHASH256_IV_U32X2_TUPLE[15]
    xf = CUBEHASH256_IV_U32X2_TUPLE[16]
    xg = CUBEHASH256_IV_U32X2_TUPLE[17]
    xh = CUBEHASH256_IV_U32X2_TUPLE[18]
    xi = CUBEHASH256_IV_U32X2_TUPLE[19]
    xj = CUBEHASH256_IV_U32X2_TUPLE[20]
    xk = CUBEHASH256_IV_U32X2_TUPLE[21]
    xl = CUBEHASH256_IV_U32X2_TUPLE[22]
    xm = CUBEHASH256_IV_U32X2_TUPLE[23]
    xn = CUBEHASH256_IV_U32X2_TUPLE[24]
    xo = CUBEHASH256_IV_U32X2_TUPLE[25]
    xp = CUBEHASH256_IV_U32X2_TUPLE[26]
    xq = CUBEHASH256_IV_U32X2_TUPLE[27]
    xr = CUBEHASH256_IV_U32X2_TUPLE[28]
    xs = CUBEHASH256_IV_U32X2_TUPLE[29]
    xt = CUBEHASH256_IV_U32X2_TUPLE[30]
    xu = CUBEHASH256_IV_U32X2_TUPLE[31]
    xv = CUBEHASH256_IV_U32X2_TUPLE[32]

    @cubehash_rounds_fast_words_batch
    x0 ⊻= CUBEHASH256_PAD_U32X2
    @cubehash_rounds_fast_words_batch
    xv ⊻= CUBEHASH256_FIN_U32X2
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch
    @cubehash_rounds_fast_words_batch

    @inbounds begin
        store_u32_le!(out0, 1, x0[1])
        store_u32_le!(out0, 5, x1[1])
        store_u32_le!(out0, 9, x2[1])
        store_u32_le!(out0, 13, x3[1])
        store_u32_le!(out0, 17, x4[1])
        store_u32_le!(out0, 21, x5[1])
        store_u32_le!(out0, 25, x6[1])
        store_u32_le!(out0, 29, x7[1])

        store_u32_le!(out1, 1, x0[2])
        store_u32_le!(out1, 5, x1[2])
        store_u32_le!(out1, 9, x2[2])
        store_u32_le!(out1, 13, x3[2])
        store_u32_le!(out1, 17, x4[2])
        store_u32_le!(out1, 21, x5[2])
        store_u32_le!(out1, 25, x6[2])
        store_u32_le!(out1, 29, x7[2])
    end
    end
    return out1
end



const LYRA2_BLAKE2B_IV = UInt64[
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
]

const LYRA2_STATE_WORDS = 16
const LYRA2_RATE_WORDS = 12
const LYRA2_ABSORB_WORDS = 8
const LYRA2_FULL_ROUNDS = 12
const LYRA2_REDUCED_ROUNDS = 1

function lyra2_init_state()
    st = fill(UInt64(0), LYRA2_STATE_WORDS)
    return lyra2_init_state!(st)
end

function lyra2_init_state!(st::AbstractVector{UInt64})
    fill!(st, UInt64(0))
    @inbounds for i = 1:8
        st[8+i] = LYRA2_BLAKE2B_IV[i]
    end
    return st
end

@inline rotr64(x::UInt64, n::Int) = bitrotate(x, -n)

function lyra2_G!(v::AbstractVector{UInt64}, a::Int, b::Int, c::Int, d::Int)
    @inbounds begin
        v[a] = v[a] + v[b]
        v[d] = rotr64(v[d] ⊻ v[a], 32)

        v[c] = v[c] + v[d]
        v[b] = rotr64(v[b] ⊻ v[c], 24)

        v[a] = v[a] + v[b]
        v[d] = rotr64(v[d] ⊻ v[a], 16)

        v[c] = v[c] + v[d]
        v[b] = rotr64(v[b] ⊻ v[c], 63)
    end
    return nothing
end

function lyra2_round!(st::AbstractVector{UInt64})
    # @assert length(st) == LYRA2_STATE_WORDS

    lyra2_G!(st, 1, 5, 9, 13)
    lyra2_G!(st, 2, 6, 10, 14)
    lyra2_G!(st, 3, 7, 11, 15)
    lyra2_G!(st, 4, 8, 12, 16)

    lyra2_G!(st, 1, 6, 11, 16)
    lyra2_G!(st, 2, 7, 12, 13)
    lyra2_G!(st, 3, 8, 9, 14)
    lyra2_G!(st, 4, 5, 10, 15)

    return st
end

@inline function lyra2_round_fast!(st::MVector{LYRA2_STATE_WORDS,UInt64})
    @inbounds begin
        v1 = st[1];
        v2 = st[2];
        v3 = st[3];
        v4 = st[4]
        v5 = st[5];
        v6 = st[6];
        v7 = st[7];
        v8 = st[8]
        v9 = st[9];
        v10 = st[10];
        v11 = st[11];
        v12 = st[12]
        v13 = st[13];
        v14 = st[14];
        v15 = st[15];
        v16 = st[16]

        v1 = v1 + v5
        v13 = rotr64(v13 ⊻ v1, 32)
        v9 = v9 + v13
        v5 = rotr64(v5 ⊻ v9, 24)
        v1 = v1 + v5
        v13 = rotr64(v13 ⊻ v1, 16)
        v9 = v9 + v13
        v5 = rotr64(v5 ⊻ v9, 63)

        v2 = v2 + v6
        v14 = rotr64(v14 ⊻ v2, 32)
        v10 = v10 + v14
        v6 = rotr64(v6 ⊻ v10, 24)
        v2 = v2 + v6
        v14 = rotr64(v14 ⊻ v2, 16)
        v10 = v10 + v14
        v6 = rotr64(v6 ⊻ v10, 63)

        v3 = v3 + v7
        v15 = rotr64(v15 ⊻ v3, 32)
        v11 = v11 + v15
        v7 = rotr64(v7 ⊻ v11, 24)
        v3 = v3 + v7
        v15 = rotr64(v15 ⊻ v3, 16)
        v11 = v11 + v15
        v7 = rotr64(v7 ⊻ v11, 63)

        v4 = v4 + v8
        v16 = rotr64(v16 ⊻ v4, 32)
        v12 = v12 + v16
        v8 = rotr64(v8 ⊻ v12, 24)
        v4 = v4 + v8
        v16 = rotr64(v16 ⊻ v4, 16)
        v12 = v12 + v16
        v8 = rotr64(v8 ⊻ v12, 63)

        v1 = v1 + v6
        v16 = rotr64(v16 ⊻ v1, 32)
        v11 = v11 + v16
        v6 = rotr64(v6 ⊻ v11, 24)
        v1 = v1 + v6
        v16 = rotr64(v16 ⊻ v1, 16)
        v11 = v11 + v16
        v6 = rotr64(v6 ⊻ v11, 63)

        v2 = v2 + v7
        v13 = rotr64(v13 ⊻ v2, 32)
        v12 = v12 + v13
        v7 = rotr64(v7 ⊻ v12, 24)
        v2 = v2 + v7
        v13 = rotr64(v13 ⊻ v2, 16)
        v12 = v12 + v13
        v7 = rotr64(v7 ⊻ v12, 63)

        v3 = v3 + v8
        v14 = rotr64(v14 ⊻ v3, 32)
        v9 = v9 + v14
        v8 = rotr64(v8 ⊻ v9, 24)
        v3 = v3 + v8
        v14 = rotr64(v14 ⊻ v3, 16)
        v9 = v9 + v14
        v8 = rotr64(v8 ⊻ v9, 63)

        v4 = v4 + v5
        v15 = rotr64(v15 ⊻ v4, 32)
        v10 = v10 + v15
        v5 = rotr64(v5 ⊻ v10, 24)
        v4 = v4 + v5
        v15 = rotr64(v15 ⊻ v4, 16)
        v10 = v10 + v15
        v5 = rotr64(v5 ⊻ v10, 63)

        st[1] = v1;
        st[2] = v2;
        st[3] = v3;
        st[4] = v4
        st[5] = v5;
        st[6] = v6;
        st[7] = v7;
        st[8] = v8
        st[9] = v9;
        st[10] = v10;
        st[11] = v11;
        st[12] = v12
        st[13] = v13;
        st[14] = v14;
        st[15] = v15;
        st[16] = v16
    end
    return st
end

function lyra2_round_fast!(st::AbstractVector{UInt64})
    @inbounds begin
        v1 = st[1];
        v2 = st[2];
        v3 = st[3];
        v4 = st[4]
        v5 = st[5];
        v6 = st[6];
        v7 = st[7];
        v8 = st[8]
        v9 = st[9];
        v10 = st[10];
        v11 = st[11];
        v12 = st[12]
        v13 = st[13];
        v14 = st[14];
        v15 = st[15];
        v16 = st[16]

        v1 = v1 + v5
        v13 = rotr64(v13 ⊻ v1, 32)
        v9 = v9 + v13
        v5 = rotr64(v5 ⊻ v9, 24)
        v1 = v1 + v5
        v13 = rotr64(v13 ⊻ v1, 16)
        v9 = v9 + v13
        v5 = rotr64(v5 ⊻ v9, 63)

        v2 = v2 + v6
        v14 = rotr64(v14 ⊻ v2, 32)
        v10 = v10 + v14
        v6 = rotr64(v6 ⊻ v10, 24)
        v2 = v2 + v6
        v14 = rotr64(v14 ⊻ v2, 16)
        v10 = v10 + v14
        v6 = rotr64(v6 ⊻ v10, 63)

        v3 = v3 + v7
        v15 = rotr64(v15 ⊻ v3, 32)
        v11 = v11 + v15
        v7 = rotr64(v7 ⊻ v11, 24)
        v3 = v3 + v7
        v15 = rotr64(v15 ⊻ v3, 16)
        v11 = v11 + v15
        v7 = rotr64(v7 ⊻ v11, 63)

        v4 = v4 + v8
        v16 = rotr64(v16 ⊻ v4, 32)
        v12 = v12 + v16
        v8 = rotr64(v8 ⊻ v12, 24)
        v4 = v4 + v8
        v16 = rotr64(v16 ⊻ v4, 16)
        v12 = v12 + v16
        v8 = rotr64(v8 ⊻ v12, 63)

        v1 = v1 + v6
        v16 = rotr64(v16 ⊻ v1, 32)
        v11 = v11 + v16
        v6 = rotr64(v6 ⊻ v11, 24)
        v1 = v1 + v6
        v16 = rotr64(v16 ⊻ v1, 16)
        v11 = v11 + v16
        v6 = rotr64(v6 ⊻ v11, 63)

        v2 = v2 + v7
        v13 = rotr64(v13 ⊻ v2, 32)
        v12 = v12 + v13
        v7 = rotr64(v7 ⊻ v12, 24)
        v2 = v2 + v7
        v13 = rotr64(v13 ⊻ v2, 16)
        v12 = v12 + v13
        v7 = rotr64(v7 ⊻ v12, 63)

        v3 = v3 + v8
        v14 = rotr64(v14 ⊻ v3, 32)
        v9 = v9 + v14
        v8 = rotr64(v8 ⊻ v9, 24)
        v3 = v3 + v8
        v14 = rotr64(v14 ⊻ v3, 16)
        v9 = v9 + v14
        v8 = rotr64(v8 ⊻ v9, 63)

        v4 = v4 + v5
        v15 = rotr64(v15 ⊻ v4, 32)
        v10 = v10 + v15
        v5 = rotr64(v5 ⊻ v10, 24)
        v4 = v4 + v5
        v15 = rotr64(v15 ⊻ v4, 16)
        v10 = v10 + v15
        v5 = rotr64(v5 ⊻ v10, 63)

        st[1] = v1;
        st[2] = v2;
        st[3] = v3;
        st[4] = v4
        st[5] = v5;
        st[6] = v6;
        st[7] = v7;
        st[8] = v8
        st[9] = v9;
        st[10] = v10;
        st[11] = v11;
        st[12] = v12
        st[13] = v13;
        st[14] = v14;
        st[15] = v15;
        st[16] = v16
    end
    return st
end

function lyra2_full_permute!(st::AbstractVector{UInt64})
    @inbounds for _ = 1:LYRA2_FULL_ROUNDS
        lyra2_round_fast!(st)
    end
    return st
end

function lyra2_reduced_permute!(st::AbstractVector{UInt64})
    @inbounds for _ = 1:LYRA2_REDUCED_ROUNDS
        lyra2_round_fast!(st)
    end
    return st
end

function lyra2_get_block(row::AbstractVector{UInt64}, col::Integer, n_cols::Integer)
    block_words = div(length(row), n_cols)
    start_idx = (col - 1) * block_words + 1
    end_idx = start_idx + block_words - 1
    return @view row[start_idx:end_idx]
end

@inline lyra2_block_start(row_start::Int, col::Integer) =
    row_start + (Int(col) - 1) * LYRA2_RATE_WORDS

@inline function lyra2_matrix_row_start(matrix, row::Integer)
    return Int(row) * matrix.row_words + 1
end

function lyra2_absorb_block_blake2safe!(
    st::AbstractVector{UInt64},
    block::AbstractVector{UInt64},
)
    # @assert length(st) == LYRA2_STATE_WORDS
    # @assert length(block) == LYRA2_ABSORB_WORDS
    @inbounds for i = 1:LYRA2_ABSORB_WORDS
        st[i] ⊻= block[i]
    end
    return lyra2_full_permute!(st)
end

@inline function lyra2_absorb_block_blake2safe_idx!(
    st::AbstractVector{UInt64},
    words::AbstractVector{UInt64},
    start_idx::Int,
)
    # @assert length(st) == LYRA2_STATE_WORDS
    @inbounds for i = 0:(LYRA2_ABSORB_WORDS-1)
        st[i+1] ⊻= words[start_idx+i]
    end
    return lyra2_full_permute!(st)
end

function lyra2_absorb_block!(st::AbstractVector{UInt64}, block::AbstractVector{UInt64})
    # @assert length(st) == LYRA2_STATE_WORDS
    # @assert length(block) == LYRA2_RATE_WORDS
    @inbounds for i = 1:LYRA2_RATE_WORDS
        st[i] ⊻= block[i]
    end
    return lyra2_full_permute!(st)
end

@inline function lyra2_absorb_block_idx!(
    st::AbstractVector{UInt64},
    words::AbstractVector{UInt64},
    start_idx::Int,
)
    # @assert length(st) == LYRA2_STATE_WORDS
    @inbounds for i = 0:(LYRA2_RATE_WORDS-1)
        st[i+1] ⊻= words[start_idx+i]
    end
    return lyra2_full_permute!(st)
end

function lyra2_duplex_block_reduced!(
    st::AbstractVector{UInt64},
    block_in::AbstractVector{UInt64},
    block_out::AbstractVector{UInt64},
)
    n = min(length(block_in), length(block_out), LYRA2_RATE_WORDS)
    @inbounds for i = 1:n
        st[i] ⊻= block_in[i]
    end
    lyra2_reduced_permute!(st)
    @inbounds for i = 1:n
        block_out[i] = block_out[i] ⊻ st[i]
    end
    return nothing
end

function lyra2_duplex_block_full!(
    st::AbstractVector{UInt64},
    block_in::AbstractVector{UInt64},
    block_out::AbstractVector{UInt64},
)
    n = min(length(block_in), length(block_out), LYRA2_RATE_WORDS)
    @inbounds for i = 1:n
        st[i] ⊻= block_in[i]
    end
    lyra2_full_permute!(st)
    @inbounds for i = 1:n
        block_out[i] = block_out[i] ⊻ st[i]
    end
    return nothing
end

function lyra2_squeeze_row_reduced!(
    st::AbstractVector{UInt64},
    row::AbstractVector{UInt64},
    n_cols::Integer,
)
    # @assert length(row) == LYRA2_RATE_WORDS * n_cols
    for col = 1:n_cols
        block = lyra2_get_block(row, n_cols - col + 1, n_cols)
        @inbounds for i = 1:LYRA2_RATE_WORDS
            block[i] = st[i]
        end
        lyra2_reduced_permute!(st)
    end
    return row
end

@inline function lyra2_squeeze_row_reduced_idx!(
    st::AbstractVector{UInt64},
    words::AbstractVector{UInt64},
    row_start::Int,
    n_cols::Integer,
)
    for col = 1:n_cols
        block_start = lyra2_block_start(row_start, n_cols - col + 1)
        @inbounds for i = 0:(LYRA2_RATE_WORDS-1)
            words[block_start+i] = st[i+1]
        end
        lyra2_reduced_permute!(st)
    end
    return words
end

function lyra2_reduced_duplex_row1!(
    st::AbstractVector{UInt64},
    row_in::AbstractVector{UInt64},
    row_out::AbstractVector{UInt64},
    n_cols::Integer,
)
    # @assert length(row_in) == LYRA2_RATE_WORDS * n_cols
    # @assert length(row_out) == LYRA2_RATE_WORDS * n_cols
    for col = 1:n_cols
        in_block = lyra2_get_block(row_in, col, n_cols)
        out_block = lyra2_get_block(row_out, n_cols - col + 1, n_cols)
        @inbounds for i = 1:LYRA2_RATE_WORDS
            st[i] ⊻= in_block[i]
        end
        lyra2_reduced_permute!(st)
        @inbounds for i = 1:LYRA2_RATE_WORDS
            out_block[i] = in_block[i] ⊻ st[i]
        end
    end
    return row_out
end

@inline function lyra2_reduced_duplex_row1_idx!(
    st::AbstractVector{UInt64},
    words::AbstractVector{UInt64},
    row_in_start::Int,
    row_out_start::Int,
    n_cols::Integer,
)
    for col = 1:n_cols
        in_start = lyra2_block_start(row_in_start, col)
        out_start = lyra2_block_start(row_out_start, n_cols - col + 1)
        @inbounds for i = 0:(LYRA2_RATE_WORDS-1)
            st[i+1] ⊻= words[in_start+i]
        end
        lyra2_reduced_permute!(st)
        @inbounds for i = 0:(LYRA2_RATE_WORDS-1)
            words[out_start+i] = words[in_start+i] ⊻ st[i+1]
        end
    end
    return words
end

function lyra2_reduced_duplex_row_setup!(
    st::AbstractVector{UInt64},
    row_in::AbstractVector{UInt64},
    row_inout::AbstractVector{UInt64},
    row_out::AbstractVector{UInt64},
    n_cols::Integer,
)
    # @assert length(row_in) == LYRA2_RATE_WORDS * n_cols
    # @assert length(row_inout) == LYRA2_RATE_WORDS * n_cols
    # @assert length(row_out) == LYRA2_RATE_WORDS * n_cols

    for col = 1:n_cols
        in_block = lyra2_get_block(row_in, col, n_cols)
        inout_block = lyra2_get_block(row_inout, col, n_cols)
        out_block = lyra2_get_block(row_out, n_cols - col + 1, n_cols)
        @inbounds for i = 1:LYRA2_RATE_WORDS
            st[i] ⊻= in_block[i] + inout_block[i]
        end
        lyra2_reduced_permute!(st)
        @inbounds begin
            for i = 1:LYRA2_RATE_WORDS
                out_block[i] = in_block[i] ⊻ st[i]
            end
            inout_block[1] ⊻= st[12]
            for i = 2:LYRA2_RATE_WORDS
                inout_block[i] ⊻= st[i-1]
            end
        end
    end
    return row_out
end

@inline function lyra2_reduced_duplex_row_setup_idx!(
    st::AbstractVector{UInt64},
    words::AbstractVector{UInt64},
    row_in_start::Int,
    row_inout_start::Int,
    row_out_start::Int,
    n_cols::Integer,
)
    for col = 1:n_cols
        in_start = lyra2_block_start(row_in_start, col)
        inout_start = lyra2_block_start(row_inout_start, col)
        out_start = lyra2_block_start(row_out_start, n_cols - col + 1)
        @inbounds for i = 0:(LYRA2_RATE_WORDS-1)
            st[i+1] ⊻= words[in_start+i] + words[inout_start+i]
        end
        lyra2_reduced_permute!(st)
        @inbounds begin
            for i = 0:(LYRA2_RATE_WORDS-1)
                words[out_start+i] = words[in_start+i] ⊻ st[i+1]
            end
            words[inout_start] ⊻= st[12]
            for i = 1:(LYRA2_RATE_WORDS-1)
                words[inout_start+i] ⊻= st[i]
            end
        end
    end
    return words
end

function lyra2_reduced_duplex_row!(
    st::AbstractVector{UInt64},
    row_in::AbstractVector{UInt64},
    row_inout::AbstractVector{UInt64},
    row_out::AbstractVector{UInt64},
    n_cols::Integer,
)
    # @assert length(row_in) == LYRA2_RATE_WORDS * n_cols
    # @assert length(row_inout) == LYRA2_RATE_WORDS * n_cols
    # @assert length(row_out) == LYRA2_RATE_WORDS * n_cols

    for col = 1:n_cols
        in_block = lyra2_get_block(row_in, col, n_cols)
        inout_block = lyra2_get_block(row_inout, col, n_cols)
        out_block = lyra2_get_block(row_out, col, n_cols)
        @inbounds for i = 1:LYRA2_RATE_WORDS
            st[i] ⊻= in_block[i] + inout_block[i]
        end
        lyra2_reduced_permute!(st)
        @inbounds begin
            for i = 1:LYRA2_RATE_WORDS
                out_block[i] ⊻= st[i]
            end
            inout_block[1] ⊻= st[12]
            for i = 2:LYRA2_RATE_WORDS
                inout_block[i] ⊻= st[i-1]
            end
        end
    end
    return row_out
end

@inline function lyra2_reduced_duplex_row_idx!(
    st::AbstractVector{UInt64},
    words::AbstractVector{UInt64},
    row_in_start::Int,
    row_inout_start::Int,
    row_out_start::Int,
    n_cols::Integer,
)
    for col = 1:n_cols
        in_start = lyra2_block_start(row_in_start, col)
        inout_start = lyra2_block_start(row_inout_start, col)
        out_start = lyra2_block_start(row_out_start, col)
        @inbounds for i = 0:(LYRA2_RATE_WORDS-1)
            st[i+1] ⊻= words[in_start+i] + words[inout_start+i]
        end
        lyra2_reduced_permute!(st)
        @inbounds begin
            for i = 0:(LYRA2_RATE_WORDS-1)
                words[out_start+i] ⊻= st[i+1]
            end
            words[inout_start] ⊻= st[12]
            for i = 1:(LYRA2_RATE_WORDS-1)
                words[inout_start+i] ⊻= st[i]
            end
        end
    end
    return words
end

Base.@kwdef mutable struct Lyra2MatrixScratch
    words::Vector{UInt64}
    row_words::Int
    n_rows::Int
    n_cols::Int
end

Base.@kwdef mutable struct HashScratch
    stage_bytes_a::Vector{UInt8}
    stage_bytes_b::Vector{UInt8}
    blake_h::Vector{UInt32}
    blake_mid_h::Vector{UInt32}
    blake_m::Vector{UInt32}
    blake_v::Vector{UInt32}
    blake_block::Vector{UInt8}
    keccak_state::MVector{25,UInt64}
    keccak_bc::MVector{5,UInt64}
    cube_state::MVector{32,UInt32}
    skein_g::Vector{UInt64}
    skein_block::Vector{UInt8}
    skein_m::Vector{UInt64}
    skein_x::Vector{UInt64}
    skein_ks::Vector{UInt64}
    skein_ts::Vector{UInt64}
    lyra2_state::MVector{LYRA2_STATE_WORDS,UInt64}
    lyra2_input_words::MVector{16,UInt64}
    bmw_block::Vector{UInt8}
    bmw_m::Vector{UInt32}
    bmw_h::Vector{UInt32}
    bmw_tmp::Vector{UInt32}
    bmw_q::Vector{UInt32}
    bmw_mx::Vector{UInt32}
    bmw_ws::Vector{UInt32}
    lyra2_matrix::Lyra2MatrixScratch
end

Base.@kwdef mutable struct ScanScratch2Way
    lane0::HashScratch
    lane1::HashScratch
    lane0_out::Vector{UInt8}
end

Base.@kwdef mutable struct ScanScratch4Way
    lane0::HashScratch
    lane1::HashScratch
    lane2::HashScratch
    lane3::HashScratch
    lane0_out::Vector{UInt8}
    lane1_out::Vector{UInt8}
    lane2_out::Vector{UInt8}
end

Base.@kwdef mutable struct AArch64ScanScratch4Way
    lane0::HashScratch
    lane1::HashScratch
    lane2::HashScratch
    lane3::HashScratch
    lane0_out::Vector{UInt8}
    lane1_out::Vector{UInt8}
    lane2_out::Vector{UInt8}
    lane3_out::Vector{UInt8}
    lane0_u64_out::Vector{UInt64}
    lane1_u64_out::Vector{UInt64}
    lane2_u64_out::Vector{UInt64}
    lane3_u64_out::Vector{UInt64}
end

Base.@kwdef mutable struct WordScanScratch2Way
    lane0::HashScratch
    lane1::HashScratch
    lane0_out::Vector{UInt8}
    lane0_u32_a::Vector{UInt32}
    lane0_u32_b::Vector{UInt32}
    lane1_u32_a::Vector{UInt32}
    lane1_u32_b::Vector{UInt32}
    lane0_u64_a::Vector{UInt64}
    lane0_u64_b::Vector{UInt64}
    lane1_u64_a::Vector{UInt64}
    lane1_u64_b::Vector{UInt64}
end

Base.@kwdef mutable struct UnifiedScanScratch2Way
    lane0::HashScratch
    lane1::HashScratch
    lane0_out::Vector{UInt8}
    lane0_u64_a::Vector{UInt64}
    lane0_u64_b::Vector{UInt64}
    lane1_u64_a::Vector{UInt64}
    lane1_u64_b::Vector{UInt64}
end

Base.@kwdef mutable struct UnifiedScanScratch4Way
    pair01::UnifiedScanScratch2Way
    pair23::UnifiedScanScratch2Way
    # AArch64 scans carry the next batch's BLAKE words and lane-1 Keccak here.
    next_words::NTuple{4,Vector{UInt64}} = ntuple(_ -> zeros(UInt64, 4), 4)
    next_keccak::Vector{UInt64} = zeros(UInt64, 4)
end

Base.@kwdef mutable struct HybridScanScratch2Way
    lane0::HashScratch
    lane1::HashScratch
    lane0_out::Vector{UInt8}
    lane0_u64_a::Vector{UInt64}
    lane0_u64_b::Vector{UInt64}
    lane1_u64_a::Vector{UInt64}
    lane1_u64_b::Vector{UInt64}
end

Base.@kwdef mutable struct CPUMinerJuliaScanScratch
    lane::HashScratch
    tail16::Vector{UInt8}
    hash_a::Vector{UInt8}
    hash_b::Vector{UInt8}
    hash_u64_a::Vector{UInt64}
    hash_u64_b::Vector{UInt64}
end

function init_hash_scratch(; n_rows::Integer = 4, n_cols::Integer = 4)
    row_words = LYRA2_RATE_WORDS * Int(n_cols)
    return HashScratch(
        stage_bytes_a = Vector{UInt8}(undef, 32),
        stage_bytes_b = Vector{UInt8}(undef, 32),
        blake_h = Vector{UInt32}(undef, 8),
        blake_mid_h = Vector{UInt32}(undef, 8),
        blake_m = Vector{UInt32}(undef, 16),
        blake_v = Vector{UInt32}(undef, 16),
        blake_block = Vector{UInt8}(undef, 64),
        keccak_state = MVector{25,UInt64}(ntuple(_ -> UInt64(0), 25)),
        keccak_bc = MVector{5,UInt64}(ntuple(_ -> UInt64(0), 5)),
        cube_state = MVector{32,UInt32}(ntuple(_ -> UInt32(0), 32)),
        skein_g = Vector{UInt64}(undef, 8),
        skein_block = Vector{UInt8}(undef, 64),
        skein_m = Vector{UInt64}(undef, 8),
        skein_x = Vector{UInt64}(undef, 8),
        skein_ks = Vector{UInt64}(undef, 9),
        skein_ts = Vector{UInt64}(undef, 3),
        lyra2_state = MVector{LYRA2_STATE_WORDS,UInt64}(
            ntuple(_ -> UInt64(0), LYRA2_STATE_WORDS),
        ),
        lyra2_input_words = MVector{16,UInt64}(ntuple(_ -> UInt64(0), 16)),
        bmw_block = Vector{UInt8}(undef, 64),
        bmw_m = Vector{UInt32}(undef, 16),
        bmw_h = Vector{UInt32}(undef, 16),
        bmw_tmp = Vector{UInt32}(undef, 16),
        bmw_q = Vector{UInt32}(undef, 32),
        bmw_mx = Vector{UInt32}(undef, 16),
        bmw_ws = Vector{UInt32}(undef, 16),
        lyra2_matrix = Lyra2MatrixScratch(
            words = fill(UInt64(0), Int(n_rows) * row_words),
            row_words = row_words,
            n_rows = Int(n_rows),
            n_cols = Int(n_cols),
        ),
    )
end

function init_scan_scratch_2way(; n_rows::Integer = 4, n_cols::Integer = 4)
    return ScanScratch2Way(
        lane0 = init_hash_scratch(; n_rows, n_cols),
        lane1 = init_hash_scratch(; n_rows, n_cols),
        lane0_out = Vector{UInt8}(undef, 32),
    )
end

function init_scan_scratch_4way(; n_rows::Integer = 4, n_cols::Integer = 4)
    return ScanScratch4Way(
        lane0 = init_hash_scratch(; n_rows, n_cols),
        lane1 = init_hash_scratch(; n_rows, n_cols),
        lane2 = init_hash_scratch(; n_rows, n_cols),
        lane3 = init_hash_scratch(; n_rows, n_cols),
        lane0_out = Vector{UInt8}(undef, 32),
        lane1_out = Vector{UInt8}(undef, 32),
        lane2_out = Vector{UInt8}(undef, 32),
    )
end

function init_aarch64_scan_scratch_4way(; n_rows::Integer = 4, n_cols::Integer = 4)
    return AArch64ScanScratch4Way(
        lane0 = init_hash_scratch(; n_rows, n_cols),
        lane1 = init_hash_scratch(; n_rows, n_cols),
        lane2 = init_hash_scratch(; n_rows, n_cols),
        lane3 = init_hash_scratch(; n_rows, n_cols),
        lane0_out = Vector{UInt8}(undef, 32),
        lane1_out = Vector{UInt8}(undef, 32),
        lane2_out = Vector{UInt8}(undef, 32),
        lane3_out = Vector{UInt8}(undef, 32),
        lane0_u64_out = Vector{UInt64}(undef, 4),
        lane1_u64_out = Vector{UInt64}(undef, 4),
        lane2_u64_out = Vector{UInt64}(undef, 4),
        lane3_u64_out = Vector{UInt64}(undef, 4),
    )
end

function init_word_scan_scratch_2way(; n_rows::Integer = 4, n_cols::Integer = 4)
    return WordScanScratch2Way(
        lane0 = init_hash_scratch(; n_rows, n_cols),
        lane1 = init_hash_scratch(; n_rows, n_cols),
        lane0_out = Vector{UInt8}(undef, 32),
        lane0_u32_a = Vector{UInt32}(undef, 8),
        lane0_u32_b = Vector{UInt32}(undef, 8),
        lane1_u32_a = Vector{UInt32}(undef, 8),
        lane1_u32_b = Vector{UInt32}(undef, 8),
        lane0_u64_a = Vector{UInt64}(undef, 4),
        lane0_u64_b = Vector{UInt64}(undef, 4),
        lane1_u64_a = Vector{UInt64}(undef, 4),
        lane1_u64_b = Vector{UInt64}(undef, 4),
    )
end

function init_unified_scan_scratch_2way(; n_rows::Integer = 4, n_cols::Integer = 4)
    return UnifiedScanScratch2Way(
        lane0 = init_hash_scratch(; n_rows, n_cols),
        lane1 = init_hash_scratch(; n_rows, n_cols),
        lane0_out = Vector{UInt8}(undef, 32),
        lane0_u64_a = Vector{UInt64}(undef, 4),
        lane0_u64_b = Vector{UInt64}(undef, 4),
        lane1_u64_a = Vector{UInt64}(undef, 4),
        lane1_u64_b = Vector{UInt64}(undef, 4),
    )
end

function init_unified_scan_scratch_4way(; n_rows::Integer = 4, n_cols::Integer = 4)
    return UnifiedScanScratch4Way(
        pair01 = init_unified_scan_scratch_2way(; n_rows, n_cols),
        pair23 = init_unified_scan_scratch_2way(; n_rows, n_cols),
    )
end

function init_hybrid_scan_scratch_2way(; n_rows::Integer = 4, n_cols::Integer = 4)
    return HybridScanScratch2Way(
        lane0 = init_hash_scratch(; n_rows, n_cols),
        lane1 = init_hash_scratch(; n_rows, n_cols),
        lane0_out = Vector{UInt8}(undef, 32),
        lane0_u64_a = Vector{UInt64}(undef, 4),
        lane0_u64_b = Vector{UInt64}(undef, 4),
        lane1_u64_a = Vector{UInt64}(undef, 4),
        lane1_u64_b = Vector{UInt64}(undef, 4),
    )
end

function init_cpuminer_julia_scan_scratch(; n_rows::Integer = 4, n_cols::Integer = 4)
    return CPUMinerJuliaScanScratch(
        lane = init_hash_scratch(; n_rows, n_cols),
        tail16 = Vector{UInt8}(undef, 16),
        hash_a = Vector{UInt8}(undef, 32),
        hash_b = Vector{UInt8}(undef, 32),
        hash_u64_a = Vector{UInt64}(undef, 4),
        hash_u64_b = Vector{UInt64}(undef, 4),
    )
end

function ensure_lyra2_matrix!(scratch::HashScratch, n_rows::Integer, n_cols::Integer)
    row_words = LYRA2_RATE_WORDS * Int(n_cols)
    total_words = Int(n_rows) * row_words
    matrix = scratch.lyra2_matrix
    if matrix.row_words != row_words ||
       matrix.n_rows != Int(n_rows) ||
       matrix.n_cols != Int(n_cols)
        resize!(matrix.words, total_words)
        matrix.row_words = row_words
        matrix.n_rows = Int(n_rows)
        matrix.n_cols = Int(n_cols)
    elseif length(matrix.words) != total_words
        resize!(matrix.words, total_words)
    end
    fill!(matrix.words, UInt64(0))
    return matrix
end

function lyra2_init_input_words!(
    words::AbstractVector{UInt64},
    x::AbstractVector{UInt8},
    time_cost::Integer,
    n_rows::Integer,
    n_cols::Integer,
)
    # @assert length(words) == 16
    # @assert length(x) == 32

    @inbounds for i = 0:3
        w = load_u64_le(x, 8 * i + 1)
        words[i+1] = w
        words[i+5] = w
    end
    words[9] = UInt64(32)
    words[10] = UInt64(length(x))
    words[11] = UInt64(length(x))
    words[12] = UInt64(time_cost)
    words[13] = UInt64(n_rows)
    words[14] = UInt64(n_cols)
    words[15] = UInt64(0x80)
    words[16] = UInt64(0x01) << 56
    return words
end

function store_first32_u64_le!(out::AbstractVector{UInt8}, words::AbstractVector{UInt64})
    # @assert length(out) == 32
    # @assert length(words) >= 4
    @inbounds for i = 0:3
        store_u64_le!(out, 8 * i + 1, words[i+1])
    end
    return out
end

@inline function lyra2_matrix_words_4x4!(scratch::HashScratch)
    matrix = scratch.lyra2_matrix
    if matrix.row_words != 48 || matrix.n_rows != 4 || matrix.n_cols != 4
        resize!(matrix.words, 192)
        matrix.row_words = 48
        matrix.n_rows = 4
        matrix.n_cols = 4
    elseif length(matrix.words) != 192
        resize!(matrix.words, 192)
    end
    return matrix.words
end

@inline function lyra2_init_input_words_4x4!(words::AbstractVector{UInt64}, x::AbstractVector{UInt8})
    @inbounds begin
        w1 = load_u64_le(x, 1)
        w2 = load_u64_le(x, 9)
        w3 = load_u64_le(x, 17)
        w4 = load_u64_le(x, 25)
        words[1] = w1
        words[2] = w2
        words[3] = w3
        words[4] = w4
        words[5] = w1
        words[6] = w2
        words[7] = w3
        words[8] = w4
        words[9] = UInt64(32)
        words[10] = UInt64(32)
        words[11] = UInt64(32)
        words[12] = UInt64(1)
        words[13] = UInt64(4)
        words[14] = UInt64(4)
        words[15] = UInt64(0x80)
        words[16] = UInt64(0x01) << 56
    end
    return words
end

@inline function lyra2_init_input_words_4x4_u64!(
    words::AbstractVector{UInt64},
    x::AbstractVector{UInt64},
)
    @inbounds begin
        w1 = x[1]
        w2 = x[2]
        w3 = x[3]
        w4 = x[4]
        words[1] = w1
        words[2] = w2
        words[3] = w3
        words[4] = w4
        words[5] = w1
        words[6] = w2
        words[7] = w3
        words[8] = w4
        words[9] = UInt64(32)
        words[10] = UInt64(32)
        words[11] = UInt64(32)
        words[12] = UInt64(1)
        words[13] = UInt64(4)
        words[14] = UInt64(4)
        words[15] = UInt64(0x80)
        words[16] = UInt64(0x01) << 56
    end
    return words
end

@inline function lyra2_row_start_4x4(row::Int)
    return row * 48 + 1
end
const LYRA2_ROW_STARTS_4X4 = (1, 49, 97, 145)

@inline function lyra2_xor_block12!(st, words, start_idx::Int)
    @inbounds for i in 0:11
        st[i + 1] ⊻= words[start_idx + i]
    end
    return nothing
end

@inline function lyra2_xor_sum_block12!(st, words, left_start::Int, right_start::Int)
    @inbounds @simd for i in 0:11
        st[i + 1] ⊻= words[left_start + i] + words[right_start + i]
    end
    return nothing
end

@inline function lyra2_store_state_block12!(words, start_idx::Int, st)
    @inbounds for i in 0:11
        words[start_idx + i] = st[i + 1]
    end
    return nothing
end

@inline function lyra2_store_input_xor_state_block12!(words, in_start::Int, out_start::Int, st)
    @inbounds for i in 0:11
        words[out_start + i] = words[in_start + i] ⊻ st[i + 1]
    end
    return nothing
end

@inline function lyra2_xor_state_block12!(words, start_idx::Int, st)
    @inbounds for i in 0:11
        words[start_idx + i] ⊻= st[i + 1]
    end
    return nothing
end

@inline function lyra2_xor_rotated_state_block12!(words, start_idx::Int, st)
    @inbounds begin
        words[start_idx] ⊻= st[12]
        for i in 1:11
            words[start_idx + i] ⊻= st[i]
        end
    end
    return nothing
end

@inline lyra2_xor_block12_aarch64!(st, words, start_idx::Int) =
    lyra2_xor_block12!(st, words, start_idx)

@inline lyra2_xor_sum_block12_aarch64!(st, words, left_start::Int, right_start::Int) =
    lyra2_xor_sum_block12!(st, words, left_start, right_start)

@inline lyra2_store_state_block12_aarch64!(words, start_idx::Int, st) =
    lyra2_store_state_block12!(words, start_idx, st)

@inline lyra2_store_input_xor_state_block12_aarch64!(words, in_start::Int, out_start::Int, st) =
    lyra2_store_input_xor_state_block12!(words, in_start, out_start, st)

@inline lyra2_xor_state_block12_aarch64!(words, start_idx::Int, st) =
    lyra2_xor_state_block12!(words, start_idx, st)

@inline lyra2_xor_rotated_state_block12_aarch64!(words, start_idx::Int, st) =
    lyra2_xor_rotated_state_block12!(words, start_idx, st)

@inline function lyra2_xor_block12_aarch64!(
    st::AbstractVector{UInt64},
    words::Vector{UInt64},
    start_idx::Int,
)
    @inbounds for i in 0:2:10
        pair = aarch64_llvm_xor64(
            aarch64_llvm_u64x2(st[i + 1], st[i + 2]),
            aarch64_llvm_load64(words, start_idx + i),
        )
        st[i + 1], st[i + 2] = aarch64_llvm_extract_u64x2(pair)
    end
    return nothing
end

@inline function lyra2_xor_sum_block12_aarch64!(
    st::AbstractVector{UInt64},
    words::Vector{UInt64},
    left_start::Int,
    right_start::Int,
)
    @inbounds for i in 0:2:10
        sum_pair = aarch64_llvm_add64(
            aarch64_llvm_load64(words, left_start + i),
            aarch64_llvm_load64(words, right_start + i),
        )
        state_pair = aarch64_llvm_u64x2(st[i + 1], st[i + 2])
        pair = aarch64_llvm_xor64(state_pair, sum_pair)
        st[i + 1], st[i + 2] = aarch64_llvm_extract_u64x2(pair)
    end
    return nothing
end

@inline function lyra2_store_state_block12_aarch64!(
    words::Vector{UInt64},
    start_idx::Int,
    st::AbstractVector{UInt64},
)
    @inbounds for i in 0:2:10
        aarch64_llvm_store64!(
            words,
            start_idx + i,
            aarch64_llvm_u64x2(st[i + 1], st[i + 2]),
        )
    end
    return nothing
end

@inline function lyra2_store_input_xor_state_block12_aarch64!(
    words::Vector{UInt64},
    in_start::Int,
    out_start::Int,
    st::AbstractVector{UInt64},
)
    @inbounds for i in 0:2:10
        pair = aarch64_llvm_xor64(
            aarch64_llvm_load64(words, in_start + i),
            aarch64_llvm_u64x2(st[i + 1], st[i + 2]),
        )
        aarch64_llvm_store64!(words, out_start + i, pair)
    end
    return nothing
end

@inline function lyra2_xor_state_block12_aarch64!(
    words::Vector{UInt64},
    start_idx::Int,
    st::AbstractVector{UInt64},
)
    @inbounds for i in 0:2:10
        pair = aarch64_llvm_xor64(
            aarch64_llvm_load64(words, start_idx + i),
            aarch64_llvm_u64x2(st[i + 1], st[i + 2]),
        )
        aarch64_llvm_store64!(words, start_idx + i, pair)
    end
    return nothing
end

@inline function lyra2_xor_rotated_state_block12_aarch64!(
    words::Vector{UInt64},
    start_idx::Int,
    st::AbstractVector{UInt64},
)
    @inbounds words[start_idx] ⊻= st[12]
    @inbounds for i in 1:2:9
        pair = aarch64_llvm_xor64(
            aarch64_llvm_load64(words, start_idx + i),
            aarch64_llvm_u64x2(st[i], st[i + 1]),
        )
        aarch64_llvm_store64!(words, start_idx + i, pair)
    end
    @inbounds words[start_idx + 11] ⊻= st[11]
    return nothing
end

@inline function lyra2_squeeze_row_reduced_4x4_aarch64!(st, words, row_start)
    lyra2_store_state_block12_aarch64!(words, row_start + 36, st)
    lyra2_reduced_permute!(st)

    lyra2_store_state_block12_aarch64!(words, row_start + 24, st)
    lyra2_reduced_permute!(st)

    lyra2_store_state_block12_aarch64!(words, row_start + 12, st)
    lyra2_reduced_permute!(st)

    lyra2_store_state_block12_aarch64!(words, row_start, st)
    lyra2_reduced_permute!(st)
    return words
end

@inline function lyra2_reduced_duplex_row1_4x4_aarch64!(st, words, row_in_start, row_out_start)
    lyra2_xor_block12_aarch64!(st, words, row_in_start)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12_aarch64!(words, row_in_start, row_out_start + 36, st)

    lyra2_xor_block12_aarch64!(st, words, row_in_start + 12)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12_aarch64!(words, row_in_start + 12, row_out_start + 24, st)

    lyra2_xor_block12_aarch64!(st, words, row_in_start + 24)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12_aarch64!(words, row_in_start + 24, row_out_start + 12, st)

    lyra2_xor_block12_aarch64!(st, words, row_in_start + 36)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12_aarch64!(words, row_in_start + 36, row_out_start, st)
    return words
end

@inline function lyra2_reduced_duplex_row_setup_4x4_aarch64!(st, words, row_in_start, row_inout_start, row_out_start)
    lyra2_xor_sum_block12_aarch64!(st, words, row_in_start, row_inout_start)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12_aarch64!(words, row_in_start, row_out_start + 36, st)
    lyra2_xor_rotated_state_block12_aarch64!(words, row_inout_start, st)

    lyra2_xor_sum_block12_aarch64!(st, words, row_in_start + 12, row_inout_start + 12)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12_aarch64!(words, row_in_start + 12, row_out_start + 24, st)
    lyra2_xor_rotated_state_block12_aarch64!(words, row_inout_start + 12, st)

    lyra2_xor_sum_block12_aarch64!(st, words, row_in_start + 24, row_inout_start + 24)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12_aarch64!(words, row_in_start + 24, row_out_start + 12, st)
    lyra2_xor_rotated_state_block12_aarch64!(words, row_inout_start + 24, st)

    lyra2_xor_sum_block12_aarch64!(st, words, row_in_start + 36, row_inout_start + 36)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12_aarch64!(words, row_in_start + 36, row_out_start, st)
    lyra2_xor_rotated_state_block12_aarch64!(words, row_inout_start + 36, st)
    return words
end

@inline function lyra2_reduced_duplex_row_4x4_aarch64!(st, words, row_in_start, row_inout_start, row_out_start)
    lyra2_xor_sum_block12_aarch64!(st, words, row_in_start, row_inout_start)
    lyra2_reduced_permute!(st)
    lyra2_xor_state_block12_aarch64!(words, row_out_start, st)
    lyra2_xor_rotated_state_block12_aarch64!(words, row_inout_start, st)

    lyra2_xor_sum_block12_aarch64!(st, words, row_in_start + 12, row_inout_start + 12)
    lyra2_reduced_permute!(st)
    lyra2_xor_state_block12_aarch64!(words, row_out_start + 12, st)
    lyra2_xor_rotated_state_block12_aarch64!(words, row_inout_start + 12, st)

    lyra2_xor_sum_block12_aarch64!(st, words, row_in_start + 24, row_inout_start + 24)
    lyra2_reduced_permute!(st)
    lyra2_xor_state_block12_aarch64!(words, row_out_start + 24, st)
    lyra2_xor_rotated_state_block12_aarch64!(words, row_inout_start + 24, st)

    lyra2_xor_sum_block12_aarch64!(st, words, row_in_start + 36, row_inout_start + 36)
    lyra2_reduced_permute!(st)
    lyra2_xor_state_block12_aarch64!(words, row_out_start + 36, st)
    lyra2_xor_rotated_state_block12_aarch64!(words, row_inout_start + 36, st)
    return words
end

@inline function lyra2_squeeze_row_reduced_4x4!(st, words, row_start)
    lyra2_store_state_block12!(words, row_start + 36, st)
    lyra2_reduced_permute!(st)

    lyra2_store_state_block12!(words, row_start + 24, st)
    lyra2_reduced_permute!(st)

    lyra2_store_state_block12!(words, row_start + 12, st)
    lyra2_reduced_permute!(st)

    lyra2_store_state_block12!(words, row_start, st)
    lyra2_reduced_permute!(st)
    return words
end

@inline function lyra2_reduced_duplex_row1_4x4!(st, words, row_in_start, row_out_start)
    lyra2_xor_block12!(st, words, row_in_start)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12!(words, row_in_start, row_out_start + 36, st)

    lyra2_xor_block12!(st, words, row_in_start + 12)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12!(words, row_in_start + 12, row_out_start + 24, st)

    lyra2_xor_block12!(st, words, row_in_start + 24)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12!(words, row_in_start + 24, row_out_start + 12, st)

    lyra2_xor_block12!(st, words, row_in_start + 36)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12!(words, row_in_start + 36, row_out_start, st)
    return words
end

@inline function lyra2_reduced_duplex_row_setup_4x4!(st, words, row_in_start, row_inout_start, row_out_start)
    lyra2_xor_sum_block12!(st, words, row_in_start, row_inout_start)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12!(words, row_in_start, row_out_start + 36, st)
    lyra2_xor_rotated_state_block12!(words, row_inout_start, st)

    lyra2_xor_sum_block12!(st, words, row_in_start + 12, row_inout_start + 12)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12!(words, row_in_start + 12, row_out_start + 24, st)
    lyra2_xor_rotated_state_block12!(words, row_inout_start + 12, st)

    lyra2_xor_sum_block12!(st, words, row_in_start + 24, row_inout_start + 24)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12!(words, row_in_start + 24, row_out_start + 12, st)
    lyra2_xor_rotated_state_block12!(words, row_inout_start + 24, st)

    lyra2_xor_sum_block12!(st, words, row_in_start + 36, row_inout_start + 36)
    lyra2_reduced_permute!(st)
    lyra2_store_input_xor_state_block12!(words, row_in_start + 36, row_out_start, st)
    lyra2_xor_rotated_state_block12!(words, row_inout_start + 36, st)
    return words
end

@inline function lyra2_reduced_duplex_row_4x4!(st, words, row_in_start, row_inout_start, row_out_start)
    lyra2_xor_sum_block12!(st, words, row_in_start, row_inout_start)
    lyra2_reduced_permute!(st)
    lyra2_xor_state_block12!(words, row_out_start, st)
    lyra2_xor_rotated_state_block12!(words, row_inout_start, st)

    lyra2_xor_sum_block12!(st, words, row_in_start + 12, row_inout_start + 12)
    lyra2_reduced_permute!(st)
    lyra2_xor_state_block12!(words, row_out_start + 12, st)
    lyra2_xor_rotated_state_block12!(words, row_inout_start + 12, st)

    lyra2_xor_sum_block12!(st, words, row_in_start + 24, row_inout_start + 24)
    lyra2_reduced_permute!(st)
    lyra2_xor_state_block12!(words, row_out_start + 24, st)
    lyra2_xor_rotated_state_block12!(words, row_inout_start + 24, st)

    lyra2_xor_sum_block12!(st, words, row_in_start + 36, row_inout_start + 36)
    lyra2_reduced_permute!(st)
    lyra2_xor_state_block12!(words, row_out_start + 36, st)
    lyra2_xor_rotated_state_block12!(words, row_inout_start + 36, st)
    return words
end

@inline function lyra2_core_4x4_fixed!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch,
)
    matrix_words = scratch.lyra2_matrix.words
    st = lyra2_init_state!(scratch.lyra2_state)
    input_words = lyra2_init_input_words_4x4!(scratch.lyra2_input_words, x)

    lyra2_absorb_block_blake2safe_idx!(st, input_words, 1)
    lyra2_absorb_block_blake2safe_idx!(st, input_words, 9)

    row0_start = 1
    row1_start = 49
    row2_start = 97
    row3_start = 145

    lyra2_squeeze_row_reduced_4x4_aarch64!(st, matrix_words, row0_start)
    lyra2_reduced_duplex_row1_4x4_aarch64!(st, matrix_words, row0_start, row1_start)
    lyra2_reduced_duplex_row_setup_4x4_aarch64!(st, matrix_words, row1_start, row0_start, row2_start)
    lyra2_reduced_duplex_row_setup_4x4_aarch64!(st, matrix_words, row2_start, row1_start, row3_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4_aarch64!(st, matrix_words, row3_start, LYRA2_ROW_STARTS_4X4[rowa], row0_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4_aarch64!(st, matrix_words, row0_start, LYRA2_ROW_STARTS_4X4[rowa], row1_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4_aarch64!(st, matrix_words, row1_start, LYRA2_ROW_STARTS_4X4[rowa], row2_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4_aarch64!(st, matrix_words, row2_start, LYRA2_ROW_STARTS_4X4[rowa], row3_start)

    lyra2_absorb_block_idx!(st, matrix_words, LYRA2_ROW_STARTS_4X4[rowa])
    return store_first32_u64_le!(out, st)
end

@inline function lyra2_core_4x4_fixed_u64x4!(
    out::AbstractVector{UInt64},
    x::AbstractVector{UInt64},
    scratch::HashScratch,
)
    matrix_words = scratch.lyra2_matrix.words
    st = lyra2_init_state!(scratch.lyra2_state)
    input_words = lyra2_init_input_words_4x4_u64!(scratch.lyra2_input_words, x)

    lyra2_absorb_block_blake2safe_idx!(st, input_words, 1)
    lyra2_absorb_block_blake2safe_idx!(st, input_words, 9)

    row0_start = 1
    row1_start = 49
    row2_start = 97
    row3_start = 145

    lyra2_squeeze_row_reduced_4x4!(st, matrix_words, row0_start)
    lyra2_reduced_duplex_row1_4x4!(st, matrix_words, row0_start, row1_start)
    lyra2_reduced_duplex_row_setup_4x4!(st, matrix_words, row1_start, row0_start, row2_start)
    lyra2_reduced_duplex_row_setup_4x4!(st, matrix_words, row2_start, row1_start, row3_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4!(st, matrix_words, row3_start, LYRA2_ROW_STARTS_4X4[rowa], row0_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4!(st, matrix_words, row0_start, LYRA2_ROW_STARTS_4X4[rowa], row1_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4!(st, matrix_words, row1_start, LYRA2_ROW_STARTS_4X4[rowa], row2_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4!(st, matrix_words, row2_start, LYRA2_ROW_STARTS_4X4[rowa], row3_start)

    lyra2_absorb_block_idx!(st, matrix_words, LYRA2_ROW_STARTS_4X4[rowa])
    @inbounds for i = 1:4
        out[i] = st[i]
    end
    return out
end

@inline function lyra2_core_4x4_aarch64_fast!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch,
)
    matrix_words = scratch.lyra2_matrix.words
    st = lyra2_init_state!(scratch.lyra2_state)
    input_words = lyra2_init_input_words_4x4!(scratch.lyra2_input_words, x)

    lyra2_absorb_block_blake2safe_idx!(st, input_words, 1)
    lyra2_absorb_block_blake2safe_idx!(st, input_words, 9)

    row0_start = 1
    row1_start = 49
    row2_start = 97
    row3_start = 145

    lyra2_squeeze_row_reduced_4x4!(st, matrix_words, row0_start)
    lyra2_reduced_duplex_row1_4x4!(st, matrix_words, row0_start, row1_start)
    lyra2_reduced_duplex_row_setup_4x4!(st, matrix_words, row1_start, row0_start, row2_start)
    lyra2_reduced_duplex_row_setup_4x4!(st, matrix_words, row2_start, row1_start, row3_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4!(st, matrix_words, row3_start, LYRA2_ROW_STARTS_4X4[rowa], row0_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4!(st, matrix_words, row0_start, LYRA2_ROW_STARTS_4X4[rowa], row1_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4!(st, matrix_words, row1_start, LYRA2_ROW_STARTS_4X4[rowa], row2_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4!(st, matrix_words, row2_start, LYRA2_ROW_STARTS_4X4[rowa], row3_start)

    lyra2_absorb_block_idx!(st, matrix_words, LYRA2_ROW_STARTS_4X4[rowa])
    return store_first32_u64_le!(out, st)
end

@inline function lyra2_core_4x4_aarch64_fast_u64x4!(
    out::AbstractVector{UInt64},
    x::AbstractVector{UInt64},
    scratch::HashScratch,
)
    matrix_words = scratch.lyra2_matrix.words
    st = lyra2_init_state!(scratch.lyra2_state)
    input_words = lyra2_init_input_words_4x4_u64!(scratch.lyra2_input_words, x)

    lyra2_absorb_block_blake2safe_idx!(st, input_words, 1)
    lyra2_absorb_block_blake2safe_idx!(st, input_words, 9)

    row0_start = 1
    row1_start = 49
    row2_start = 97
    row3_start = 145

    lyra2_squeeze_row_reduced_4x4_aarch64!(st, matrix_words, row0_start)
    lyra2_reduced_duplex_row1_4x4_aarch64!(st, matrix_words, row0_start, row1_start)
    lyra2_reduced_duplex_row_setup_4x4_aarch64!(st, matrix_words, row1_start, row0_start, row2_start)
    lyra2_reduced_duplex_row_setup_4x4_aarch64!(st, matrix_words, row2_start, row1_start, row3_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4_aarch64!(st, matrix_words, row3_start, LYRA2_ROW_STARTS_4X4[rowa], row0_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4_aarch64!(st, matrix_words, row0_start, LYRA2_ROW_STARTS_4X4[rowa], row1_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4_aarch64!(st, matrix_words, row1_start, LYRA2_ROW_STARTS_4X4[rowa], row2_start)

    rowa = Int(st[1] & UInt64(0x3)) + 1
    lyra2_reduced_duplex_row_4x4_aarch64!(st, matrix_words, row2_start, LYRA2_ROW_STARTS_4X4[rowa], row3_start)

    lyra2_absorb_block_idx!(st, matrix_words, LYRA2_ROW_STARTS_4X4[rowa])

    @inbounds begin
        out[1] = st[1]
        out[2] = st[2]
        out[3] = st[3]
        out[4] = st[4]
    end
    return out
end

@inline function lyra2_core_4x4_dispatch!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch,
    ::Val{:aarch64},
)
    return has_aarch64_lyra2_fastpath() ?
        lyra2_core_4x4_aarch64_fast!(out, x, scratch) :
        lyra2_core_4x4_fixed!(out, x, scratch)
end

@inline function lyra2_core_4x4_dispatch!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch,
    ::Val,
)
    return lyra2_core_4x4_fixed!(out, x, scratch)
end

function lyra2_core_4x4_to_32!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch,
)
    if scratch.lyra2_matrix.row_words != 48 ||
       scratch.lyra2_matrix.n_rows != 4 ||
       scratch.lyra2_matrix.n_cols != 4 ||
       length(scratch.lyra2_matrix.words) != 192
        lyra2_matrix_words_4x4!(scratch)
    end
    return lyra2_core_4x4_dispatch!(out, x, scratch, Val(Sys.ARCH))
end

function lyra2_core_32_to_32!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch;
    time_cost::Integer,
    n_rows::Integer,
    n_cols::Integer,
)
    # @assert length(out) == 32
    # @assert length(x) == 32

    matrix = ensure_lyra2_matrix!(scratch, n_rows, n_cols)
    matrix_words = matrix.words
    st = lyra2_init_state!(scratch.lyra2_state)
    input_words =
        lyra2_init_input_words!(scratch.lyra2_input_words, x, time_cost, n_rows, n_cols)

    for i = 1:LYRA2_ABSORB_WORDS:length(input_words)
        lyra2_absorb_block_blake2safe_idx!(st, input_words, i)
    end

    row0_start = lyra2_matrix_row_start(matrix, 0)
    row1_start = lyra2_matrix_row_start(matrix, 1)
    lyra2_squeeze_row_reduced_idx!(st, matrix_words, row0_start, n_cols)
    lyra2_reduced_duplex_row1_idx!(st, matrix_words, row0_start, row1_start, n_cols)

    row = 2
    prev = 1
    rowa = 0
    step = 1
    window = 2
    gap = 1
    while row < n_rows
        lyra2_reduced_duplex_row_setup_idx!(
            st,
            matrix_words,
            lyra2_matrix_row_start(matrix, prev),
            lyra2_matrix_row_start(matrix, rowa),
            lyra2_matrix_row_start(matrix, row),
            n_cols,
        )
        rowa = (rowa + step) & (window - 1)
        prev = row
        row += 1
        if rowa == 0
            step = window + gap
            window *= 2
            gap = -gap
        end
    end

    row = 0
    for tau = 1:time_cost
        step = iseven(tau) ? -1 : (n_rows ÷ 2 - 1)
        while true
            rowa = Int(mod(st[1], UInt64(n_rows)))
            lyra2_reduced_duplex_row_idx!(
                st,
                matrix_words,
                lyra2_matrix_row_start(matrix, prev),
                lyra2_matrix_row_start(matrix, rowa),
                lyra2_matrix_row_start(matrix, row),
                n_cols,
            )
            prev = row
            row = mod(row + step, n_rows)
            row == 0 && break
        end
    end

    lyra2_absorb_block_idx!(st, matrix_words, lyra2_matrix_row_start(matrix, rowa))
    return store_first32_u64_le!(out, st)
end

function lyra2_core_32_to_32(
    x::AbstractVector{UInt8};
    time_cost::Integer,
    n_rows::Integer,
    n_cols::Integer,
)::Vector{UInt8}
    # @assert length(x) == 32

    out = Vector{UInt8}(undef, 32)
    scratch = init_hash_scratch(; n_rows, n_cols)
    return lyra2_core_32_to_32!(out, x, scratch; time_cost, n_rows, n_cols)
end

const THREEFISH_C240 = UInt64(0x1BD11BDAA9FC1A22)

const SKEIN512_256_IV = UInt64[
    0xCCD044A12FDB3E13,
    0xE83590301A79A9EB,
    0x55AEA0614F816E6F,
    0x2A2767A4AE9B94DB,
    0xEC06025E74DD7683,
    0xE7A436CDC4746251,
    0xC36FBAF9393AD185,
    0x3EEDBA1833EDFC13,
]
const SKEIN512_256_IV_WORDS = Tuple(SKEIN512_256_IV)

const SKEIN_MSG_FINAL_FIRST = UInt64(480)
const SKEIN_OUT_FINAL_FIRST = UInt64(510)

const THREEFISH512_R_EVEN =
    ((46, 36, 19, 37), (33, 27, 14, 42), (17, 49, 36, 39), (44, 9, 54, 56))

const THREEFISH512_R_ODD =
    ((39, 30, 34, 24), (13, 50, 10, 17), (25, 29, 39, 43), (8, 35, 56, 22))

function threefish_mix(a::UInt64, b::UInt64, r::Int)
    a += b
    b = rotl64(b, r) ⊻ a
    return a, b
end

function threefish_addkey_local_expr(s::Int)
    xs = [Symbol(:x, i) for i = 0:7]
    ks = [Symbol(:k, mod(s + i, 9)) for i = 0:7]
    ts = (:t0v, :t1v, :t2v)
    t6 = ts[mod(s, 3) + 1]
    t7 = ts[mod(s + 1, 3) + 1]
    return Expr(
        :block,
        :($(xs[1]) += $(ks[1])),
        :($(xs[2]) += $(ks[2])),
        :($(xs[3]) += $(ks[3])),
        :($(xs[4]) += $(ks[4])),
        :($(xs[5]) += $(ks[5])),
        :($(xs[6]) += $(ks[6]) + $t6),
        :($(xs[7]) += $(ks[7]) + $t7),
        :($(xs[8]) += $(ks[8]) + UInt64($s)),
    )
end

macro threefish_addkey_local(s)
    return esc(threefish_addkey_local_expr(Int(s)))
end

macro threefish_even_local()
    return esc(quote
        x0 += x1; x1 = rotl64(x1, 46) ⊻ x0
        x2 += x3; x3 = rotl64(x3, 36) ⊻ x2
        x4 += x5; x5 = rotl64(x5, 19) ⊻ x4
        x6 += x7; x7 = rotl64(x7, 37) ⊻ x6

        x2 += x1; x1 = rotl64(x1, 33) ⊻ x2
        x4 += x7; x7 = rotl64(x7, 27) ⊻ x4
        x6 += x5; x5 = rotl64(x5, 14) ⊻ x6
        x0 += x3; x3 = rotl64(x3, 42) ⊻ x0

        x4 += x1; x1 = rotl64(x1, 17) ⊻ x4
        x6 += x3; x3 = rotl64(x3, 49) ⊻ x6
        x0 += x5; x5 = rotl64(x5, 36) ⊻ x0
        x2 += x7; x7 = rotl64(x7, 39) ⊻ x2

        x6 += x1; x1 = rotl64(x1, 44) ⊻ x6
        x0 += x7; x7 = rotl64(x7, 9) ⊻ x0
        x2 += x5; x5 = rotl64(x5, 54) ⊻ x2
        x4 += x3; x3 = rotl64(x3, 56) ⊻ x4
    end)
end

macro threefish_odd_local()
    return esc(quote
        x0 += x1; x1 = rotl64(x1, 39) ⊻ x0
        x2 += x3; x3 = rotl64(x3, 30) ⊻ x2
        x4 += x5; x5 = rotl64(x5, 34) ⊻ x4
        x6 += x7; x7 = rotl64(x7, 24) ⊻ x6

        x2 += x1; x1 = rotl64(x1, 13) ⊻ x2
        x4 += x7; x7 = rotl64(x7, 50) ⊻ x4
        x6 += x5; x5 = rotl64(x5, 10) ⊻ x6
        x0 += x3; x3 = rotl64(x3, 17) ⊻ x0

        x4 += x1; x1 = rotl64(x1, 25) ⊻ x4
        x6 += x3; x3 = rotl64(x3, 29) ⊻ x6
        x0 += x5; x5 = rotl64(x5, 39) ⊻ x0
        x2 += x7; x7 = rotl64(x7, 43) ⊻ x2

        x6 += x1; x1 = rotl64(x1, 8) ⊻ x6
        x0 += x7; x7 = rotl64(x7, 35) ⊻ x0
        x2 += x5; x5 = rotl64(x5, 56) ⊻ x2
        x4 += x3; x3 = rotl64(x3, 22) ⊻ x4
    end)
end

@inline function threefish512_encrypt_words_local(
    b0::UInt64,
    b1::UInt64,
    b2::UInt64,
    b3::UInt64,
    b4::UInt64,
    b5::UInt64,
    b6::UInt64,
    b7::UInt64,
    k0::UInt64,
    k1::UInt64,
    k2::UInt64,
    k3::UInt64,
    k4::UInt64,
    k5::UInt64,
    k6::UInt64,
    k7::UInt64,
    t0v::UInt64,
    t1v::UInt64,
)
    k8 = THREEFISH_C240 ⊻ k0 ⊻ k1 ⊻ k2 ⊻ k3 ⊻ k4 ⊻ k5 ⊻ k6 ⊻ k7
    t2v = t0v ⊻ t1v

    x0 = b0
    x1 = b1
    x2 = b2
    x3 = b3
    x4 = b4
    x5 = b5
    x6 = b6
    x7 = b7

    @threefish_addkey_local 0
    @threefish_even_local
    @threefish_addkey_local 1
    @threefish_odd_local
    @threefish_addkey_local 2
    @threefish_even_local
    @threefish_addkey_local 3
    @threefish_odd_local
    @threefish_addkey_local 4
    @threefish_even_local
    @threefish_addkey_local 5
    @threefish_odd_local
    @threefish_addkey_local 6
    @threefish_even_local
    @threefish_addkey_local 7
    @threefish_odd_local
    @threefish_addkey_local 8
    @threefish_even_local
    @threefish_addkey_local 9
    @threefish_odd_local
    @threefish_addkey_local 10
    @threefish_even_local
    @threefish_addkey_local 11
    @threefish_odd_local
    @threefish_addkey_local 12
    @threefish_even_local
    @threefish_addkey_local 13
    @threefish_odd_local
    @threefish_addkey_local 14
    @threefish_even_local
    @threefish_addkey_local 15
    @threefish_odd_local
    @threefish_addkey_local 16
    @threefish_even_local
    @threefish_addkey_local 17
    @threefish_odd_local
    @threefish_addkey_local 18

    return x0, x1, x2, x3, x4, x5, x6, x7
end

@inline function threefish512_encrypt_local!(
    out::Vector{UInt64},
    block::Vector{UInt64},
    key::Vector{UInt64},
    t0v::UInt64,
    t1v::UInt64,
)
    @inbounds begin
        x0, x1, x2, x3, x4, x5, x6, x7 = threefish512_encrypt_words_local(
            block[1],
            block[2],
            block[3],
            block[4],
            block[5],
            block[6],
            block[7],
            block[8],
            key[1],
            key[2],
            key[3],
            key[4],
            key[5],
            key[6],
            key[7],
            key[8],
            t0v,
            t1v,
        )

        out[1] = x0
        out[2] = x1
        out[3] = x2
        out[4] = x3
        out[5] = x4
        out[6] = x5
        out[7] = x6
        out[8] = x7
    end
    return out
end

@inline function threefish512_encrypt!(
    out::Vector{UInt64},
    block::Vector{UInt64},
    key::Vector{UInt64},
    t0::UInt64,
    t1::UInt64,
    x::Vector{UInt64},
    ks::Vector{UInt64},
    ts::Vector{UInt64},
)
    return threefish512_encrypt_local!(out, block, key, t0, t1)
end

function threefish512_expand_key(k::AbstractVector{UInt64})
    # @assert length(k) == 8
    ks = Vector{UInt64}(undef, 9)
    ks[1:8] = k
    ks[9] = THREEFISH_C240
    @inbounds for i = 1:8
        ks[9] ⊻= k[i]
    end
    return ks
end

function threefish512_expand_tweak(t::AbstractVector{UInt64})
    # @assert length(t) == 2
    ts = Vector{UInt64}(undef, 3)
    ts[1] = t[1]
    ts[2] = t[2]
    ts[3] = t[1] ⊻ t[2]
    return ts
end

Base.@propagate_inbounds @inline function threefish512_addkey!(
    x::Vector{UInt64},
    ks::Vector{UInt64},
    ts::Vector{UInt64},
    s::Int,
)
    @inbounds begin
        x[1] += ks[(s%9)+1]
        x[2] += ks[((s+1)%9)+1]
        x[3] += ks[((s+2)%9)+1]
        x[4] += ks[((s+3)%9)+1]
        x[5] += ks[((s+4)%9)+1]
        x[6] += ks[((s+5)%9)+1] + ts[(s%3)+1]
        x[7] += ks[((s+6)%9)+1] + ts[((s+1)%3)+1]
        x[8] += ks[((s+7)%9)+1] + UInt64(s)
    end
    return x
end

Base.@propagate_inbounds @inline function threefish512_apply_even_rounds!(x::Vector{UInt64})
    @inbounds begin
        x[1], x[2] = threefish_mix(x[1], x[2], 46)
        x[3], x[4] = threefish_mix(x[3], x[4], 36)
        x[5], x[6] = threefish_mix(x[5], x[6], 19)
        x[7], x[8] = threefish_mix(x[7], x[8], 37)

        x[3], x[2] = threefish_mix(x[3], x[2], 33)
        x[5], x[8] = threefish_mix(x[5], x[8], 27)
        x[7], x[6] = threefish_mix(x[7], x[6], 14)
        x[1], x[4] = threefish_mix(x[1], x[4], 42)

        x[5], x[2] = threefish_mix(x[5], x[2], 17)
        x[7], x[4] = threefish_mix(x[7], x[4], 49)
        x[1], x[6] = threefish_mix(x[1], x[6], 36)
        x[3], x[8] = threefish_mix(x[3], x[8], 39)

        x[7], x[2] = threefish_mix(x[7], x[2], 44)
        x[1], x[8] = threefish_mix(x[1], x[8], 9)
        x[3], x[6] = threefish_mix(x[3], x[6], 54)
        x[5], x[4] = threefish_mix(x[5], x[4], 56)
    end
    return x
end

Base.@propagate_inbounds @inline function threefish512_apply_odd_rounds!(x::Vector{UInt64})
    @inbounds begin
        x[1], x[2] = threefish_mix(x[1], x[2], 39)
        x[3], x[4] = threefish_mix(x[3], x[4], 30)
        x[5], x[6] = threefish_mix(x[5], x[6], 34)
        x[7], x[8] = threefish_mix(x[7], x[8], 24)

        x[3], x[2] = threefish_mix(x[3], x[2], 13)
        x[5], x[8] = threefish_mix(x[5], x[8], 50)
        x[7], x[6] = threefish_mix(x[7], x[6], 10)
        x[1], x[4] = threefish_mix(x[1], x[4], 17)

        x[5], x[2] = threefish_mix(x[5], x[2], 25)
        x[7], x[4] = threefish_mix(x[7], x[4], 29)
        x[1], x[6] = threefish_mix(x[1], x[6], 39)
        x[3], x[8] = threefish_mix(x[3], x[8], 43)

        x[7], x[2] = threefish_mix(x[7], x[2], 8)
        x[1], x[8] = threefish_mix(x[1], x[8], 35)
        x[3], x[6] = threefish_mix(x[3], x[6], 56)
        x[5], x[4] = threefish_mix(x[5], x[4], 22)
    end
    return x
end

function threefish512_encrypt(
    block::AbstractVector{UInt64},
    key::AbstractVector{UInt64},
    tweak::AbstractVector{UInt64},
)::Vector{UInt64}
    # @assert length(block) == 8
    # @assert length(key) == 8
    # @assert length(tweak) == 2

    ks = threefish512_expand_key(key)
    ts = threefish512_expand_tweak(tweak)

    x = Vector{UInt64}(undef, 8)
    x .= block

    for s = 0:17
        threefish512_addkey!(x, ks, ts, s)
        if iseven(s)
            threefish512_apply_even_rounds!(x)
        else
            threefish512_apply_odd_rounds!(x)
        end
    end
    threefish512_addkey!(x, ks, ts, 18)

    return x
end

function skein512_ubi_block(
    g::AbstractVector{UInt64},
    block_bytes::AbstractVector{UInt8},
    etype::UInt64,
    byte_count::Integer,
)::Vector{UInt64}
    # @assert length(g) == 8
    # @assert length(block_bytes) == 64

    m = load_le_words(UInt64, block_bytes, 1, 8)
    y = threefish512_encrypt(m, g, UInt64[UInt64(byte_count), etype<<55])
    return UInt64[y[i] ⊻ m[i] for i = 1:8]
end

function skein256_32_to_32(x::AbstractVector{UInt8})::Vector{UInt8}
    # @assert length(x) == 32

    g = copy(SKEIN512_256_IV)
    msg_block = vcat(Vector{UInt8}(x), fill(UInt8(0), 32))
    g = skein512_ubi_block(g, msg_block, SKEIN_MSG_FINAL_FIRST, 32)
    out_block = fill(UInt8(0), 64)
    g = skein512_ubi_block(g, out_block, SKEIN_OUT_FINAL_FIRST, 8)
    return store_le_words(g)[1:32]
end

@inline function threefish512_expand_key!(ks::Vector{UInt64}, k::Vector{UInt64})
    # @assert length(ks) == 9
    # @assert length(k) == 8
    @inbounds begin
        ks[1] = k[1]
        ks[2] = k[2]
        ks[3] = k[3]
        ks[4] = k[4]
        ks[5] = k[5]
        ks[6] = k[6]
        ks[7] = k[7]
        ks[8] = k[8]
        ks[9] = THREEFISH_C240 ⊻ k[1] ⊻ k[2] ⊻ k[3] ⊻ k[4] ⊻ k[5] ⊻ k[6] ⊻ k[7] ⊻ k[8]
    end
    return ks
end

@inline function threefish512_expand_key!(ks::AbstractVector{UInt64}, k::AbstractVector{UInt64})
    @inbounds begin
        for i = 1:8
            ks[i] = k[i]
        end
        ks[9] = THREEFISH_C240
        for i = 1:8
            ks[9] ⊻= k[i]
        end
    end
    return ks
end

@inline function threefish512_expand_tweak!(ts::Vector{UInt64}, t0::UInt64, t1::UInt64)
    # @assert length(ts) == 3
    @inbounds begin
        ts[1] = t0
        ts[2] = t1
        ts[3] = t0 ⊻ t1
    end
    return ts
end

@inline function threefish512_expand_tweak!(ts::AbstractVector{UInt64}, t0::UInt64, t1::UInt64)
    @inbounds begin
        ts[1] = t0
        ts[2] = t1
        ts[3] = t0 ⊻ t1
    end
    return ts
end

@inline function threefish512_encrypt!(
    out::AbstractVector{UInt64},
    block::AbstractVector{UInt64},
    key::AbstractVector{UInt64},
    t0::UInt64,
    t1::UInt64,
    x::AbstractVector{UInt64},
    ks::AbstractVector{UInt64},
    ts::AbstractVector{UInt64},
)
    # @assert length(out) == 8
    # @assert length(block) == 8
    # @assert length(key) == 8
    # @assert length(x) == 8

    threefish512_expand_key!(ks, key)
    threefish512_expand_tweak!(ts, t0, t1)
    @inbounds for i = 1:8
        x[i] = block[i]
    end

    threefish512_addkey!(x, ks, ts, 0)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 1)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 2)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 3)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 4)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 5)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 6)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 7)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 8)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 9)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 10)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 11)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 12)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 13)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 14)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 15)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 16)
    threefish512_apply_even_rounds!(x)
    threefish512_addkey!(x, ks, ts, 17)
    threefish512_apply_odd_rounds!(x)
    threefish512_addkey!(x, ks, ts, 18)

    @inbounds for i = 1:8
        out[i] = x[i]
    end
    return out
end

@inline function skein512_ubi_block!(
    g::AbstractVector{UInt64},
    block_bytes::AbstractVector{UInt8},
    etype::UInt64,
    byte_count::Integer,
    scratch::HashScratch,
)
    # @assert length(g) == 8
    # @assert length(block_bytes) == 64

    m = scratch.skein_m
    y = scratch.skein_x
    @inbounds for i = 1:8
        m[i] = load_u64_le(block_bytes, 8 * (i - 1) + 1)
    end
    threefish512_encrypt!(
        y,
        m,
        g,
        UInt64(byte_count),
        etype << 55,
        scratch.skein_g,
        scratch.skein_ks,
        scratch.skein_ts,
    )
    @inbounds for i = 1:8
        g[i] = y[i] ⊻ m[i]
    end
    return g
end

@inline function skein256_32_to_32!(
    out::Vector{UInt8},
    x::Vector{UInt8},
    scratch::HashScratch,
)
    @inbounds begin
        m0 = load_u64_le(x, 1)
        m1 = load_u64_le(x, 9)
        m2 = load_u64_le(x, 17)
        m3 = load_u64_le(x, 25)
        y0, y1, y2, y3, y4, y5, y6, y7 = threefish512_encrypt_words_local(
            m0,
            m1,
            m2,
            m3,
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            SKEIN512_256_IV[1],
            SKEIN512_256_IV[2],
            SKEIN512_256_IV[3],
            SKEIN512_256_IV[4],
            SKEIN512_256_IV[5],
            SKEIN512_256_IV[6],
            SKEIN512_256_IV[7],
            SKEIN512_256_IV[8],
            UInt64(32),
            SKEIN_MSG_FINAL_FIRST << 55,
        )

        g0 = y0 ⊻ m0
        g1 = y1 ⊻ m1
        g2 = y2 ⊻ m2
        g3 = y3 ⊻ m3
        g4 = y4
        g5 = y5
        g6 = y6
        g7 = y7

        y0, y1, y2, y3, y4, y5, y6, y7 = threefish512_encrypt_words_local(
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            g0,
            g1,
            g2,
            g3,
            g4,
            g5,
            g6,
            g7,
            UInt64(8),
            SKEIN_OUT_FINAL_FIRST << 55,
        )

        store_u64_le!(out, 1, y0)
        store_u64_le!(out, 9, y1)
        store_u64_le!(out, 17, y2)
        store_u64_le!(out, 25, y3)
    end
    return out
end

function skein256_32_to_32!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch,
)
    # @assert length(out) == 32
    # @assert length(x) == 32

    g = scratch.skein_g
    m = scratch.skein_m
    y = scratch.skein_x

    @inbounds begin
        g[1] = SKEIN512_256_IV[1]
        g[2] = SKEIN512_256_IV[2]
        g[3] = SKEIN512_256_IV[3]
        g[4] = SKEIN512_256_IV[4]
        g[5] = SKEIN512_256_IV[5]
        g[6] = SKEIN512_256_IV[6]
        g[7] = SKEIN512_256_IV[7]
        g[8] = SKEIN512_256_IV[8]

        m[1] = load_u64_le(x, 1)
        m[2] = load_u64_le(x, 9)
        m[3] = load_u64_le(x, 17)
        m[4] = load_u64_le(x, 25)
        m[5] = UInt64(0)
        m[6] = UInt64(0)
        m[7] = UInt64(0)
        m[8] = UInt64(0)
    end

    threefish512_encrypt!(
        y,
        m,
        g,
        UInt64(32),
        SKEIN_MSG_FINAL_FIRST << 55,
        scratch.skein_g,
        scratch.skein_ks,
        scratch.skein_ts,
    )
    @inbounds for i = 1:8
        g[i] = y[i] ⊻ m[i]
        m[i] = UInt64(0)
    end

    threefish512_encrypt!(
        y,
        m,
        g,
        UInt64(8),
        SKEIN_OUT_FINAL_FIRST << 55,
        scratch.skein_g,
        scratch.skein_ks,
        scratch.skein_ts,
    )

    @inbounds begin
        store_u64_le!(out, 1, y[1])
        store_u64_le!(out, 9, y[2])
        store_u64_le!(out, 17, y[3])
        store_u64_le!(out, 25, y[4])
    end
    return out
end

@inline function skein256_u64x4_to_u64x4!(
    out::Vector{UInt64},
    x::Vector{UInt64},
    scratch::HashScratch,
)
    @inbounds begin
        m0 = x[1]
        m1 = x[2]
        m2 = x[3]
        m3 = x[4]

        y0, y1, y2, y3, y4, y5, y6, y7 = threefish512_encrypt_words_local(
            m0,
            m1,
            m2,
            m3,
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            SKEIN512_256_IV_WORDS[1],
            SKEIN512_256_IV_WORDS[2],
            SKEIN512_256_IV_WORDS[3],
            SKEIN512_256_IV_WORDS[4],
            SKEIN512_256_IV_WORDS[5],
            SKEIN512_256_IV_WORDS[6],
            SKEIN512_256_IV_WORDS[7],
            SKEIN512_256_IV_WORDS[8],
            UInt64(32),
            SKEIN_MSG_FINAL_FIRST << 55,
        )

        g0 = y0 ⊻ m0
        g1 = y1 ⊻ m1
        g2 = y2 ⊻ m2
        g3 = y3 ⊻ m3
        g4 = y4
        g5 = y5
        g6 = y6
        g7 = y7

        y0, y1, y2, y3, y4, y5, y6, y7 = threefish512_encrypt_words_local(
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            UInt64(0),
            g0,
            g1,
            g2,
            g3,
            g4,
            g5,
            g6,
            g7,
            UInt64(8),
            SKEIN_OUT_FINAL_FIRST << 55,
        )

        out[1] = y0
        out[2] = y1
        out[3] = y2
        out[4] = y3
    end
    return out
end

@inline function skein256_u64x4_to_u64x4!(
    out::AbstractVector{UInt64},
    x::AbstractVector{UInt64},
    scratch::HashScratch,
)
    g = scratch.skein_g
    m = scratch.skein_m
    y = scratch.skein_x

    @inbounds for i = 1:8
        g[i] = SKEIN512_256_IV[i]
    end
    @inbounds begin
        m[1] = x[1]
        m[2] = x[2]
        m[3] = x[3]
        m[4] = x[4]
        m[5] = UInt64(0)
        m[6] = UInt64(0)
        m[7] = UInt64(0)
        m[8] = UInt64(0)
    end
    threefish512_encrypt!(
        y,
        m,
        g,
        UInt64(32),
        SKEIN_MSG_FINAL_FIRST << 55,
        scratch.skein_g,
        scratch.skein_ks,
        scratch.skein_ts,
    )
    @inbounds for i = 1:8
        g[i] = y[i] ⊻ m[i]
        m[i] = UInt64(0)
    end
    threefish512_encrypt!(
        y,
        m,
        g,
        UInt64(8),
        SKEIN_OUT_FINAL_FIRST << 55,
        scratch.skein_g,
        scratch.skein_ks,
        scratch.skein_ts,
    )
    @inbounds for i = 1:4
        out[i] = y[i]
    end
    return out
end

# ----------------------------
# Blue Midnight Wish 256
# ----------------------------

const BMW256_IV = UInt32[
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

const BMW256_FINAL = UInt32[
    0xaaaaaaa0,
    0xaaaaaaa1,
    0xaaaaaaa2,
    0xaaaaaaa3,
    0xaaaaaaa4,
    0xaaaaaaa5,
    0xaaaaaaa6,
    0xaaaaaaa7,
    0xaaaaaaa8,
    0xaaaaaaa9,
    0xaaaaaaaa,
    0xaaaaaaab,
    0xaaaaaaac,
    0xaaaaaaad,
    0xaaaaaaae,
    0xaaaaaaaf,
]

const BMW256_ADD_CONST = UInt32[
    0x55555550,
    0x5aaaaaa5,
    0x60000000,
    0x65555555,
    0x6aaaaaaa,
    0x70000000,
    0x75555555,
    0x7aaaaaaa,
    0x80000000,
    0x85555555,
    0x8aaaaaaa,
    0x90000000,
    0x95555555,
    0x9aaaaaaa,
    0xa0000000,
    0xa5555555,
]

function bmw_rot32(x::UInt32, n::Int)
    return (x << n) | (x >> (32 - n))
end

bmw_ss0(x::UInt32) = (x >> 1) ⊻ (x << 3) ⊻ bmw_rot32(x, 4) ⊻ bmw_rot32(x, 19)
bmw_ss1(x::UInt32) = (x >> 1) ⊻ (x << 2) ⊻ bmw_rot32(x, 8) ⊻ bmw_rot32(x, 23)
bmw_ss2(x::UInt32) = (x >> 2) ⊻ (x << 1) ⊻ bmw_rot32(x, 12) ⊻ bmw_rot32(x, 25)
bmw_ss3(x::UInt32) = (x >> 2) ⊻ (x << 2) ⊻ bmw_rot32(x, 15) ⊻ bmw_rot32(x, 29)
bmw_ss4(x::UInt32) = (x >> 1) ⊻ x
bmw_ss5(x::UInt32) = (x >> 2) ⊻ x

bmw_rs1(x::UInt32) = bmw_rot32(x, 3)
bmw_rs2(x::UInt32) = bmw_rot32(x, 7)
bmw_rs3(x::UInt32) = bmw_rot32(x, 13)
bmw_rs4(x::UInt32) = bmw_rot32(x, 16)
bmw_rs5(x::UInt32) = bmw_rot32(x, 19)
bmw_rs6(x::UInt32) = bmw_rot32(x, 23)
bmw_rs7(x::UInt32) = bmw_rot32(x, 27)

bmw_ks(j::Int) = UInt32(j) * UInt32(0x05555555)

bmw_wrap16(n::Int) = mod(n, 16)

function bmw_rot_amount(n::Int)
    r = mod(n, 16)
    return r == 0 ? 16 : r
end

Base.@propagate_inbounds @inline function bmw_add_elt_s(
    m::Vector{UInt32},
    h::Vector{UInt32},
    j::Int,
)::UInt32
    base = j - 16
    @inbounds begin
        a = bmw_rot32(m[bmw_wrap16(base)+1], bmw_rot_amount(base + 1))
        b = bmw_rot32(m[bmw_wrap16(base+3)+1], bmw_rot_amount(base + 4))
        c = bmw_rot32(m[bmw_wrap16(base+10)+1], bmw_rot_amount(base + 11))
        return (a + b - c + bmw_ks(j)) ⊻ h[bmw_wrap16(base+7)+1]
    end
end

Base.@propagate_inbounds @inline function bmw_add_elt_s(
    m::AbstractVector{UInt32},
    h::AbstractVector{UInt32},
    j::Int,
)::UInt32
    base = j - 16
    @inbounds begin
        a = bmw_rot32(m[bmw_wrap16(base)+1], bmw_rot_amount(base + 1))
        b = bmw_rot32(m[bmw_wrap16(base+3)+1], bmw_rot_amount(base + 4))
        c = bmw_rot32(m[bmw_wrap16(base+10)+1], bmw_rot_amount(base + 11))
        return (a + b - c + bmw_ks(j)) ⊻ h[bmw_wrap16(base+7)+1]
    end
end

Base.@propagate_inbounds @inline function bmw_expand1(
    qt::Vector{UInt32},
    m::Vector{UInt32},
    h::Vector{UInt32},
    j::Int,
)::UInt32
    s = j - 16
    @inbounds begin
        acc =
            bmw_ss1(qt[s+1]) +
            bmw_ss2(qt[s+2]) +
            bmw_ss3(qt[s+3]) +
            bmw_ss0(qt[s+4]) +
            bmw_ss1(qt[s+5]) +
            bmw_ss2(qt[s+6]) +
            bmw_ss3(qt[s+7]) +
            bmw_ss0(qt[s+8]) +
            bmw_ss1(qt[s+9]) +
            bmw_ss2(qt[s+10]) +
            bmw_ss3(qt[s+11]) +
            bmw_ss0(qt[s+12]) +
            bmw_ss1(qt[s+13]) +
            bmw_ss2(qt[s+14]) +
            bmw_ss3(qt[s+15]) +
            bmw_ss0(qt[s+16])
        return acc + bmw_add_elt_s(m, h, j)
    end
end

Base.@propagate_inbounds @inline function bmw_expand1(
    qt::AbstractVector{UInt32},
    m::AbstractVector{UInt32},
    h::AbstractVector{UInt32},
    j::Int,
)::UInt32
    # @assert 16 <= j <= 17
    s = j - 16
    @inbounds begin
        acc =
            bmw_ss1(qt[s+1]) +
            bmw_ss2(qt[s+2]) +
            bmw_ss3(qt[s+3]) +
            bmw_ss0(qt[s+4]) +
            bmw_ss1(qt[s+5]) +
            bmw_ss2(qt[s+6]) +
            bmw_ss3(qt[s+7]) +
            bmw_ss0(qt[s+8]) +
            bmw_ss1(qt[s+9]) +
            bmw_ss2(qt[s+10]) +
            bmw_ss3(qt[s+11]) +
            bmw_ss0(qt[s+12]) +
            bmw_ss1(qt[s+13]) +
            bmw_ss2(qt[s+14]) +
            bmw_ss3(qt[s+15]) +
            bmw_ss0(qt[s+16])
        return acc + bmw_add_elt_s(m, h, j)
    end
end

Base.@propagate_inbounds @inline function bmw_expand2(
    qt::Vector{UInt32},
    m::Vector{UInt32},
    h::Vector{UInt32},
    j::Int,
)::UInt32
    s = j - 16
    @inbounds begin
        acc =
            qt[s+1] +
            bmw_rs1(qt[s+2]) +
            qt[s+3] +
            bmw_rs2(qt[s+4]) +
            qt[s+5] +
            bmw_rs3(qt[s+6]) +
            qt[s+7] +
            bmw_rs4(qt[s+8]) +
            qt[s+9] +
            bmw_rs5(qt[s+10]) +
            qt[s+11] +
            bmw_rs6(qt[s+12]) +
            qt[s+13] +
            bmw_rs7(qt[s+14]) +
            bmw_ss4(qt[s+15]) +
            bmw_ss5(qt[s+16])
        return acc + bmw_add_elt_s(m, h, j)
    end
end

Base.@propagate_inbounds @inline function bmw_expand2(
    qt::AbstractVector{UInt32},
    m::AbstractVector{UInt32},
    h::AbstractVector{UInt32},
    j::Int,
)::UInt32
    # @assert 18 <= j <= 31
    s = j - 16
    @inbounds begin
        acc =
            qt[s+1] +
            bmw_rs1(qt[s+2]) +
            qt[s+3] +
            bmw_rs2(qt[s+4]) +
            qt[s+5] +
            bmw_rs3(qt[s+6]) +
            qt[s+7] +
            bmw_rs4(qt[s+8]) +
            qt[s+9] +
            bmw_rs5(qt[s+10]) +
            qt[s+11] +
            bmw_rs6(qt[s+12]) +
            qt[s+13] +
            bmw_rs7(qt[s+14]) +
            bmw_ss4(qt[s+15]) +
            bmw_ss5(qt[s+16])
        return acc + bmw_add_elt_s(m, h, j)
    end
end

bmw_local_var(prefix::Symbol, i::Int) = Symbol(prefix, i)

function bmw_local_sum_expr(terms::Vector)
    acc = terms[1]
    for i = 2:length(terms)
        acc = :($acc + $(terms[i]))
    end
    return acc
end

function bmw_add_elt_local_expr(j::Int)
    base = j - 16
    a = :(bmw_rot32($(bmw_local_var(:m, bmw_wrap16(base) + 1)), $(bmw_rot_amount(base + 1))))
    b = :(bmw_rot32($(bmw_local_var(:m, bmw_wrap16(base + 3) + 1)), $(bmw_rot_amount(base + 4))))
    c = :(bmw_rot32($(bmw_local_var(:m, bmw_wrap16(base + 10) + 1)), $(bmw_rot_amount(base + 11))))
    h = bmw_local_var(:h, bmw_wrap16(base + 7) + 1)
    return :(($a + $b - $c + $(bmw_ks(j))) ⊻ $h)
end

function bmw_expand1_local_expr(j::Int)
    s = j - 16
    terms = Any[
        :(bmw_ss1($(bmw_local_var(:q, s + 1)))),
        :(bmw_ss2($(bmw_local_var(:q, s + 2)))),
        :(bmw_ss3($(bmw_local_var(:q, s + 3)))),
        :(bmw_ss0($(bmw_local_var(:q, s + 4)))),
        :(bmw_ss1($(bmw_local_var(:q, s + 5)))),
        :(bmw_ss2($(bmw_local_var(:q, s + 6)))),
        :(bmw_ss3($(bmw_local_var(:q, s + 7)))),
        :(bmw_ss0($(bmw_local_var(:q, s + 8)))),
        :(bmw_ss1($(bmw_local_var(:q, s + 9)))),
        :(bmw_ss2($(bmw_local_var(:q, s + 10)))),
        :(bmw_ss3($(bmw_local_var(:q, s + 11)))),
        :(bmw_ss0($(bmw_local_var(:q, s + 12)))),
        :(bmw_ss1($(bmw_local_var(:q, s + 13)))),
        :(bmw_ss2($(bmw_local_var(:q, s + 14)))),
        :(bmw_ss3($(bmw_local_var(:q, s + 15)))),
        :(bmw_ss0($(bmw_local_var(:q, s + 16)))),
    ]
    return :($(bmw_local_sum_expr(terms)) + $(bmw_add_elt_local_expr(j)))
end

function bmw_expand2_local_expr(j::Int)
    s = j - 16
    terms = Any[
        bmw_local_var(:q, s + 1),
        :(bmw_rs1($(bmw_local_var(:q, s + 2)))),
        bmw_local_var(:q, s + 3),
        :(bmw_rs2($(bmw_local_var(:q, s + 4)))),
        bmw_local_var(:q, s + 5),
        :(bmw_rs3($(bmw_local_var(:q, s + 6)))),
        bmw_local_var(:q, s + 7),
        :(bmw_rs4($(bmw_local_var(:q, s + 8)))),
        bmw_local_var(:q, s + 9),
        :(bmw_rs5($(bmw_local_var(:q, s + 10)))),
        bmw_local_var(:q, s + 11),
        :(bmw_rs6($(bmw_local_var(:q, s + 12)))),
        bmw_local_var(:q, s + 13),
        :(bmw_rs7($(bmw_local_var(:q, s + 14)))),
        :(bmw_ss4($(bmw_local_var(:q, s + 15)))),
        :(bmw_ss5($(bmw_local_var(:q, s + 16)))),
    ]
    return :($(bmw_local_sum_expr(terms)) + $(bmw_add_elt_local_expr(j)))
end

function bmw_local_compress_body_expr()
    exprs = Expr[]
    for i = 1:16
        push!(exprs, :($(bmw_local_var(:m, i)) = m[$i]))
    end
    for i = 1:16
        push!(exprs, :($(bmw_local_var(:h, i)) = H[$i]))
    end
    for i = 1:16
        push!(exprs, :($(bmw_local_var(:mx, i)) = $(bmw_local_var(:m, i)) ⊻ $(bmw_local_var(:h, i))))
    end

    ws_exprs = Any[
        :(mx6 - mx8 + mx11 + mx14 + mx15),
        :(mx7 - mx9 + mx12 + mx15 - mx16),
        :(mx1 + mx8 + mx10 - mx13 + mx16),
        :(mx1 - mx2 + mx9 - mx11 + mx14),
        :(mx2 + mx3 + mx10 - mx12 - mx15),
        :(mx4 - mx3 + mx11 - mx13 + mx16),
        :(mx5 - mx1 - mx4 - mx12 + mx14),
        :(mx2 - mx5 - mx6 - mx13 - mx15),
        :(mx3 - mx6 - mx7 + mx14 - mx16),
        :(mx1 - mx4 + mx7 - mx8 + mx15),
        :(mx9 - mx2 - mx5 - mx8 + mx16),
        :(mx9 - mx1 - mx3 - mx6 + mx10),
        :(mx2 + mx4 - mx7 - mx10 + mx11),
        :(mx3 + mx5 + mx8 + mx11 + mx12),
        :(mx4 - mx6 + mx9 - mx12 - mx13),
        :(mx13 - mx5 - mx7 - mx10 + mx14),
    ]
    for i = 1:16
        push!(exprs, :($(bmw_local_var(:ws, i)) = $(ws_exprs[i])))
    end

    q0_exprs = Any[
        :(bmw_ss0(ws1) + h2),
        :(bmw_ss1(ws2) + h3),
        :(bmw_ss2(ws3) + h4),
        :(bmw_ss3(ws4) + h5),
        :(bmw_ss4(ws5) + h6),
        :(bmw_ss0(ws6) + h7),
        :(bmw_ss1(ws7) + h8),
        :(bmw_ss2(ws8) + h9),
        :(bmw_ss3(ws9) + h10),
        :(bmw_ss4(ws10) + h11),
        :(bmw_ss0(ws11) + h12),
        :(bmw_ss1(ws12) + h13),
        :(bmw_ss2(ws13) + h14),
        :(bmw_ss3(ws14) + h15),
        :(bmw_ss4(ws15) + h16),
        :(bmw_ss0(ws16) + h1),
    ]
    for i = 1:16
        push!(exprs, :($(bmw_local_var(:q, i)) = $(q0_exprs[i])))
    end

    push!(exprs, :(q17 = $(bmw_expand1_local_expr(16))))
    push!(exprs, :(q18 = $(bmw_expand1_local_expr(17))))
    for j = 18:31
        push!(exprs, :($(bmw_local_var(:q, j + 1)) = $(bmw_expand2_local_expr(j))))
    end

    push!(exprs, :(xl = q17 ⊻ q18 ⊻ q19 ⊻ q20 ⊻ q21 ⊻ q22 ⊻ q23 ⊻ q24))
    push!(exprs, :(xh = xl ⊻ q25 ⊻ q26 ⊻ q27 ⊻ q28 ⊻ q29 ⊻ q30 ⊻ q31 ⊻ q32))

    out_exprs = Any[
        :(((xh << 5) ⊻ (q17 >> 5) ⊻ m1) + (xl ⊻ q25 ⊻ q1)),
        :(((xh >> 7) ⊻ (q18 << 8) ⊻ m2) + (xl ⊻ q26 ⊻ q2)),
        :(((xh >> 5) ⊻ (q19 << 5) ⊻ m3) + (xl ⊻ q27 ⊻ q3)),
        :(((xh >> 1) ⊻ (q20 << 5) ⊻ m4) + (xl ⊻ q28 ⊻ q4)),
        :(((xh >> 3) ⊻ (q21 << 0) ⊻ m5) + (xl ⊻ q29 ⊻ q5)),
        :(((xh << 6) ⊻ (q22 >> 6) ⊻ m6) + (xl ⊻ q30 ⊻ q6)),
        :(((xh >> 4) ⊻ (q23 << 6) ⊻ m7) + (xl ⊻ q31 ⊻ q7)),
        :(((xh >> 11) ⊻ (q24 << 2) ⊻ m8) + (xl ⊻ q32 ⊻ q8)),
    ]
    for i = 1:8
        push!(exprs, :($(bmw_local_var(:o, i)) = $(out_exprs[i])))
    end
    push!(exprs, :(o9 = bmw_rot32(o5, 9) + (xh ⊻ q25 ⊻ m9) + ((xl << 8) ⊻ q24 ⊻ q9)))
    push!(exprs, :(o10 = bmw_rot32(o6, 10) + (xh ⊻ q26 ⊻ m10) + ((xl >> 6) ⊻ q17 ⊻ q10)))
    push!(exprs, :(o11 = bmw_rot32(o7, 11) + (xh ⊻ q27 ⊻ m11) + ((xl << 6) ⊻ q18 ⊻ q11)))
    push!(exprs, :(o12 = bmw_rot32(o8, 12) + (xh ⊻ q28 ⊻ m12) + ((xl << 4) ⊻ q19 ⊻ q12)))
    push!(exprs, :(o13 = bmw_rot32(o1, 13) + (xh ⊻ q29 ⊻ m13) + ((xl >> 3) ⊻ q20 ⊻ q13)))
    push!(exprs, :(o14 = bmw_rot32(o2, 14) + (xh ⊻ q30 ⊻ m14) + ((xl >> 4) ⊻ q21 ⊻ q14)))
    push!(exprs, :(o15 = bmw_rot32(o3, 15) + (xh ⊻ q31 ⊻ m15) + ((xl >> 7) ⊻ q22 ⊻ q15)))
    push!(exprs, :(o16 = bmw_rot32(o4, 16) + (xh ⊻ q32 ⊻ m16) + ((xl >> 2) ⊻ q23 ⊻ q16)))

    for i = 1:16
        push!(exprs, :(out[$i] = $(bmw_local_var(:o, i))))
    end
    return Expr(:block, exprs...)
end

macro bmw_local_compress_body()
    return esc(bmw_local_compress_body_expr())
end

@inline function bmw256_compress_local!(
    out::Vector{UInt32},
    m::Vector{UInt32},
    H::Vector{UInt32},
)
    @inbounds begin
        @bmw_local_compress_body
    end
    return out
end

function load_u32_be(bytes::AbstractVector{UInt8}, pos::Int)::UInt32
    return (UInt32(bytes[pos]) << 24) | (UInt32(bytes[pos+1]) << 16) |
           (UInt32(bytes[pos+2]) << 8) | UInt32(bytes[pos+3])
end

function bmw256_compress(
    m::AbstractVector{UInt32},
    H::AbstractVector{UInt32},
)::Vector{UInt32}
    # @assert length(m) == 16
    # @assert length(H) == 16

    Q = Vector{UInt32}(undef, 32)
    mx = UInt32[m[i] ⊻ H[i] for i = 1:16]
    Ws = UInt32[
        mx[6]-mx[8]+mx[11]+mx[14]+mx[15],
        mx[7]-mx[9]+mx[12]+mx[15]-mx[16],
        mx[1]+mx[8]+mx[10]-mx[13]+mx[16],
        mx[1]-mx[2]+mx[9]-mx[11]+mx[14],
        mx[2]+mx[3]+mx[10]-mx[12]-mx[15],
        mx[4]-mx[3]+mx[11]-mx[13]+mx[16],
        mx[5]-mx[1]-mx[4]-mx[12]+mx[14],
        mx[2]-mx[5]-mx[6]-mx[13]-mx[15],
        mx[3]-mx[6]-mx[7]+mx[14]-mx[16],
        mx[1]-mx[4]+mx[7]-mx[8]+mx[15],
        mx[9]-mx[2]-mx[5]-mx[8]+mx[16],
        mx[9]-mx[1]-mx[3]-mx[6]+mx[10],
        mx[2]+mx[4]-mx[7]-mx[10]+mx[11],
        mx[3]+mx[5]+mx[8]+mx[11]+mx[12],
        mx[4]-mx[6]+mx[9]-mx[12]-mx[13],
        mx[13]-mx[5]-mx[7]-mx[10]+mx[14],
    ]

    Q[1] = bmw_ss0(Ws[1]) + H[2]
    Q[2] = bmw_ss1(Ws[2]) + H[3]
    Q[3] = bmw_ss2(Ws[3]) + H[4]
    Q[4] = bmw_ss3(Ws[4]) + H[5]
    Q[5] = bmw_ss4(Ws[5]) + H[6]
    Q[6] = bmw_ss0(Ws[6]) + H[7]
    Q[7] = bmw_ss1(Ws[7]) + H[8]
    Q[8] = bmw_ss2(Ws[8]) + H[9]
    Q[9] = bmw_ss3(Ws[9]) + H[10]
    Q[10] = bmw_ss4(Ws[10]) + H[11]
    Q[11] = bmw_ss0(Ws[11]) + H[12]
    Q[12] = bmw_ss1(Ws[12]) + H[13]
    Q[13] = bmw_ss2(Ws[13]) + H[14]
    Q[14] = bmw_ss3(Ws[14]) + H[15]
    Q[15] = bmw_ss4(Ws[15]) + H[16]
    Q[16] = bmw_ss0(Ws[16]) + H[1]

    Q[17] = bmw_expand1(Q, m, H, 16)
    Q[18] = bmw_expand1(Q, m, H, 17)
    for j = 18:31
        Q[j+1] = bmw_expand2(Q, m, H, j)
    end

    xl = Q[17] ⊻ Q[18] ⊻ Q[19] ⊻ Q[20] ⊻ Q[21] ⊻ Q[22] ⊻ Q[23] ⊻ Q[24]
    xh = xl ⊻ Q[25] ⊻ Q[26] ⊻ Q[27] ⊻ Q[28] ⊻ Q[29] ⊻ Q[30] ⊻ Q[31] ⊻ Q[32]

    out = Vector{UInt32}(undef, 16)
    out[1] = ((xh << 5) ⊻ (Q[17] >> 5) ⊻ m[1]) + (xl ⊻ Q[25] ⊻ Q[1])
    out[2] = ((xh >> 7) ⊻ (Q[18] << 8) ⊻ m[2]) + (xl ⊻ Q[26] ⊻ Q[2])
    out[3] = ((xh >> 5) ⊻ (Q[19] << 5) ⊻ m[3]) + (xl ⊻ Q[27] ⊻ Q[3])
    out[4] = ((xh >> 1) ⊻ (Q[20] << 5) ⊻ m[4]) + (xl ⊻ Q[28] ⊻ Q[4])
    out[5] = ((xh >> 3) ⊻ (Q[21] << 0) ⊻ m[5]) + (xl ⊻ Q[29] ⊻ Q[5])
    out[6] = ((xh << 6) ⊻ (Q[22] >> 6) ⊻ m[6]) + (xl ⊻ Q[30] ⊻ Q[6])
    out[7] = ((xh >> 4) ⊻ (Q[23] << 6) ⊻ m[7]) + (xl ⊻ Q[31] ⊻ Q[7])
    out[8] = ((xh >> 11) ⊻ (Q[24] << 2) ⊻ m[8]) + (xl ⊻ Q[32] ⊻ Q[8])
    out[9] = bmw_rot32(out[5], 9) + (xh ⊻ Q[25] ⊻ m[9]) + ((xl << 8) ⊻ Q[24] ⊻ Q[9])
    out[10] = bmw_rot32(out[6], 10) + (xh ⊻ Q[26] ⊻ m[10]) + ((xl >> 6) ⊻ Q[17] ⊻ Q[10])
    out[11] = bmw_rot32(out[7], 11) + (xh ⊻ Q[27] ⊻ m[11]) + ((xl << 6) ⊻ Q[18] ⊻ Q[11])
    out[12] = bmw_rot32(out[8], 12) + (xh ⊻ Q[28] ⊻ m[12]) + ((xl << 4) ⊻ Q[19] ⊻ Q[12])
    out[13] = bmw_rot32(out[1], 13) + (xh ⊻ Q[29] ⊻ m[13]) + ((xl >> 3) ⊻ Q[20] ⊻ Q[13])
    out[14] = bmw_rot32(out[2], 14) + (xh ⊻ Q[30] ⊻ m[14]) + ((xl >> 4) ⊻ Q[21] ⊻ Q[14])
    out[15] = bmw_rot32(out[3], 15) + (xh ⊻ Q[31] ⊻ m[15]) + ((xl >> 7) ⊻ Q[22] ⊻ Q[15])
    out[16] = bmw_rot32(out[4], 16) + (xh ⊻ Q[32] ⊻ m[16]) + ((xl >> 2) ⊻ Q[23] ⊻ Q[16])

    return out
end

function bmw256_pad_block_32bytes(x::AbstractVector{UInt8})::Vector{UInt32}
    # @assert length(x) == 32
    block = fill(UInt8(0), 64)
    copyto!(block, 1, x, 1, 32)
    block[33] = 0x80

    bitlen = UInt64(256)
    # 64-bit bit length, little-endian at the end
    block[57] = UInt8(bitlen & 0xff)
    block[58] = UInt8((bitlen >> 8) & 0xff)
    block[59] = UInt8((bitlen >> 16) & 0xff)
    block[60] = UInt8((bitlen >> 24) & 0xff)
    block[61] = UInt8((bitlen >> 32) & 0xff)
    block[62] = UInt8((bitlen >> 40) & 0xff)
    block[63] = UInt8((bitlen >> 48) & 0xff)
    block[64] = UInt8((bitlen >> 56) & 0xff)

    return load_le_words(UInt32, block, 1, 16)
end

function bmw256_32_to_32(x::AbstractVector{UInt8})::Vector{UInt8}
    # @assert length(x) == 32

    m = bmw256_pad_block_32bytes(x)
    H = copy(BMW256_IV)

    H = bmw256_compress(m, H)
    H = bmw256_compress(H, copy(BMW256_FINAL))

    digest_words = H[9:16]
    return store_le_words(digest_words)
end

function bmw256_pad_block_32bytes!(
    m::AbstractVector{UInt32},
    block::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
)
    # @assert length(m) == 16
    # @assert length(block) == 64
    # @assert length(x) == 32

    fill!(block, UInt8(0))
    copyto!(block, 1, x, 1, 32)
    block[33] = 0x80

    bitlen = UInt64(256)
    block[57] = UInt8(bitlen & 0xff)
    block[58] = UInt8((bitlen >> 8) & 0xff)
    block[59] = UInt8((bitlen >> 16) & 0xff)
    block[60] = UInt8((bitlen >> 24) & 0xff)
    block[61] = UInt8((bitlen >> 32) & 0xff)
    block[62] = UInt8((bitlen >> 40) & 0xff)
    block[63] = UInt8((bitlen >> 48) & 0xff)
    block[64] = UInt8((bitlen >> 56) & 0xff)

    @inbounds for i = 1:16
        m[i] = load_u32_le(block, 4 * (i - 1) + 1)
    end
    return m
end

function bmw256_32_to_32_fast!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch,
)
    m = scratch.bmw_m
    h = scratch.bmw_h

    @inbounds begin
        m[1] = UInt32(x[1]) | (UInt32(x[2]) << 8) | (UInt32(x[3]) << 16) | (UInt32(x[4]) << 24)
        m[2] = UInt32(x[5]) | (UInt32(x[6]) << 8) | (UInt32(x[7]) << 16) | (UInt32(x[8]) << 24)
        m[3] = UInt32(x[9]) | (UInt32(x[10]) << 8) | (UInt32(x[11]) << 16) | (UInt32(x[12]) << 24)
        m[4] = UInt32(x[13]) | (UInt32(x[14]) << 8) | (UInt32(x[15]) << 16) | (UInt32(x[16]) << 24)
        m[5] = UInt32(x[17]) | (UInt32(x[18]) << 8) | (UInt32(x[19]) << 16) | (UInt32(x[20]) << 24)
        m[6] = UInt32(x[21]) | (UInt32(x[22]) << 8) | (UInt32(x[23]) << 16) | (UInt32(x[24]) << 24)
        m[7] = UInt32(x[25]) | (UInt32(x[26]) << 8) | (UInt32(x[27]) << 16) | (UInt32(x[28]) << 24)
        m[8] = UInt32(x[29]) | (UInt32(x[30]) << 8) | (UInt32(x[31]) << 16) | (UInt32(x[32]) << 24)
        m[9] = UInt32(0x80)
        m[10] = UInt32(0)
        m[11] = UInt32(0)
        m[12] = UInt32(0)
        m[13] = UInt32(0)
        m[14] = UInt32(0)
        m[15] = UInt32(256)
        m[16] = UInt32(0)
    end

    @inbounds begin
        h[1] = BMW256_IV[1]
        h[2] = BMW256_IV[2]
        h[3] = BMW256_IV[3]
        h[4] = BMW256_IV[4]
        h[5] = BMW256_IV[5]
        h[6] = BMW256_IV[6]
        h[7] = BMW256_IV[7]
        h[8] = BMW256_IV[8]
        h[9] = BMW256_IV[9]
        h[10] = BMW256_IV[10]
        h[11] = BMW256_IV[11]
        h[12] = BMW256_IV[12]
        h[13] = BMW256_IV[13]
        h[14] = BMW256_IV[14]
        h[15] = BMW256_IV[15]
        h[16] = BMW256_IV[16]
    end
    bmw256_compress!(scratch.bmw_tmp, m, h, scratch.bmw_q, scratch.bmw_mx, scratch.bmw_ws)

    @inbounds begin
        h[1] = BMW256_FINAL[1]
        h[2] = BMW256_FINAL[2]
        h[3] = BMW256_FINAL[3]
        h[4] = BMW256_FINAL[4]
        h[5] = BMW256_FINAL[5]
        h[6] = BMW256_FINAL[6]
        h[7] = BMW256_FINAL[7]
        h[8] = BMW256_FINAL[8]
        h[9] = BMW256_FINAL[9]
        h[10] = BMW256_FINAL[10]
        h[11] = BMW256_FINAL[11]
        h[12] = BMW256_FINAL[12]
        h[13] = BMW256_FINAL[13]
        h[14] = BMW256_FINAL[14]
        h[15] = BMW256_FINAL[15]
        h[16] = BMW256_FINAL[16]
    end
    bmw256_compress!(m, scratch.bmw_tmp, h, scratch.bmw_q, scratch.bmw_mx, scratch.bmw_ws)

    @inbounds begin
        w = m[9]
        out[1] = UInt8(w & 0xff)
        out[2] = UInt8((w >> 8) & 0xff)
        out[3] = UInt8((w >> 16) & 0xff)
        out[4] = UInt8((w >> 24) & 0xff)
        w = m[10]
        out[5] = UInt8(w & 0xff)
        out[6] = UInt8((w >> 8) & 0xff)
        out[7] = UInt8((w >> 16) & 0xff)
        out[8] = UInt8((w >> 24) & 0xff)
        w = m[11]
        out[9] = UInt8(w & 0xff)
        out[10] = UInt8((w >> 8) & 0xff)
        out[11] = UInt8((w >> 16) & 0xff)
        out[12] = UInt8((w >> 24) & 0xff)
        w = m[12]
        out[13] = UInt8(w & 0xff)
        out[14] = UInt8((w >> 8) & 0xff)
        out[15] = UInt8((w >> 16) & 0xff)
        out[16] = UInt8((w >> 24) & 0xff)
        w = m[13]
        out[17] = UInt8(w & 0xff)
        out[18] = UInt8((w >> 8) & 0xff)
        out[19] = UInt8((w >> 16) & 0xff)
        out[20] = UInt8((w >> 24) & 0xff)
        w = m[14]
        out[21] = UInt8(w & 0xff)
        out[22] = UInt8((w >> 8) & 0xff)
        out[23] = UInt8((w >> 16) & 0xff)
        out[24] = UInt8((w >> 24) & 0xff)
        w = m[15]
        out[25] = UInt8(w & 0xff)
        out[26] = UInt8((w >> 8) & 0xff)
        out[27] = UInt8((w >> 16) & 0xff)
        out[28] = UInt8((w >> 24) & 0xff)
        w = m[16]
        out[29] = UInt8(w & 0xff)
        out[30] = UInt8((w >> 8) & 0xff)
        out[31] = UInt8((w >> 16) & 0xff)
        out[32] = UInt8((w >> 24) & 0xff)
    end
    return out
end

@inline function bmw256_32_to_32_fast!(
    out::Vector{UInt8},
    x::Vector{UInt8},
    scratch::HashScratch,
)
    m = scratch.bmw_m
    h = scratch.bmw_h

    @inbounds begin
        m[1] = load_u32_le(x, 1)
        m[2] = load_u32_le(x, 5)
        m[3] = load_u32_le(x, 9)
        m[4] = load_u32_le(x, 13)
        m[5] = load_u32_le(x, 17)
        m[6] = load_u32_le(x, 21)
        m[7] = load_u32_le(x, 25)
        m[8] = load_u32_le(x, 29)
        m[9] = UInt32(0x80)
        m[10] = UInt32(0)
        m[11] = UInt32(0)
        m[12] = UInt32(0)
        m[13] = UInt32(0)
        m[14] = UInt32(0)
        m[15] = UInt32(256)
        m[16] = UInt32(0)

        h[1] = BMW256_IV[1]
        h[2] = BMW256_IV[2]
        h[3] = BMW256_IV[3]
        h[4] = BMW256_IV[4]
        h[5] = BMW256_IV[5]
        h[6] = BMW256_IV[6]
        h[7] = BMW256_IV[7]
        h[8] = BMW256_IV[8]
        h[9] = BMW256_IV[9]
        h[10] = BMW256_IV[10]
        h[11] = BMW256_IV[11]
        h[12] = BMW256_IV[12]
        h[13] = BMW256_IV[13]
        h[14] = BMW256_IV[14]
        h[15] = BMW256_IV[15]
        h[16] = BMW256_IV[16]
    end

    bmw256_compress_local!(scratch.bmw_tmp, m, h)

    @inbounds begin
        h[1] = BMW256_FINAL[1]
        h[2] = BMW256_FINAL[2]
        h[3] = BMW256_FINAL[3]
        h[4] = BMW256_FINAL[4]
        h[5] = BMW256_FINAL[5]
        h[6] = BMW256_FINAL[6]
        h[7] = BMW256_FINAL[7]
        h[8] = BMW256_FINAL[8]
        h[9] = BMW256_FINAL[9]
        h[10] = BMW256_FINAL[10]
        h[11] = BMW256_FINAL[11]
        h[12] = BMW256_FINAL[12]
        h[13] = BMW256_FINAL[13]
        h[14] = BMW256_FINAL[14]
        h[15] = BMW256_FINAL[15]
        h[16] = BMW256_FINAL[16]
    end

    bmw256_compress_local!(m, scratch.bmw_tmp, h)

    @inbounds begin
        store_u32_le!(out, 1, m[9])
        store_u32_le!(out, 5, m[10])
        store_u32_le!(out, 9, m[11])
        store_u32_le!(out, 13, m[12])
        store_u32_le!(out, 17, m[13])
        store_u32_le!(out, 21, m[14])
        store_u32_le!(out, 25, m[15])
        store_u32_le!(out, 29, m[16])
    end
    return out
end

@inline function bmw256_words8_to_words8!(
    out::AbstractVector{UInt32},
    x::AbstractVector{UInt32},
    scratch::HashScratch,
)
    m = scratch.bmw_m
    h = scratch.bmw_h

    @inbounds begin
        m[1] = x[1]
        m[2] = x[2]
        m[3] = x[3]
        m[4] = x[4]
        m[5] = x[5]
        m[6] = x[6]
        m[7] = x[7]
        m[8] = x[8]
        m[9] = UInt32(0x80)
        m[10] = UInt32(0)
        m[11] = UInt32(0)
        m[12] = UInt32(0)
        m[13] = UInt32(0)
        m[14] = UInt32(0)
        m[15] = UInt32(256)
        m[16] = UInt32(0)
    end

    copyto!(h, BMW256_IV)
    bmw256_compress!(scratch.bmw_tmp, m, h, scratch.bmw_q, scratch.bmw_mx, scratch.bmw_ws)

    copyto!(h, BMW256_FINAL)
    bmw256_compress!(m, scratch.bmw_tmp, h, scratch.bmw_q, scratch.bmw_mx, scratch.bmw_ws)

    @inbounds for i = 1:8
        out[i] = m[i+8]
    end
    return out
end

@inline function bmw256_u64x4_to_u64x4!(
    out::Vector{UInt64},
    x::Vector{UInt64},
    scratch::HashScratch,
)
    m = scratch.bmw_m
    h = scratch.bmw_h

    @inbounds begin
        x1 = x[1]
        x2 = x[2]
        x3 = x[3]
        x4 = x[4]

        m[1] = UInt32(x1 & UInt64(0xffff_ffff))
        m[2] = UInt32(x1 >> 32)
        m[3] = UInt32(x2 & UInt64(0xffff_ffff))
        m[4] = UInt32(x2 >> 32)
        m[5] = UInt32(x3 & UInt64(0xffff_ffff))
        m[6] = UInt32(x3 >> 32)
        m[7] = UInt32(x4 & UInt64(0xffff_ffff))
        m[8] = UInt32(x4 >> 32)
        m[9] = UInt32(0x80)
        m[10] = UInt32(0)
        m[11] = UInt32(0)
        m[12] = UInt32(0)
        m[13] = UInt32(0)
        m[14] = UInt32(0)
        m[15] = UInt32(256)
        m[16] = UInt32(0)

        h[1] = BMW256_IV[1]
        h[2] = BMW256_IV[2]
        h[3] = BMW256_IV[3]
        h[4] = BMW256_IV[4]
        h[5] = BMW256_IV[5]
        h[6] = BMW256_IV[6]
        h[7] = BMW256_IV[7]
        h[8] = BMW256_IV[8]
        h[9] = BMW256_IV[9]
        h[10] = BMW256_IV[10]
        h[11] = BMW256_IV[11]
        h[12] = BMW256_IV[12]
        h[13] = BMW256_IV[13]
        h[14] = BMW256_IV[14]
        h[15] = BMW256_IV[15]
        h[16] = BMW256_IV[16]
    end

    bmw256_compress!(scratch.bmw_tmp, m, h, scratch.bmw_q, scratch.bmw_mx, scratch.bmw_ws)

    @inbounds begin
        h[1] = BMW256_FINAL[1]
        h[2] = BMW256_FINAL[2]
        h[3] = BMW256_FINAL[3]
        h[4] = BMW256_FINAL[4]
        h[5] = BMW256_FINAL[5]
        h[6] = BMW256_FINAL[6]
        h[7] = BMW256_FINAL[7]
        h[8] = BMW256_FINAL[8]
        h[9] = BMW256_FINAL[9]
        h[10] = BMW256_FINAL[10]
        h[11] = BMW256_FINAL[11]
        h[12] = BMW256_FINAL[12]
        h[13] = BMW256_FINAL[13]
        h[14] = BMW256_FINAL[14]
        h[15] = BMW256_FINAL[15]
        h[16] = BMW256_FINAL[16]
    end

    bmw256_compress!(m, scratch.bmw_tmp, h, scratch.bmw_q, scratch.bmw_mx, scratch.bmw_ws)

    @inbounds begin
        out[1] = UInt64(m[9]) | (UInt64(m[10]) << 32)
        out[2] = UInt64(m[11]) | (UInt64(m[12]) << 32)
        out[3] = UInt64(m[13]) | (UInt64(m[14]) << 32)
        out[4] = UInt64(m[15]) | (UInt64(m[16]) << 32)
    end
    return out
end

@inline function bmw256_u64x4_to_u64x4!(
    out::AbstractVector{UInt64},
    x::AbstractVector{UInt64},
    scratch::HashScratch,
)
    m = scratch.bmw_m
    h = scratch.bmw_h

    @inbounds for i = 0:3
        lane = x[i+1]
        m[2 * i + 1] = UInt32(lane & UInt64(0xffff_ffff))
        m[2 * i + 2] = UInt32((lane >> 32) & UInt64(0xffff_ffff))
    end
    @inbounds begin
        m[9] = UInt32(0x80)
        m[10] = UInt32(0)
        m[11] = UInt32(0)
        m[12] = UInt32(0)
        m[13] = UInt32(0)
        m[14] = UInt32(0)
        m[15] = UInt32(256)
        m[16] = UInt32(0)
    end

    copyto!(h, BMW256_IV)
    bmw256_compress!(scratch.bmw_tmp, m, h, scratch.bmw_q, scratch.bmw_mx, scratch.bmw_ws)

    copyto!(h, BMW256_FINAL)
    bmw256_compress!(m, scratch.bmw_tmp, h, scratch.bmw_q, scratch.bmw_mx, scratch.bmw_ws)

    @inbounds for i = 0:3
        out[i+1] = UInt64(m[2 * i + 9]) | (UInt64(m[2 * i + 10]) << 32)
    end
    return out
end

function bmw256_compress!(
    out::Vector{UInt32},
    m::Vector{UInt32},
    H::Vector{UInt32},
    q::Vector{UInt32},
    mx::Vector{UInt32},
    ws::Vector{UInt32},
)
    return bmw256_compress_local!(out, m, H)
end

function bmw256_compress!(
    out::AbstractVector{UInt32},
    m::AbstractVector{UInt32},
    H::AbstractVector{UInt32},
    q::AbstractVector{UInt32},
    mx::AbstractVector{UInt32},
    ws::AbstractVector{UInt32},
)
    # @assert length(out) == 16
    # @assert length(m) == 16
    # @assert length(H) == 16
    # @assert length(q) == 32
    # @assert length(mx) == 16
    # @assert length(ws) == 16

    @inbounds for i = 1:16
        mx[i] = m[i] ⊻ H[i]
    end
    @inbounds begin
        ws[1] = mx[6] - mx[8] + mx[11] + mx[14] + mx[15]
        ws[2] = mx[7] - mx[9] + mx[12] + mx[15] - mx[16]
        ws[3] = mx[1] + mx[8] + mx[10] - mx[13] + mx[16]
        ws[4] = mx[1] - mx[2] + mx[9] - mx[11] + mx[14]
        ws[5] = mx[2] + mx[3] + mx[10] - mx[12] - mx[15]
        ws[6] = mx[4] - mx[3] + mx[11] - mx[13] + mx[16]
        ws[7] = mx[5] - mx[1] - mx[4] - mx[12] + mx[14]
        ws[8] = mx[2] - mx[5] - mx[6] - mx[13] - mx[15]
        ws[9] = mx[3] - mx[6] - mx[7] + mx[14] - mx[16]
        ws[10] = mx[1] - mx[4] + mx[7] - mx[8] + mx[15]
        ws[11] = mx[9] - mx[2] - mx[5] - mx[8] + mx[16]
        ws[12] = mx[9] - mx[1] - mx[3] - mx[6] + mx[10]
        ws[13] = mx[2] + mx[4] - mx[7] - mx[10] + mx[11]
        ws[14] = mx[3] + mx[5] + mx[8] + mx[11] + mx[12]
        ws[15] = mx[4] - mx[6] + mx[9] - mx[12] - mx[13]
        ws[16] = mx[13] - mx[5] - mx[7] - mx[10] + mx[14]
    end

    @inbounds begin
        q[1] = bmw_ss0(ws[1]) + H[2]
        q[2] = bmw_ss1(ws[2]) + H[3]
        q[3] = bmw_ss2(ws[3]) + H[4]
        q[4] = bmw_ss3(ws[4]) + H[5]
        q[5] = bmw_ss4(ws[5]) + H[6]
        q[6] = bmw_ss0(ws[6]) + H[7]
        q[7] = bmw_ss1(ws[7]) + H[8]
        q[8] = bmw_ss2(ws[8]) + H[9]
        q[9] = bmw_ss3(ws[9]) + H[10]
        q[10] = bmw_ss4(ws[10]) + H[11]
        q[11] = bmw_ss0(ws[11]) + H[12]
        q[12] = bmw_ss1(ws[12]) + H[13]
        q[13] = bmw_ss2(ws[13]) + H[14]
        q[14] = bmw_ss3(ws[14]) + H[15]
        q[15] = bmw_ss4(ws[15]) + H[16]
        q[16] = bmw_ss0(ws[16]) + H[1]
    end

    q[17] = bmw_expand1(q, m, H, 16)
    q[18] = bmw_expand1(q, m, H, 17)
    for j = 18:31
        q[j+1] = bmw_expand2(q, m, H, j)
    end

    xl = q[17] ⊻ q[18] ⊻ q[19] ⊻ q[20] ⊻ q[21] ⊻ q[22] ⊻ q[23] ⊻ q[24]
    xh = xl ⊻ q[25] ⊻ q[26] ⊻ q[27] ⊻ q[28] ⊻ q[29] ⊻ q[30] ⊻ q[31] ⊻ q[32]

    @inbounds begin
        out[1] = ((xh << 5) ⊻ (q[17] >> 5) ⊻ m[1]) + (xl ⊻ q[25] ⊻ q[1])
        out[2] = ((xh >> 7) ⊻ (q[18] << 8) ⊻ m[2]) + (xl ⊻ q[26] ⊻ q[2])
        out[3] = ((xh >> 5) ⊻ (q[19] << 5) ⊻ m[3]) + (xl ⊻ q[27] ⊻ q[3])
        out[4] = ((xh >> 1) ⊻ (q[20] << 5) ⊻ m[4]) + (xl ⊻ q[28] ⊻ q[4])
        out[5] = ((xh >> 3) ⊻ (q[21] << 0) ⊻ m[5]) + (xl ⊻ q[29] ⊻ q[5])
        out[6] = ((xh << 6) ⊻ (q[22] >> 6) ⊻ m[6]) + (xl ⊻ q[30] ⊻ q[6])
        out[7] = ((xh >> 4) ⊻ (q[23] << 6) ⊻ m[7]) + (xl ⊻ q[31] ⊻ q[7])
        out[8] = ((xh >> 11) ⊻ (q[24] << 2) ⊻ m[8]) + (xl ⊻ q[32] ⊻ q[8])
        out[9] = bmw_rot32(out[5], 9) + (xh ⊻ q[25] ⊻ m[9]) + ((xl << 8) ⊻ q[24] ⊻ q[9])
        out[10] = bmw_rot32(out[6], 10) + (xh ⊻ q[26] ⊻ m[10]) + ((xl >> 6) ⊻ q[17] ⊻ q[10])
        out[11] = bmw_rot32(out[7], 11) + (xh ⊻ q[27] ⊻ m[11]) + ((xl << 6) ⊻ q[18] ⊻ q[11])
        out[12] = bmw_rot32(out[8], 12) + (xh ⊻ q[28] ⊻ m[12]) + ((xl << 4) ⊻ q[19] ⊻ q[12])
        out[13] = bmw_rot32(out[1], 13) + (xh ⊻ q[29] ⊻ m[13]) + ((xl >> 3) ⊻ q[20] ⊻ q[13])
        out[14] = bmw_rot32(out[2], 14) + (xh ⊻ q[30] ⊻ m[14]) + ((xl >> 4) ⊻ q[21] ⊻ q[14])
        out[15] = bmw_rot32(out[3], 15) + (xh ⊻ q[31] ⊻ m[15]) + ((xl >> 7) ⊻ q[22] ⊻ q[15])
        out[16] = bmw_rot32(out[4], 16) + (xh ⊻ q[32] ⊻ m[16]) + ((xl >> 2) ⊻ q[23] ⊻ q[16])
    end
    return out
end

function bmw256_32_to_32!(
    out::Vector{UInt8},
    x::Vector{UInt8},
    scratch::HashScratch,
)
    return bmw256_32_to_32_fast!(out, x, scratch)
end

function bmw256_32_to_32!(
    out::AbstractVector{UInt8},
    x::AbstractVector{UInt8},
    scratch::HashScratch,
)
    return bmw256_32_to_32_fast!(out, x, scratch)
end

function lyra2rev2!(
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::HashScratch;
)
    # @assert length(out) == 32
    # @assert length(header_bytes) == 80

    return lyra2rev2_from_blake_midstate!(out, header_bytes, scratch, false)
end

function lyra2rev2_from_blake_midstate!(
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::HashScratch,
    prepared::Bool = true,
)
    prepared || prepare_blake256_midstate!(scratch, header_bytes)

    h1 = scratch.stage_bytes_a
    h2 = scratch.stage_bytes_b
    blake256_80_to_32_from_midstate!(h1, header_bytes, scratch)
    keccak256_32_to_32!(h2, h1, scratch)
    cubehash256_32_to_32_fast!(out, h2, scratch)
    lyra2_core_4x4_to_32!(h1, out, scratch)
    skein256_32_to_32!(h2, h1, scratch)
    cubehash256_32_to_32_fast!(h1, h2, scratch)
    bmw256_32_to_32_fast!(out, h1, scratch)
    return out
end

function lyra2rev2_from_blake_midstate_nonce!(
    out::AbstractVector{UInt8},
    nonce::UInt32,
    scratch::HashScratch,
)
    h1 = scratch.stage_bytes_a
    h2 = scratch.stage_bytes_b
    blake256_80_to_32_from_midstate_nonce!(h1, nonce, scratch)
    keccak256_32_to_32!(h2, h1, scratch)
    cubehash256_32_to_32!(out, h2, scratch)
    lyra2_core_4x4_to_32!(h1, out, scratch)
    skein256_32_to_32!(h2, h1, scratch)
    cubehash256_32_to_32!(h1, h2, scratch)
    bmw256_32_to_32!(out, h1, scratch)
    return out
end

@inline function lyra2rev2_from_blake_midstate_nonce_fixed!(
    out::AbstractVector{UInt8},
    nonce::UInt32,
    scratch::HashScratch,
)
    h1 = scratch.stage_bytes_a
    h2 = scratch.stage_bytes_b
    blake256_80_to_32_from_midstate_nonce!(h1, nonce, scratch)
    keccak256_32_to_32!(h2, h1, scratch)
    cubehash256_32_to_32!(out, h2, scratch)
    lyra2_core_4x4_fixed!(h1, out, scratch)
    skein256_32_to_32!(h2, h1, scratch)
    cubehash256_32_to_32!(h1, h2, scratch)
    bmw256_32_to_32!(out, h1, scratch)
    return out
end

@inline function lyra2rev2_2way_from_blake_midstate_nonce_pair!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    lane0::HashScratch,
    lane1::HashScratch,
)
    h10 = lane0.stage_bytes_a
    h20 = lane0.stage_bytes_b
    h11 = lane1.stage_bytes_a
    h21 = lane1.stage_bytes_b

    blake256_80_to_32_from_midstate_nonce!(h10, nonce0, lane0)
    blake256_80_to_32_from_midstate_nonce!(h11, nonce1, lane1)
    keccak256_32_to_32!(h20, h10, lane0)
    keccak256_32_to_32!(h21, h11, lane1)
    cubehash256_2way_32_to_32_fast!(out0, out1, h20, h21, lane0, lane1)
    lyra2_core_4x4_to_32!(h10, out0, lane0)
    lyra2_core_4x4_to_32!(h11, out1, lane1)
    skein256_32_to_32!(h20, h10, lane0)
    skein256_32_to_32!(h21, h11, lane1)
    cubehash256_2way_32_to_32_fast!(h10, h11, h20, h21, lane0, lane1)
    bmw256_32_to_32!(out0, h10, lane0)
    bmw256_32_to_32!(out1, h11, lane1)
    return out1
end

function lyra2rev2_2way_from_blake_midstate_nonce!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    scratch::ScanScratch2Way,
)
    return lyra2rev2_2way_from_blake_midstate_nonce_pair!(
        out0,
        out1,
        nonce0,
        nonce1,
        scratch.lane0,
        scratch.lane1,
    )
end

pow_hash!(
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::HashScratch;
) = lyra2rev2!(out, header_bytes, scratch)

function prepare_scan_scratch_2way!(
    scratch::ScanScratch2Way,
    header_bytes::AbstractVector{UInt8},
)
    prepare_blake256_scan_nonce_template!(scratch.lane1, header_bytes)
    copyto!(scratch.lane0.blake_mid_h, 1, scratch.lane1.blake_mid_h, 1, 8)
    copyto!(scratch.lane0.blake_m, 1, scratch.lane1.blake_m, 1, 16)
    return scratch
end

function prepare_word_scan_scratch_2way!(
    scratch::WordScanScratch2Way,
    header_bytes::AbstractVector{UInt8},
)
    prepare_blake256_scan_nonce_template!(scratch.lane1, header_bytes)
    copyto!(scratch.lane0.blake_mid_h, 1, scratch.lane1.blake_mid_h, 1, 8)
    copyto!(scratch.lane0.blake_m, 1, scratch.lane1.blake_m, 1, 16)
    return scratch
end

function prepare_unified_scan_scratch_2way!(
    scratch::UnifiedScanScratch2Way,
    header_bytes::AbstractVector{UInt8},
)
    prepare_blake256_scan_nonce_template!(scratch.lane1, header_bytes)
    copyto!(scratch.lane0.blake_mid_h, 1, scratch.lane1.blake_mid_h, 1, 8)
    copyto!(scratch.lane0.blake_m, 1, scratch.lane1.blake_m, 1, 16)
    return scratch
end

function prepare_unified_scan_scratch_4way!(
    scratch::UnifiedScanScratch4Way,
    header_bytes::AbstractVector{UInt8},
)
    prepare_unified_scan_scratch_2way!(scratch.pair01, header_bytes)
    prepare_unified_scan_scratch_2way!(scratch.pair23, header_bytes)
    return scratch
end

function prepare_hybrid_scan_scratch_2way!(
    scratch::HybridScanScratch2Way,
    header_bytes::AbstractVector{UInt8},
)
    prepare_blake256_scan_nonce_template!(scratch.lane1, header_bytes)
    copyto!(scratch.lane0.blake_mid_h, 1, scratch.lane1.blake_mid_h, 1, 8)
    copyto!(scratch.lane0.blake_m, 1, scratch.lane1.blake_m, 1, 16)
    return scratch
end

function prepare_cpuminer_julia_scan_scratch!(
    scratch::CPUMinerJuliaScanScratch,
    header_bytes::AbstractVector{UInt8},
)
    prepare_blake256_scan_nonce_template!(scratch.lane, header_bytes)
    copyto!(scratch.tail16, 1, header_bytes, 65, 16)
    return scratch
end

@inline function cpuminer_julia_hash_words_from_nonce!(
    out_words::AbstractVector{UInt64},
    nonce::UInt32,
    scratch::CPUMinerJuliaScanScratch,
)
    return lyra2rev2_from_blake_midstate_nonce_u64!(
        out_words,
        scratch.hash_u64_b,
        nonce,
        scratch.lane,
    )
end

@inline function cpuminer_julia_hash_from_nonce!(
    state::AbstractVector{UInt8},
    nonce::UInt32,
    scratch::CPUMinerJuliaScanScratch,
)
    cpuminer_julia_hash_words_from_nonce!(scratch.hash_u64_a, nonce, scratch)
    u64x4_to_bytes32!(state, scratch.hash_u64_a)
    return state
end

@inline function cpuminer_julia_hash!(
    state::AbstractVector{UInt8},
    tail16::AbstractVector{UInt8},
    scratch::CPUMinerJuliaScanScratch,
)
    return cpuminer_julia_hash_from_nonce!(state, load_u32_be(tail16, 13), scratch)
end

function profile_cpuminer_julia_hash!(
    scratch::CPUMinerJuliaScanScratch,
    header_bytes::AbstractVector{UInt8},
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return profile_stats_namedtuple(CPUMinerStageProfileStats(ntuple(_ -> UInt64(0), 9)...))

    prepare_cpuminer_julia_scan_scratch!(scratch, header_bytes)

    blake_ns = UInt64(0)
    keccak_ns = UInt64(0)
    cubehash1_ns = UInt64(0)
    lyra2_ns = UInt64(0)
    skein_ns = UInt64(0)
    cubehash2_ns = UInt64(0)
    bmw_ns = UInt64(0)
    total_ns = UInt64(0)
    iterations = UInt64(0)

    hash_a = scratch.hash_a
    hash_b = scratch.hash_b
    tail16 = scratch.tail16
    lane = scratch.lane
    nonce = start_nonce

    @inbounds for _ = 1:count
        store_u32_be!(tail16, 13, nonce)

        total_t0 = time_ns()

        t0 = time_ns()
        blake256_80_to_32_from_midstate_nonce!(hash_a, nonce, lane)
        blake_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        keccak256_32_to_32!(hash_b, hash_a, lane)
        keccak_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        cubehash256_32_to_32_fast!(hash_a, hash_b, lane)
        cubehash1_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        lyra2_core_4x4_fixed!(hash_a, hash_a, lane)
        lyra2_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        skein256_32_to_32!(hash_b, hash_a, lane)
        skein_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        cubehash256_32_to_32_fast!(hash_a, hash_b, lane)
        cubehash2_ns += UInt64(time_ns() - t0)

        t0 = time_ns()
        bmw256_32_to_32_fast!(hash_b, hash_a, lane)
        bmw_ns += UInt64(time_ns() - t0)

        total_ns += UInt64(time_ns() - total_t0)
        iterations += UInt64(1)

        nonce == typemax(UInt32) && break
        nonce += UInt32(1)
    end

    return profile_stats_namedtuple(
        CPUMinerStageProfileStats(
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

function profile_cpuminer_julia_hash(
    header_bytes::AbstractVector{UInt8},
    start_nonce::UInt32,
    count::Integer;
    n_rows::Integer = 4,
    n_cols::Integer = 4,
)
    scratch = init_cpuminer_julia_scan_scratch(; n_rows, n_cols)
    return profile_cpuminer_julia_hash!(scratch, header_bytes, start_nonce, count)
end

function lyra2rev2_from_blake_midstate_nonce_word2!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    scratch::WordScanScratch2Way,
)
    w640a = scratch.lane0_u64_a
    w640b = scratch.lane0_u64_b
    w641a = scratch.lane1_u64_a
    w641b = scratch.lane1_u64_b

    lyra2rev2_from_blake_midstate_nonce_word2_words!(w640a, w641a, nonce0, nonce1, scratch)
    u64x4_to_bytes32!(out0, w640a)
    u64x4_to_bytes32!(out1, w641a)
    return out1
end

@inline function lyra2rev2_from_blake_midstate_nonce_word2_words!(
    out0_words::AbstractVector{UInt64},
    out1_words::AbstractVector{UInt64},
    nonce0::UInt32,
    nonce1::UInt32,
    scratch::WordScanScratch2Way,
)
    lyra2rev2_from_blake_midstate_nonce_u64!(
        out0_words,
        scratch.lane0_u64_b,
        nonce0,
        scratch.lane0,
    )
    lyra2rev2_from_blake_midstate_nonce_u64!(
        out1_words,
        scratch.lane1_u64_b,
        nonce1,
        scratch.lane1,
    )
    return out1_words
end

if Sys.ARCH == :aarch64
    include("Lyra2ScalarSSA.jl")
end

@inline function lyra2_core_4x4_dispatch_u64x4!(
    out::AbstractVector{UInt64},
    x::AbstractVector{UInt64},
    scratch::HashScratch,
    ::Val{:aarch64},
)
    return has_aarch64_lyra2_fastpath() ?
        lyra2_core_scalar_ssa_u64x4!(out, x, scratch) :
        lyra2_core_4x4_fixed_u64x4!(out, x, scratch)
end

@inline function lyra2_core_4x4_dispatch_u64x4!(
    out::AbstractVector{UInt64},
    x::AbstractVector{UInt64},
    scratch::HashScratch,
    ::Val,
)
    return lyra2_core_4x4_fixed_u64x4!(out, x, scratch)
end

if Sys.ARCH == :aarch64
    include("BlakeNonceSIMD.jl")
    include("BMWNonceSIMD.jl")
    include("MixedCubeLyra.jl")
    include("MixedCubeKeccak.jl")
end

@inline function lyra2rev2_from_blake_midstate_nonce_u64!(
    out_words::AbstractVector{UInt64},
    tmp_words::AbstractVector{UInt64},
    nonce::UInt32,
    scratch::HashScratch,
)
    blake256_80_to_u64x4_from_midstate_nonce!(out_words, nonce, scratch)
    keccak256_u64x4_to_u64x4!(tmp_words, out_words, scratch)
    cubehash256_u64x4_to_u64x4_fused!(out_words, tmp_words)
    lyra2_core_4x4_dispatch_u64x4!(tmp_words, out_words, scratch, Val(Sys.ARCH))
    skein256_u64x4_to_u64x4!(out_words, tmp_words, scratch)
    cubehash256_u64x4_to_u64x4_fused!(tmp_words, out_words)
    bmw256_u64x4_to_u64x4!(out_words, tmp_words, scratch)
    return out_words
end

function lyra2rev2_from_blake_midstate_nonce_unified2_words!(
    nonce0::UInt32,
    nonce1::UInt32,
    scratch::UnifiedScanScratch2Way,
)
    lyra2rev2_from_blake_midstate_nonce_u64!(
        scratch.lane0_u64_a,
        scratch.lane0_u64_b,
        nonce0,
        scratch.lane0,
    )
    lyra2rev2_from_blake_midstate_nonce_u64!(
        scratch.lane1_u64_a,
        scratch.lane1_u64_b,
        nonce1,
        scratch.lane1,
    )
    return scratch.lane1_u64_a
end

function lyra2rev2_from_blake_midstate_nonce_unified2!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    scratch::UnifiedScanScratch2Way,
)
    lyra2rev2_from_blake_midstate_nonce_unified2_words!(nonce0, nonce1, scratch)
    u64x4_to_bytes32!(out0, scratch.lane0_u64_a)
    u64x4_to_bytes32!(out1, scratch.lane1_u64_a)
    return out1
end

    # Keccaks run under otherwise NEON-only CubeHash passes. With `carry`, the
    # last Cube also hides lane 1 Keccak of the next batch (BLAKE in next_words).
    @noinline function mixed_quad_after_keccak!(p::UnifiedScanScratch2Way,q::UnifiedScanScratch2Way,
            next_words::NTuple{4,Vector{UInt64}},next_keccak::Vector{UInt64},carry::Bool)
        pa,pb,qa,qb=p.lane0_u64_a,p.lane1_u64_a,q.lane0_u64_a,q.lane1_u64_a
        pab,pbb,qab,qbb=p.lane0_u64_b,p.lane1_u64_b,q.lane0_u64_b,q.lane1_u64_b
        mixed_cube_keccak!(pb,pbb,pab,pa)
        mixed_cube_lyra_skein!(pa,pab,pbb,pb,pb,p.lane1)
        mixed_cube_lyra_skein!(pbb,pb,pab,pa,pa,p.lane0)
        mixed_cube_keccak!(pab,pa,qbb,qb)
        mixed_cube_keccak!(qb,qbb,qab,qa)
        mixed_cube_lyra_skein!(qa,qab,qbb,qb,qb,q.lane1)
        mixed_cube_lyra_skein!(qbb,qb,qab,qa,qa,q.lane0)
        if carry
            mixed_cube_keccak!(qab,qa,next_keccak,next_words[2])
        else
            cubehash256_u64x4_to_u64x4_fused!(qab,qa)
        end
        qbb
    end

# One four-nonce batch. `started` means the previous batch already computed
# this batch's BLAKE words and lane-1 Keccak; `carry` prepares the next batch
# (nonce3+1 through nonce3+4), which the caller must then process with
# started=true. Results are left in the `*_u64_a` lanes.
function unified4_scan_batch!(scratch::UnifiedScanScratch4Way,nonce0::UInt32,started::Bool,carry::Bool)
    p,q=scratch.pair01,scratch.pair23
    nonce1,nonce2,nonce3=nonce0+UInt32(1),nonce0+UInt32(2),nonce0+UInt32(3)
    if Sys.ARCH==:aarch64
        a=(p.lane0_u64_a,p.lane1_u64_a,q.lane0_u64_a,q.lane1_u64_a)
        b=(p.lane0_u64_b,p.lane1_u64_b,q.lane0_u64_b,q.lane1_u64_b)
        lanes=(p.lane0,p.lane1,q.lane0,q.lane1)
        if started
            @inbounds for j in 1:4
                for i in 1:4
                    a[i][j]=scratch.next_words[i][j]
                end
                p.lane1_u64_b[j]=scratch.next_keccak[j]
            end
        else
            blake256_80_to_u64x4_nonces_simd4!(a,(nonce0,nonce1,nonce2,nonce3),lanes)
            keccak256_u64x4_to_u64x4!(p.lane1_u64_b,p.lane1_u64_a,p.lane1)
        end
        if carry
            blake256_80_to_u64x4_nonces_simd4!(scratch.next_words,
                (nonce3+UInt32(1),nonce3+UInt32(2),nonce3+UInt32(3),nonce3+UInt32(4)),lanes)
        end
        mixed_quad_after_keccak!(p,q,scratch.next_words,scratch.next_keccak,carry)
        bmw256_u64x4_nonces4!(a,b)
    else
        lyra2rev2_from_blake_midstate_nonce_unified2_words!(nonce0,nonce1,p)
        lyra2rev2_from_blake_midstate_nonce_unified2_words!(nonce2,nonce3,q)
    end
    return q.lane1_u64_a
end

function lyra2rev2_from_blake_midstate_nonce_unified4_words!(
    nonce0::UInt32,nonce1::UInt32,nonce2::UInt32,nonce3::UInt32,scratch::UnifiedScanScratch4Way)
    if Sys.ARCH==:aarch64 && nonce1==nonce0+UInt32(1) && nonce2==nonce0+UInt32(2) && nonce3==nonce0+UInt32(3)
        return unified4_scan_batch!(scratch,nonce0,false,false)
    end
    p,q=scratch.pair01,scratch.pair23
    lyra2rev2_from_blake_midstate_nonce_unified2_words!(nonce0,nonce1,p)
    lyra2rev2_from_blake_midstate_nonce_unified2_words!(nonce2,nonce3,q)
    return q.lane1_u64_a
end

function lyra2rev2_from_blake_midstate_nonce_unified4!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    nonce2::UInt32,
    nonce3::UInt32,
    scratch::UnifiedScanScratch4Way,
)
    lyra2rev2_from_blake_midstate_nonce_unified4_words!(nonce0,nonce1,nonce2,nonce3,scratch)
    u64x4_to_bytes32!(out0,scratch.pair01.lane0_u64_a)
    u64x4_to_bytes32!(out1,scratch.pair01.lane1_u64_a)
    u64x4_to_bytes32!(out2,scratch.pair23.lane0_u64_a)
    u64x4_to_bytes32!(out3,scratch.pair23.lane1_u64_a)
    return out3
end

function lyra2rev2_from_blake_midstate_nonce_hybrid2!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    scratch::HybridScanScratch2Way,
)
    lane0 = scratch.lane0
    lane1 = scratch.lane1

    h10 = lane0.stage_bytes_a
    h20 = lane0.stage_bytes_b
    h11 = lane1.stage_bytes_a
    h21 = lane1.stage_bytes_b
    w640a = scratch.lane0_u64_a
    w640b = scratch.lane0_u64_b
    w641a = scratch.lane1_u64_a
    w641b = scratch.lane1_u64_b

    blake256_80_to_32_from_midstate_nonce!(h10, nonce0, lane0)
    blake256_80_to_32_from_midstate_nonce!(h11, nonce1, lane1)
    keccak256_32_to_32!(h20, h10, lane0)
    keccak256_32_to_32!(h21, h11, lane1)
    cubehash256_32_to_32!(out0, h20, lane0)
    cubehash256_32_to_32!(out1, h21, lane1)

    @inbounds begin
        w640a[1] = load_u64_le(out0, 1)
        w640a[2] = load_u64_le(out0, 9)
        w640a[3] = load_u64_le(out0, 17)
        w640a[4] = load_u64_le(out0, 25)
        w641a[1] = load_u64_le(out1, 1)
        w641a[2] = load_u64_le(out1, 9)
        w641a[3] = load_u64_le(out1, 17)
        w641a[4] = load_u64_le(out1, 25)
    end

    lyra2_core_4x4_fixed_u64x4!(w640b, w640a, lane0)
    lyra2_core_4x4_fixed_u64x4!(w641b, w641a, lane1)
    skein256_u64x4_to_u64x4!(w640a, w640b, lane0)
    skein256_u64x4_to_u64x4!(w641a, w641b, lane1)

    @inbounds begin
        store_u64_le!(h20, 1, w640a[1])
        store_u64_le!(h20, 9, w640a[2])
        store_u64_le!(h20, 17, w640a[3])
        store_u64_le!(h20, 25, w640a[4])
        store_u64_le!(h21, 1, w641a[1])
        store_u64_le!(h21, 9, w641a[2])
        store_u64_le!(h21, 17, w641a[3])
        store_u64_le!(h21, 25, w641a[4])
    end

    cubehash256_32_to_32!(h10, h20, lane0)
    cubehash256_32_to_32!(h11, h21, lane1)
    bmw256_32_to_32!(out0, h10, lane0)
    bmw256_32_to_32!(out1, h11, lane1)
    return out1
end

function scan_nonce_range_word_2way!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::WordScanScratch2Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    if target_lo === nothing || target_hi === nothing
        return scan_nonce_range_word_2way_no_target!(
            matches,
            out,
            header_bytes,
            scratch,
            start_nonce,
            count,
        )
    end

    count <= 0 && return UInt64(0)

    empty!(matches)
    hashes_done = UInt64(0)
    nonce = start_nonce
    count_u64 = UInt64(count)
    lane0_out = scratch.lane0_out
    boundary_exhausted = false

    prepare_word_scan_scratch_2way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(2) <= count_u64
        if nonce == typemax(UInt32)
            break
        end

        nonce1 = nonce + UInt32(1)
        lyra2rev2_from_blake_midstate_nonce_word2!(lane0_out, out, nonce, nonce1, scratch)
        hashes_done += UInt64(2)
        maybe_push_scan_match!(matches, lane0_out, nonce, target_lo, target_hi)
        maybe_push_scan_match!(matches, out, nonce1, target_lo, target_hi)

        if nonce1 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce1 + UInt32(1)
    end

    if hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce, scratch.lane0)
        hashes_done += UInt64(1)
        maybe_push_scan_match!(matches, out, nonce, target_lo, target_hi)
    end

    return hashes_done
end

function scan_nonce_range_word_2way_no_target!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::WordScanScratch2Way,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    hashes_done = UInt64(0)
    nonce = start_nonce
    count_u64 = UInt64(count)
    lane0_out = scratch.lane0_out
    boundary_exhausted = false

    prepare_word_scan_scratch_2way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(2) <= count_u64
        if nonce == typemax(UInt32)
            break
        end

        nonce1 = nonce + UInt32(1)
        lyra2rev2_from_blake_midstate_nonce_word2!(lane0_out, out, nonce, nonce1, scratch)
        hashes_done += UInt64(2)

        if nonce1 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce1 + UInt32(1)
    end

    if hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce, scratch.lane0)
        hashes_done += UInt64(1)
    end

    return hashes_done
end

function scan_nonce_range_unified_2way!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::UnifiedScanScratch2Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    if target_lo === nothing || target_hi === nothing
        return scan_nonce_range_unified_2way_no_target!(
            matches,
            out,
            header_bytes,
            scratch,
            start_nonce,
            count,
        )
    end

    count <= 0 && return UInt64(0)

    empty!(matches)
    hashes_done = UInt64(0)
    nonce = start_nonce
    count_u64 = UInt64(count)
    boundary_exhausted = false
    last_words = scratch.lane1_u64_a

    prepare_unified_scan_scratch_2way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(2) <= count_u64
        if nonce == typemax(UInt32)
            break
        end

        nonce1 = nonce + UInt32(1)
        lyra2rev2_from_blake_midstate_nonce_unified2_words!(nonce, nonce1, scratch)
        hashes_done += UInt64(2)
        maybe_push_scan_match!(matches, scratch.lane0_u64_a, nonce, target_lo, target_hi)
        maybe_push_scan_match!(matches, scratch.lane1_u64_a, nonce1, target_lo, target_hi)
        last_words = scratch.lane1_u64_a

        if nonce1 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce1 + UInt32(1)
    end

    if hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_u64!(
            scratch.lane0_u64_a,
            scratch.lane0_u64_b,
            nonce,
            scratch.lane0,
        )
        hashes_done += UInt64(1)
        maybe_push_scan_match!(matches, scratch.lane0_u64_a, nonce, target_lo, target_hi)
        last_words = scratch.lane0_u64_a
    end

    hashes_done > UInt64(0) && u64x4_to_bytes32!(out, last_words)
    return hashes_done
end

function scan_nonce_range_unified_2way_no_target!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::UnifiedScanScratch2Way,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    hashes_done = UInt64(0)
    nonce = start_nonce
    count_u64 = UInt64(count)
    boundary_exhausted = false
    last_words = scratch.lane1_u64_a

    prepare_unified_scan_scratch_2way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(2) <= count_u64
        if nonce == typemax(UInt32)
            break
        end

        nonce1 = nonce + UInt32(1)
        lyra2rev2_from_blake_midstate_nonce_unified2_words!(nonce, nonce1, scratch)
        hashes_done += UInt64(2)
        last_words = scratch.lane1_u64_a

        if nonce1 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce1 + UInt32(1)
    end

    if hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_u64!(
            scratch.lane0_u64_a,
            scratch.lane0_u64_b,
            nonce,
            scratch.lane0,
        )
        hashes_done += UInt64(1)
        last_words = scratch.lane0_u64_a
    end

    hashes_done > UInt64(0) && u64x4_to_bytes32!(out, last_words)
    return hashes_done
end

function scan_nonce_range_unified_4way!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::UnifiedScanScratch4Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    if target_lo === nothing || target_hi === nothing
        return scan_nonce_range_unified_4way_no_target!(
            matches,
            out,
            header_bytes,
            scratch,
            start_nonce,
            count,
        )
    end

    count <= 0 && return UInt64(0)

    empty!(matches)
    count_u64 = UInt64(count)
    hashes_done = UInt64(0)
    nonce = start_nonce
    boundary_exhausted = false
    last_words = scratch.pair23.lane1_u64_a
    started = false

    prepare_unified_scan_scratch_4way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(4) <= count_u64
        if UInt64(nonce) + UInt64(3) > UInt64(typemax(UInt32))
            break
        end

        nonce1 = nonce + UInt32(1)
        nonce2 = nonce + UInt32(2)
        nonce3 = nonce + UInt32(3)
        hashes_done += UInt64(4)
        carry = hashes_done + UInt64(4) <= count_u64 &&
            UInt64(nonce3) + UInt64(4) <= UInt64(typemax(UInt32))
        unified4_scan_batch!(scratch, nonce, started, carry)
        started = carry
        maybe_push_scan_match!(matches, scratch.pair01.lane0_u64_a, nonce, target_lo, target_hi)
        maybe_push_scan_match!(matches, scratch.pair01.lane1_u64_a, nonce1, target_lo, target_hi)
        maybe_push_scan_match!(matches, scratch.pair23.lane0_u64_a, nonce2, target_lo, target_hi)
        maybe_push_scan_match!(matches, scratch.pair23.lane1_u64_a, nonce3, target_lo, target_hi)
        last_words = scratch.pair23.lane1_u64_a

        if nonce3 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce3 + UInt32(1)
    end

    @inbounds while hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_u64!(
            scratch.pair01.lane0_u64_a,
            scratch.pair01.lane0_u64_b,
            nonce,
            scratch.pair01.lane0,
        )
        hashes_done += UInt64(1)
        maybe_push_scan_match!(matches, scratch.pair01.lane0_u64_a, nonce, target_lo, target_hi)
        last_words = scratch.pair01.lane0_u64_a

        if nonce == typemax(UInt32)
            break
        end
        nonce += UInt32(1)
    end

    hashes_done > UInt64(0) && u64x4_to_bytes32!(out, last_words)
    return hashes_done
end

function scan_nonce_range_unified_4way_no_target!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::UnifiedScanScratch4Way,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    count_u64 = UInt64(count)
    hashes_done = UInt64(0)
    nonce = start_nonce
    boundary_exhausted = false
    last_words = scratch.pair23.lane1_u64_a
    started = false

    prepare_unified_scan_scratch_4way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(4) <= count_u64
        if UInt64(nonce) + UInt64(3) > UInt64(typemax(UInt32))
            break
        end

        nonce1 = nonce + UInt32(1)
        nonce2 = nonce + UInt32(2)
        nonce3 = nonce + UInt32(3)
        hashes_done += UInt64(4)
        carry = hashes_done + UInt64(4) <= count_u64 &&
            UInt64(nonce3) + UInt64(4) <= UInt64(typemax(UInt32))
        unified4_scan_batch!(scratch, nonce, started, carry)
        started = carry
        last_words = scratch.pair23.lane1_u64_a

        if nonce3 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce3 + UInt32(1)
    end

    @inbounds while hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_u64!(
            scratch.pair01.lane0_u64_a,
            scratch.pair01.lane0_u64_b,
            nonce,
            scratch.pair01.lane0,
        )
        hashes_done += UInt64(1)
        last_words = scratch.pair01.lane0_u64_a

        if nonce == typemax(UInt32)
            break
        end
        nonce += UInt32(1)
    end

    hashes_done > UInt64(0) && u64x4_to_bytes32!(out, last_words)
    return hashes_done
end

function scan_nonce_range_hybrid_2way!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::HybridScanScratch2Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    if target_lo === nothing || target_hi === nothing
        return scan_nonce_range_hybrid_2way_no_target!(
            matches,
            out,
            header_bytes,
            scratch,
            start_nonce,
            count,
        )
    end

    count <= 0 && return UInt64(0)

    empty!(matches)
    hashes_done = UInt64(0)
    nonce = start_nonce
    count_u64 = UInt64(count)
    lane0_out = scratch.lane0_out
    boundary_exhausted = false

    prepare_hybrid_scan_scratch_2way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(2) <= count_u64
        if nonce == typemax(UInt32)
            break
        end

        nonce1 = nonce + UInt32(1)
        lyra2rev2_from_blake_midstate_nonce_hybrid2!(lane0_out, out, nonce, nonce1, scratch)
        hashes_done += UInt64(2)
        maybe_push_scan_match!(matches, lane0_out, nonce, target_lo, target_hi)
        maybe_push_scan_match!(matches, out, nonce1, target_lo, target_hi)

        if nonce1 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce1 + UInt32(1)
    end

    if hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce, scratch.lane0)
        hashes_done += UInt64(1)
        maybe_push_scan_match!(matches, out, nonce, target_lo, target_hi)
    end

    return hashes_done
end

function scan_nonce_range_hybrid_2way_no_target!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::HybridScanScratch2Way,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    hashes_done = UInt64(0)
    nonce = start_nonce
    count_u64 = UInt64(count)
    lane0_out = scratch.lane0_out
    boundary_exhausted = false

    prepare_hybrid_scan_scratch_2way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(2) <= count_u64
        if nonce == typemax(UInt32)
            break
        end

        nonce1 = nonce + UInt32(1)
        lyra2rev2_from_blake_midstate_nonce_hybrid2!(lane0_out, out, nonce, nonce1, scratch)
        hashes_done += UInt64(2)

        if nonce1 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce1 + UInt32(1)
    end

    if hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce, scratch.lane0)
        hashes_done += UInt64(1)
    end

    return hashes_done
end

function prepare_scan_scratch_4way!(
    scratch::ScanScratch4Way,
    header_bytes::AbstractVector{UInt8},
)
    prepare_blake256_scan_nonce_template!(scratch.lane3, header_bytes)

    @inbounds for lane in (scratch.lane0, scratch.lane1, scratch.lane2)
        copyto!(lane.blake_mid_h, 1, scratch.lane3.blake_mid_h, 1, 8)
        copyto!(lane.blake_m, 1, scratch.lane3.blake_m, 1, 16)
    end
    return scratch
end

function prepare_scan_scratch_4way!(
    scratch::AArch64ScanScratch4Way,
    header_bytes::AbstractVector{UInt8},
)
    prepare_blake256_scan_nonce_template!(scratch.lane3, header_bytes)

    @inbounds for lane in (scratch.lane0, scratch.lane1, scratch.lane2)
        copyto!(lane.blake_mid_h, 1, scratch.lane3.blake_mid_h, 1, 8)
        copyto!(lane.blake_m, 1, scratch.lane3.blake_m, 1, 16)
    end
    return scratch
end

@inline function blake256_80_to_32_from_midstate_nonce4!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    nonce2::UInt32,
    nonce3::UInt32,
    scratch::ScanScratch4Way,
)
    blake256_80_to_32_from_midstate_nonce!(out0, nonce0, scratch.lane0)
    blake256_80_to_32_from_midstate_nonce!(out1, nonce1, scratch.lane1)
    blake256_80_to_32_from_midstate_nonce!(out2, nonce2, scratch.lane2)
    blake256_80_to_32_from_midstate_nonce!(out3, nonce3, scratch.lane3)
    return out3
end

@inline function keccak256_4lane_32_to_32!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    x0::AbstractVector{UInt8},
    x1::AbstractVector{UInt8},
    x2::AbstractVector{UInt8},
    x3::AbstractVector{UInt8},
    scratch::ScanScratch4Way,
)
    keccak256_32_to_32!(out0, x0, scratch.lane0)
    keccak256_32_to_32!(out1, x1, scratch.lane1)
    keccak256_32_to_32!(out2, x2, scratch.lane2)
    keccak256_32_to_32!(out3, x3, scratch.lane3)
    return out3
end

@inline function cubehash256_4lane_32_to_32_hybrid!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    x0::AbstractVector{UInt8},
    x1::AbstractVector{UInt8},
    x2::AbstractVector{UInt8},
    x3::AbstractVector{UInt8},
    scratch::ScanScratch4Way,
)
    cubehash256_2way_32_to_32_fast!(out0, out1, x0, x1, scratch.lane0, scratch.lane1)
    cubehash256_2way_32_to_32_fast!(out2, out3, x2, x3, scratch.lane2, scratch.lane3)
    return out3
end

@inline function lyra2_4lane_via_pairs!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    x0::AbstractVector{UInt8},
    x1::AbstractVector{UInt8},
    x2::AbstractVector{UInt8},
    x3::AbstractVector{UInt8},
    scratch::ScanScratch4Way,
)
    lyra2_core_4x4_fixed!(out0, x0, scratch.lane0)
    lyra2_core_4x4_fixed!(out1, x1, scratch.lane1)
    lyra2_core_4x4_fixed!(out2, x2, scratch.lane2)
    lyra2_core_4x4_fixed!(out3, x3, scratch.lane3)
    return out3
end

@inline function skein256_4lane_32_to_32!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    x0::AbstractVector{UInt8},
    x1::AbstractVector{UInt8},
    x2::AbstractVector{UInt8},
    x3::AbstractVector{UInt8},
    scratch::ScanScratch4Way,
)
    skein256_32_to_32!(out0, x0, scratch.lane0)
    skein256_32_to_32!(out1, x1, scratch.lane1)
    skein256_32_to_32!(out2, x2, scratch.lane2)
    skein256_32_to_32!(out3, x3, scratch.lane3)
    return out3
end

@inline function bmw256_4lane_32_to_32!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    x0::AbstractVector{UInt8},
    x1::AbstractVector{UInt8},
    x2::AbstractVector{UInt8},
    x3::AbstractVector{UInt8},
    scratch::ScanScratch4Way,
)
    bmw256_32_to_32!(out0, x0, scratch.lane0)
    bmw256_32_to_32!(out1, x1, scratch.lane1)
    bmw256_32_to_32!(out2, x2, scratch.lane2)
    bmw256_32_to_32!(out3, x3, scratch.lane3)
    return out3
end

function lyra2rev2_from_blake_midstate_nonce4_hybrid!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    nonce2::UInt32,
    nonce3::UInt32,
    scratch::ScanScratch4Way,
)
    lane0 = scratch.lane0
    lane1 = scratch.lane1
    lane2 = scratch.lane2
    lane3 = scratch.lane3

    lyra2rev2_2way_from_blake_midstate_nonce_pair!(
        out0,
        out1,
        nonce0,
        nonce1,
        lane0,
        lane1,
    )
    lyra2rev2_2way_from_blake_midstate_nonce_pair!(
        out2,
        out3,
        nonce2,
        nonce3,
        lane2,
        lane3,
    )
    return out3
end

lyra2rev2_4way_from_blake_midstate_nonce!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    nonce2::UInt32,
    nonce3::UInt32,
    scratch::ScanScratch4Way,
) = lyra2rev2_from_blake_midstate_nonce4_hybrid!(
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

@inline function lyra2rev2_aarch64_4way_from_blake_midstate_nonce!(
    out0::AbstractVector{UInt8},
    out1::AbstractVector{UInt8},
    out2::AbstractVector{UInt8},
    out3::AbstractVector{UInt8},
    nonce0::UInt32,
    nonce1::UInt32,
    nonce2::UInt32,
    nonce3::UInt32,
    scratch::AArch64ScanScratch4Way,
)
    lane0 = scratch.lane0
    lane1 = scratch.lane1
    lane2 = scratch.lane2
    lane3 = scratch.lane3

    blake0 = lane0.stage_bytes_a
    blake1 = lane1.stage_bytes_a
    blake2 = lane2.stage_bytes_a
    blake3 = lane3.stage_bytes_a
    stage0 = lane0.stage_bytes_b
    stage1 = lane1.stage_bytes_b
    stage2 = lane2.stage_bytes_b
    stage3 = lane3.stage_bytes_b

    blake256_80_to_32_from_midstate_nonce!(blake0, nonce0, lane0)
    blake256_80_to_32_from_midstate_nonce!(blake1, nonce1, lane1)
    blake256_80_to_32_from_midstate_nonce!(blake2, nonce2, lane2)
    blake256_80_to_32_from_midstate_nonce!(blake3, nonce3, lane3)

    keccak256_32_to_32!(stage0, blake0, lane0)
    keccak256_32_to_32!(stage1, blake1, lane1)
    keccak256_32_to_32!(stage2, blake2, lane2)
    keccak256_32_to_32!(stage3, blake3, lane3)

    cubehash256_32_to_32_fast!(blake0, stage0, lane0)
    cubehash256_32_to_32_fast!(blake1, stage1, lane1)
    cubehash256_32_to_32_fast!(blake2, stage2, lane2)
    cubehash256_32_to_32_fast!(blake3, stage3, lane3)

    lyra2_core_4x4_fixed!(stage0, blake0, lane0)
    lyra2_core_4x4_fixed!(stage1, blake1, lane1)
    lyra2_core_4x4_fixed!(stage2, blake2, lane2)
    lyra2_core_4x4_fixed!(stage3, blake3, lane3)

    skein256_32_to_32!(blake0, stage0, lane0)
    skein256_32_to_32!(blake1, stage1, lane1)
    skein256_32_to_32!(blake2, stage2, lane2)
    skein256_32_to_32!(blake3, stage3, lane3)

    cubehash256_32_to_32_fast!(stage0, blake0, lane0)
    cubehash256_32_to_32_fast!(stage1, blake1, lane1)
    cubehash256_32_to_32_fast!(stage2, blake2, lane2)
    cubehash256_32_to_32_fast!(stage3, blake3, lane3)

    bmw256_32_to_32!(out0, stage0, lane0)
    bmw256_32_to_32!(out1, stage1, lane1)
    bmw256_32_to_32!(out2, stage2, lane2)
    bmw256_32_to_32!(out3, stage3, lane3)
    return out3
end

@inline function lyra2rev2_aarch64_4way_from_blake_midstate_nonce_words!(
    nonce0::UInt32,
    nonce1::UInt32,
    nonce2::UInt32,
    nonce3::UInt32,
    scratch::AArch64ScanScratch4Way,
)
    lyra2rev2_aarch64_4way_from_blake_midstate_nonce!(
        scratch.lane0_out,
        scratch.lane1_out,
        scratch.lane2_out,
        scratch.lane3_out,
        nonce0,
        nonce1,
        nonce2,
        nonce3,
        scratch,
    )
    bytes32_to_u64x4!(scratch.lane0_u64_out, scratch.lane0_out)
    bytes32_to_u64x4!(scratch.lane1_u64_out, scratch.lane1_out)
    bytes32_to_u64x4!(scratch.lane2_u64_out, scratch.lane2_out)
    bytes32_to_u64x4!(scratch.lane3_u64_out, scratch.lane3_out)
    return scratch.lane3_u64_out
end

@inline function maybe_push_scan_match!(
    matches::Vector{UInt32},
    hash_bytes::AbstractVector{UInt8},
    nonce::UInt32,
    target_lo::Union{Nothing,UInt128},
    target_hi::Union{Nothing,UInt128},
)
    if target_lo !== nothing &&
       target_hi !== nothing &&
       hash_meets_share_target(hash_bytes, target_lo, target_hi)
        push!(matches, nonce)
    end
    return matches
end

@inline function maybe_push_scan_match!(
    matches::Vector{UInt32},
    hash_words::AbstractVector{UInt64},
    nonce::UInt32,
    target_lo::Union{Nothing,UInt128},
    target_hi::Union{Nothing,UInt128},
)
    if target_lo !== nothing &&
       target_hi !== nothing &&
       hash_meets_share_target(hash_words, target_lo, target_hi)
        push!(matches, nonce)
    end
    return matches
end

function scan_nonce_range_cpuminer_julia!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::CPUMinerJuliaScanScratch,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    if target_lo === nothing || target_hi === nothing
        return scan_nonce_range_cpuminer_julia_no_target!(
            matches,
            out,
            header_bytes,
            scratch,
            start_nonce,
            count,
        )
    end

    count <= 0 && return UInt64(0)

    empty!(matches)
    prepare_cpuminer_julia_scan_scratch!(scratch, header_bytes)

    hashes_done = UInt64(0)
    nonce = start_nonce
    last_words = scratch.hash_u64_a

    @inbounds for _ = 1:count
        cpuminer_julia_hash_words_from_nonce!(scratch.hash_u64_a, nonce, scratch)
        maybe_push_scan_match!(matches, scratch.hash_u64_a, nonce, target_lo, target_hi)
        last_words = scratch.hash_u64_a

        hashes_done += UInt64(1)
        nonce == typemax(UInt32) && break
        nonce += UInt32(1)
    end

    hashes_done > UInt64(0) && u64x4_to_bytes32!(out, last_words)
    return hashes_done
end

function scan_nonce_range_cpuminer_julia_no_target!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::CPUMinerJuliaScanScratch,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    prepare_cpuminer_julia_scan_scratch!(scratch, header_bytes)

    hashes_done = UInt64(0)
    nonce = start_nonce
    last_words = scratch.hash_u64_a

    @inbounds for _ = 1:count
        cpuminer_julia_hash_words_from_nonce!(scratch.hash_u64_a, nonce, scratch)
        last_words = scratch.hash_u64_a

        hashes_done += UInt64(1)
        nonce == typemax(UInt32) && break
        nonce += UInt32(1)
    end

    hashes_done > UInt64(0) && u64x4_to_bytes32!(out, last_words)
    return hashes_done
end

function scan_nonce_range_2way!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::ScanScratch2Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    if target_lo === nothing || target_hi === nothing
        return scan_nonce_range_2way_no_target!(
            matches,
            out,
            header_bytes,
            scratch,
            start_nonce,
            count,
        )
    end

    count <= 0 && return UInt64(0)

    empty!(matches)
    hashes_done = UInt64(0)
    nonce = start_nonce
    lane0_out = scratch.lane0_out

    prepare_scan_scratch_2way!(scratch, header_bytes)

    @inbounds while hashes_done < UInt64(count)
        if nonce != typemax(UInt32) && hashes_done + UInt64(1) < UInt64(count)
            nonce1 = nonce + UInt32(1)
            lyra2rev2_from_blake_midstate_nonce_fixed!(lane0_out, nonce, scratch.lane0)
            lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce1, scratch.lane1)
            hashes_done += UInt64(2)
            maybe_push_scan_match!(matches, lane0_out, nonce, target_lo, target_hi)
            maybe_push_scan_match!(matches, out, nonce1, target_lo, target_hi)

            nonce1 == typemax(UInt32) && break
            nonce = nonce1 + UInt32(1)
        else
            lyra2rev2_from_blake_midstate_nonce_fixed!(lane0_out, nonce, scratch.lane0)
            hashes_done += UInt64(1)
            maybe_push_scan_match!(matches, lane0_out, nonce, target_lo, target_hi)
            copyto!(out, lane0_out)
            break
        end
    end

    if hashes_done == UInt64(1)
        copyto!(out, lane0_out)
    end

    return hashes_done
end

function scan_nonce_range_2way_no_target!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::ScanScratch2Way,
    start_nonce::UInt32,
    count::Integer,
)
    return scan_nonce_range_2way_no_target_pairs!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count,
    )
end

@inline function scan_nonce_range_2way_no_overflow(start_nonce::UInt32, count::Integer)
    count <= 0 && return true
    return UInt64(start_nonce) + UInt64(count) - UInt64(1) <= UInt64(typemax(UInt32))
end

function scan_nonce_range_2way_no_target_pairs_noboundary!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::ScanScratch2Way,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    count_u64 = UInt64(count)
    pair_count = count >>> 1
    nonce = start_nonce
    lane0_out = scratch.lane0_out

    prepare_scan_scratch_2way!(scratch, header_bytes)

    @inbounds for _ = 1:pair_count
        nonce1 = nonce + UInt32(1)
        lyra2rev2_from_blake_midstate_nonce_fixed!(lane0_out, nonce, scratch.lane0)
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce1, scratch.lane1)
        nonce = nonce1 + UInt32(1)
    end

    hashes_done = UInt64(pair_count) << 1

    if hashes_done < count_u64
        lyra2rev2_from_blake_midstate_nonce_fixed!(lane0_out, nonce, scratch.lane0)
        hashes_done += UInt64(1)
        copyto!(out, lane0_out)
    end

    return hashes_done
end

function scan_nonce_range_2way_no_target_pairs!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::ScanScratch2Way,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    count_u64 = UInt64(count)
    pair_count = count ÷ 2
    pairs_done = UInt64(0)
    nonce = start_nonce
    lane0_out = scratch.lane0_out
    boundary_exhausted = false

    prepare_scan_scratch_2way!(scratch, header_bytes)

    @inbounds for _ = 1:pair_count
        if nonce == typemax(UInt32)
            break
        end

        nonce1 = nonce + UInt32(1)
        lyra2rev2_from_blake_midstate_nonce_fixed!(lane0_out, nonce, scratch.lane0)
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce1, scratch.lane1)
        pairs_done += UInt64(1)

        if nonce1 == typemax(UInt32)
            boundary_exhausted = true
            break
        end

        nonce = nonce1 + UInt32(1)
    end

    hashes_done = pairs_done << 1

    if hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_fixed!(lane0_out, nonce, scratch.lane0)
        hashes_done += UInt64(1)
        copyto!(out, lane0_out)
    end

    return hashes_done
end

function scan_nonce_range_4way!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::ScanScratch4Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    if target_lo === nothing || target_hi === nothing
        return scan_nonce_range_4way_no_target!(
            matches,
            out,
            header_bytes,
            scratch,
            start_nonce,
            count,
        )
    end

    count <= 0 && return UInt64(0)

    empty!(matches)
    count_u64 = UInt64(count)
    hashes_done = UInt64(0)
    nonce = start_nonce
    lane0_out = scratch.lane0_out
    lane1_out = scratch.lane1_out
    lane2_out = scratch.lane2_out
    boundary_exhausted = false

    prepare_scan_scratch_4way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(4) <= count_u64
        if UInt64(nonce) + UInt64(3) > UInt64(typemax(UInt32))
            break
        end

        nonce1 = nonce + UInt32(1)
        nonce2 = nonce + UInt32(2)
        nonce3 = nonce + UInt32(3)
        lyra2rev2_4way_from_blake_midstate_nonce!(
            lane0_out,
            lane1_out,
            lane2_out,
            out,
            nonce,
            nonce1,
            nonce2,
            nonce3,
            scratch,
        )
        hashes_done += UInt64(4)
        maybe_push_scan_match!(matches, lane0_out, nonce, target_lo, target_hi)
        maybe_push_scan_match!(matches, lane1_out, nonce1, target_lo, target_hi)
        maybe_push_scan_match!(matches, lane2_out, nonce2, target_lo, target_hi)
        maybe_push_scan_match!(matches, out, nonce3, target_lo, target_hi)

        if nonce3 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce3 + UInt32(1)
    end

    @inbounds while hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce, scratch.lane0)
        hashes_done += UInt64(1)
        maybe_push_scan_match!(matches, out, nonce, target_lo, target_hi)

        if nonce == typemax(UInt32)
            break
        end
        nonce += UInt32(1)
    end

    return hashes_done
end

function scan_nonce_range_4way_no_target!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::ScanScratch4Way,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    count_u64 = UInt64(count)
    hashes_done = UInt64(0)
    nonce = start_nonce
    lane0_out = scratch.lane0_out
    lane1_out = scratch.lane1_out
    lane2_out = scratch.lane2_out
    boundary_exhausted = false

    prepare_scan_scratch_4way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(4) <= count_u64
        if UInt64(nonce) + UInt64(3) > UInt64(typemax(UInt32))
            break
        end

        nonce1 = nonce + UInt32(1)
        nonce2 = nonce + UInt32(2)
        nonce3 = nonce + UInt32(3)
        lyra2rev2_4way_from_blake_midstate_nonce!(
            lane0_out,
            lane1_out,
            lane2_out,
            out,
            nonce,
            nonce1,
            nonce2,
            nonce3,
            scratch,
        )
        hashes_done += UInt64(4)

        if nonce3 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce3 + UInt32(1)
    end

    @inbounds while hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce, scratch.lane0)
        hashes_done += UInt64(1)

        if nonce == typemax(UInt32)
            break
        end
        nonce += UInt32(1)
    end

    return hashes_done
end

function scan_nonce_range_aarch64_4way!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::AArch64ScanScratch4Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    if target_lo === nothing || target_hi === nothing
        return scan_nonce_range_aarch64_4way_no_target!(
            matches,
            out,
            header_bytes,
            scratch,
            start_nonce,
            count,
        )
    end

    count <= 0 && return UInt64(0)

    empty!(matches)
    count_u64 = UInt64(count)
    hashes_done = UInt64(0)
    nonce = start_nonce
    boundary_exhausted = false
    last_words = scratch.lane3_u64_out

    prepare_scan_scratch_4way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(4) <= count_u64
        if UInt64(nonce) + UInt64(3) > UInt64(typemax(UInt32))
            break
        end

        nonce_lanes = aarch64_expand_blake_midstate_nonce_4way(scratch.lane0, nonce)
        nonce0, nonce1, nonce2, nonce3 = aarch64_extract_u32x4(nonce_lanes)
        lyra2rev2_aarch64_4way_from_blake_midstate_nonce_words!(
            nonce0,
            nonce1,
            nonce2,
            nonce3,
            scratch,
        )
        hashes_done += UInt64(4)
        maybe_push_scan_match!(matches, scratch.lane0_u64_out, nonce0, target_lo, target_hi)
        maybe_push_scan_match!(matches, scratch.lane1_u64_out, nonce1, target_lo, target_hi)
        maybe_push_scan_match!(matches, scratch.lane2_u64_out, nonce2, target_lo, target_hi)
        maybe_push_scan_match!(matches, scratch.lane3_u64_out, nonce3, target_lo, target_hi)
        last_words = scratch.lane3_u64_out

        if nonce3 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce3 + UInt32(1)
    end

    @inbounds while hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_u64!(
            scratch.lane0_u64_out,
            scratch.lane1_u64_out,
            nonce,
            scratch.lane0,
        )
        hashes_done += UInt64(1)
        maybe_push_scan_match!(matches, scratch.lane0_u64_out, nonce, target_lo, target_hi)
        last_words = scratch.lane0_u64_out

        if nonce == typemax(UInt32)
            break
        end
        nonce += UInt32(1)
    end

    hashes_done > UInt64(0) && u64x4_to_bytes32!(out, last_words)
    return hashes_done
end

function scan_nonce_range_aarch64_4way_no_target!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::AArch64ScanScratch4Way,
    start_nonce::UInt32,
    count::Integer,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    count_u64 = UInt64(count)
    hashes_done = UInt64(0)
    nonce = start_nonce
    lane0_out = scratch.lane0_out
    lane1_out = scratch.lane1_out
    lane2_out = scratch.lane2_out
    boundary_exhausted = false

    prepare_scan_scratch_4way!(scratch, header_bytes)

    @inbounds while hashes_done + UInt64(4) <= count_u64
        if UInt64(nonce) + UInt64(3) > UInt64(typemax(UInt32))
            break
        end

        nonce_lanes = aarch64_expand_blake_midstate_nonce_4way(scratch.lane0, nonce)
        nonce0, nonce1, nonce2, nonce3 = aarch64_extract_u32x4(nonce_lanes)
        lyra2rev2_aarch64_4way_from_blake_midstate_nonce!(
            lane0_out,
            lane1_out,
            lane2_out,
            out,
            nonce0,
            nonce1,
            nonce2,
            nonce3,
            scratch,
        )
        hashes_done += UInt64(4)

        if nonce3 == typemax(UInt32)
            boundary_exhausted = true
            break
        end
        nonce = nonce3 + UInt32(1)
    end

    @inbounds while hashes_done < count_u64 && !boundary_exhausted
        lyra2rev2_from_blake_midstate_nonce_fixed!(out, nonce, scratch.lane0)
        hashes_done += UInt64(1)

        if nonce == typemax(UInt32)
            break
        end
        nonce += UInt32(1)
    end

    return hashes_done
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::ScanScratch2Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    return scan_nonce_range_2way!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count;
        target_lo,
        target_hi,
    )
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::ScanScratch4Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    return scan_nonce_range_4way!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count;
        target_lo,
        target_hi,
    )
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::AArch64ScanScratch4Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    return scan_nonce_range_aarch64_4way!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count;
        target_lo,
        target_hi,
    )
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::CPUMinerJuliaScanScratch,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    return scan_nonce_range_cpuminer_julia!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count;
        target_lo,
        target_hi,
    )
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::WordScanScratch2Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    return scan_nonce_range_word_2way!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count;
        target_lo,
        target_hi,
    )
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::UnifiedScanScratch2Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    return scan_nonce_range_unified_2way!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count;
        target_lo,
        target_hi,
    )
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::UnifiedScanScratch4Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    return scan_nonce_range_unified_4way!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count;
        target_lo,
        target_hi,
    )
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::HybridScanScratch2Way,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    return scan_nonce_range_hybrid_2way!(
        matches,
        out,
        header_bytes,
        scratch,
        start_nonce,
        count;
        target_lo,
        target_hi,
    )
end

function scan_nonce_range!(
    matches::Vector{UInt32},
    out::AbstractVector{UInt8},
    header_bytes::AbstractVector{UInt8},
    scratch::HashScratch,
    start_nonce::UInt32,
    count::Integer;
    target_lo::Union{Nothing,UInt128} = nothing,
    target_hi::Union{Nothing,UInt128} = nothing,
)
    count <= 0 && return UInt64(0)

    empty!(matches)
    hashes_done = UInt64(0)
    nonce = start_nonce

    prepare_blake256_midstate!(scratch, header_bytes)

    @inbounds for _ = 1:count
        set_block_header_nonce!(header_bytes, nonce)
        lyra2rev2_from_blake_midstate!(out, header_bytes, scratch)
        hashes_done += UInt64(1)

        if target_lo !== nothing &&
           target_hi !== nothing &&
           hash_meets_share_target(out, target_lo, target_hi)
            push!(matches, nonce)
        end

        nonce == typemax(UInt32) && break
        nonce += UInt32(1)
    end

    return hashes_done
end

# ----------------------------
# Main
# ----------------------------

function parse_cli_args(args::AbstractVector{<:AbstractString})
    values = Dict{String,String}()
    i = 1
    while i <= length(args)
        key = args[i]
        if startswith(key, "--")
            i == length(args) && error("missing value for $key")
            values[key[3:end]] = args[i+1]
            i += 2
        else
            error("unexpected argument: $key")
        end
    end
    return values
end

function reject_unknown_args(cli::AbstractDict{String,String}, allowed::Tuple{Vararg{String}})
    allowed_set = Set(allowed)
    for key in keys(cli)
        key in allowed_set || error("unexpected argument: --$key")
    end
    return cli
end

function resolve_config_string(
    cli::AbstractDict{String,String},
    key::AbstractString,
    envkey::AbstractString,
    default::Union{Nothing,AbstractString},
)
    haskey(cli, key) && return cli[key]
    haskey(ENV, envkey) && return ENV[envkey]
    default === nothing && error("missing value for --$key or $envkey")
    return String(default)
end

function load_config(
    args::AbstractVector{<:AbstractString} = String[];
    default_host::Union{Nothing,AbstractString} = nothing,
    default_port::Union{Nothing,AbstractString} = nothing,
    default_username::Union{Nothing,AbstractString} = nothing,
    default_password::Union{Nothing,AbstractString} = nothing,
)
    cli = parse_cli_args(args)
    reject_unknown_args(
        cli,
        ("host", "port", "username", "password", "reconnect-delay"),
    )

    host = resolve_config_string(cli, "host", "MONA_MINER_HOST", default_host)
    port = parse(Int, resolve_config_string(cli, "port", "MONA_MINER_PORT", default_port))
    username =
        resolve_config_string(cli, "username", "MONA_MINER_USERNAME", default_username)
    password =
        resolve_config_string(cli, "password", "MONA_MINER_PASSWORD", default_password)
    reconnect_delay_sec = parse(
        Float64,
        get(cli, "reconnect-delay", get(ENV, "MONA_MINER_RECONNECT_DELAY", "5.0")),
    )
    return MinerConfig(
        host = host,
        port = port,
        username = username,
        password = password,
        reconnect_delay_sec = reconnect_delay_sec,
    )
end

function startup_thread_warning(nthreads::Integer)
    nthreads == 1 || return nothing
    return "Julia threads=1; run with `julia -t auto --project=. -e 'using MonaCoinMiner; MonaCoinMiner.main()'` to use all CPU threads for mining."
end

function process_socket!(st::StratumState)
    sock = lock(st.rpc_lock) do
        st.sock
    end
    sock === nothing && return nothing

    while !eof(sock)
        line = read_stratum_line(sock)

        msg = parse_line(line)
        current_connection = lock(st.rpc_lock) do
            st.sock === sock || return false
            handle_message!(st, msg)
            true
        end
        current_connection || return nothing
        # Subscription replies may arrive after authorization and notification.
        maybe_restart_mining!(st)
    end

    return nothing
end

function main(
    args::AbstractVector{<:AbstractString} = ARGS;
    default_host::Union{Nothing,AbstractString} = nothing,
    default_port::Union{Nothing,AbstractString} = nothing,
    default_username::Union{Nothing,AbstractString} = nothing,
    default_password::Union{Nothing,AbstractString} = nothing,
)
    cfg = load_config(
        args;
        default_host,
        default_port,
        default_username,
        default_password,
    )
    thread_warning = startup_thread_warning(Base.Threads.nthreads())
    thread_warning === nothing || @warn thread_warning

    while true
        st = StratumState(cfg.username, cfg.password)
        try
            connected = connect_stratum(cfg)
            st = connected
            process_socket!(st)
            @warn "stratum connection closed" host = cfg.host port = cfg.port
        catch e
            @warn "stratum loop failed" exception = (e, catch_backtrace()) host = cfg.host port =
                cfg.port
        finally
            reset_connection_state!(st)
        end

        sleep(cfg.reconnect_delay_sec)
    end
end

export main

end # module MonaCoinMiner
