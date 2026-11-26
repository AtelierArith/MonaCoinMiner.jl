# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors
"""
Readable, allocating Lyra2REv2 oracle for tests, specialized to 80-byte headers.

No production imports, architecture dispatch, generated code, or shared constants.
Arithmetic wraps in UInt32/UInt64. Byte order is explicit at every stage boundary.
See README.md here for provenance and the limits of this oracle's independence.
"""
module ReferencePoW

function readwords(::Type{T}, bytes; bigendian = false) where {T<:Unsigned}
    width = sizeof(T)
    @assert length(bytes) % width == 0
    return T[sum(T(bytes[start+j]) << (8 * (bigendian ? width-1-j : j))
                 for j in 0:width-1) for start in 1:width:length(bytes)]
end

function writewords(words; bigendian = false)
    width = sizeof(eltype(words))
    return UInt8[(word >> (8 * (bigendian ? width-1-j : j))) & 0xff
                 for word in words for j in 0:width-1]
end

include("blake_keccak.jl")
include("cube_lyra.jl")
include("skein_bmw.jl")

const STAGES = (:blake, :keccak, :cubehash1, :lyra2, :skein, :cubehash2, :bmw)
const FUNCTIONS = (blake256, keccak256, cubehash256, lyra2, skein256, cubehash256, bmw256)

"Return all seven stage outputs as bytes, without mutating the header."
function trace(header)
    length(header) == 80 || throw(ArgumentError("expected an 80-byte header"))
    outputs = Vector{UInt8}[]
    bytes = copy(header)
    for stage in FUNCTIONS
        bytes = stage(bytes)
        push!(outputs, bytes)
    end
    return NamedTuple{STAGES}(Tuple(outputs))
end

hash(header) = trace(header).bmw

end
