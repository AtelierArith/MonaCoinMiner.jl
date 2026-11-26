# Stratum input validation

Network messages are validated before publishing connection or mining-job fields.
Malformed messages log a rejection and leave those fields unchanged. Invalid JSON
is ignored. A line exceeding 2,200,000 bytes disconnects the peer through the
existing reconnect path; the reader does not accumulate an unbounded line.

`mining.notify` requires nine parameters: a nonempty job ID (at most 256 UTF-8
bytes), a 32-byte previous hash, two coinbase parts (at most 524,288 bytes each),
at most 64 Merkle branches of exactly 32 bytes, three 4-byte fields (version,
nbits, ntime), and a boolean clean_jobs. Hex strings must have even byte length
and contain ASCII hexadecimal digits only.

Subscribe extranonce1 is limited to 256 bytes. Extranonce2 size must be an integer
from 1 through 16, matching the UInt128 counter. Difficulty must be numeric,
finite and strictly positive after Float64 conversion; booleans are rejected.
Targets larger than the 256-bit hash space saturate rather than wrap. Authorization
and submit results must be booleans. Response IDs must be integers.

Public hex decoders validate the complete input and destination range before any
unchecked writes, including 4-byte alignment for swab32. Merkle and header builders
also check fixed buffer lengths and field widths. These checks run during job
preparation, outside the nonce hashing loop. PoW scratch buffers remain internal
and keep their existing hot-path preconditions.

Regression tests live in `test/stratum_validation.jl` and run in the normal suite.
They exercise malformed field types, lengths, digits, difficulty, subscribe sizes,
framing and checked decoder destinations without invoking unsafe writes.
