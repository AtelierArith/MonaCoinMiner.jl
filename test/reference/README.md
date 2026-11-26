# Readable Lyra2REv2 reference and external fixtures

`ReferencePoW.jl` is a test-only, allocating implementation of the seven stages:
BLAKE-256 → Keccak-256 → CubeHash16/32-256 → Lyra2 → Skein-512-256 →
CubeHash16/32-256 → BMW-256. It accepts exactly 80 header bytes; all later stages
consume 32 bytes. Lyra2 uses password=salt=the first CubeHash output, a 32-byte
output, time cost 1, four rows and four columns.

The reference uses ordinary arrays, explicit byte conversions and loops. It has
no dependency on `MonaCoinMiner`, its constants, scratch types, generated LLVM or
architecture dispatch. CubeHash initialization and Skein configuration are
computed rather than copied from production IV tables. Lyra2 retains all matrix
updates, including the final wandering columns omitted by the fused kernel.

This is implementation separation, not an independent derivation or a proof.
Round constants and the scalar BMW compression equations were adapted from the
existing Julia implementation at `2e4c123ae5ffb64f128c676327e531da3465d66f`;
the other stages were rewritten as straightforward loops. Consequently, the
external fixtures are essential: agreement between the two Julia paths alone
does not establish algorithm correctness. The external implementation also comes
from the source family consulted during initial development. A second external
source family would provide further confidence.

## External corpus

`../fixtures/lyra2rev2.json` records 686 headers and every stage's 32 output bytes:

- zero, all-one and ascending-byte headers;
- all 640 single-bit headers;
- 32 headers produced by the SHA-256 counter expansion specified in the generator;
- 11 nonce boundaries, including 0, 1, 255/256, the sign-bit boundary and UInt32 max.

Hex strings are raw bytes, without reversing the final hash. These are tests of
the PoW function on supplied bytes, not assertions about Stratum serialization.
For the scan tests, bytes 77–80 contain the nonce in the miner's **big-endian word
convention**. The independent target calculation interprets the resulting digest
as a little-endian 256-bit integer.

The generator uses the unmodified `lyra2re2_hash_test-0.0.2` source archive:

- [Source archive](https://files.pythonhosted.org/packages/source/l/lyra2re2-hash-test/lyra2re2_hash_test-0.0.2.tar.gz)
- SHA-256: `4eb5b154a0c42d3f0298eb5ca4dcaa1c81b85d8fd85efe1a9ba22701c9882964`
- `sha3/{blake,keccak,cubehash,skein,bmw}.c`: stage hashes.
- `Lyra2.c` and `Sponge.c`: Lyra2 with the parameters above.
- `Lyra2RE.c:lyra2re2_hash`: a second check of the adapter's stage composition.
- File-level notices are preserved in [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).
  The generator also compiles `sha3/groestl.c` solely to satisfy unused entry
  points in `Lyra2RE.c`; no Groestl stage is part of Lyra2REv2.

## Reproduce, review and test

Normal tests read the checked-in JSON. They do not download sources, compile C,
load an external library or regenerate expected values. To reproduce the corpus
on a little-endian Linux/macOS host, use Python 3.12+ and a C compiler:

```sh
curl -fL https://files.pythonhosted.org/packages/source/l/lyra2re2-hash-test/lyra2re2_hash_test-0.0.2.tar.gz -o /tmp/lyra2-reference.tar.gz
python3.14 scripts/generate_pow_vectors.py /tmp/lyra2-reference.tar.gz /tmp/lyra2rev2.json
cmp test/fixtures/lyra2rev2.json /tmp/lyra2rev2.json
julia -t 1 --project=. test/pow_correctness.jl
```

Substitute an installed Python 3.12+ executable for `python3.14`. `CC` may select
the compiler. The generator verifies the archive digest before extraction,
builds into a temporary directory, checks every final result against upstream's
full pipeline, and writes the output only after all checks succeed. It never
imports the Julia implementation. Compiler binaries and source checkouts are
not package dependencies or distribution artifacts.

For a change to the corpus, review the generator, source identity, parameters,
byte order and changed outputs together. Never regenerate expected outputs from
the implementation under test or update them merely to make a failing test pass.

`../pow_correctness.jl` checks both the readable and production stages against
each external stage output. Each production stage receives the externally
recorded input, so an upstream-stage failure does not obscure downstream checks.
It then checks the full production hash and compares two-way and production
scans against the readable reference: full batches, tails, consecutive batches,
nonce exhaustion, target equality/just-below boundaries, no-target scans, scratch
reuse and header changes. A failure identifies the case, stage or scan scenario.

## Maintaining optimized kernels

Treat this reference as readable executable documentation. Avoid adding SIMD,
generated code, architecture-specific shortcuts or allocation constraints here.
Review reference changes independently from optimized changes. A new optimization
should retain its equivalence argument near the code, with a test reference.

For example, the final Lyra2 wandering row fixes its selected row before processing
the columns. Later column blocks do not overlap column zero. After that row,
wrap-up reads only column zero, so omitting writes to columns 1–3 preserves the
digest, provided both ordered writes to column zero are retained even when the
selected row aliases the output row. The readable reference retains all writes;
the external corpus and production scan comparisons exercise the optimized form.

These tests provide bounded evidence, not a mathematical proof, compiler proof,
pool interoperability guarantee or correctness claim for other Lyra2 parameters.
