# References

The primary license for original project code is GPL-3.0-or-later (`LICENSE`).
Reference files keep their original licenses. Verbatim headers audited from the
`lyra2re2_hash_test-0.0.2` source archive are reproduced in
`THIRD_PARTY_NOTICES.md`.

This file lists the external implementations and repositories referenced while aligning the Julia implementation with known `lyra2rev2` behavior.

## Primary References

- `vertiond/lyra2re-hash-python`
  - URL: <https://github.com/vertiond/lyra2re-hash-python>
  - License: mixed
  - File-level notes:
    - `Lyra2.c`, `Lyra2.h`, `Sponge.c`, `Sponge.h`: Public Domain
    - `Lyra2RE.c`: BSD 2-Clause
    - bundled `sphlib` files such as `sha3/blake.c`, `sha3/bmw.c`, `sha3/cubehash.c`, `sha3/skein.c`: MIT/Expat-style permissive license
  - Used for the Lyra2 and sponge-side reference sources such as `Lyra2.c`, `Lyra2.h`, `Sponge.c`, and `Sponge.h`.

- `lyra2re2-hash-test` source distribution
  - URL: <https://files.pythonhosted.org/packages/source/l/lyra2re2-hash-test/lyra2re2_hash_test-0.0.2.tar.gz>
  - License: mixed
  - File-level notes:
    - `Lyra2.c` and `Sponge.c`: Public Domain
    - `Lyra2RE.c`: BSD 2-Clause
    - bundled `sha3/sph_*` and `sha3/*.c` implementations from `sphlib`: MIT/Expat-style permissive license
  - Used to inspect bundled C sources such as `Lyra2RE.c`, `sha3/blake.c`, `sha3/cubehash.c`, `sha3/skein.c`, `sha3/bmw.c`, and their `sph_*` headers.

- `pornin/sphlib`
  - URL: <https://github.com/pornin/sphlib>
  - License: MIT/Expat-style permissive license
  - Used as the upstream reference family behind the bundled `sphlib` implementations for Skein, BMW, and CubeHash behavior.

## Additional Verification References

- `pycryptodome`
  - URL: <https://pypi.org/project/pycryptodome/>
  - License: BSD 2-Clause + Public Domain
  - Used to cross-check the `Keccak-256` stage against a widely used reference implementation.

- `blake256`
  - URL: <https://pypi.org/project/blake256/>
  - License: MIT
  - Used to cross-check the `BLAKE-256` stage output from Python.

## Notes

- In several cases, the most useful reference was not the top-level repository itself but the exact bundled C source file inside the Python package source distribution.
- The `lyra2re2-hash-test` package was especially useful because it provided both a callable compiled extension and a source bundle containing the relevant reference code paths for `lyra2rev2`.
- For the `lyra2re-hash-python` / `lyra2re2-hash-test` family, it is safer to treat licensing on a file-by-file basis instead of assuming one project-wide license.

## File-Level Reference Matrix

| Reference | File or artifact used | License | How it was used |
| --- | --- | --- | --- |
| `vertiond/lyra2re-hash-python` | `Lyra2.c` | Public Domain | Matched the Lyra2 setup, wandering, and wrap-up flow |
| `vertiond/lyra2re-hash-python` | `Lyra2.h` | Public Domain | Confirmed exported `LYRA2` / `LYRA2_3` / `LYRA2_old` signatures and constants |
| `vertiond/lyra2re-hash-python` | `Sponge.c` | Public Domain | Matched reduced/full sponge operations used by Lyra2 |
| `vertiond/lyra2re-hash-python` | `Sponge.h` | Public Domain | Confirmed Blake2b IV, round structure, and sponge helper contracts |
| `lyra2re2-hash-test` source distribution | `Lyra2RE.c` | BSD 2-Clause | Confirmed the exact `lyra2rev2` stage order: `blake -> keccak -> cubehash -> lyra2 -> skein -> cubehash -> bmw` |
| `lyra2re2-hash-test` source distribution | compiled extension `lyra2re2_hash*.so` | package-level license unclear; underlying code is mixed | Used via `ctypes` and Python bindings to compute reference stage outputs and final PoW hashes |
| `lyra2re2-hash-test` source distribution | `sha3/blake.c` | MIT/Expat-style permissive license | Cross-checked the `BLAKE-256` compression and output behavior |
| `lyra2re2-hash-test` source distribution | `sha3/keccak.c` | MIT/Expat-style permissive license | Matched native reference `Keccak-256` behavior; original notice retained |
| `lyra2re2-hash-test` source distribution | `sha3/cubehash.c` | MIT/Expat-style permissive license | Matched `CubeHash-256` rounds, IV, and finalization |
| `lyra2re2-hash-test` source distribution | `sha3/skein.c` | MIT/Expat-style permissive license | Matched `Skein-512-256` behavior used by `sph_skein256` |
| `lyra2re2-hash-test` source distribution | `sha3/bmw.c` | MIT/Expat-style permissive license | Matched `BMW-256` compression and finalization |
| `lyra2re2-hash-test` source distribution | `sha3/sph_skein.h` | MIT/Expat-style permissive license | Confirmed `sph_skein256` context layout and API shape for direct calls |
| `lyra2re2-hash-test` source distribution | `sha3/sph_bmw.h` | MIT/Expat-style permissive license | Confirmed `sph_bmw256` context layout and API shape for direct calls |
| `lyra2re2-hash-test` source distribution | `sha3/sph_cubehash.h` | MIT/Expat-style permissive license | Confirmed `sph_cubehash256` context layout and API shape for direct calls |
| `pornin/sphlib` | upstream `sphlib` implementations | MIT/Expat-style permissive license | Used as the upstream origin for bundled `sph_*` algorithms when interpreting license and behavior |
| `pycryptodome` | `Crypto.Hash.keccak` implementation | BSD 2-Clause + Public Domain | Verified `Keccak-256` stage output |
| `blake256` | Python package API | MIT | Verified `BLAKE-256` stage output from Python |

## Correctness corpus

`test/fixtures/lyra2rev2.json` records seven stage outputs for 686 headers, generated
only from the authenticated `lyra2re2_hash_test-0.0.2` source archive above.
`scripts/generate_pow_vectors.py` exposes upstream stages and cross-checks the
composition against upstream `lyra2re2_hash`; it does not use the Julia code.
The test-only readable Julia implementation has no production imports, but
retains existing scalar BMW equations and round constants. This separation is
not a claim of independent derivation. See
[test/reference/README.md](test/reference/README.md) for provenance and limits.
