# Third-Party Notices

This project includes original Julia code and was developed with reference to third-party implementations for behavior verification, interoperability checks, and test-vector generation.

This file is intended to preserve attribution and license context for those references. It is especially relevant because some upstream materials use different permissive licenses, and some package-level metadata is incomplete or ambiguous.

See also `REFERENCES.md` for the detailed provenance matrix.

## Project-Level Note

- Original project code is GPL-3.0-or-later; see the root `LICENSE`. This choice
  does not change the licenses of upstream material.
- Third-party source materials referenced during development remain subject to their own licenses.
- Verbatim reference-source notices are included in this file under
  [Verbatim notices](#verbatim-notices). The summaries below are explanatory
  only and do not replace the original notices.

## Source provenance audit (2026-10-12)

The optional native bridge and compatibility headers mentioned in this historical
audit have since been removed, along with the cpuminer-opt backend.

The tracked tree at `da535e5` contains original Julia implementations, tests,
benchmark tooling, a small native bridge and compatibility headers; it does not
vendor the external C implementation. Julia stage code was developed against the
references listed below. Similar algorithms/constants do not by themselves prove
a code translation; to conservatively preserve potential adapted-source notices,
the full upstream file headers for Lyra2RE, Lyra2/Sponge and the five
sphlib stages (including Keccak) are reproduced under
[Verbatim notices](#verbatim-notices).

Those headers were read from the actual `lyra2re2_hash_test-0.0.2` source archive:

- URL: <https://files.pythonhosted.org/packages/source/l/lyra2re2-hash-test/lyra2re2_hash_test-0.0.2.tar.gz>
- SHA-256: `4eb5b154a0c42d3f0298eb5ca4dcaa1c81b85d8fd85efe1a9ba22701c9882964`
- `Lyra2RE.c`: original BSD conditions/disclaimer and named copyright holders.
- `Lyra2.c` / `Sponge.c`: Lyra PHC team public-domain declarations/disclaimers.
- `sha3/{blake,keccak,cubehash,skein,bmw}.c`: original sphlib permission,
  copyright and warranty notices (not a substituted generic MIT text).

Python `pycryptodome` and `blake256` were verification tools, not vendored project
code or runtime dependencies. Their generated test outputs are attributed in
`test/runtests.jl`; installing/distributing those packages retains their own terms.

The offline correctness corpus also records outputs of these referenced sources.
Its generator does not vendor their code or add a runtime dependency; see
[test/reference/README.md](test/reference/README.md) for the exact generation path.

## Referenced Third-Party Materials

### `vertiond/lyra2re-hash-python`

- URL: <https://github.com/vertiond/lyra2re-hash-python>
- Role in this project:
  - Used to understand the Lyra2 password hashing flow and the Blake2b-based sponge operations.
  - Used as a behavioral reference while aligning the Julia implementation with known `lyra2rev2` behavior.

Files consulted and their stated licenses:

- `Lyra2.c`: Public Domain
- `Lyra2.h`: Public Domain
- `Sponge.c`: Public Domain
- `Sponge.h`: Public Domain

Additional file consulted from the same code family:

- `Lyra2RE.c`: BSD 2-Clause

BSD 2-Clause notice summary:

- Redistribution and use in source and binary forms, with or without modification, are permitted.
- Redistributions of source must retain the copyright notice, conditions, and disclaimer.
- Redistributions in binary form must reproduce the copyright notice, conditions, and disclaimer in accompanying materials.

### `lyra2re2-hash-test`

- PyPI URL: <https://pypi.org/project/lyra2re2-hash-test/>
- Source distribution URL:
  <https://files.pythonhosted.org/packages/source/l/lyra2re2-hash-test/lyra2re2_hash_test-0.0.2.tar.gz>
- Role in this project:
  - Used as the working Python reference package on macOS.
  - Used to compute reference outputs via Python bindings and direct `ctypes` calls into the compiled extension.
  - Used to inspect bundled C implementations and headers.

Files consulted from the source distribution and their stated licenses:

- `Lyra2RE.c`: BSD 2-Clause
- `Lyra2.c`: Public Domain
- `Sponge.c`: Public Domain
- `sha3/blake.c`: MIT/Expat-style permissive license
- `sha3/cubehash.c`: MIT/Expat-style permissive license
- `sha3/skein.c`: MIT/Expat-style permissive license
- `sha3/bmw.c`: MIT/Expat-style permissive license
- `sha3/sph_skein.h`: MIT/Expat-style permissive license
- `sha3/sph_bmw.h`: MIT/Expat-style permissive license
- `sha3/sph_cubehash.h`: MIT/Expat-style permissive license

### `pornin/sphlib`

- URL: <https://github.com/pornin/sphlib>
- Role in this project:
  - Upstream source family for several bundled `sph_*` implementations used as references in the `lyra2re2-hash-test` source distribution.
  - Used to interpret expected behavior and license pedigree for `BLAKE`, `CubeHash`, `Skein`, and `BMW` components.

License:

- MIT/Expat-style permissive license

MIT/Expat notice summary:

- Permission is granted, free of charge, to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the software.
- The copyright notice and permission notice must be included in copies or substantial portions of the software.

### `pycryptodome`

- URL: <https://pypi.org/project/pycryptodome/>
- Role in this project:
  - Used only for cross-checking `Keccak-256` outputs during verification.

License:

- BSD 2-Clause + Public Domain

### `blake256`

- URL: <https://pypi.org/project/blake256/>
- Role in this project:
  - Used only for cross-checking `BLAKE-256` outputs during verification.

License:

- MIT

## Verbatim notices

The blocks in this section are the original notices. The summaries above do not replace them.

### lyra2re2_hash_test-0.0.2

These headers were read from the source archive named in the audit above.

#### `Lyra2RE.c`

```text
/*-
 * Copyright 2009 Colin Percival, 2011 ArtForz, 2013 Neisklar, 2014 James Lovejoy
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * This file was originally written by Colin Percival as part of the Tarsnap
 * online backup system.
 */
```

#### `Lyra2.c`

```text
/**
 * Implementation of the Lyra2 Password Hashing Scheme (PHS).
 *
 * Author: The Lyra PHC team (http://www.lyra-kdf.net/) -- 2014.
 *
 * This software is hereby placed in the public domain.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS ''AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
 * EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
```

#### `Sponge.c`

```text
/**
 * A simple implementation of Blake2b's internal permutation
 * in the form of a sponge.
 *
 * Author: The Lyra PHC team (http://www.lyra-kdf.net/) -- 2014.
 *
 * This software is hereby placed in the public domain.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS ''AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
 * EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
```

#### `sha3/blake.c`

```text
/* $Id: blake.c 252 2011-06-07 17:55:14Z tp $ */
/*
 * BLAKE implementation.
 *
 * ==========================(LICENSE BEGIN)============================
 *
 * Copyright (c) 2007-2010  Projet RNRT SAPHIR
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * ===========================(LICENSE END)=============================
 *
 * @author   Thomas Pornin <thomas.pornin@cryptolog.com>
 */
```

#### `sha3/keccak.c`

```text
/* $Id: keccak.c 259 2011-07-19 22:11:27Z tp $ */
/*
 * Keccak implementation.
 *
 * ==========================(LICENSE BEGIN)============================
 *
 * Copyright (c) 2007-2010  Projet RNRT SAPHIR
 * 
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 * 
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * ===========================(LICENSE END)=============================
 *
 * @author   Thomas Pornin <thomas.pornin@cryptolog.com>
 */
```

#### `sha3/cubehash.c`

```text
/* $Id: cubehash.c 227 2010-06-16 17:28:38Z tp $ */
/*
 * CubeHash implementation.
 *
 * ==========================(LICENSE BEGIN)============================
 *
 * Copyright (c) 2007-2010  Projet RNRT SAPHIR
 * 
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 * 
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * ===========================(LICENSE END)=============================
 *
 * @author   Thomas Pornin <thomas.pornin@cryptolog.com>
 */
```

#### `sha3/skein.c`

```text
/* $Id: skein.c 254 2011-06-07 19:38:58Z tp $ */
/*
 * Skein implementation.
 *
 * ==========================(LICENSE BEGIN)============================
 *
 * Copyright (c) 2007-2010  Projet RNRT SAPHIR
 * 
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 * 
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * ===========================(LICENSE END)=============================
 *
 * @author   Thomas Pornin <thomas.pornin@cryptolog.com>
 */
```

#### `sha3/bmw.c`

```text
/* $Id: bmw.c 227 2010-06-16 17:28:38Z tp $ */
/*
 * BMW implementation.
 *
 * ==========================(LICENSE BEGIN)============================
 *
 * Copyright (c) 2007-2010  Projet RNRT SAPHIR
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * ===========================(LICENSE END)=============================
 *
 * @author   Thomas Pornin <thomas.pornin@cryptolog.com>
 */
```
