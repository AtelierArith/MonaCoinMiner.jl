#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate offline fixtures from an authenticated external source archive.

Usage: python3 scripts/generate_pow_vectors.py ARCHIVE.tar.gz OUTPUT.json
Requires Python 3.12+ and a C compiler. Never imports the Julia implementation.
The source archive must be obtained separately; see test/reference/README.md.
"""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile

SOURCE_URL = "https://files.pythonhosted.org/packages/source/l/lyra2re2-hash-test/lyra2re2_hash_test-0.0.2.tar.gz"
SOURCE_SHA256 = "4eb5b154a0c42d3f0298eb5ca4dcaa1c81b85d8fd85efe1a9ba22701c9882964"
STAGES = ("blake", "keccak", "cubehash1", "lyra2", "skein", "cubehash2", "bmw")

# This adapter only exposes stage boundaries; all hashing is done by upstream.
ADAPTER = r'''
#include <stdint.h>
#include "Lyra2.h"
#include "sha3/sph_blake.h"
#include "sha3/sph_keccak.h"
#include "sha3/sph_cubehash.h"
#include "sha3/sph_skein.h"
#include "sha3/sph_bmw.h"
#define HASH_STAGE(number, name) case number: { \
    sph_##name##256_context ctx; \
    sph_##name##256_init(&ctx); \
    sph_##name##256(&ctx, input, length); \
    sph_##name##256_close(&ctx, output); return 0; }
int reference_stage(int stage, const void *input, unsigned length, void *output) {
    switch (stage) {
        HASH_STAGE(0, blake)
        HASH_STAGE(1, keccak)
        HASH_STAGE(2, cubehash)
        case 3: return LYRA2(output, 32, input, 32, input, 32, 1, 4, 4);
        HASH_STAGE(4, skein)
        HASH_STAGE(5, cubehash)
        HASH_STAGE(6, bmw)
    }
    return -1;
}
'''


def headers():
    yield "zeros", bytes(80)
    yield "ones", b"\xff" * 80
    yield "ascending", bytes(range(80))
    # Every bit of the serialized header, including all nonce bits.
    for bit in range(640):
        header = bytearray(80)
        header[bit // 8] = 1 << (bit % 8)
        yield f"bit-{bit:03}", bytes(header)
    # SHA-256 counter expansion has a defined byte stream across Python versions.
    for case in range(32):
        header = b"".join(
            hashlib.sha256(f"MonaCoinMiner/reference/v1/{case}/{block}".encode("ascii")).digest()
            for block in range(3)
        )[:80]
        yield f"sha256-{case:02}", header
    for nonce in (0, 1, 2, 3, 4, 255, 256, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFC, 0xFFFFFFFF):
        yield f"nonce-{nonce:08x}", bytes(range(76)) + nonce.to_bytes(4, "big")


def generate(archive, destination):
    if sys.version_info < (3, 12):
        raise RuntimeError("fixture generation requires Python 3.12 or later")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != SOURCE_SHA256:
        raise ValueError(f"source archive SHA-256 mismatch: {digest}")
    if sys.byteorder != "little":
        raise RuntimeError("this upstream Lyra2 implementation requires a little-endian host")
    with tempfile.TemporaryDirectory(prefix="mona-pow-vectors-") as work:
        work = Path(work)
        with tarfile.open(archive) as source:
            source.extractall(work, filter="data")
        root = work / "lyra2re2_hash_test-0.0.2"
        adapter = work / "adapter.c"
        adapter.write_text(ADAPTER)
        library = work / ("reference.dylib" if sys.platform == "darwin" else "reference.so")
        sources = ["Lyra2RE.c", "Lyra2.c", "Sponge.c"] + [
            f"sha3/{name}.c" for name in ("blake", "keccak", "cubehash", "skein", "bmw", "groestl")
        ]
        command = shlex.split(os.environ.get("CC", "cc")) + [
            "-dynamiclib" if sys.platform == "darwin" else "-shared", "-fPIC", "-O2",
            "-I" + str(root), "-I" + str(root / "sha3"), str(adapter),
            *[str(root / name) for name in sources], "-o", str(library),
        ]
        subprocess.run(command, check=True)
        reference = ctypes.CDLL(str(library))
        reference.reference_stage.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p]
        reference.reference_stage.restype = ctypes.c_int
        reference.lyra2re2_hash.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        reference.lyra2re2_hash.restype = None
        cases = []
        for name, header in headers():
            value = header
            stages = {}
            for index, stage in enumerate(STAGES):
                output = ctypes.create_string_buffer(32)
                status = reference.reference_stage(index, value, len(value), output)
                if status != 0:
                    raise RuntimeError(f"{name}/{stage}: external stage failed ({status})")
                value = output.raw
                stages[stage] = value.hex()
            full = ctypes.create_string_buffer(32)
            reference.lyra2re2_hash(header, full)
            if value != full.raw:
                raise RuntimeError(f"{name}: adapter differs from upstream full pipeline")
            cases.append({"name": name, "header": header.hex(), "stages": stages})
        fixture = {
            "schema": 1,
            "source_url": SOURCE_URL,
            "source_sha256": SOURCE_SHA256,
            "generator": "scripts/generate_pow_vectors.py",
            "byte_order": "serialized bytes as hex; no digest reversal",
            "lyra2_parameters": {"output_bytes": 32, "password_bytes": 32, "salt_bytes": 32,
                                 "time_cost": 1, "rows": 4, "columns": 4},
            "cases": cases,
        }
        # Only publish a complete corpus, after every upstream cross-check passes.
        destination.write_text(json.dumps(fixture, indent=2) + "\n")
        print(f"wrote {len(cases)} cases to {destination}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    generate(args.archive, args.output)
