# MonaCoinMiner.jl Agent Notes

## Purpose
- Pure Julia CPU miner for MonaCoin's Lyra2REv2 PoW, speaking plain TCP Stratum
  (VIP Pool interoperable). License: GPL-3.0-or-later.
- Stage order: BLAKE-256 → Keccak-256 → CubeHash-256 → Lyra2 → Skein-512-256 →
  CubeHash-256 → BMW-256.
- Primary performance target is Raspberry Pi 5 (AArch64, NEON). Apple Silicon
  shares the same AArch64 code path. Other architectures use a two-way scan.
- Authoritative user/dev docs: `README.md`, `docs/development.md`,
  `docs/aarch64.md`. Measurement history lives in
  `docs/aarch64-investigation.md`.

## Layout
- `src/MonaCoinMiner.jl`: PoW stages, scratch types, header/merkle/target logic,
  scan dispatch (`scan_nonce_range!`), config and `main`.
- `src/MinerRuntime.jl`: worker nonce ranges, `mining_loop!`, job restarts,
  hashrate accounting, `init_worker_scan_scratch()`.
- `src/StratumClient.jl`: Stratum state, subscribe/authorize, notify validation,
  share queue and submission.
- `src/BlakeNonceSIMD.jl`, `src/BMWNonceSIMD.jl`: four-nonce SIMD BLAKE / BMW.
- `src/MixedCubeLyra.jl`: generated LLVM IR kernel (`build_mixed_cube_lyra_ir`)
  overlapping one nonce's NEON CubeHash with another nonce's scalar Lyra2, and
  with `fuse_skein=true` the Cube tail with scalar Skein
  (`mixed_cube_lyra!`, `mixed_cube_lyra_skein!`).
- `src/Lyra2ScalarSSA.jl`: generated scalar Lyra2 IR kernel.
- `benchmark/`: `pow_hashrate.jl`, `pow_stage_profile.jl`,
  `pow_scan_microbench.jl` (also included by tests).
- `scripts/`: validation (`validate_*.jl`), codegen/benchmark
  capture, CI metadata.
- `test/reference/`: readable test-only PoW implementation;
  `test/fixtures/lyra2rev2.json`: external seven-stage vectors;
  `test/pow_correctness.jl`: stage and production-scan differential checks.
- `test/runtests.jl`: entry point; uses fixed hash vectors and loopback Stratum
  fixtures, never a real pool.

## Production path
- Default pipeline is `unified` (`default_scan_pipeline()`), backend Pure Julia.
- `init_worker_scan_scratch()` picks `UnifiedScanScratch4Way` on AArch64 and
  `UnifiedScanScratch2Way` elsewhere.
- AArch64 four-nonce batch (`unified4_scan_batch!` → `mixed_quad_after_keccak!`):
  SIMD BLAKE over four lanes → CubeHash passes without a Lyra partner run in
  `mixed_cube_keccak!` (`src/MixedCubeKeccak.jl`) overlapping another nonce's
  scalar Keccak → nonce pairs run the fused Cube/Lyra/Skein kernel → SIMD BMW
  over four lanes. Incomplete batches use scalar tails.
- Scans software-pipeline consecutive full batches: each batch computes the next
  batch's SIMD BLAKE (`next_words`) and hides its lane-1 Keccak (`next_keccak`)
  under the last CubeHash, so all four Keccaks of a steady-state batch overlap
  CubeHash. Only the first batch of a scan runs BLAKE and one Keccak alone.
- NEON rotations: `shl` + `sri` (via `llvm.aarch64.neon.vsri`) in CubeHash, BLAKE
  and BMW, measurably faster than LLVM's default `shl` + `usra`; byte-aligned
  rotations (8/16/24) are one `rev32`/`tbl` permute.
- `mixed_cube_keccak` interleaves streams with empty inline asm ties; without
  them LLVM clusters the Keccak round and the overlap is lost (measured).
- Mixed-kernel schedule (do not change without re-measuring): first Cube rounds
  separate; Cube half-rounds emitted after odd Lyra G groups (1/3/5/7); the last
  24 Cube rounds overlap Skein, 12 per block, in Threefish groups whose index is
  not 2 mod 3, halves emitted after Skein mixes 8 and 16.
- Final wandering-row updates to Lyra columns 1–3 are intentionally omitted in
  the mixed kernel (only column 0 is read afterward).
- `MONA_EXPERIMENTAL_AARCH64_CUBEHASH=1` selects an experimental CubeHash kernel
  at module load; it is not a production setting.

## Running
- `julia -C native -t auto --project=. -e 'using MonaCoinMiner; MonaCoinMiner.main()'`
- Pool settings: `--host/--port/--username/--password/--reconnect-delay` or
  `MONA_MINER_HOST/PORT/USERNAME/PASSWORD/RECONNECT_DELAY`. Precedence: CLI >
  env > defaults passed to `main(; default_host, ...)`. The library has no pool
  defaults of its own; `load_config`/`main` require all four values.
- Do not start real mining unless the user asks. Never commit credentials.

## Validation
- Run before any commit or performance claim:
  - `julia -t 1 --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'`
  - `julia -t 2 --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'`
  - `julia --project=. scripts/validate_scan_kernel.jl`
- Kernel-specific checks:
  - `julia -t 1 -C native --project=. scripts/validate_mixed_pipeline.jl`
  - `julia -t 1 -C native --project=. scripts/validate_unified4_profile.jl`
- CI (`.github/workflows/ci.yml`): Ubuntu x86_64/ARM64, latest stable Julia;
  Pure Julia tests and scan validation. CI has no hashrate gate.
- Correctness provenance and regeneration: `test/reference/README.md`. Never
  generate expected vectors from the implementation under test or optimize the
  readable reference. Corpus generation is offline tooling, not a runtime backend.

## Benchmarking
- Throughput comes only from `benchmark/pow_hashrate.jl`; never instrument
  `MonaCoinMiner.main`.
- Canonical: `julia -t 1 --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000`
- Pi 5 screening: add `-C native --samples 5`.
- Pi 5 long confirmation:
  `julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 1000000 --warmup 200000 --samples 7 --pipeline unified`
- `--pipeline` options: `unified` (production), `unified2`, `unified4`,
  `default` (legacy `ScanScratch2Way`, not the production default), `hybrid`,
  `word`, `cpuminer_julia`.
- Stage diagnostic:
  `julia -t 1 -C native --project=. benchmark/pow_stage_profile.jl --iterations 20000 --pipeline unified4`.
  Timestamps split the fused production kernel, so stage sums are not
  production cost; use it only to find candidate bottlenecks.
- Measure on an idle machine, no concurrent tests/benchmarks. Alternate
  baseline/candidate runs. Record commit, command, Julia version, CPU, thread
  count, pipeline, samples, median and range. On Pi 5 also note cooling,
  governor and throttling (`vcgencmd get_throttled`).
- Full capture: `bash scripts/capture_aarch64_benchmarks.sh <outdir>`

## Current Pi 5 baseline
- Physical Pi 5, Julia 1.13.1, one thread, `-C native`, pipeline `unified`,
  100000 iterations / 20000 warmup / 5 samples, two alternated rounds:
  `216.163`/`216.153 kH/s` median (216.08–216.20) with cross-batch Keccak
  pipelining and SRI/permute rotations (commit `41c7865`), against
  `202.95`/`203.19 kH/s` for the Cube/Keccak overlap alone (`01971c7`) and
  `190.45`/`190.52 kH/s` for `e1e4411`, all in the same session.
- The 210 kH/s/thread goal is met. Compare new candidates against this
  baseline on the same machine, not against numbers from other CPUs.

## Optimization guidance
- Profile from the current baseline before editing; the last stage diagnostic
  showed CubeHash (×2) and Lyra2 dominating, which is why they are fused.
- Inspect generated code for the actual production signatures
  (`julia -t 1 -C native --project=. scripts/capture_aarch64_codegen.jl <outdir>`):
  look for NEON usage, stack frame size, folded spills/reloads and
  `j_throw_boundserror`.
- IR emission order does not fix final scheduling; only end-to-end
  `pow_hashrate.jl` results decide adoption. Remove candidates without an
  end-to-end win and record their measurements in
  `docs/aarch64-investigation.md`.
- Previously tried and rejected: independent Lyra G-chain reordering and
  dropping the intermediate Lyra output publication; also the candidates listed
  under "Rejected after the Keccak overlap" in `docs/aarch64-investigation.md`.
- `perf` (package `linux-perf`) works on the Pi 5 for IPC/stall counters;
  attach it to a warmed-up process (`perf stat -p PID`).

## Conventions
- Match surrounding Julia style; no formatter gate. Keep diffs focused.
- Keep hot paths allocation-free; tests check allocations and aliasing.
- Work on a branch and merge via PR; `main` is the default branch.
- When adapting third-party code, keep upstream notices and update
  `THIRD_PARTY_NOTICES.md` / `REFERENCES.md`.
