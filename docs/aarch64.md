# Shared AArch64 implementation

Apple Silicon macOS and Raspberry Pi 5 Linux use the same Julia implementation.
The shared fast path requires the AArch64 application-profile ARMv8 baseline
with Advanced SIMD (NEON). The supported operating systems provide this
baseline. `Sys.ARCH == :aarch64` selects that baseline; it is not a check for
optional AES, SHA, SVE, AMX, or other CPU extensions.

The Pure Julia helpers use LLVM integer vector operations (`add`, `xor`,
shifts, shuffles, loads, and stores). They do not contain inline assembly or
optional ARM crypto intrinsics. LLVM selects instructions for the Julia CPU
target. Any future optional-instruction kernel must check the relevant CPU
feature and provide a generic fallback before adding architecture dispatch.

## Dispatch and state independence

`lyra2_core_4x4_dispatch_u64x4!` selects the AArch64 Lyra2 helper and otherwise
uses `lyra2_core_4x4_fixed_u64x4!`. CubeHash keeps its generic fused path by
default; `MONA_EXPERIMENTAL_AARCH64_CUBEHASH=1` selects the experimental AArch64
kernel in a fresh Julia process. This flag is a development experiment, not
evidence of a speed improvement on either machine.
The flag is initialized when the process loads the module so a precompile cache
built with a different environment cannot silently select the wrong kernel.

`default_scan_pipeline()` remains `:unified`, and the backend remains Pure Julia.
`init_worker_scan_scratch()` selects `UnifiedScanScratch4Way` on AArch64 and
`UnifiedScanScratch2Way` elsewhere. The official `unified` throughput benchmark
uses this same production initializer; `unified2` selects the two-way control.

Each complete AArch64 four-nonce batch uses independent SIMD lanes for BLAKE
and BMW. Between them, pairs of nonces overlap one nonce's NEON CubeHash with
the other nonce's scalar Lyra2 state in a Julia-generated LLVM kernel. The first
32 Cube rounds run separately; two of the remaining rounds accompany each of
68 Lyra rounds, and the last 24 Cube rounds overlap the same nonce pair's
scalar Skein. Matrix aliases preserve the generic algorithm's update order.
The remaining CubeHash passes that have no Lyra2 partner overlap scalar
Keccak-256 of another nonce in a second generated kernel (`mixed_cube_keccak`):
24 loop iterations each run one Keccak round and eight Cube rounds, and empty
inline asm ties keep LLVM from clustering the Keccak round ahead of the Cube
chain. Consecutive full batches of a scan are software-pipelined: each batch
computes the next batch's SIMD BLAKE and hides that batch's first Keccak under
its own last CubeHash, so all four Keccaks of a steady-state batch are hidden.

CubeHash, BLAKE and BMW rotate 32-bit lanes with `shl` + `sri` instead of
LLVM's default `shl` + `usra`; on the Pi 5 this cut the Cube+Keccak kernel by
about 7%. Byte-aligned BLAKE/BMW rotations use a single `rev32` or `tbl`.

Each nonce uses its own working matrix and initializes it anew before use.
Only the digest is a retained result. In the mixed kernel, final wandering-row
updates to columns 1–3 are omitted because final absorption reads column 0 only;
column 0 retains ordered updates and alias behavior. Private unused scratch
contents are not a compatibility contract. Incomplete four-way
batches and non-AArch64 paths retain scalar per-nonce processing. Match order,
the last hash, target filtering and nonce exhaustion follow the scan API.

`pow_stage_profile.jl --pipeline unified` is explicitly an isolated scalar-stage
diagnostic. Its timestamps split the fused production execution, so summing
those stages or its older two-way overhead does not reproduce production cost.
Use the official `pow_hashrate.jl` production pipeline for throughput; inspect
`mixed_cube_lyra_skein`, `mixed_cube_keccak`, `mixed_quad` and `unified4_batch`
captures for the coupled code.

Vector instructions inside one CubeHash or Lyra2 hash are distinct from the
independent nonce lanes used by BLAKE and BMW. Inspect the concrete generated
code and measure end-to-end throughput for the exact commit and machine before
making a performance claim. Historical two-way measurements describe their
recorded source revisions, rather than the current production batch width.

## Reproduce correctness and code inspection

Run full tests on both platforms using the same commit and fresh processes:

```sh
julia --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'
MONA_EXPERIMENTAL_AARCH64_CUBEHASH=1 julia --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'
julia -t 1 -C native --project=. scripts/capture_aarch64_codegen.jl /tmp/mona-codegen
```

The capture includes OS, CPU model, Julia and LLVM versions, compilation
target, thread count, dispatch flags, commit, and worktree state alongside
LLVM/native code for the four-way production helper, the two-way control,
individual kernels and the actual production scratch type/batch width. Inspect vector
instructions, stack frames, folded spills/reloads, and `j_throw_boundserror`.
Keep separate captures for each machine and each candidate commit.

## Reproduce scan measurements

After correctness passes, on an otherwise idle machine:

```sh
scripts/capture_aarch64_benchmarks.sh /tmp/mona-aarch64-results
```

The driver only delegates throughput to `benchmark/pow_hashrate.jl`; it uses
100000 iterations, 20000 warmup hashes, five samples, and one thread for
`unified`, `unified4`, and `cpuminer_julia`. It also captures the experimental
CubeHash path and stage timings. Keep medians and sample range, and repeat
baseline/candidate measurements in alternating order to detect drift.
On Pi 5 record cooling, CPU governor, frequency and throttling (for example
`vcgencmd get_throttled` when available). On Macs record the model, power mode
and whether plugged in. Do not run concurrent tests or benchmarks.

`pow_stage_profile.jl --pipeline unified` remains a diagnostic of the scalar
per-nonce stages with the two-way scan used for its overhead calculation. It
is not a breakdown of the four-way BLAKE/BMW batch or its production overhead.
`--pipeline unified4` explicitly profiles the shared four-nonce BLAKE and BMW
stages plus the five isolated per-nonce stages, separating the production
Cube/Lyra overlap. It verifies all four outputs against
independent full headers before timing and warms the instrumented batch and
scalar tail paths. Stage totals are divided by the actual processed hash count,
including partial batches and UInt32 exhaustion. Its output is labeled
`diagnostic=true`, `stages_separate_fused_production=true` and `ns/hash`;
timestamps and split stages alter the production prefix boundary
and can change code generation. This diagnostic is supported on AArch64.
Use the official `unified` scan benchmark to measure the production batch.

```sh
julia -t 1 -C native --project=. scripts/validate_unified4_profile.jl
julia -t 1 -C native --project=. benchmark/pow_stage_profile.jl --iterations 20000 --pipeline unified4
```

Per-stage timestamps add overhead and cannot replace real scan throughput.
Report profiler overhead separately. Linux `perf stat` may provide useful
cycles/instructions/cache-miss evidence where permissions allow it, but
hardware counters and kH/s from different CPUs are not interchangeable.

Performance acceptance requires a reproducible end-to-end scan improvement
and correctness on both target machines. Do not impose one universal speed
threshold or infer Mac throughput from Pi 5 measurements. A candidate without
an end-to-end benefit should be removed, with its measurements documented.

## Pi 5 four-nonce stage diagnostic

On physical Pi 5 with Julia 1.13.0, the instrumented profiler at `de92781`
(production source `a9fea60` plus scalar-prefix boundary change `8e7a86d`)
passed 36 correctness assertions, then recorded the following diagnostic.
The same process ran both validation and the stage profile, using the root
Manifest and an exclusive CPU window:

```sh
julia -t 1 -C native --project=. -e 'include("scripts/validate_unified4_profile.jl"); PowStageProfile.main(["--iterations","20000","--pipeline","unified4"])'
```

| Stage | ns/hash | Share of instrumented total |
| --- | ---: | ---: |
| BLAKE, four shared nonce lanes | 179.744 | 2.59% |
| Keccak | 519.377 | 7.48% |
| First CubeHash | 1964.656 | 28.30% |
| Lyra2 | 1504.882 | 21.67% |
| Skein | 300.816 | 4.33% |
| Second CubeHash | 2046.548 | 29.47% |
| BMW, four shared nonce lanes | 214.772 | 3.09% |
| Instrumentation overhead | 212.668 | 3.06% |
| Instrumented total | 6943.463 | 100.00% |

CubeHash accounts for 57.77% of this diagnostic, followed by Lyra2 at 21.67%.
Timestamps split the production scalar-prefix boundary and alter code
optimization; these costs identify a candidate bottleneck, rather than the
exact stage costs inside an uninstrumented scan. Do not convert the total
into a throughput claim. The native reference was unavailable in this
worktree. The process exited zero. Raw output:
`/tmp/mona-unified4-stage-profile.log`. Production speed comparisons still
require the independent official `benchmark/pow_hashrate.jl` command.
