# AArch64 and two-nonce investigation

Issues #4 and #9 remain open until correctness, scan measurements, and candidate
evaluation are complete on both target machines. The following is code inspection
evidence, not a performance claim.

## Initial Pi 5 generated-code inspection

Source baseline: `da535e5cb0e28ebb2bd676b373ab72357da2b2cc` (only evidence-capture
scripts were uncommitted when this process loaded the source). Machine:
Raspberry Pi 5, Cortex-A76, Debian 13, Linux `6.18.50+rpt-rpi-2712`, Julia
1.13.0, LLVM 20.1.8, `-C native`, one Julia thread. The default experimental
flag was false. Other tests were compiling concurrently; no throughput was
measured in this session.

Command:

```sh
julia -t 1 -C native --project=. scripts/capture_aarch64_codegen.jl /tmp/mona-codegen-audit
```

| Concrete hot function | Native lines | Bounds-error references | Folded spills / reloads | Stack subtraction | NEON arithmetic/shuffle instructions |
| --- | ---: | ---: | ---: | --- | ---: |
| unified2 words pipeline | 43714 | 6 | 205 / 311 | 816 bytes | 25688 |
| generic fixed Lyra2 words | 4513 | 0 | 4 / 4 | 128 bytes | 0 |
| AArch64 Lyra2 words | 2512 | 0 | 6 / 6 | 160 bytes | 600 |
| default fused CubeHash words | 7762 | 0 | 1 / 1 | none | 6122 |
| experimental AArch64 CubeHash words | 7762 | 0 | 1 / 1 | none | 6122 |

Counts include prologue saves/restores and compiler-generated comments. A spill
count is not a cost measurement. NEON counts here match vector `add`, `eor`,
`ushr`, `shl`, `ext`, `rev64`, `sli`, and `orr` mnemonics. Both standalone
CubeHash captures contained 7683 instruction lines, with **identical instruction
sequences** after removing comments and labels. LLVM already lowered the generic
vector operations to the same Cortex-A76 instructions in this capture. This
does not establish equality inside every caller or on an Apple CPU.

The pair helper's source executes nonce0's whole pipeline and then nonce1's.
The generated code contains substantial intra-nonce SIMD and a large frame;
these observations do not establish inter-nonce SIMD or a profitable batching
strategy. Stage measurements must identify the next prototype before editing
the hot path. A stage-oriented prototype must preserve the existing scan API's
target filtering, ascending match order, odd tails, and nonce-exhaustion behavior.

## Dispatch bug found during inspection

With the baseline module already cached, this command reported `env=1` and
`selected=false`:

```sh
MONA_EXPERIMENTAL_AARCH64_CUBEHASH=1 julia --project=. -e 'using MonaCoinMiner; println("env=", ENV["MONA_EXPERIMENTAL_AARCH64_CUBEHASH"]); println("selected=", MonaCoinMiner.has_aarch64_cubehash_experiment())'
```

The top-level environment constant belonged to the cache-building process.
Initializing the experiment flag in `__init__` fixes selection without changing
the default. Separate processes verified the default remains false and the
opt-in becomes true with the cache present. The new runtime flag load still
needs an isolated end-to-end throughput comparison; no speed gain is claimed.

## Pi 5 input-validation performance gate

The production `unified` scan was compared before merging input-validation
PR #12. Baseline source was `da535e5cb0e28ebb2bd676b373ab72357da2b2cc`; PR #12
source was `c61e88b6c58610c9fafe33a677103ab854f552f6`. Both worktrees were clean.
The machine, Julia/LLVM versions, and CPU target were the same as above.
Governor: `ondemand`; reported ARM frequency: 2400 MHz; temperatures during
isolated measurements: approximately 56–57 °C; `get_throttled`: `0x0`.

| Run | Baseline kH/s | PR #12 kH/s |
| --- | ---: | ---: |
| Five-sample median, baseline measured first | 141.788 | 143.923 |
| Single canonical sample | 141.431 | 136.680 |
| Five-sample median, PR #12 measured first | 141.287 | 141.721 |

Initial five-sample ranges were 141.531–141.955 and 143.687–144.151 kH/s,
respectively. Reverse-order ranges were 141.141–141.474 and
141.612–141.756 kH/s. The repeat medians do not show a material slowdown. The
single PR #12 sample was lower and shows why it should not replace repeated
medians. These measurements do not establish a speed improvement from input
validation.

Official equivalent commands, executed independently in each worktree:

```sh
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --pipeline unified
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified
```

To exclude concurrent compiler activity from timing, an approved harness loaded
the official benchmark module, discarded one unmeasured `run_benchmark` result,
waited at an stdin gate, and called the official `main` with the arguments above.
The first comparison used this exact command in each worktree (the READY label
was `PR12` in the PR #12 process):

```sh
julia -t 1 -C native --project=. -e 'include("benchmark/pow_hashrate.jl"); cfg=PowHashrateBenchmark.parse_cli_args(ARGS); PowHashrateBenchmark.run_benchmark(cfg); println("READY baseline warm compilation complete"); flush(stdout); readline(); PowHashrateBenchmark.main(ARGS)' -- --iterations 100000 --warmup 20000 --samples 5 --pipeline unified
```

For the canonical and reverse-order comparison, the persistent gate harness
used the same official `run_benchmark` warm compilation and `main`, changing
only `--samples` to the received `1` or `5`. It contained no hash implementation
or independent timing code. The exact launch command was:

```sh
MONA_MEASUREMENT_DONE_FILE=/tmp/mona-baseline-measured.done julia -t 1 -C native --project=. /tmp/mona-official-hashrate-gate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified
```

The PR #12 launch used `/tmp/mona-pr12-measured.done`. Other compiler test
processes were stopped only around each measured official `main` call, for
approximately 2–6 seconds, and resumed by a supervised `finally` block with a
120-second watchdog. Warm compilation happened while those tests continued.
No warm-run result is included in the table. Raw reports were retained in
`/tmp/mona-p0-evidence` during the work session. On an idle machine, use the
official commands directly without the scheduling harness.

The optional native C backend used in historical comparisons below has been
removed. These measurements describe the revisions named in each section.

## Shared-source Pi 5 and Apple Silicon measurements

The PoW module used for these measurements is byte-for-byte identical on the
two machines: `src/MonaCoinMiner.jl` SHA-256
`abed13f7471faa5aadbcea1bd9fb3ba98ed7e8bcf7e997737c14c67a5f70b33b`.
Pi source commit `20a88f5ddf3a81e2c95d03a84c2d9ff0a157a0b6` combines PR #16
with the pinned native-reference changes from PR #14. Apple Silicon source
commit `5e77e40fbc89568c6c22353364fdc909b83a19cf` adds CI/documentation around
that same module. The native reference was built from
`JayDDee/cpuminer-opt@b34565bfaca5da9ed894a326e3ba0dfe459550a4`; new Julia and
new C target-argument layouts were used together.

The later integrated P0/Stratum revision `deb44c9` changes non-PoW input and
runtime handling, so its whole-module hash differs. Its complete interface,
hash-stage, scratch and scan section, from `# Lyra2REv2 interface` up to
`function parse_cli_args(`, was independently byte-compared against the Mac
evidence revision and is identical: SHA-256
`deefe27dbee01a31dd2fba5d7f29f50a1ec928d705c6ce4184ab82143eb3777f`.
This records the measured hash implementation separately from later Stratum
changes; those changes still require the final integrated CI gate.

| Environment | Pi 5 | Apple Silicon |
| --- | --- | --- |
| CPU | Cortex-A76 | Apple M1 (Virtual), hosted `macos-14` runner |
| OS | Debian 13, Linux 6.18.50+rpt-rpi-2712 | macOS, Darwin 23.6.0 ARM64 VM |
| Julia | 1.13.0 | 1.13.1 |
| LLVM | 20.1.8 | 20.1.8 |
| Compilation target | `-C native` / cortex-a76 | `-C native` / apple-m1 |
| Julia threads | 1 | 1 |
| Power/thermal information | ondemand, 2400 MHz, approximately 48–57 °C, throttled=0x0 | hosted VM; physical power mode/cooling unavailable |

All scan results below use 100000 iterations, 20000 warmup hashes and five
samples through the official `benchmark/pow_hashrate.jl` production scan.
Mac and Pi results are separate measurements, not interchangeable reference
speeds. The hosted Mac has broad sample ranges, so small differences cannot
establish an improvement.

| Pipeline | Pi median kH/s (min–max) | Mac median kH/s (min–max) |
| --- | --- | --- |
| unified, default | 145.291 (144.641–146.168) | 235.377 (203.976–250.362) |
| unified4, default | 146.024 (145.552–146.136) | 233.263 (196.522–253.585) |
| cpuminer_julia | 144.264 (144.067–144.391) | 220.604 (199.322–245.109) |
| pinned native | 133.997 (133.980–133.999) | 228.804 (207.072–251.142) |
| unified, experimental CubeHash | 144.539 (143.835–144.755) | 224.011 (210.458–226.176) |

The Pi experimental process also measured unified4 at 144.502
(144.089–144.679) kH/s. Its cpuminer_julia control measured 141.294
(135.716–141.410); that byte pipeline does not select the experimental words
kernel, illustrating process/sample variation rather than an experimental
kernel effect. No measured experiment justifies changing the default.

### Stage timings and profiler overhead

The following are official stage-profiler `ns/op`, 20000 iterations. Native
numbers are from the same default profiling invocation and pinned build.

| Stage | Pi Julia | Pi native C | Mac Julia | Mac native C |
| --- | ---: | ---: | ---: | ---: |
| Blake | 376.146 | 368.740 | 200.678 | 233.250 |
| Keccak | 514.735 | 617.869 | 279.135 | 359.050 |
| CubeHash 1 | 2094.364 | 1867.776 | 1107.661 | 984.700 |
| Lyra2 | 1611.310 | 2268.896 | 1134.323 | 1109.950 |
| Skein | 279.761 | 301.954 | 266.996 | 289.450 |
| CubeHash 2 | 2101.835 | 1869.584 | 1111.389 | 982.800 |
| BMW | 380.271 | 340.212 | 202.082 | 207.100 |
| Unattributed overhead | 294.263 | 314.890 | 186.060 | 282.950 |
| Instrumented total | 7652.686 | 7949.921 | 4488.324 | 4449.250 |

| Experimental CubeHash stage profile | Pi Julia ns/op | Mac Julia ns/op |
| --- | ---: | ---: |
| Blake | 378.608 | 257.509 |
| Keccak | 516.584 | 354.414 |
| CubeHash 1 | 1970.338 | 1369.822 |
| Lyra2 | 1613.906 | 1392.704 |
| Skein | 281.528 | 309.862 |
| CubeHash 2 | 2105.739 | 1358.721 |
| BMW | 382.347 | 332.249 |
| Unattributed overhead | 295.412 | 227.848 |
| Instrumented total | 7544.461 | 5603.128 |

CubeHash x2 accounts for approximately 55% of the Pi instrumented total and
49% of the Mac total, so it was selected for the next prototype. Profiling
adds timestamp calls and stage boundaries: the default actual scan medians
correspond to approximately 6883 ns/hash on Pi and 4248 ns/hash on Mac, below
the instrumented totals. The reported overhead field is only the unattributed
part; timestamp cost also falls inside stage intervals. Do not derive real
throughput by subtracting that field from the instrumented total.

### Code generation and platform correctness evidence

The Mac capture contains LLVM and native code for the concrete unified pair,
generic/specialized CubeHash, and generic/specialized Lyra2 signatures. The
Mac default pair has 74890 assembly lines, a 656-byte stack subtraction,
204 folded spills, 322 folded reloads, and six bounds-error references.
Standalone generic and specialized CubeHash both have 7804 assembly lines,
zero bounds-error references and one prologue spill/reload. Their NEON
arithmetic sequences match; pointer-load scheduling differs. They use ordinary
Advanced SIMD operations including `add`, `eor`, `shl` and `usra`.

On Mac, generic Lyra2 has 4518 assembly lines and a 128-byte frame; specialized
Lyra2 has 2515 lines and a 160-byte frame. Both have zero bounds-error
references; the specialized body includes NEON word operations while the
generic body uses scalar operations. This agrees with the initial Pi
inspection above. Final-source Pi codegen is captured separately so the old
constant-dispatch pair is not mistaken for the process-local dispatch fix.

The final-source Pi capture completed with `experimental_cubehash=0`,
`aarch64_cubehash_experiment=false`, Julia 1.13.0/LLVM 20.1.8, `-C native`,
Cortex-A76. Its clean-worktree metadata records commit `b0e1624`; the archived
prototype files at that commit were **not loaded** by the capture command.
The compiled module hash is the same `abed13f7...` shared-source hash above.

| Final default source/function | Pi native lines | Mac native lines | Pi / Mac bounds references | Pi / Mac spills; reloads | Explicit stack subtraction |
| --- | ---: | ---: | --- | --- | --- |
| unified2 words | 74466 | 74890 | 6 / 6 | 192 / 204; 301 / 322 | 656 bytes on both |
| generic CubeHash words | 7762 | 7804 | 0 / 0 | 1 / 1; 1 / 1 | none on either |
| AArch64 CubeHash words | 7762 | 7804 | 0 / 0 | 1 / 1; 1 / 1 | none on either |
| generic Lyra2 words | 4513 | 4518 | 0 / 0 | 4 / 4; 4 / 4 | 128 bytes on both |
| AArch64 Lyra2 words | 2512 | 2515 | 0 / 0 | 6 / 6; 6 / 6 | 160 bytes on both |

These numbers describe final process-local dispatch, which compiles both
CubeHash branches; the historical 43714-line, 816-byte Pi pair above used the
old constant flag. They are different source revisions, not competing CPU
measurements. The new default retains ordinary NEON arithmetic and the same
hash results. Scalar generic Lyra2 and vector AArch64 Lyra2 remain separately
inspectable on each platform. No optional crypto/AMX instruction is required
by the shared LLVM integer-vector source.

Mac correctness is verified by the successful Apple Silicon evidence run (a
historical CI run on the original repository): full `Pkg.test`, native parity,
fresh experimental fast-path/scan parity, and
production-scratch smoke all passed before capture. The complete ZIP artifact
is `11725848713`, SHA-256
`6685762698e7450a23c2d7fb89060342b725ae1f13a12efedfc7384e670b6d18`.
Its `dirty=true` records the generated untracked artifact directory, not a
modified PoW source file; the committed module hash above independently
confirms the shared source. New captures also record tracked dirtiness and
the module hash directly.

## Two-nonce ILP prototypes: rejected

The experiment constructed one LLVM kernel with two independent CubeHash
states, alternating each corresponding nonce operation. Each vector still
contains four words from one hash: this is **inter-nonce ILP with intra-nonce
SIMD**, not two nonces packed into the same SIMD vector. Stages were batched
across lanes without changing their order within each hash. All other scan
logic, targets, match order, odd tails and exhaustion handling remained the
existing production code.

A scalar compact-loop control separated the effect of code size from nonce
batching. Both controls use 16, 16 and 160 rounds, including the original
padding/finalization bits, with LLVM loop-unrolling disabled; the batched
prototype also tried manually unrolling 2, 4 and 8 rounds per iteration.

On an otherwise idle Pi, all use the official unified scan with canonical
100000/20000 arguments and five samples:

| Variant | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Matched default before prototypes | 146.131 | 145.933–146.189 |
| Scalar compact loop, 1 round | 141.157 | 140.722–141.213 |
| Two-nonce ILP, 1 round | 138.182 | 138.083–138.193 |
| Two-nonce ILP, 2 rounds | 137.316 | 136.945–137.401 |
| Two-nonce ILP, 4 rounds | 136.853 | 136.788–136.888 |
| Two-nonce ILP, 8 rounds | 136.513 | 136.491–136.533 |
| Matched default after initial prototypes | 146.070 | 145.518–146.220 |

The scalar compact kernel's real LLVM callee has 229 native lines; the two-state
callee has 360. Both have zero bounds-error references, zero folded spills or
reloads, and no stack subtraction. The actual callee was inspected, because
the Julia wrapper is only a branch. The two-state loop holds both independent
streams in NEON registers and interleaves their arithmetic, but none of these
variants improves end-to-end scans. Smaller code and available registers alone
do not establish a throughput gain. Hardware-counter tooling was unavailable
on this Pi, so no counter-based cause is claimed.

Standalone varied-vector/alias/allocation checks passed 161 assertions; the
scalar compact control and every two-state unroll variant passed all 96 scan
invariant assertions, including scalar PoW parity, independent BigInt target
comparison, odd counts and UInt32 limits. A four-state CubeHash would need all
32 NEON registers merely for its states before temporaries; the already
unprofitable two-state result provides no basis for adopting that design.
The existing unified4 baseline above still measures its actual four-lane scan.

These prototypes were rejected on Pi before considering a Mac speed claim.
They are absent from the production implementation and the final worktree.
For reproducibility, the evaluated source is archived at commit `b0e1624`
(`b0e162488286bb4f61ed411413a9d0f4cbd3afeb`) in the historical development
history, then removed by commit `43eee18` on the measurement branch. It was never part
of the production default or PR #16 implementation. Reproduce from the shared
source base with the archived file loaded explicitly into that process:

```sh
git show b0e1624:benchmark/prototypes/cubehash_ilp.jl > /tmp/mona-cubehash-ilp-prototype.jl
MONA_CUBEHASH_PROTOTYPE=scalar MONA_CUBEHASH_UNROLL=1 julia -t 1 -C native --project=. -L /tmp/mona-cubehash-ilp-prototype.jl benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified
MONA_CUBEHASH_PROTOTYPE=batch MONA_CUBEHASH_UNROLL=1 julia -t 1 -C native --project=. -L /tmp/mona-cubehash-ilp-prototype.jl benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified
```

Repeat the batch command with unroll 2, 4 or 8. The scheduling harness used
the same official `run_benchmark` warm compilation and `main` measurement as
the earlier comparison, preceded by `test/aarch64_scan.jl`; its unmeasured
warm result was discarded. No local test/compiler process ran during these
prototype measurements.

## Completed physical Pi validation

Both final-source physical Pi runs exited successfully. They ran from
measurement commit `43eee189427ddab75c1e9f7517e87f7cebd16a8a`, after removing
the rejected prototypes, with the shared PoW source hash recorded above:

```sh
julia -t 1 --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'
MONA_EXPERIMENTAL_AARCH64_CUBEHASH=1 julia -t 1 --project=. -e 'using Test, MonaCoinMiner; include("test/aarch64_fastpath.jl"); include("test/aarch64_scan.jl")'
```

The full suite passed **660/660 assertions across 103 test summaries**, ending
with `Testing MonaCoinMiner tests passed` and exit status 0. Its local log is
`/tmp/mona-aarch64-final-full-tests.log`. The separate fresh experimental
process passed **124/124 assertions**: 28 fast-path checks and 96 scan invariant
checks, with exit status 0 and log
`/tmp/mona-aarch64-experiment-parity.log`. This also verifies that the cached
module selects the flag from the current process environment.

Together with the successful Apple Silicon workflow and the separate native,
stage, production-scan and generated-code evidence above, these complete the
shared-path correctness and investigation gates for Issues #4 and #9. The
two-nonce prototypes remain rejected, and the production default is unchanged.
The final integrated repository revision is additionally checked by its normal
CI workflow; the measurement source identity is established independently of
later runtime changes as described above.

Use [the contributor instructions](aarch64.md) and the capture scripts; retain
Mac and Pi evidence separately rather than extrapolating between CPUs.

## Pi 5 four-nonce prefix call boundary (2026-10-12)

After the separate four-nonce Blake/BMW integration, one matched control changed
only `lyra2rev2_nonce4_after_blake!` from `@inline` to `@noinline`. This shares the
five scalar stages (Keccak, CubeHash, Lyra2, Skein, CubeHash) behind one call per
nonce; the four-nonce SIMD Blake and BMW stages and all dispatch semantics are
unchanged. It differs from earlier rejected boundaries around CubeHash alone
or the entire old seven-stage pipeline.

On the physical Pi 5 with Julia 1.13.0, one thread, native CPU target, and the
same copied dependency Manifest, the corrected official benchmark used 100000
iterations, 20000 warmup, five samples and the production `unified` pipeline:

The primary comparison uses fresh standalone official benchmark processes:

| Source | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Merged four-nonce baseline `a9fea60` | 156.793 | 156.738–156.808 |
| Prefix boundary `8e7a86d` | 157.039 | 156.868–157.310 |

Raw output: `/tmp/mona-four-merged-standalone.log` and
`/tmp/mona-five-stage-production-final.log`. This is a small observed median
increase of approximately 0.16%; it is not evidence of a broad performance
improvement across machines or Julia versions.

An earlier validation-plus-benchmark process recorded baseline `6fdc3ae`
156.925 kH/s (156.823–157.085) and control `679871a` 157.569 kH/s
(157.435–157.638). That historical comparison includes prior validation and
compilation work in each process. Its larger approximately 0.41% difference
is retained for context; the standalone measurements above are the primary
adoption evidence.

The control passed **349/349 assertions**: 18 independent Blake header/lane
checks, 193 BMW vector/alias/allocation checks, 12 independent complete-header
pipeline checks, 30 production batch/tail/boundary checks and 96 unified scan
invariants. Its test-plus-official-benchmark process exited 0; raw output is
`/tmp/mona-five-stage-boundary-validation.log`. The standalone benchmark command
for the same canonical measurement is:

```sh
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified
```

The standalone result remains below the 160 kH/s target. Local test compilation
timings do not establish a general compilation-time improvement. This evidence
is separate from the historical Mac/Pi investigation above; no matching Mac
performance measurement or hardware-counter cause is claimed. The prefix change was retained in PR23 after the standalone comparison and
successful Ubuntu ARM64 integration CI; new combined-source changes require
their own correctness and official benchmark checks.

## Digest-only stage publication control (2026-10-12)

With internal scratch compatibility no longer required, control `69a082c`
omitted 16 input-word and 16 final-state stores from each Lyra2 SSA invocation,
reduced its pointer ABI from five pointers to three (output/input/matrix), and
omitted 32 hash-state plus four nonce-template stores per four-nonce BLAKE batch.
The hash arithmetic, working-matrix alias order, prepared header midstate and
scalar tail paths are unchanged. Digest comparisons use the independent generic
implementations; tests now check input/alias safety and consecutive scratch/header
reuse instead of obsolete transient scratch publication.

The physical Pi validation-plus-official-benchmark run exited 0 with **840/840
assertions** (479 Lyra2, 30 BLAKE, 193 BMW, 12 complete-header hashes, 30 production
scan checks and 96 scan invariants). Using Julia 1.13.0, one thread, native CPU
target, 100000 iterations, 20000 warmup and five samples of production `unified`,
it reported **159.180 kH/s median**, range **158.512–159.196**. Raw output is
`/tmp/mona-output-only-stages-validation.log`. The preceding prefix control's
validation-plus-benchmark median was 157.569 kH/s; a separate standalone prefix
run reported 157.039, so those execution contexts are distinguished.

```sh
julia -t 1 -C native --project=. scripts/validate_output_only_stages.jl --benchmark
```

A fresh standalone official benchmark on production source `37a6a3e` recorded
159.276 kH/s median (159.197–159.312), using the same 100000/20000/five-sample
command. Raw output is `/tmp/mona-digest-only-production-final.log`.
PR25 was retained after its exact-head Ubuntu ARM64 integration CI passed;
the result remains below the subsequent 185 kH/s target. This Pi evidence does
not establish a performance improvement on another architecture.

## Mixed CubeHash/Lyra2 prototype (2026-10-12)

Prototype `4a0cfa6` overlaps one nonce's CubeHash NEON arithmetic with another
nonce's scalar Lyra2 rounds using typed LLVM loop PHIs. It performs 32 initial
Cube rounds, two Cube rounds per each of 68 Lyra rounds, then the remaining
24 Cube rounds. Both cryptographic streams remain independent. The matched
control keeps the same reordered pipeline and uses separate kernels.

Physical Pi validation-plus-official-benchmark processes each passed **300/300
assertions** (independent generic stage/matrix/alias checks, complete-header
hashes and scan invariants). With one thread, native CPU target, 100000
iterations, 20000 warmup and five samples of the corrected official `unified4`
benchmark, their results were:

| Prototype mode | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Same wiring, separate Cube/Lyra kernels | 157.232 | 156.152–157.398 |
| Mixed LLVM kernel | 177.485 | 177.281–177.508 |

This is prototype evidence in the validation-plus-benchmark context, not the
final production-source result. The clean integration removes unnecessary
scratch publication, uses a five-pointer private kernel, and enables the mixed
AArch64 batch without an environment switch. The targeted gate passed
580/580 assertions on `c5a3894`, whose `src` and `test` match clean integration
`1ab36ca`; its following official benchmark recorded 175.593 kH/s. A fresh
standalone process on `1ab36ca` recorded 176.248 kH/s median
(176.241–176.311), with Julia 1.13.0, one thread, native CPU target,
100000 iterations, 20000 warmup and five samples of production `unified`.
The standalone result is the primary production measurement; raw output is
`/tmp/mona-mixed-integration-standalone.log`. The original exact-head CI
passed full package tests (2378 pass assertions), production scan (30) and
required native reference (66). The docs-only integration head requires its
own CI conclusion, which remains pending here.
The current 185 kH/s per-thread target remains unmet. The retained stage
profiler explicitly separates Cube and Lyra and perturbs their production
coupling; it must not be interpreted as a faithful sum of the fused stage cost.

## Final wandering-row matrix write elision (2026-10-12)

Candidate `5e3fbfe` omits the destination and selected-row updates for columns
1–3 of the mixed kernel's final Lyra2 wandering row. Column 0 retains its full
ordered updates, including destination/selected-row aliases. The selected row
is fixed across those four columns; subsequent columns occupy disjoint blocks,
and final absorption reads only column 0. The next nonce initializes all rows
before reading them. Both digests, 68 Lyra rounds and 192 Cube rounds are
unchanged, while unused private matrix contents intentionally lose their old
publication semantics. The scalar tail kernel is unchanged.

The physical Pi validation-plus-official-benchmark process passed **580/580
assertions** and exited 0 (root session 8930). Its independent generic digest
oracles, input/cross-output aliases, allocation checks, poisoned scratch reuse,
complete-header references and full 4/8-batch UInt32 boundary scans remain.
The matrix oracle compares column 0 in all four rows rather than obsolete
unused column contents. The exact command, from
`/tmp/monacoinminer-final-wander-elision`, was:

```sh
julia -t 1 -C native --project=. scripts/validate_mixed_pipeline.jl --benchmark
```

No extra optimization flag or environment override was used. The driver runs
the corrected official `benchmark/pow_hashrate.jl` main with 100000 iterations,
20000 warmup, five samples and production `unified`. On Julia 1.13.0, one thread
and the Pi 5 native CPU target, its matched validation-plus-benchmark context
reported:

| Source | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Clean mixed kernel before elision `c5a3894` | 175.593 | 175.001–175.998 |
| Final-row write elision `5e3fbfe` | 177.413 | 177.233–177.458 |

Raw candidate output: `/tmp/mona-final-wander-elision-validation.log`. The
comparison supports pursuing this candidate in its original Julia 1.13.0
validation-plus-benchmark context. The source was subsequently integrated on
main `289587e` as `c717581`; its `src`, `test` and canonical hashrate benchmark
match `5e3fbfe` exactly.

After updating to Julia 1.13.1, the same physical Pi gate passed 580/580 again
and exited zero. Its following official benchmark recorded 177.379 kH/s median
(176.642–177.417), using the same command, root Manifest and exclusive CPU
window. Raw output is
`/tmp/mona-wander-output-only-julia-1.13.1-validation.log`. This remains a
validation-plus-benchmark result; the fresh standalone comparison is recorded
separately. Full integration CI is pending, and the 185 kH/s/thread target
remains unmet.

The primary Julia 1.13.1 comparison uses fresh standalone official benchmark
processes on the same physical Pi 5 and copied Manifest:

| Source | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Retained mixed main `289587e` | 176.267 | 176.154–176.392 |
| Integrated final-row elision `c717581` | 177.334 | 176.361–177.380 |

```sh
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5
```

Both use default production `unified`, one thread and native CPU target.
The observed median increase is approximately 0.61%; the sample ranges overlap,
so this is a small Pi-specific measurement rather than a general speed claim.
Raw output is `/tmp/mona-main-julia-1.13.1-standalone.log` and
`/tmp/mona-wander-output-only-julia-1.13.1-standalone.log`. Both processes exited
zero. The latest source remains below the 185 kH/s/thread target. The preceding
Julia 1.13.0 and validation-plus-benchmark results describe their separate
execution contexts and are not substituted for this standalone comparison.

## Cube/Lyra half-round interleaving (2026-10-12)

Candidate `d55930b` changes LLVM IR emission order within each of the 68 Lyra2
rounds. One independent CubeHash round follows the four column G groups, and
the second follows the four diagonal G groups. Previously both Cube rounds
followed all eight groups. Every Lyra and Cube dependency, round count, digest,
working-matrix alias order and scalar tail remains unchanged. LLVM may reorder
instructions, so this source schedule alone does not establish the hardware
cause of a speed change.

Production integration `a796d8f` is based on PR27 head `36cc0ae` and has exactly
one changed source file, `src/MixedCubeLyra.jl`. Its full `src`, `test` and
canonical hashrate benchmark match `d55930b` byte-for-byte.

On physical Pi 5, Julia 1.13.1, one thread, native CPU target and the same copied
Manifest, candidate `d55930b` passed 580/580 targeted assertions before the
corrected official benchmark:

```sh
julia -t 1 -C native --project=. scripts/validate_mixed_pipeline.jl --benchmark
```

The validation-plus-benchmark process exited zero and recorded 182.035 kH/s
median (181.981–182.138), with 100000 iterations, 20000 warmup and five samples
of production `unified`. Raw output is
`/tmp/mona-half-round-interleave-julia-1.13.1-validation.log`. This is distinct
from a fresh standalone process. The fresh standalone Julia 1.13.1 result on
clean integration `a796d8f` is the primary production measurement:

| Source | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Final-row elision `c717581` | 177.334 | 176.361–177.380 |
| Half-round interleaving `a796d8f` | 181.749 | 181.601–181.893 |

```sh
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified
```

Both use the same physical Pi, Julia version, Manifest, single thread and native
CPU target. The observed median increase is about 2.49%. Standalone candidate
output is `/tmp/mona-halfround-integration-julia-1.13.1-standalone.log`; its
process exited zero. The 182.035 validation-plus-benchmark figure retains its
separate context. Full CI remains pending, and the 185 kH/s/thread goal remains
unmet.

## Cube half-round emission between pairs of Lyra G groups

Candidate `9c41c00` splits each Cube round into its existing two halves. Within
each Lyra round, it emits a Cube half after scalar G groups 2, 4, 6 and 8,
replacing the earlier whole Cube rounds after groups 4 and 8. The intermediate
Cube operands remain live until the second half uses them. Cryptographic
arithmetic, dependencies, the 68 Lyra/192 Cube round counts, digests, matrix
aliases and tails are unchanged. This is an IR emission schedule; final
instruction scheduling still belongs to LLVM.

The integrated candidate is based on merged main `9065a9b`. Only
`src/MixedCubeLyra.jl` changes, byte-identical to `9c41c00`; existing tests and
the official hashrate benchmark are retained.

Physical Pi 5 validation on Julia 1.13.1 passed 580/580 assertions and exited
zero. The following official 100000/20000/five-sample production benchmark
recorded 183.042 kH/s median (182.812–183.287). Raw output:
`/tmp/mona-quarter-round-interleave-julia-1.13.1-validation.log`.

A fresh standalone longer official benchmark on the same Pi, Julia version,
copied Manifest, single thread and native CPU target recorded:

| Source | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Retained half-round schedule `a796d8f` | 181.781 | 181.532–181.906 |
| Quarter-interleaved schedule `9c41c00` | 183.181 | 183.115–183.404 |

```sh
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 1000000 --warmup 200000 --samples 7 --pipeline unified
```

The observed median increase is about 0.77%. Both benchmarks exited zero.
Raw output: `/tmp/mona-halfround-candidate-long-julia-1.13.1.log` and
`/tmp/mona-quarter-round-long-julia-1.13.1.log`. The fresh standalone comparison
is separate from the validation-plus-benchmark result. Integration CI and
production adoption are pending; the 185 kH/s/thread target remains unmet.

## Immutable Skein IV in the concrete hot path

Candidate `f9db5a3` adds `SKEIN512_256_IV_WORDS = Tuple(SKEIN512_256_IV)` and
changes only the eight IV reads in the concrete `Vector{UInt64}`
`skein256_u64x4_to_u64x4!` method. The original mutable IV, generic byte
implementation and AbstractVector method remain available as independent
references. The immutable tuple allows those fixed values to propagate through
the specialized Threefish calculation; generated-code evidence is needed to
attribute a measured improvement to a particular instruction change.

Stacked integration `73fe6c2` is based on the quarter-interleave PR29 head
`8d20dc1`. Its entire `src`, `test` and official hashrate benchmark match
`f9db5a3` exactly. No additional scheduling variant is included.

On physical Pi 5, Julia 1.13.1, one thread, native CPU target and the copied
Manifest, the candidate passed 580/580 targeted checks and exited zero:

```sh
julia -t 1 -C native --project=. scripts/validate_mixed_pipeline.jl --benchmark
```

The official 100000-iteration, 20000-warmup, five-sample benchmark after
validation recorded 185.008 kH/s median (184.921–185.107). Raw output is
`/tmp/mona-quarter-skein-iv-julia-1.13.1-validation.log`. This is a
validation-plus-benchmark observation. The fresh standalone longer comparison
on the same Pi, Julia 1.13.1, Manifest, single thread and native CPU target is
the primary production result:

| Source | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Quarter schedule `9c41c00` | 183.181 | 183.115–183.404 |
| Quarter plus Skein tuple `f9db5a3` | 184.904 | 184.561–184.990 |

```sh
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 1000000 --warmup 200000 --samples 7 --pipeline unified
```

The observed median increase is about 0.94%. Candidate output is
`/tmp/mona-quarter-skein-long-julia-1.13.1.log`; the process exited zero.
The 185.008 result after validation retains its different execution context;
the primary standalone median remains below the 185 kH/s/thread goal.
Integration CI is pending.

## Odd-G Cube half-round schedule reaches the measured 185 kH/s gate

Candidate `167f9a5` keeps the quarter-interleaved Cube halves and immutable Skein
IV, changing only their LLVM emission positions from Lyra G groups 2/4/6/8 to
1/3/5/7. The two Cube rounds still complete within each Lyra round, with all
independent operands retained until use. Arithmetic, dependencies, round
counts, digests, aliases, tails and dispatch are unchanged. The new source
patch is three lines in `src/MixedCubeLyra.jl` (one comment and two conditions).

Integration `0aadfbb`, stacked on PR30 head `71e2793`, has full `src`, `test`
and official hashrate benchmark byte-identical to `167f9a5`. Existing tests
are retained. Physical Pi 5 validation on Julia 1.13.1 passed 580/580 and exited
zero; its benchmark after validation recorded 185.965 kH/s
(185.591–186.115). Raw output:
`/tmp/mona-odd-quarter-skein-julia-1.13.1-validation.log`.

The fresh standalone longer comparison uses the same Pi, Julia 1.13.1, copied
Manifest, one thread and native CPU target:

| Source | Median kH/s | Min–max kH/s |
| --- | ---: | --- |
| Even-G quarter plus Skein tuple `f9db5a3` | 184.904 | 184.561–184.990 |
| Odd-G quarter plus Skein tuple `167f9a5` | 185.868 | 185.463–185.922 |

```sh
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 1000000 --warmup 200000 --samples 7 --pipeline unified
```

The observed median increase is approximately 0.52%. All seven candidate
samples exceeded 185 kH/s/thread, satisfying the physical-machine performance
gate for this source and configuration. The process exited zero; raw output:
`/tmp/mona-odd-quarter-skein-long-julia-1.13.1.log`. The validation-plus-benchmark
result remains separate. Final exact-head CI and production merge are pending,
so the overall integration goal is not declared complete here. This is Pi 5
evidence, not a claim about another machine or a cause established from IR
emission order alone.

## Cube tail and Skein fusion

The four-nonce AArch64 path now uses the shared mixed IR builder with
`fuse_skein=true`. Its first 168 Cube rounds and all 68 Lyra rounds retain the
odd-G schedule. Once the Lyra digest is available, the remaining 24 independent
Cube rounds overlap scalar Skein. Each block has 18 four-round Threefish
groups; groups whose zero-based index is not two modulo three each execute
one Cube round, for 12 rounds per block. Its two halves are emitted after
Skein mixes eight and sixteen. This distributes the tail across both blocks.
The two Skein blocks retain their key injections, tweaks and message feed-forward.

The existing five-pointer Cube/Lyra API remains available for independent tests;
the fused six-pointer API also publishes the Skein digest. All inputs are read
before result writes. Cube, Lyra and Skein output buffers are distinct, while
outputs may alias inputs. Stores retain eight-byte alignment and pointer owners
are preserved for the entire call. The production pair replaces each mixed
Cube/Lyra-plus-Skein sequence with one fused call; it has no runtime experiment
flag. Generic paths and scalar nonce tails retain their existing implementations.

The new stage tests use independent generic Cube, Lyra and Skein references,
retained matrix blocks, poisoned scratch reuse, in-place and crossed aliases,
allocation checks and a buffer-size guard. They are included in the full suite
and `scripts/validate_mixed_pipeline.jl`. The new tests and existing mixed-kernel
and complete-header tests passed 480 checks on the physical Pi 5 with Julia
1.13.1. The adopted source matches tested candidate `793f1c5`.

Screening used the official production pipeline, one thread, native CPU target,
100,000 iterations, 20,000 warmup hashes and five samples:

| Configuration | Median kH/s | Range kH/s |
| --- | ---: | ---: |
| Previous main `53b36c6` | 185.827 | 185.804–185.925 |
| Initial Cube tail/Skein fusion | 189.565 | 189.495–189.619 |
| Half-round placement, tail concentrated in early Skein groups | 189.902 | 189.835–189.950 |
| Adopted uniform 12+12 placement | 190.296 | 190.229–190.347 |

Independent Lyra G-chain reordering and omitting the intermediate Lyra output
did not improve throughput and were not adopted. The remaining Lyra output
publication preserves the measured register-allocation/code-generation behavior;
its removal was not assumed to be beneficial merely because it removes stores.
IR emission order still leaves final instruction scheduling to LLVM and the CPU.

For independent long-run confirmation, use:

```sh
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl \
  --iterations 1000000 --warmup 200000 --samples 7 --pipeline unified
```

The short results above are physical-machine screening evidence, not a claim
about CI-runner throughput or other CPUs. Full-suite CI and long-run performance
results are recorded separately in the integration pull request.

## Keccak overlapped with standalone CubeHash passes

Before this change each four-nonce batch ran two CubeHash passes per nonce pair
with no scalar partner, and all four Keccaks ran alone. A second generated
kernel, `mixed_cube_keccak` (`src/MixedCubeKeccak.jl`), runs one complete
CubeHash-256 (NEON) beside an independent scalar Keccak-256: 24 loop
iterations each run one Keccak round and eight Cube rounds. The four-nonce
batch now hides three of four Keccaks this way.

The first straight-line version (all 192 Cube rounds and 24 Keccak rounds
unrolled) compiled to about 11,000 instructions with 351 spill instructions and
made end-to-end throughput worse (188.2–188.4 kH/s). The loop form fixed code
size, but LLVM still clustered each Keccak round ahead of the Cube chain, so
little overlapped. Empty inline asm ties (`asm "", "=w,=r,0,1"`) between one
Cube vector and the latest Keccak value at every Cube half boundary keep the
streams interleaved without emitting instructions.

Kernel microbenchmark (one Cube plus one Keccak, ns per call, same process):

| Variant | ns |
| --- | ---: |
| Separate calls | 2528 |
| Loop kernel, no ties | 2407 |
| Loop kernel, ties every Cube half | 2106 |
| CubeHash alone | 1976 |

Physical Pi 5, Julia 1.13.1, one thread, `-C native`, pipeline `unified`,
100000 iterations / 20000 warmup / 5 samples, idle machine, `throttled=0x0`,
`ondemand` governor at 2.4 GHz, two alternated rounds:

| Source | Median kH/s | Range kH/s |
| --- | ---: | ---: |
| main `e1e4411` | 190.450 / 190.519 | 190.325–190.660 |
| Cube/Keccak overlap `01971c7` | 202.954 / 203.187 | 202.870–203.254 |

## Cross-batch Keccak pipelining and NEON rotation choice

Scans now software-pipeline consecutive full four-nonce batches
(`unified4_scan_batch!`): each batch computes the next batch's SIMD BLAKE into
`next_words` and hides that batch's lane-1 Keccak (`next_keccak`) under its own
last CubeHash, so all four Keccaks of a steady-state batch overlap CubeHash.

`perf stat` on the Pi 5 (attached after warm-up) showed the SIMD BLAKE and BMW
at IPC 1.8 with 45% backend stalls. Rotating 32-bit lanes with `shl` + `sri`
(`llvm.aarch64.neon.vsri`) instead of LLVM's default `shl` + `usra` reduced the
Cube+Keccak kernel from 2006 to 1861 ns per call. The same rotation, plus a
single `rev32`/`tbl` for byte-aligned BLAKE/BMW rotations, reduced SIMD BLAKE
(four lanes) from about 835 to 698 ns and BMW from about 923 to 790 ns (those
two figures were taken while other tests were running).

Same session and conditions as the previous section (idle, `throttled=0x0`,
two alternated rounds, five samples each):

| Source | Median kH/s | Range kH/s |
| --- | ---: | ---: |
| main `e1e4411` | 190.450 / 190.519 | 190.325–190.660 |
| Cube/Keccak overlap `01971c7` | 202.954 / 203.187 | 202.870–203.254 |
| Cross-batch Keccak + SRI rotations `41c7865` | 216.163 / 216.153 | 216.079–216.198 |

### Rejected after the Keccak overlap

Microbenchmarks in one process, ns per call; none was adopted:

- Two independent CubeHash streams in one kernel: 4164 vs 4145 for two single
  Cube+Keccak calls. CubeHash is throughput-bound, not latency-bound.
- Keccak inside the Lyra kernel's first 24 rounds: 3988 vs 3115 (+873),
  versus about +130 when paired with CubeHash.
- Scalar BLAKE inside the Cube+Keccak kernel: +277 per call, above the SIMD
  BLAKE cost per nonce.
- Multiply-based left shifts for Cube rotations: 2779–2958 vs 2658.
- TBL instead of EXT/REV64 for Cube swaps: 2057–2142 vs 2007.
- Rotation-first emission order inside Cube halves: no change.
- Fused BLAKE+BMW function, and 8-lane BMW: slower (register pressure).
- Unrolling the Lyra kernel loops x2 / fully: 2537 / 3896 vs 2440.
- Reusing absorbed Lyra matrix words instead of reloading: 2766 vs 2544
  (longer live ranges spill).
- Removing the 24 full Lyra rounds from the Lyra kernel (timing-only probe)
  did not reduce its time, so moving them elsewhere would not help.
