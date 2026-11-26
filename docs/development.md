# Development and verification

## Architecture

`src/MonaCoinMiner.jl` implements PoW stages, scratch storage, header construction,
scan dispatch, configuration and the entry point. `src/MinerRuntime.jl` manages
workers and job scanning; `src/StratumClient.jl` handles the Stratum transport.
`MonaCoinMiner.main` starts the pool client. Benchmark modules are also imported by tests to
check their helpers, without starting their command-line benchmark entry points.

## Local checks

From the repository root, instantiate once and run both thread configurations:

```sh
julia --project=. -e 'using Pkg; Pkg.instantiate()'
julia -t 1 --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'
julia -t 2 --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'
julia --project=. scripts/validate_scan_kernel.jl
```

No external pool is contacted by these commands. Loopback sockets test RPC
serialization and runtime behavior. The separate scan check exercises the actual
`init_worker_scan_scratch()` / `scan_nonce_range!` dispatch with target filtering
and nonce overflow, using three hashes rather than sustained mining.

The test suite also runs `Aqua.test_all(MonaCoinMiner)` from `test/aqua.jl`
to check method ambiguities, exports, type parameters, dependency declarations,
type piracy and persistent tasks. Aqua is a test-only dependency.

CI runs these deterministic checks on `ubuntu-24.04` (x86_64) and
`ubuntu-24.04-arm` (ARM64), with Julia version `1` selecting the latest stable
release. Each job covers Pure Julia tests and the production scan. The runner
label is documented by
[GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
CI artifacts record Julia, CPU/architecture and canonical benchmark configuration;
there is no host-independent H/s gate and no CI mining benchmark.

Mac and Pi performance evidence is collected manually on an otherwise idle host,
after full correctness checks. The capture script records machine
code, exact host metadata and benchmark results:

```sh
bash scripts/capture_aarch64_benchmarks.sh artifacts/aarch64
```

There is no Mac GitHub Actions workflow. Historical Mac, x86_64 and older-Julia
validation remains recorded in the [AArch64 investigation](aarch64-investigation.md);
it does not describe the current CI configuration.

Formatting is currently manual: match surrounding Julia style and keep diffs
focused. A JuliaFormatter gate is deferred until the entire baseline is normalized
with a pinned formatter configuration, so unrelated formatting churn does not
obscure correctness work.

## Algorithm correctness

See [the readable reference and external corpus](../test/reference/README.md).
The normal test suite compares every stage against 686 externally generated
fixtures, then checks the production scanners against the allocating reference.
The reference imports no production helpers. Expected data is checked in; CI
never builds or loads an external C implementation. For a focused run:

```sh
julia -t 1 --project=. test/pow_correctness.jl
```

Keep the reference readable and preserve the independent source of expected
values. For optimized changes, document the equivalence argument and retain
coverage of tails, aliasing, scratch reuse and nonce boundaries. Review fixture
changes separately from fixes to the implementation under test.

## Performance workflow

Before making a performance claim, run full tests and this canonical command:

```sh
julia -t 1 --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000
```

Record the commit, exact command, Julia version, CPU/OS/architecture, thread count,
pipeline, warmup, samples and output. Compare on the same otherwise idle host;
avoid running concurrent tests or benchmarks. Output includes `threads`,
`iterations`, `warmup`, `H/s` and `kH/s`; multiple samples report distribution data.
Use `--samples 5` for repeat measurements when assessing small differences.

For whole-pipeline comparisons and per-stage Julia diagnostics:

```sh
julia -t 1 --project=. benchmark/pow_hashrate.jl --iterations 50000 --warmup 10000 --pipeline cpuminer_julia
julia --project=. benchmark/pow_stage_profile.jl --iterations 20000
```

Compare `total_ns` first, then stage differences. Inspect Julia `code_native`
output for the actual hot signatures before rewriting a stage.
The `default` benchmark pipeline is a named legacy comparison path; it is not an
alias for the runtime's `unified` default. Two-way scratch naming alone does not
prove SIMD across nonces. See [AArch64 verification](aarch64.md) for platform work.

## Licensing and contributions

Contributions to original project code use GPL-3.0-or-later. Keep upstream notices
when copying or adapting code, identify exact source revisions and file-level
licenses, and update the provenance matrix and third-party notices. A reference
link or license summary does not replace mandatory verbatim notices. The root
project license does not relicense upstream files. See [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

Every original Julia source file starts with
`# SPDX-License-Identifier: GPL-3.0-or-later` and the project copyright line.
The root `LICENSE` is the unmodified GPL version 3 text; the or-later grant comes
from these file headers, `Project.toml`, and the README, not from the license
text itself. Files carrying upstream notices keep them in addition to the SPDX
line.
