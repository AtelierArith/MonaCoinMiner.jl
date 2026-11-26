# MonaCoinMiner.jl

A Julia CPU miner for MonaCoin's Lyra2REv2 proof of work. It speaks plain TCP
Stratum, with VIP Pool interoperability, and uses a Pure Julia production path.
The stage order is BLAKE-256 → Keccak-256 → CubeHash-256 → Lyra2 →
Skein-512-256 → CubeHash-256 → BMW-256.

Japanese documentation: [README.md](README.md)

## Install and test

Use the latest stable Julia release on 64-bit Linux or macOS. CI runs on
Ubuntu x86_64 and ARM64 with the latest stable Julia release.
Raspberry Pi 5 requires a 64-bit OS and local verification; hosted ARM CI is not a
Pi 5 performance measurement. Previous cross-platform validation is recorded in the [AArch64 investigation](docs/aarch64-investigation.md).

```sh
git clone https://github.com/AtelierArith/MonaCoinMiner.jl.git
cd MonaCoinMiner.jl
julia --project=. -e 'using Pkg; Pkg.instantiate()'
julia -t 2 --project=. -e 'using Pkg; Pkg.test(test_args=["runtests.jl"])'
julia --project=. scripts/validate_scan_kernel.jl
```

The tests use fixed hash vectors and local loopback Stratum fixtures. They do not
connect to a pool. JSON, SIMD and StaticArrays are Julia dependencies. Algorithm
checks use 686 external seven-stage vectors and a readable test-only Julia
reference; see [correctness verification](test/reference/README.md).

## Run on an authorized pool

Set your own pool and worker credentials before running. The library has no
built-in pool defaults: `MonaCoinMiner.main` requires the host, port, username,
and password from CLI options or environment variables. Start the miner from the
project environment:

```sh
export MONA_MINER_HOST='your-authorized-pool.example'
export MONA_MINER_PORT='8888'
export MONA_MINER_USERNAME='your-account.worker'
read -r -s -p 'Pool password: ' MONA_MINER_PASSWORD
export MONA_MINER_PASSWORD
julia -C native -t auto --project=. -e 'using MonaCoinMiner; MonaCoinMiner.main()'
unset MONA_MINER_PASSWORD
```

Do not commit credentials or paste them into issue reports. Environment variables
avoid putting a password directly into shell history or command-line arguments;
processes with sufficient access can still inspect them. Plain TCP Stratum has no
transport encryption or authenticated server identity. Use a trusted network or a
separately configured secure tunnel. Mining consumes sustained CPU and power.

| CLI option | Environment variable | Default |
| --- | --- | --- |
| `--host` | `MONA_MINER_HOST` | required |
| `--port` | `MONA_MINER_PORT` | required |
| `--username` | `MONA_MINER_USERNAME` | required |
| `--password` | `MONA_MINER_PASSWORD` | required |
| `--reconnect-delay` | `MONA_MINER_RECONNECT_DELAY` | `5.0` seconds |

CLI options override environment variables. `MonaCoinMiner.load_config` and
`MonaCoinMiner.main` require host, port, username, and password from one of those
sources. CPU worker
count comes from Julia's `-t` flag. Stop with Ctrl-C. Pool-specific extensions
and profitability are outside this project's guarantees.

## Benchmarks

Use the benchmark script, rather than instrumenting the miner entry point, for PoW throughput:

```sh
julia -t 1 --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5
julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified2
julia --project=. benchmark/pow_stage_profile.jl --iterations 20000
```

Production and an omitted benchmark `--pipeline` use `unified`. On AArch64,
this internally batches four nonces through SIMD Blake and BMW, and overlaps
independent CubeHash with Lyra2, Skein and Keccak work through Julia-generated
LLVM IR, with scalar tails; other architectures retain two-way scans. The backend remains Pure Julia.
For the older two-way comparison use `--pipeline unified2`. An explicit
`--pipeline default` selects the older `ScanScratch2Way` implementation instead.
Other comparison paths are `unified4`, `hybrid`, `word`, and `cpuminer_julia`.
The `cpuminer_julia` path is Pure Julia code following the reference stage sequence.
See [developer instructions](docs/development.md) for commands and reproducibility details.

## License

Copyright (c) 2026 Satoshi Terasaki and contributors. Original project code is
licensed under the GNU General Public License, version 3 or (at your option) any
later version (**GPL-3.0-or-later**), without warranty. See [LICENSE](LICENSE).
Third-party notices and their original terms are preserved separately in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [REFERENCES.md](REFERENCES.md).
