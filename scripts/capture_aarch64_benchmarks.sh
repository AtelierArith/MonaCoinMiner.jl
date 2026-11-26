#!/usr/bin/env bash
set -euo pipefail

# Execute only on an otherwise idle machine after correctness tests pass.
# All throughput measurements use the repository's canonical scan benchmark.
if [[ $# != 1 ]]; then
    echo "usage: scripts/capture_aarch64_benchmarks.sh OUTPUT_DIR" >&2
    exit 2
fi
repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
mkdir -p -- "$1"
capture_dir=$(cd -- "$1" && pwd)
cd -- "$repo_dir"
julia -t 1 -C native --project=. scripts/capture_aarch64_codegen.jl "$capture_dir/default-codegen"
for pipeline in unified unified4 cpuminer_julia; do
    julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline "$pipeline" > "$capture_dir/$pipeline.txt"
done
julia -t 1 -C native --project=. benchmark/pow_stage_profile.jl --iterations 20000 --pipeline unified > "$capture_dir/stages-unified.txt"
MONA_EXPERIMENTAL_AARCH64_CUBEHASH=1 julia -t 1 -C native --project=. scripts/capture_aarch64_codegen.jl "$capture_dir/experimental-codegen"
MONA_EXPERIMENTAL_AARCH64_CUBEHASH=1 julia -t 1 -C native --project=. benchmark/pow_hashrate.jl --iterations 100000 --warmup 20000 --samples 5 --pipeline unified > "$capture_dir/unified-experimental-cubehash.txt"
MONA_EXPERIMENTAL_AARCH64_CUBEHASH=1 julia -t 1 -C native --project=. benchmark/pow_stage_profile.jl --iterations 20000 --pipeline unified > "$capture_dir/stages-experimental-cubehash.txt"
