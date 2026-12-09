#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Building release binary (opt-level=z, LTO, strip)..."
cargo build --release

echo ""
echo "==> [2/4] Running crypto, Monero scanning, domain, and signing microbenchmarks..."
cargo bench --bench core_bench

echo ""
echo "==> [3/4] Running SQLite WAL storage & transactional Outbox benchmarks..."
cargo bench --bench storage_bench

echo ""
echo "==> [4/4] Running binary footprint, cold-start, RSS, and end-to-end HTTP benchmarks..."
cargo bench --bench http_bench
