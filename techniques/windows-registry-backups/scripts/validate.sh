#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo check --all-targets --locked
cargo test --all-targets --locked
../../scripts/techniques.py validate windows-registry-backups
cargo build --release --all-targets --locked
