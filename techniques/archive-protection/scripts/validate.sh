#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
python3 -m json.tool technique.json >/dev/null
python3 -m json.tool schemas/analysis.archive_protection.v1.json >/dev/null
python3 -m json.tool fixtures/expected-classifications.json >/dev/null
cargo check --all-targets --locked
cargo test --all-targets --locked
