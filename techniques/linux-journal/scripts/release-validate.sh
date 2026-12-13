#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
cargo test --manifest-path "$root/techniques/linux-journal/Cargo.toml"
python3 "$root/scripts/techniques.py" validate "$root/techniques/linux-journal"
