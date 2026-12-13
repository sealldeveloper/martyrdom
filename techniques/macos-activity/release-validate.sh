#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
if [[ -n "${POSTMORTEM_MACOS_ACTIVITY_CORPUS:-}" ]]; then
  cargo test --locked --test live_corpus -- --nocapture
fi
