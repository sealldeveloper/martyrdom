#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if cargo fmt --version >/dev/null 2>&1; then cargo fmt --check; else echo "rustfmt unavailable; skipping format gate" >&2; fi
cargo test --locked
if cargo clippy --version >/dev/null 2>&1; then cargo clippy --all-targets --locked -- -D warnings; else echo "clippy unavailable; skipping lint gate" >&2; fi
if [[ -n "${POSTMORTEM_MACOS_KEYCHAIN_CORPUS:-}" ]]; then
  cargo test --locked --test live_corpus -- --nocapture
fi
