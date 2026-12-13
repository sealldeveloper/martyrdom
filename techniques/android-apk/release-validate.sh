#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
python3 -m json.tool technique.json >/dev/null
for schema in schemas/*.json; do python3 -m json.tool "$schema" >/dev/null; done
cargo check --all-targets --locked
cargo test --locked
if [[ -n "${POSTMORTEM_ANDROID_APK_CORPUS:-}" ]]; then
  cargo test --locked --test live_corpus -- --ignored --nocapture
fi
