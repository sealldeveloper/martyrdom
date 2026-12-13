#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd -- "$ROOT/../.." && pwd)"

python3 - "$ROOT/technique.json" "$REPO/techniques/manifest.schema.json" <<'PY'
import json
import pathlib
import sys
manifest = json.loads(pathlib.Path(sys.argv[1]).read_text())
schema = json.loads(pathlib.Path(sys.argv[2]).read_text())
assert manifest["protocol"] == "postmortem.plugin/v1"
assert manifest["id"] == "org.postmortem.windows.event-logs"
assert manifest["network"] is False
try:
    import jsonschema
except ImportError:
    print("jsonschema unavailable; basic manifest checks passed")
else:
    jsonschema.Draft202012Validator(schema).validate(manifest)
    print("manifest schema validation passed")
PY

cargo test --locked --manifest-path "$ROOT/Cargo.toml" --no-fail-fast
cargo build --release --locked --manifest-path "$ROOT/Cargo.toml"

if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --locked --manifest-path "$ROOT/Cargo.toml" --all-targets -- -D warnings
else
    echo "cargo-clippy unavailable; skipped"
fi
if cargo fmt --version >/dev/null 2>&1; then
    cargo fmt --manifest-path "$ROOT/Cargo.toml" -- --check
else
    echo "cargo-fmt unavailable; skipped"
fi

if [[ -n "${EVTX_CORPUS:-}" ]]; then
    python3 "$ROOT/tools/validate_corpus.py" \
        "$EVTX_CORPUS" \
        "$ROOT/target/release/postmortem-windows-event-logs"
else
    echo "EVTX_CORPUS is unset; live corpus validation skipped"
fi
