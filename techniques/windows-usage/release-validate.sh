#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

python3 - <<'PY'
import json
from pathlib import Path
manifest = json.loads(Path("technique.json").read_text())
assert manifest["id"] == "org.postmortem.windows.usage"
assert manifest["executable"] == ["postmortem-windows-usage"]
assert manifest["network"] is False
assert set(manifest["outputs"]) == {
    "os.resource_usage",
    "os.timeline_activity",
    "os.network_usage",
    "os.application_usage",
    "os.user_access_logging",
}
for selector in manifest["selectors"]:
    assert "pathContains" in selector or (
        selector.get("sourceRootOnly") is True
        and selector.get("sourceRootMaxDepth", 99) <= 3
    )
json.loads(Path("expected/artifact-contract.json").read_text())
print("manifest and expected contract valid")
PY

if cargo --list | grep -q '^    fmt '; then
  cargo fmt -- --check
else
  echo "cargo-fmt unavailable; formatting check skipped"
fi
if cargo --list | grep -q '^    clippy '; then
  cargo clippy --all-targets -- -D warnings
else
  echo "cargo-clippy unavailable; lint check skipped"
fi
cargo test --all-targets --offline --locked -j1
cargo build --release --offline --locked -j1
