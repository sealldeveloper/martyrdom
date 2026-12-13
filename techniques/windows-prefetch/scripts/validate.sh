#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

if cargo fmt --version >/dev/null 2>&1; then
    cargo fmt --check
else
    echo "cargo-fmt is not installed; formatting check skipped" >&2
fi
cargo test
if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --all-targets -- -D warnings
else
    echo "cargo-clippy is not installed; running compiler warnings as errors instead" >&2
    RUSTFLAGS="-D warnings" cargo check --all-targets
fi
cargo build --release

python3 - <<'PY'
import json
from pathlib import Path
root = Path.cwd()
manifest = json.loads((root / "technique.json").read_text())
assert manifest["protocol"] == "postmortem.plugin/v1"
assert manifest["id"] == "org.postmortem.windows.prefetch"
assert "os.prefetch_execution" in manifest["outputs"]
assert "os.program_execution" in manifest["outputs"]
assert any(s.get("extension") == "pf" and s.get("pathContains") == "/Windows/Prefetch/" for s in manifest["selectors"])
json.loads((root / "schemas/os.prefetch_execution.v1.json").read_text())
PY

corpus="${POSTMORTEM_WINDOWS_CORPUS:-/tmp/postmortem-windows-corpus}"
if [[ -d "$corpus" && -f "$corpus/manifest.json" ]]; then
    tmp_in="$(mktemp)"
    tmp_out="$(mktemp)"
    trap 'rm -f "$tmp_in" "$tmp_out"' EXIT
    python3 - "$corpus" >"$tmp_in" <<'PY'
import glob, json, os, sys
corpus = sys.argv[1]
print(json.dumps({"type":"start","protocol":"postmortem.plugin/v1","run_id":"release-validation","config":{}}))
files = sorted(glob.glob(os.path.join(corpus, "Windows__Prefetch__*.pf")))
for index, path in enumerate(files):
    source = "/Windows/Prefetch/" + os.path.basename(path).split("__")[-1]
    print(json.dumps({"type":"input","input_id":str(index),"staged_path":path,"metadata":{"source_path":source}}))
print(json.dumps({"type":"finish"}))
PY
    target/release/postmortem-windows-prefetch <"$tmp_in" >"$tmp_out"
    python3 - "$tmp_out" "$root/expected/e01-release-validation.json" "$corpus" <<'PY'
import hashlib, json, sys
frames = [json.loads(line) for line in open(sys.argv[1])]
assert not [frame for frame in frames if frame["type"] in ("error", "warning")], frames
artifacts = [frame["artifact"] for frame in frames if frame["type"] == "artifact"]
expected = json.load(open(sys.argv[2]))["results"]
assert len(artifacts) == len(expected) == 5
by_name = {artifact["attributes"]["executableName"]: artifact for artifact in artifacts}
for item in expected:
    basename = item["source"].rsplit("/", 1)[-1]
    extracted = sys.argv[3] + "/Windows__Prefetch__" + basename
    assert hashlib.sha256(open(extracted, "rb").read()).hexdigest() == item["sha256"]
    name = basename.split("-", 1)[0]
    artifact = by_name[name]
    attrs = artifact["attributes"]
    assert attrs["formatVersion"] == item["formatVersion"]
    assert attrs["runCount"] == item["runCount"]
    assert artifact["timestamp"] == item["lastRunUtc"]
    assert len(attrs["referencedFiles"]) == item["referencedFileCount"]
    assert len(attrs["volumes"]) == item["volumeCount"]
print("validated 5 allocated E01 Prefetch files with zero warnings")
PY
else
    echo "E01 corpus not present at $corpus; unit and fixture validation completed" >&2
fi
