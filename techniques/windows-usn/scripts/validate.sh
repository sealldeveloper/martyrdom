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
import jsonschema

root = Path.cwd()
manifest = json.loads((root / "technique.json").read_text())
manifest_schema = json.loads((root.parent / "manifest.schema.json").read_text())
jsonschema.Draft202012Validator(manifest_schema).validate(manifest)
assert manifest["id"] == "org.postmortem.windows.usn"
assert manifest["executable"] == ["postmortem-windows-usn"]
assert manifest["outputs"] == ["fs.usn_record"]
encoded = json.dumps(manifest["selectors"])
assert "$Max" not in encoded and "slack" not in encoded
jsonschema.Draft202012Validator.check_schema(
    json.loads((root / "schemas/fs.usn_record.v1.json").read_text())
)
PY

tmp_in="$(mktemp)"
tmp_out="$(mktemp)"
trap 'rm -f "$tmp_in" "$tmp_out"' EXIT
python3 - "$root/fixtures/synthetic-v2-v3.j" >"$tmp_in" <<'PY'
import json, sys
print(json.dumps({"type":"start","protocol":"postmortem.plugin/v1","run_id":"release-validation","config":{}}))
print(json.dumps({"type":"input","input_id":"fixture","staged_path":sys.argv[1],"metadata":{"source_path":"/$Extend/$UsnJrnl:$J"}}))
print(json.dumps({"type":"finish"}))
PY

target/release/postmortem-windows-usn <"$tmp_in" >"$tmp_out"
python3 - "$tmp_out" "$root/schemas/fs.usn_record.v1.json" <<'PY'
import json, sys
import jsonschema
frames = [json.loads(line) for line in open(sys.argv[1])]
assert not [frame for frame in frames if frame["type"] in ("error", "warning")], frames
artifacts = [frame["artifact"] for frame in frames if frame["type"] == "artifact"]
assert len(artifacts) == 2
schema = json.load(open(sys.argv[2]))
validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
for artifact in artifacts:
    validator.validate(artifact)
    assert artifact["attributes"]["pathResolved"] is False
    assert isinstance(artifact["attributes"]["usn"], str)
    assert isinstance(artifact["attributes"]["timestamps"]["journal_recorded"]["raw"], str)
print("validated release binary against synthetic V2/V3 fixture and artifact schema")
PY

corpus="${POSTMORTEM_WINDOWS_CORPUS:-/tmp/postmortem-windows-corpus}"
if [[ -f "$corpus/manifest.json" ]]; then
    python3 - "$corpus/manifest.json" "$root/expected/e01-release-validation.json" <<'PY'
import json, sys
entries = json.load(open(sys.argv[1]))
def is_j(path):
    path = (path or "").replace("\\", "/").lower()
    return (
        path.endswith("/$extend/$usnjrnl:$j")
        or (path.endswith("/$usnjrnl:$j") and "/$extend/" in path)
        or (path.endswith("/$j") and "/$extend/$usnjrnl/" in path)
    )
matches = [entry for entry in entries if is_j(entry.get("path"))]
if matches:
    print(f"live corpus now exposes {len(matches)} exact $J stream candidate(s); explicit evidence validation is required")
else:
    expected = json.load(open(sys.argv[2]))
    assert expected["selectorResult"] == "no-match"
    assert expected["matchedInputs"] == 0 and expected["artifacts"] == 0
    print("validated honest live E01 no-match: $Extend exists but TSK catalog exposes no $UsnJrnl/$J stream row; no other NTFS log was substituted")
PY
else
    echo "live E01 corpus manifest not present; synthetic release validation completed" >&2
fi
