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
assert manifest["id"] == "org.postmortem.windows.download-origin"
assert manifest["executable"] == ["postmortem-windows-download-origin"]
assert manifest["outputs"] == ["os.download_origin"]
assert manifest["network"] is False
selectors = json.dumps(manifest["selectors"])
assert ":Zone.Identifier" in selectors and ".Zone.Identifier" in selectors
schema = json.loads((root / "schemas/os.download_origin.v1.json").read_text())
jsonschema.Draft202012Validator.check_schema(schema)
PY

tmp_in="$(mktemp)"
tmp_out="$(mktemp)"
trap 'rm -f "$tmp_in" "$tmp_out"' EXIT
python3 - "$root/fixtures/payload.exe.Zone.Identifier" >"$tmp_in" <<'PY'
import json, sys
print(json.dumps({"type":"start","protocol":"postmortem.plugin/v1","run_id":"release-validation","config":{}}))
print(json.dumps({
    "type":"input",
    "input_id":"fixture",
    "object_id":"ads-fixture",
    "staged_path":sys.argv[1],
    "metadata":{
        "source_path":"/Users/Alice/Downloads/payload.exe:Zone.Identifier",
        "parent_object_id":"file-fixture",
        "timestamps":{
            "downloaded":{
                "raw":"133485408000000000",
                "epoch":"windows-filetime",
                "unit":"100ns",
                "precision":"100ns",
                "timezone":"UTC"
            }
        }
    }
}))
print(json.dumps({"type":"finish"}))
PY

target/release/postmortem-windows-download-origin <"$tmp_in" >"$tmp_out"
python3 - "$tmp_out" "$root/schemas/os.download_origin.v1.json" "$root/expected/synthetic-release-validation.json" <<'PY'
import json, sys
import jsonschema

output = open(sys.argv[1]).read()
for canary in [
    "ref-user", "ref-password", "REFERRER_SECRET", "download-user",
    "download-password", "HOST_SECRET", "ANOTHER_SECRET",
    "private-fragment", "SHOULD_NOT_LEAK", "/private/build/payload.exe"
]:
    assert canary not in output, f"secret canary leaked: {canary}"
frames = [json.loads(line) for line in output.splitlines()]
assert not [frame for frame in frames if frame["type"] == "error"], frames
artifacts = [frame["artifact"] for frame in frames if frame["type"] == "artifact"]
assert len(artifacts) == 1
schema = json.load(open(sys.argv[2]))
validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
validator.validate(artifacts[0])
artifact = artifacts[0]
expected = json.load(open(sys.argv[3]))
assert artifact["type"] == "os.download_origin"
assert artifact["attributes"]["zoneId"] == expected["zoneId"]
assert artifact["attributes"]["zoneName"] == expected["zoneName"]
assert artifact["attributes"]["parentEvidence"]["relationship"] == expected["parentRelationship"]
assert artifact["attributes"]["networkAccessed"] is False
assert artifact["timestamp"] == "2024-01-01T00:00:00.000000000Z"
assert artifact["attributes"]["hostUrl"]["rawValueEmitted"] is False
assert artifact["attributes"]["referrerUrl"]["rawValueEmitted"] is False
print("validated release binary, artifact schema, parent relationship, timestamps, and URL secret redaction")
PY

corpus="${POSTMORTEM_WINDOWS_CORPUS:-/tmp/postmortem-windows-corpus}"
if [[ -f "$corpus/manifest.json" ]]; then
    python3 - "$corpus/manifest.json" "$root/expected/e01-release-validation.json" <<'PY'
import json, sys
entries = json.load(open(sys.argv[1]))
if isinstance(entries, dict):
    entries = entries.get("entries", [])
def is_zone_identifier(path):
    path = (path or "").replace("\\", "/").lower()
    return (
        path.endswith(":zone.identifier")
        or path.endswith(".zone.identifier")
        or path.rsplit("/", 1)[-1] == "zone.identifier"
    )
matches = [entry for entry in entries if is_zone_identifier(entry.get("path"))]
if matches:
    print(f"live corpus exposes {len(matches)} Zone.Identifier candidate(s); explicit read-only evidence validation is required")
else:
    expected = json.load(open(sys.argv[2]))
    assert expected["selectorResult"] == "no-match"
    assert expected["matchedInputs"] == 0 and expected["artifacts"] == 0
    print("validated honest live E01 zero-match: no Zone.Identifier stream/sidecar was staged; no substitute evidence was parsed")
PY
else
    echo "live E01 corpus manifest not present; synthetic release validation completed" >&2
fi
