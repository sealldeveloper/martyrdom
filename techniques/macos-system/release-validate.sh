#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if cargo fmt --version >/dev/null 2>&1; then
  cargo fmt --check
else
  echo "cargo fmt unavailable; skipped" >&2
fi
if cargo clippy --version >/dev/null 2>&1; then
  cargo clippy --all-targets -- -D warnings
else
  RUSTFLAGS="-D warnings" cargo check --all-targets
fi
cargo test --all-targets
cargo test --doc
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
RUSTFLAGS="-D warnings" cargo build --release --all-targets
python3 ../../scripts/techniques.py validate macos-system
python3 - <<'PY'
import json, pathlib
from jsonschema import Draft202012Validator
root=pathlib.Path('.')
manifest=json.loads((root/'technique.json').read_text())
for output in manifest['outputs']:
    schema=json.loads((root/'schemas'/f'{output}.v1.json').read_text())
    Draft202012Validator.check_schema(schema)
contract=json.loads((root/'expected/artifact-contract.json').read_text())
assert contract['outputs'] == manifest['outputs']
PY
fixture="$(pwd)/fixtures/SystemVersion.plist"
printf '%s\n' \
  '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"smoke","config":{}}' \
  "{\"type\":\"input\",\"input_id\":\"system\",\"staged_path\":\"$fixture\",\"metadata\":{\"source_path\":\"/System/Library/CoreServices/SystemVersion.plist\"}}" \
  '{"type":"finish"}' \
  | target/release/postmortem-macos-system \
  | python3 -c 'import json,sys; f=[json.loads(x) for x in sys.stdin if x.strip()]; assert any(x.get("type")=="artifact" and x["artifact"]["type"]=="os.system_info" for x in f); assert any(x.get("type")=="complete" for x in f)'
python3 - <<'PY'
import json, pathlib, subprocess
from jsonschema import Draft202012Validator
root=pathlib.Path.cwd()
frames=[{'type':'start','protocol':'postmortem.plugin/v1','run_id':'dock-smoke','config':{}},
        {'type':'input','input_id':'dock','staged_path':str(root/'fixtures/dock.plist'),'metadata':{'source_path':'/Users/fixture/Library/Preferences/com.apple.dock.plist'}},
        {'type':'finish'}]
result=subprocess.run([str(root/'target/release/postmortem-macos-system')], input=''.join(json.dumps(f)+'\n' for f in frames), text=True, capture_output=True, check=True)
frames=[json.loads(line) for line in result.stdout.splitlines() if line.strip()]
artifacts=[f['artifact'] for f in frames if f.get('type')=='artifact']
assert [a['type'] for a in artifacts].count('os.dock_item') == 3
assert [a['type'] for a in artifacts].count('os.application_trace') == 2
for artifact in artifacts:
    schema=root/'schemas'/f"{artifact['type']}.v1.json"
    Draft202012Validator(json.loads(schema.read_text())).validate(artifact)
    assert 'timestamp' not in artifact
assert any(f.get('type')=='complete' for f in frames)
print('Dock synthetic protocol/schema validation passed: tiles=3 traces=2')
PY
echo "macOS system release validation passed"
