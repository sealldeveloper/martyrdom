#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if cargo fmt --version >/dev/null 2>&1; then
  cargo fmt --check
else
  echo "cargo fmt unavailable; skipped" >&2
fi
if cargo clippy --version >/dev/null 2>&1; then
  cargo clippy --locked --all-targets -- -D warnings
else
  RUSTFLAGS="-D warnings" cargo check --locked --all-targets
fi
cargo test --locked --all-targets
cargo test --locked --doc
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
RUSTFLAGS="-D warnings" cargo build --locked --release --all-targets
python3 ../../scripts/techniques.py validate macos-pim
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

fixture="$(pwd)/fixtures/Calendar Cache"
printf '%s\n' \
  '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"smoke","config":{}}' \
  "{\"type\":\"input\",\"input_id\":\"calendar\",\"staged_path\":\"$fixture\",\"metadata\":{\"source_path\":\"/Users/fixture/Library/Calendars/Calendar Cache\"}}" \
  '{"type":"finish"}' \
  | target/release/postmortem-macos-pim \
  | python3 -c 'import json,sys; f=[json.loads(x) for x in sys.stdin if x.strip()]; assert sum(x.get("type")=="artifact" for x in f)==3; assert any(x.get("type")=="complete" for x in f)'

live_root="${HOME}/Documents/CTFs/26-icc/an-apple-adventure/tmp/student/Library"
contacts="$live_root/Application Support/AddressBook/AddressBook-v22.abcddb"
calendar="$live_root/Calendars/Calendar Cache"
if [[ -f "$contacts" ]]; then
  printf '%s\n' \
    '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"live-contacts","config":{}}' \
    "{\"type\":\"input\",\"input_id\":\"contacts\",\"staged_path\":\"$contacts\",\"metadata\":{\"source_path\":\"/Users/student/Library/Application Support/AddressBook/AddressBook-v22.abcddb\"}}" \
    '{"type":"finish"}' \
    | target/release/postmortem-macos-pim \
    | python3 -c 'import json,sys; f=[json.loads(x) for x in sys.stdin if x.strip()]; assert any(x.get("type")=="artifact" and x["artifact"]["type"]=="communications.contact" for x in f); assert any(x.get("type")=="complete" for x in f)'
fi
if [[ -f "$calendar" ]]; then
  printf '%s\n' \
    '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"live-calendar","config":{}}' \
    "{\"type\":\"input\",\"input_id\":\"calendar\",\"staged_path\":\"$calendar\",\"metadata\":{\"source_path\":\"/Users/student/Library/Calendars/Calendar Cache\"}}" \
    '{"type":"finish"}' \
    | target/release/postmortem-macos-pim \
    | python3 -c 'import json,sys; f=[json.loads(x) for x in sys.stdin if x.strip()]; assert any(x.get("type")=="complete" for x in f); assert not any(x.get("type")=="error" for x in f)'
fi

echo "macOS PIM release validation passed"
