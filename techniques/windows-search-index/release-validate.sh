#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if cargo fmt --version >/dev/null 2>&1; then cargo fmt --check; else echo "cargo fmt unavailable; skipped" >&2; fi
if cargo clippy --version >/dev/null 2>&1; then cargo clippy --locked --all-targets -- -D warnings; else RUSTFLAGS="-D warnings" cargo check --locked --all-targets; fi
cargo test --locked --all-targets
cargo test --locked --doc
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
RUSTFLAGS="-D warnings" cargo build --locked --release --all-targets
python3 ../../scripts/techniques.py validate windows-search-index
python3 - <<'PY'
import json,pathlib
from jsonschema import Draft202012Validator
root=pathlib.Path('.')
manifest=json.loads((root/'technique.json').read_text())
for output in manifest['outputs']:
 schema=json.loads((root/'schemas'/f'{output}.v1.json').read_text()); Draft202012Validator.check_schema(schema)
assert json.loads((root/'expected/artifact-contract.json').read_text())['artifactType']==manifest['outputs'][0]
PY
python3 - <<'PY'
import json,pathlib,subprocess,os
root=pathlib.Path.cwd(); db=root/'fixtures/Windows.db'
def run(path):
 companions=[str(pathlib.Path(str(path)+s)) for s in ('-wal','-shm') if pathlib.Path(str(path)+s).is_file()]
 frames=[{"type":"start","protocol":"postmortem.plugin/v1","run_id":"smoke","config":{}},{"type":"input","input_id":"search","staged_path":str(path),"companions":companions,"metadata":{"source_path":"/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db"}},{"type":"finish"}]
 out=subprocess.check_output([str(root/'target/release/postmortem-windows-search-index')],input=('\n'.join(map(json.dumps,frames))+'\n').encode())
 parsed=[json.loads(x) for x in out.splitlines()]
 assert any(x.get('type')=='artifact' and x['artifact']['type']=='os.search_index_item' for x in parsed)
 assert any(x.get('type')=='complete' for x in parsed)
 assert b'System.Search.Contents' not in out
run(db)
live=os.environ.get('WINDOWS_SEARCH_LIVE_DB') or os.path.expanduser('~/Documents/CTFs/25-l3ak/wifight/KAPEOUT/C/ProgramData/Microsoft/search/data/applications/windows/Windows.db')
if pathlib.Path(live).is_file(): run(pathlib.Path(live))
PY

echo "Windows Search Index release validation passed"
