#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TECHNIQUE="$ROOT/techniques/android-appops"
cd "$TECHNIQUE"
if rustup component list --installed 2>/dev/null | grep -q '^rustfmt'; then cargo fmt --all -- --check; else echo 'rustfmt unavailable; formatting check skipped' >&2; fi
if rustup component list --installed 2>/dev/null | grep -q '^clippy'; then cargo clippy --locked --all-targets -- -D warnings; else RUSTFLAGS='-D warnings' cargo check --locked --all-targets; fi
cargo test --locked --all-targets
cargo test --locked --doc
cargo doc --locked --no-deps
cargo build --locked --release --all-targets
"$ROOT/scripts/techniques.py" validate android-appops
python3 - <<'PY'
import json
from pathlib import Path
from jsonschema import Draft202012Validator
root=Path.cwd()
for path in [root/'technique.json',root/'expected/artifact-contract.json',*sorted((root/'schemas').glob('*.json'))]:
    document=json.loads(path.read_text())
    if path.parent.name=='schemas': Draft202012Validator.check_schema(document)
    print('valid JSON/schema:',path.relative_to(root))
PY
OUT="$(mktemp)"; trap 'rm -f "$OUT"' EXIT
printf '%s\n' \
 '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"smoke","config":{"maxArtifacts":100}}' \
 "{\"type\":\"input\",\"input_id\":\"ops\",\"staged_path\":\"$TECHNIQUE/tests/fixtures/appops_accesses.xml\",\"metadata\":{\"source_path\":\"/data/system/appops_accesses.xml\"}}" \
 '{"type":"finish"}' | target/release/postmortem-android-appops > "$OUT"
python3 - "$OUT" <<'PY'
import json,sys
from pathlib import Path
from jsonschema import Draft202012Validator,FormatChecker
frames=[json.loads(x) for x in Path(sys.argv[1]).read_text().splitlines() if x.strip()]
artifacts=[x['artifact'] for x in frames if x.get('type')=='artifact']
assert frames[0]['type']=='ready' and frames[-1]['type']=='complete'
assert len(artifacts)==2 and {x['attributes']['outcome'] for x in artifacts}=={'accessed','rejected'}
schema=json.loads(Path('schemas/mobile.permission_access.v1.json').read_text())
validator=Draft202012Validator(schema,format_checker=FormatChecker())
for artifact in artifacts: validator.validate(artifact)
print('release protocol/schema smoke: passed')
PY
