#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TECHNIQUE="$ROOT/techniques/linux-logs"
cd "$TECHNIQUE"
if rustup component list --installed 2>/dev/null | grep -q '^rustfmt'; then cargo fmt --all -- --check; else echo 'rustfmt unavailable; formatting check skipped' >&2; fi
if rustup component list --installed 2>/dev/null | grep -q '^clippy'; then cargo clippy --all-targets -- -D warnings; else RUSTFLAGS='-D warnings' cargo check --all-targets; fi
cargo test --all-targets
cargo test --doc
cargo doc --no-deps
cargo build --release --all-targets
"$ROOT/scripts/techniques.py" validate linux-logs
python3 - <<'PY'
import json
from pathlib import Path
from jsonschema import Draft202012Validator
root=Path.cwd()
for path in [root/'technique.json',*sorted((root/'schemas').glob('*.json'))]:
    document=json.loads(path.read_text())
    if path.parent.name=='schemas': Draft202012Validator.check_schema(document)
    print('valid JSON/schema:',path.relative_to(root))
PY
OUT="$(mktemp)"; trap 'rm -f "$OUT"' EXIT
printf '%s\n' \
 '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"smoke","config":{"syslogYear":2025,"timezoneOffsetMinutes":0}}' \
 "{\"type\":\"input\",\"input_id\":\"auth\",\"staged_path\":\"$TECHNIQUE/tests/fixtures/auth.log\",\"metadata\":{\"basename\":\"auth.log\",\"source_path\":\"/var/log/auth.log\"}}" \
 "{\"type\":\"input\",\"input_id\":\"wtmp\",\"staged_path\":\"$TECHNIQUE/tests/fixtures/wtmp\",\"metadata\":{\"basename\":\"wtmp\",\"source_path\":\"/var/log/wtmp\"}}" \
 '{"type":"finish"}' | target/release/postmortem-linux-logs > "$OUT"
python3 - "$OUT" <<'PY'
import json,sys
from pathlib import Path
from jsonschema import Draft202012Validator,FormatChecker
frames=[json.loads(x) for x in Path(sys.argv[1]).read_text().splitlines() if x.strip()]
artifacts=[x['artifact'] for x in frames if x.get('type')=='artifact']
assert frames[0]['type']=='ready' and frames[-1]['type']=='complete'
assert {'os.authentication_event','os.login_session','analysis.repeated_authentication_failures'} <= {x['type'] for x in artifacts}
schema=json.loads(Path('schemas/linux-logs-artifact.v1.json').read_text())
validator=Draft202012Validator(schema,format_checker=FormatChecker())
for artifact in artifacts: validator.validate(artifact)
print('release protocol/schema smoke: passed')
PY
