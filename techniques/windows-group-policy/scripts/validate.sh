#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo check --all-targets --locked
cargo test --all-targets --locked
python3 - <<'PY'
import json
from pathlib import Path
root = Path('.')
manifest = json.loads((root / 'technique.json').read_text())
assert manifest['protocol'] == 'martyrdom.plugin/v1'
assert manifest['id'] == 'org.martyrdom.windows.group-policy'
assert manifest['mode'] == 'file' and manifest['network'] is False
for output in manifest['outputs']:
    schema = json.loads((root / 'schemas' / f'{output}.v1.json').read_text())
    assert schema['properties']['type']['const'] == output
print('manifest and schemas validated')
PY
