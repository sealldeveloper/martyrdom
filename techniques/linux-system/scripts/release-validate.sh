#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
TECHNIQUE="$ROOT/techniques/linux-system"
cd "$TECHNIQUE"

if rustup component list --installed 2>/dev/null | grep -q '^rustfmt'; then
  cargo fmt --all -- --check
else
  echo "rustfmt component unavailable; formatting check skipped" >&2
fi

if rustup component list --installed 2>/dev/null | grep -q '^clippy'; then
  cargo clippy --all-targets -- -D warnings
else
  RUSTFLAGS='-D warnings' cargo check --all-targets
fi

cargo test --all-targets
cargo test --doc
cargo doc --no-deps
cargo build --release --all-targets
"$ROOT/scripts/techniques.py" validate linux-system
python3 - <<'PY'
import json
from pathlib import Path
from jsonschema import Draft202012Validator
root = Path.cwd()
for path in [root / "technique.json", *sorted((root / "schemas").glob("*.json")), *sorted((root / "expected").glob("*.json"))]:
    with path.open("rb") as handle:
        document = json.load(handle)
    if path.parent.name == "schemas":
        Draft202012Validator.check_schema(document)
    print(f"valid JSON/schema: {path.relative_to(root)}")
PY

SMOKE_OUTPUT="$(mktemp)"
trap 'rm -f "$SMOKE_OUTPUT"' EXIT
printf '%s\n' \
  '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"release-smoke","config":{}}' \
  "{\"type\":\"input\",\"input_id\":\"service\",\"staged_path\":\"$TECHNIQUE/tests/fixtures/fixture.service\",\"metadata\":{\"basename\":\"fixture.service\",\"source_path\":\"/etc/systemd/system/fixture.service\"}}" \
  "{\"type\":\"input\",\"input_id\":\"dpkg-list\",\"staged_path\":\"$TECHNIQUE/tests/fixtures/fixture-app.list\",\"metadata\":{\"basename\":\"fixture-app:amd64.list\",\"source_path\":\"/var/lib/dpkg/info/fixture-app:amd64.list\"}}" \
  "{\"type\":\"input\",\"input_id\":\"dpkg\",\"staged_path\":\"$TECHNIQUE/tests/fixtures/dpkg-status\",\"metadata\":{\"basename\":\"status\",\"source_path\":\"/var/lib/dpkg/status\"}}" \
  '{"type":"finish"}' \
  | "$TECHNIQUE/target/release/postmortem-linux-system" > "$SMOKE_OUTPUT"
python3 - "$SMOKE_OUTPUT" <<'PY'
import json
import sys
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker
root = Path.cwd()
frames = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()]
artifacts = [frame["artifact"] for frame in frames if frame.get("type") == "artifact"]
assert any(artifact["type"] == "os.service" for artifact in artifacts)
assert frames[-1]["type"] == "complete"
base = json.loads((root / "schemas/linux-system-artifact.v1.json").read_text())
validator = Draft202012Validator(base, format_checker=FormatChecker())
for artifact in artifacts:
    validator.validate(artifact)
review = next(artifact for artifact in artifacts if artifact["type"] == "analysis.unusual_startup_location")
review_schema = json.loads((root / "schemas/analysis.unusual_startup_location.v1.json").read_text())
Draft202012Validator(review_schema).validate(review)
package = next(artifact for artifact in artifacts if artifact["type"] == "os.installed_application")
package_schema = json.loads((root / "schemas/os.installed_application.v1.json").read_text())
Draft202012Validator(package_schema, format_checker=FormatChecker()).validate(package)
assert package["attributes"]["path_evidence_sources"] == ["/var/lib/dpkg/info/fixture-app:amd64.list"]
print("release protocol/schema smoke: passed")
PY
