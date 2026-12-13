#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
manifest="$root/techniques/mail-clients/Cargo.toml"

RUSTFLAGS="-D warnings" cargo check --locked --manifest-path "$manifest" --all-targets
cargo test --locked --manifest-path "$manifest" --all-targets
cargo test --locked --manifest-path "$manifest" --doc
RUSTDOCFLAGS="-D warnings" cargo doc --locked --manifest-path "$manifest" --no-deps
cargo build --locked --manifest-path "$manifest" --release --all-targets

python3 - "$root" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
manifest = json.loads((root / "techniques/mail-clients/technique.json").read_text())
schema = json.loads((root / "techniques/manifest.schema.json").read_text())
artifact = json.loads((root / "techniques/mail-clients/schemas/email-artifact-v1.schema.json").read_text())
try:
    import jsonschema
except ImportError as exc:
    raise SystemExit(f"python jsonschema is required: {exc}")
jsonschema.Draft202012Validator.check_schema(schema)
jsonschema.Draft202012Validator(schema).validate(manifest)
jsonschema.Draft202012Validator.check_schema(artifact)
print("manifest and artifact schemas valid")
PY

binary="$root/techniques/mail-clients/target/release/postmortem-mail-clients"
fixture="$root/techniques/mail-clients/tests/fixtures/inbox.mbox"
output="$(mktemp)"
trap 'rm -f "$output"' EXIT
printf '%s\n' \
  '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"release-smoke","config":{"includeBodies":false}}' \
  "{\"type\":\"input\",\"input_id\":\"mail\",\"staged_path\":\"$fixture\",\"metadata\":{\"source_path\":\"/home/alice/.thunderbird/demo.default/ImapMail/imap.example.test/Inbox.mbox\"}}" \
  '{"type":"finish"}' | "$binary" > "$output"
python3 - "$output" <<'PY'
import json, pathlib, sys
frames = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines()]
assert any(frame.get("type") == "artifact" and frame["artifact"]["type"] == "email.message" for frame in frames)
assert any(frame.get("type") == "complete" and frame["stats"].get("messages") == 1 for frame in frames)
text = pathlib.Path(sys.argv[1]).read_text()
assert "NEVER-EMIT" not in text and "AAECA3NlY3JldC1iaW5hcnk" not in text
print("release protocol smoke valid")
PY
