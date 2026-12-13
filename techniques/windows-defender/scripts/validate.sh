#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cargo test --locked --all-targets
cargo build --locked --release

output="$(mktemp)"
trap 'rm -f "$output"' EXIT
printf '%s\n' \
  '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"release-validation","config":{}}' \
  "{\"type\":\"input\",\"input_id\":\"detection\",\"object_id\":\"fixture-detection\",\"staged_path\":\"$PWD/fixtures/MPDetection-20250102-030405.log\",\"metadata\":{\"source_path\":\"C:/ProgramData/Microsoft/Windows Defender/Support/MPDetection-20250102-030405.log\"}}" \
  '{"type":"finish"}' \
  | target/release/postmortem-windows-defender >"$output"

cmp expected/synthetic-release-validation.jsonl "$output"
python3 - "$output" <<'PY'
import json, sys
frames = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
artifacts = [frame["artifact"] for frame in frames if frame.get("type") == "artifact"]
assert len(artifacts) == 1
artifact = artifacts[0]
assert artifact["type"] == "analysis.malware_finding"
assert artifact["attributes"]["threatName"] == "Trojan:Win32/Fixture.A"
assert artifact["attributes"]["networkAccessed"] is False
assert artifact["timestamp"] == "2025-01-02T03:08:00.000Z"
assert artifact["provenance"]["byteOffset"] == 2
assert artifact["provenance"]["byteLength"] == 498
assert any(frame.get("type") == "complete" and frame["stats"]["artifacts"] == 1 for frame in frames)
PY

echo "windows-defender release validation passed"
