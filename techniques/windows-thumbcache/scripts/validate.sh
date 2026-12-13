#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="$(cd "$root/../.." && pwd)"
cd "$root"

if cargo fmt --version >/dev/null 2>&1; then
    cargo fmt --check
else
    echo "cargo-fmt is not installed; formatting check skipped" >&2
fi
cargo test --all-targets
if cargo clippy --version >/dev/null 2>&1; then
    cargo clippy --all-targets -- -D warnings
else
    echo "cargo-clippy is not installed; running compiler warnings as errors instead" >&2
    RUSTFLAGS="-D warnings" cargo check --all-targets
fi
cargo build --release --all-targets
python3 "$repo/scripts/techniques.py" validate org.postmortem.windows.thumbcache

python3 - <<'PY'
import json
from pathlib import Path
root = Path.cwd()
manifest = json.loads((root / "technique.json").read_text())
assert manifest["protocol"] == "postmortem.plugin/v1"
assert manifest["id"] == "org.postmortem.windows.thumbcache"
assert manifest["executable"] == ["postmortem-windows-thumbcache"]
assert "media.thumbnail_cache_entry" in manifest["outputs"]
assert "os.thumbnail_cache" in manifest["outputs"]
assert any(
    selector.get("basenamePrefix") == "thumbcache_"
    and selector.get("extension") == "db"
    and selector.get("pathContains") == "/AppData/Local/Microsoft/Windows/Explorer/"
    for selector in manifest["selectors"]
)
json.loads((root / "schemas/media.thumbnail_cache_entry.v1.json").read_text())
PY

corpus="${POSTMORTEM_WINDOWS_CORPUS:-/tmp/postmortem-windows-corpus}"
if [[ -d "$corpus" ]]; then
    tmp_in="$(mktemp)"
    tmp_out="$(mktemp)"
    trap 'rm -f "$tmp_in" "$tmp_out"' EXIT
    python3 - "$corpus" >"$tmp_in" <<'PY'
import glob, json, os, sys
corpus = sys.argv[1]
print(json.dumps({"type":"start","protocol":"postmortem.plugin/v1","run_id":"release-validation","config":{}}))
files = sorted(glob.glob(os.path.join(corpus, "*thumbcache_*.db")))
for index, path in enumerate(files):
    basename = os.path.basename(path).rsplit("__", 1)[-1]
    source = "/Users/Jimmy Wilson/AppData/Local/Microsoft/Windows/Explorer/" + basename
    print(json.dumps({"type":"input","input_id":f"cache-{index}","object_id":f"corpus:{index}","staged_path":path,"metadata":{"source_path":source}}))
print(json.dumps({"type":"finish"}))
PY
    target/release/postmortem-windows-thumbcache <"$tmp_in" >"$tmp_out"
    python3 - "$tmp_out" "$root/expected/e01-release-validation.json" <<'PY'
import collections, json, sys
frames = [json.loads(line) for line in open(sys.argv[1])]
expected = json.load(open(sys.argv[2]))
errors = [frame for frame in frames if frame["type"] == "error"]
assert not errors, errors
artifacts = [frame["artifact"] for frame in frames if frame["type"] == "artifact"]
warnings = [frame for frame in frames if frame["type"] == "warning"]
derived = [frame for frame in frames if frame["type"] == "derived_file"]
media = collections.Counter(
    "empty" if not artifact["attributes"]["has_thumbnail"]
    else artifact["attributes"].get("detected_mime", "unrecognized")
    for artifact in artifacts
)
assert len(artifacts) == expected["artifacts"] == 201
assert collections.Counter(a["type"] for a in artifacts) == expected["artifactTypes"]
assert collections.Counter(a["attributes"]["semantic_type"] for a in artifacts) == expected["semanticTypes"]
assert dict(sorted(media.items())) == expected["mediaTypes"]
assert sum(a["attributes"].get("raster_valid") is True for a in artifacts) == expected["validRasters"]
assert collections.Counter(w["code"] for w in warnings) == expected["warningCodes"]
assert len(derived) == expected["derivedFileFrames"] == 0
print("validated 201 E01 thumbnail-cache entries: 139 empty, 42 BMP, 10 PNG, 10 JPEG")
PY
else
    echo "E01 corpus not present at $corpus; unit and fixture validation completed" >&2
fi
