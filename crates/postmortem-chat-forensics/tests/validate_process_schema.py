"""Parent-only synthetic process/schema acceptance. Requires installed jsonschema.
No network, account access or non-synthetic input discovery is performed.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent
SCHEMA = json.loads((ROOT.parent / "schemas/chat-artifact.v1.json").read_text())
Draft202012Validator.check_schema(SCHEMA)
VALIDATOR = Draft202012Validator(SCHEMA)
SENTINELS = (
    "FAKE_AUTH_SENTINEL", "FAKE_HASH_SENTINEL", "FAKE_KEY_SENTINEL",
    "FAKE_TOKEN_SENTINEL", "FAKE_PASSWORD_SENTINEL",
)


def process(bin_dir, service, path, source, source_field="source_path", invalid_authoritative=False):
    command = [str(bin_dir / ("postmortem-" + service + "-artifacts" + (".exe" if os.name == "nt" else "")))]
    frame = {"type": "input", "input_id": "synthetic-schema", "staged_path": str(path)}
    if source is not None:
        frame["metadata"] = {source_field: source}
    if invalid_authoritative:
        frame.setdefault("metadata", {})["source_path"] = 42
    kind = "staged_input" if source is None or invalid_authoritative else ("legacy_source_path" if source_field == "sourcePath" else "coordinator_source_path")
    selected = str(path) if kind == "staged_input" else source
    selected = selected.replace("\\", "/")
    frames = [
        {"type": "start", "protocol": "postmortem.plugin/v1", "run_id": "synthetic-schema", "config": {}},
        frame, {"type": "finish"},
    ]
    result = subprocess.run(command, input="".join(json.dumps(f) + "\n" for f in frames), text=True, capture_output=True, timeout=20, check=False)
    assert result.returncode == 0, "synthetic wrapper process failed: " + service
    assert all(s not in result.stdout for s in SENTINELS), "forbidden synthetic sentinel emitted"
    decoded = [json.loads(line) for line in result.stdout.splitlines()]
    assert sum(f["type"] == "complete" for f in decoded) == 1
    artifacts = [f["artifact"] for f in decoded if f["type"] == "artifact"]
    for artifact in artifacts:
        VALIDATOR.validate(artifact)
        assert artifact["attributes"]["source_kind"] == kind
        assert artifact["provenance"]["sourceKind"] == kind
        assert artifact["attributes"]["source_file"] == selected
        assert artifact["provenance"]["source"] == selected
        if kind != "coordinator_source_path":
            assert "conversation_key" not in artifact["attributes"]
        mutant = copy.deepcopy(artifact)
        del mutant["attributes"]["source_kind"]
        assert not VALIDATOR.is_valid(mutant), "missing common source_kind admitted"
        mutant = copy.deepcopy(artifact)
        del mutant["provenance"]["sourceKind"]
        assert not VALIDATOR.is_valid(mutant), "missing provenance sourceKind admitted"
        mutant = copy.deepcopy(artifact)
        mutant["provenance"]["sourceKind"] = "legacy_source_path" if kind != "legacy_source_path" else "staged_input"
        assert not VALIDATOR.is_valid(mutant), "mismatched source kinds admitted"
        mutant = copy.deepcopy(artifact)
        mutant["attributes"]["unknown_auth_field"] = "synthetic"
        assert not VALIDATOR.is_valid(mutant), "unknown field admitted by strict schema"
        if "conversation_key" in artifact["attributes"]:
            mutant = copy.deepcopy(artifact)
            del mutant["attributes"]["source_directory"]
            assert not VALIDATOR.is_valid(mutant), "incomplete directory context admitted"
        if artifact["attributes"].get("message_type") == "deletion_reference":
            for field in ("body", "sender_id", "timestamp_raw"):
                mutant = copy.deepcopy(artifact)
                mutant["attributes"][field] = "synthetic"
                assert not VALIDATOR.is_valid(mutant), "deletion reference admits fabricated post fields"
            mutant = copy.deepcopy(artifact)
            mutant["timestamp"] = "2023-11-14T22:13:20Z"
            assert not VALIDATOR.is_valid(mutant), "deletion reference admits fabricated normalized post time"
    return len(artifacts)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", type=Path, required=True)
    args = parser.parse_args()
    count = 0
    cases = [
        ("slack", "slack-messages.json", "/synthetic/general/2023-11-14.json"),
        ("slack", "slack-events.json", "/synthetic/general/2023-11-15.json"),
        ("slack", "slack-users.json", "/synthetic/users.json"),
        ("slack", "slack-conversations.json", "/synthetic/channels.json"),
        ("telegram", "telegram-full.json", "/synthetic/result.json"),
        ("telegram", "telegram-single.json", "/synthetic/result.json"),
        ("discord", "discord-messages.json", "/synthetic/friendly/messages.json"),
        ("discord", "discord-messages.csv", "/synthetic/c9007199254740993/messages.csv"),
        ("discord", "discord-channel.json", "/synthetic/c9007199254740991/channel.json"),
        ("teams", "teams-graph.json", "/synthetic/teams-messages.json"),
        ("teams", "teams-channels.json", "/synthetic/teams-messages.json"),
    ]
    with tempfile.TemporaryDirectory(prefix="postmortem-chat-schema-") as temporary:
        directory = Path(temporary).resolve()  # synthetic temp root only, never evidence
        for service, fixture, source in cases:
            path = directory / source.rsplit("/", 1)[1]
            path.write_bytes((ROOT / "fixtures" / fixture).read_bytes())
            count += process(args.bin_dir, service, path, source)
        path = directory / "messages.json"
        path.write_bytes((ROOT / "fixtures/discord-messages.json").read_bytes())
        count += process(args.bin_dir, "discord", path, None)
        count += process(args.bin_dir, "discord", path, "/synthetic/c9007199254740993/messages.json", "sourcePath")
        count += process(args.bin_dir, "discord", path, "/synthetic/c9007199254740993/messages.json", "sourcePath", invalid_authoritative=True)
        path = directory / "map0"
        path.write_bytes(b"TDF$" + b"\0" * 20)
        count += process(args.bin_dir, "telegram", path, "/synthetic/tdata/fake/map0")
        path = directory / "db.sqlite"
        with sqlite3.connect(path) as database:
            database.execute("CREATE TABLE conversations(id TEXT,json TEXT,name TEXT,type TEXT)")
            database.execute("CREATE TABLE messages(id TEXT,conversationId TEXT,sent_at INTEGER,received_at INTEGER,type TEXT,body TEXT,json TEXT)")
            database.execute("INSERT INTO conversations VALUES (?,?,?,?)", ("synthetic-chat", "{}", "Synthetic chat", "private"))
            database.execute("INSERT INTO messages VALUES (?,?,?,?,?,?,?)", ("synthetic-message", "synthetic-chat", 1700000000000, 1700000000001, "incoming", "Synthetic text", "{}"))
        count += process(args.bin_dir, "signal", path, "/synthetic/Signal/sql/db.sqlite")
    print("Validated", count, "synthetic process artifacts against strict draft-2020-12 schema")


if __name__ == "__main__":
    main()
