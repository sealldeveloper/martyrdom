#!/usr/bin/env python3
"""Read-only release validation against a caller-supplied representative EVTX corpus."""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import subprocess
import sys

EXPECTED = {
    "Application.evtx": 1616,
    "Security.evtx": 3170,
    "System.evtx": 5523,
    "Program-Inventory.evtx": 82,
    "Bits-Client": 1541,
    "Firewall": 0,
}


def logical_name(path: pathlib.Path) -> str | None:
    name = path.name
    if name.endswith("Application.evtx") and "Application-Experience" not in name:
        return "Application.evtx"
    if "Firewall" in name and name.endswith(".evtx"):
        return "Firewall"
    if name.endswith("Security.evtx"):
        return "Security.evtx"
    if name.endswith("System.evtx"):
        return "System.evtx"
    if "Program-Inventory.evtx" in name:
        return "Program-Inventory.evtx"
    if "Bits-Client" in name and name.endswith("Operational.evtx"):
        return "Bits-Client"
    return None


def validate_file(binary: pathlib.Path, path: pathlib.Path) -> tuple[int, collections.Counter, collections.Counter, list[str]]:
    messages = [
        {
            "type": "start",
            "protocol": "postmortem.plugin/v1",
            "run_id": "release-validation",
            "config": {},
        },
        {
            "type": "input",
            "input_id": path.name,
            "staged_path": str(path),
            "metadata": {
                "source_path": f"/Windows/System32/winevt/Logs/{path.name}",
                "allocated": True,
                "fileType": "regular",
            },
        },
        {"type": "finish"},
    ]
    process = subprocess.Popen(
        [str(binary)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stdin is not None
    assert process.stdout is not None
    for message in messages:
        process.stdin.write(json.dumps(message, separators=(",", ":")) + "\n")
    process.stdin.close()

    artifacts = 0
    artifact_types: collections.Counter[str] = collections.Counter()
    event_ids: collections.Counter[str] = collections.Counter()
    warnings: list[str] = []
    complete = None
    for line in process.stdout:
        frame = json.loads(line)
        kind = frame.get("type")
        if kind == "artifact":
            artifact = frame["artifact"]
            artifacts += 1
            artifact_types[artifact["type"]] += 1
            attributes = artifact["attributes"]
            record_id = attributes.get("event_record_id")
            if not isinstance(record_id, str):
                raise AssertionError(f"{path.name}: event_record_id is not a string")
            event_ids[str(attributes.get("event_id"))] += 1
            timestamps = attributes.get("timestamps", {})
            created = timestamps.get("event_created")
            if created is not None:
                for key in ("raw", "sourceField", "epoch", "unit", "precision", "timezone"):
                    if key not in created:
                        raise AssertionError(f"{path.name}: timestamp lacks {key}")
                normalized = created.get("normalizedUtc")
                if normalized is not None and artifact.get("timestamp") != normalized:
                    raise AssertionError(f"{path.name}: invalid top-level timestamp projection")
        elif kind == "warning":
            warnings.append(str(frame.get("code")))
        elif kind == "error":
            raise AssertionError(f"{path.name}: parser error: {frame}")
        elif kind == "complete":
            complete = frame

    stderr = process.stderr.read() if process.stderr is not None else ""
    status = process.wait()
    if status != 0:
        raise AssertionError(f"{path.name}: worker exited {status}: {stderr}")
    if complete is None:
        raise AssertionError(f"{path.name}: missing complete frame")
    if "PARTIAL_OUTPUT_LIMIT" in warnings:
        raise AssertionError(f"{path.name}: unexpectedly hit output limit")
    if "EVTX_RECORD_NORMALIZATION_ERROR" in warnings:
        raise AssertionError(f"{path.name}: normalization errors were emitted")
    return artifacts, artifact_types, event_ids, warnings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("corpus", type=pathlib.Path)
    parser.add_argument("binary", type=pathlib.Path)
    args = parser.parse_args()

    selected: dict[str, pathlib.Path] = {}
    for path in args.corpus.rglob("*.evtx"):
        name = logical_name(path)
        if name is not None:
            selected[name] = path
    missing = sorted(set(EXPECTED) - set(selected))
    if missing:
        raise SystemExit(f"missing corpus logs: {', '.join(missing)}")

    total = 0
    results = {}
    for name, expected in EXPECTED.items():
        artifacts, artifact_types, event_ids, warnings = validate_file(args.binary, selected[name])
        if artifacts != expected:
            raise AssertionError(f"{name}: expected {expected} artifacts, got {artifacts}")
        total += artifacts
        results[name] = {
            "artifacts": artifacts,
            "artifact_types": dict(artifact_types),
            "parse_warning_count": len(warnings),
        }
        if name == "Security.evtx":
            for event_id, count in {"4624": 536, "4672": 442, "4648": 52, "4634": 41, "4647": 29, "4720": 4}.items():
                if event_ids[event_id] != count:
                    raise AssertionError(f"Security.evtx event {event_id}: expected {count}, got {event_ids[event_id]}")
            if artifact_types["os.logon_event"] != 606:
                raise AssertionError("Security.evtx: expected 606 os.logon_event artifacts")
        if name == "System.evtx":
            if event_ids["7045"] != 27 or artifact_types["os.service"] != 27:
                raise AssertionError("System.evtx: expected 27 service-install events")

    if total != 11932:
        raise AssertionError(f"expected 11932 total artifacts, got {total}")
    print(json.dumps({"total_artifacts": total, "logs": results}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as error:
        print(f"validation failed: {error}", file=sys.stderr)
        raise SystemExit(1)
