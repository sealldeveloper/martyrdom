#!/usr/bin/env python3
"""Read-only native GUI inventory check, with an opt-in, evidence-bound release gate.

Default mode validates the 25 live/partial production rows in
``docs/native-gui-status.json``; it does not claim native parity. ``--release``
requires every row's nativeStatus to be ``verified`` (implemented AND verified),
each OS verified flag to be true, and a distinct, existing, SHA-256-matched
per-feature/per-OS evidence artifact. The optional row field is:

    "verificationEvidence": {
      "linux": {"reference": "docs/native-gui-uat/...", "sha256": "64 lowercase hex"},
      "windows": {"reference": "...", "sha256": "..."},
      "macos": {"reference": "...", "sha256": "..."}
    }

References are relative to the repository root (the manifest's docs/ parent)
and must be ordinary non-symlink files inside it. A verified flag without a
valid, matching artifact is *not* proof. Hashes bind bytes, but cannot attest
which OS executed the tests, whether the tests covered the specified workflow,
or whether the evidence is authentic: independently review artifacts, native
GUI tests, safety, performance, and packaging before any actual release.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MANIFEST = REPO_ROOT / "docs" / "native-gui-status.json"
PLATFORMS = {"linux": "linuxVerified", "windows": "windowsVerified", "macos": "macosVerified"}
STATUSES = {"not-started", "partial-implementation-unverified", "implemented", "verified"}
EXPECTED = {
    "case-management": "live", "case-portability": "live", "safe-deletion": "live",
    "source-admission": "live", "disk-image-adapters": "partial", "source-hierarchy": "live",
    "analysis-controls": "live", "analysis-progress": "live", "coordinator-in-process": "live",
    "unsupported-devices-formats": "partial", "workbench-layout": "live", "result-tables": "live",
    "case-views-and-facets": "live", "browser-artifact-tree": "live", "source-summary": "live",
    "os-accounts": "live", "grouped-results": "live", "registry-workspace": "live",
    "quick-search": "partial", "geolocation": "partial", "tag-filters": "partial",
    "inspector-tabs": "live", "bounded-content-viewers": "live", "application-previews": "partial",
    "technique-inventory": "partial",
}
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-JSON constant: {value}")


def _load(path: Path) -> Any:
    with path.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)


def _evidence_digest(root: Path, reference: Any) -> str:
    if not isinstance(reference, str) or not reference or "\\" in reference or ":" in reference:
        raise ValueError("reference must be a nonempty repository-relative POSIX path")
    relative = PurePosixPath(reference)
    if (relative.is_absolute() or any(part in {"", ".", ".."} for part in reference.split("/"))
            or any(ord(char) < 32 for char in reference)):
        raise ValueError("reference must not contain absolute paths, traversal, empty components or control characters")
    candidate = root
    for part in relative.parts:
        candidate = candidate / part
        mode = candidate.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise ValueError("evidence symlink is forbidden")
    info = candidate.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("evidence must be a regular file")
    if info.st_size == 0 or info.st_size > MAX_EVIDENCE_BYTES:
        raise ValueError(f"evidence must be nonempty and at most {MAX_EVIDENCE_BYTES} bytes")
    digest = hashlib.sha256()
    with candidate.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def check(manifest: Path, *, release: bool = False) -> list[str]:
    """Return all detected errors; no file writes, network calls or test execution."""
    try:
        data = _load(manifest)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        return [f"manifest {manifest}: cannot read valid JSON: {exc}"]
    if not isinstance(data, dict):
        return ["manifest: expected a JSON object"]
    issues: list[str] = []
    if type(data.get("schemaVersion")) is not int or data["schemaVersion"] != 1:
        issues.append("schemaVersion: expected integer 1")
    releasable = data.get("releasable")
    if type(releasable) is not bool:
        issues.append("releasable: expected boolean true or false")
    rows = data.get("features")
    if not isinstance(rows, list):
        issues.append("features: expected an array of exactly 25 production rows")
        if releasable is True:
            issues.append("releasable=true contradicts a missing/malformed features inventory")
        if release and releasable is not True:
            issues.append("release requires releasable=true after independent three-OS evidence review")
        return issues
    if len(rows) != len(EXPECTED):
        issues.append(f"features: expected exactly {len(EXPECTED)} rows, found {len(rows)}")
    seen: set[str] = set()
    seen_refs: dict[str, str] = {}
    seen_hashes: dict[str, str] = {}
    complete = len(rows) == len(EXPECTED)
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            issues.append(f"features[{index}]: expected object")
            complete = False
            continue
        name = row.get("id")
        if not isinstance(name, str) or not name:
            issues.append(f"features[{index}].id: expected nonempty feature ID")
            complete = False
            continue
        label = f"features[{index}] ({name})"
        if name in seen:
            issues.append(f"{label}: duplicate feature ID")
            complete = False
        seen.add(name)
        if name not in EXPECTED:
            issues.append(f"{label}: unknown/fixture/planned ID; only the 25 production rows are permitted")
            complete = False
        elif row.get("class") != EXPECTED[name]:
            issues.append(f"{label}.class: expected {EXPECTED[name]!r}, got {row.get('class')!r}")
            complete = False
        status = row.get("nativeStatus")
        if not isinstance(status, str) or status not in STATUSES:
            issues.append(f"{label}.nativeStatus: expected one of {', '.join(sorted(STATUSES))}, got {status!r}")
            complete = False
        flags: list[bool] = []
        evidence = row.get("verificationEvidence", {})
        if not isinstance(evidence, dict):
            issues.append(f"{label}.verificationEvidence: expected an object keyed by OS")
            evidence = {}
            complete = False
        for other in sorted(evidence.keys() - PLATFORMS.keys()):
            issues.append(f"{label}.verificationEvidence: unknown OS {other!r}")
            complete = False
        for os_name, flag_name in PLATFORMS.items():
            verified = row.get(flag_name)
            if type(verified) is not bool:
                issues.append(f"{label}.{flag_name}: expected boolean, got {verified!r}")
                complete = False
            flags.append(verified is True)
            entry = evidence.get(os_name)
            if verified is True and entry is None:
                issues.append(f"{label}.{os_name}: verified flag needs independent verificationEvidence.{os_name} reference and sha256")
                complete = False
                continue
            if entry is None:
                if release or releasable is True:
                    issues.append(f"{label}.{os_name}: add verificationEvidence.{os_name} reference and sha256")
                    complete = False
                continue
            if verified is not True:
                issues.append(f"{label}.{os_name}: evidence exists but {flag_name} is not true")
                complete = False
            if not isinstance(entry, dict) or set(entry) != {"reference", "sha256"}:
                issues.append(f"{label}.{os_name}: evidence must contain exactly reference and sha256")
                complete = False
                continue
            ref, expected_hash = entry["reference"], entry["sha256"]
            if not isinstance(expected_hash, str) or not SHA256.fullmatch(expected_hash):
                issues.append(f"{label}.{os_name}: sha256 must be 64 lowercase hex characters")
                complete = False
                continue
            if not isinstance(ref, str):
                issues.append(f"{label}.{os_name}: reference must be a repository-relative path")
                complete = False
                continue
            key = f"{name}/{os_name}"
            if ref in seen_refs:
                issues.append(f"{label}.{os_name}: evidence reference reused by {seen_refs[ref]}; require independent per-feature/per-OS evidence")
                complete = False
            seen_refs[ref] = key
            if expected_hash in seen_hashes:
                issues.append(f"{label}.{os_name}: evidence hash reused by {seen_hashes[expected_hash]}; require distinct per-feature/per-OS artifact bytes")
                complete = False
            seen_hashes[expected_hash] = key
            try:
                actual_hash = _evidence_digest(manifest.parent.parent, ref)
            except (OSError, ValueError) as exc:
                issues.append(f"{label}.{os_name}: evidence {ref!r} unavailable/unsafe: {exc}")
                complete = False
            else:
                if actual_hash != expected_hash:
                    issues.append(f"{label}.{os_name}: evidence {ref!r} SHA-256 mismatch (expected {expected_hash}, actual {actual_hash})")
                    complete = False
        if status in {"not-started", "partial-implementation-unverified"} and any(flags):
            issues.append(f"{label}: {status} cannot have verified OS flags; use implemented/verified after evidence review")
            complete = False
        if status == "verified" and not all(flags):
            issues.append(f"{label}: verified status requires all three OS flags and evidence")
            complete = False
        if status == "implemented" and all(flags):
            issues.append(f"{label}: all OSes verified; set nativeStatus to verified")
            complete = False
        if release or releasable is True:
            if status != "verified":
                issues.append(f"{label}: release requires nativeStatus=verified (implemented and verified), not {status!r}")
                complete = False
            for os_name, flag_name in PLATFORMS.items():
                if row.get(flag_name) is not True:
                    issues.append(f"{label}: release requires {flag_name}=true from native end-to-end tests on {os_name}")
                    complete = False
    for missing in sorted(EXPECTED.keys() - seen):
        issues.append(f"features: missing production row {missing!r} ({EXPECTED[missing]})")
        complete = False
    if releasable is True and (not complete or issues):
        issues.append("releasable=true contradicts incomplete/invalid parity; set false until all 25 rows and three-OS evidence pass")
    if release and releasable is not True:
        issues.append("release requires releasable=true after independently reviewing all three-OS artifacts and other release gates")
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="status JSON (default: repository docs/native-gui-status.json)")
    parser.add_argument("--release", action="store_true", help="require evidence-bound three-OS parity and releasable declaration")
    args = parser.parse_args(argv)
    issues = check(args.manifest, release=args.release)
    if issues:
        for issue in issues:
            print(f"FAIL: {issue}", file=sys.stderr)
        print(f"Native parity {'release' if args.release else 'inventory'} gate FAILED: {len(issues)} requirement(s)", file=sys.stderr)
        return 1
    print(f"Native parity {'release' if args.release else 'inventory'} gate passed; independent human evidence and release review still required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
