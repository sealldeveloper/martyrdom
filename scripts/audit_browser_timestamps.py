#!/usr/bin/env python3
"""Audit live Martyrdom browser artifacts for lossless timestamp metadata."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
import urllib.request
from collections.abc import Iterable
from typing import Any


def get_json(base: str, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
    query = "?" + urllib.parse.urlencode(params) if params else ""
    request = urllib.request.Request(base.rstrip("/") + path + query)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def artifact_scopes(tree: dict[str, Any], source: str | None) -> Iterable[tuple[str, str, str]]:
    for profile in tree.get("profiles", []):
        source_id = profile.get("dataSourceId")
        profile_path = profile.get("profilePath")
        if not isinstance(source_id, str) or not isinstance(profile_path, str):
            continue
        if source and source_id != source:
            continue
        for category in profile.get("categories", []):
            artifact_type = category.get("artifactType")
            if isinstance(artifact_type, str) and artifact_type:
                yield source_id, profile_path, artifact_type


def audit_artifact(artifact: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    details = artifact.get("details")
    attributes = details.get("attributes") if isinstance(details, dict) else None
    attributes = attributes if isinstance(attributes, dict) else {}
    timestamps = attributes.get("timestamps")
    artifact_id = str(artifact.get("id", "<unknown>"))

    raw_keys = [key for key in attributes if isinstance(key, str) and key.startswith("raw_")]
    for key in raw_keys:
        if not isinstance(attributes[key], str):
            failures.append(f"{artifact_id}: attributes.{key} is not a lossless string")

    if artifact.get("timestamp") is not None and not isinstance(timestamps, dict):
        failures.append(f"{artifact_id}: normalized top-level timestamp has no attributes.timestamps metadata")
        return failures
    if timestamps is None:
        return failures
    if not isinstance(timestamps, dict):
        failures.append(f"{artifact_id}: attributes.timestamps is not an object")
        return failures

    for role, value in timestamps.items():
        prefix = f"{artifact_id}: timestamps.{role}"
        if not isinstance(value, dict):
            failures.append(f"{prefix} is not an object")
            continue
        for required in ("raw", "sourceField", "epoch", "unit", "precision", "timezone"):
            if not isinstance(value.get(required), str) or not value[required]:
                failures.append(f"{prefix}.{required} is missing or not a string")
        normalized = value.get("normalizedUtc")
        if normalized is not None and not isinstance(normalized, str):
            failures.append(f"{prefix}.normalizedUtc is not a string")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--case", required=True)
    parser.add_argument("--source")
    parser.add_argument("--page-size", type=int, default=200)
    parser.add_argument("--max-pages", type=int, default=1000)
    args = parser.parse_args()

    tree = get_json(args.base_url, f"/cases/{urllib.parse.quote(args.case, safe='')}/web-artifacts/tree")
    failures: list[str] = []
    audited = 0
    scopes = sorted(set(artifact_scopes(tree, args.source)))
    for source_id, profile_path, artifact_type in scopes:
        cursor: str | None = None
        for page_number in range(1, args.max_pages + 1):
            params = {
                "data_source_id": source_id,
                "profile_path": profile_path,
                "artifact_type": artifact_type,
                "limit": str(args.page_size),
                "page": str(page_number),
            }
            if cursor:
                params["cursor"] = cursor
            page = get_json(args.base_url, f"/cases/{urllib.parse.quote(args.case, safe='')}/artifacts", params)
            for artifact in page.get("items", []):
                if isinstance(artifact, dict):
                    audited += 1
                    failures.extend(audit_artifact(artifact))
            cursor = page.get("nextCursor") or page.get("next_cursor")
            if not isinstance(cursor, str) or not cursor:
                break
        else:
            failures.append(f"pagination exceeded {args.max_pages} pages for {artifact_type} at {profile_path}")

    report = {"auditedArtifacts": audited, "scopes": len(scopes), "failureCount": len(failures), "failures": failures}
    print(json.dumps(report, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
