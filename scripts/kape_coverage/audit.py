#!/usr/bin/env python3
"""Offline inventory of KapeFiles definitions. Never run KAPE or its modules."""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

try:
    import yaml
except ImportError as exc:
    raise SystemExit("PyYAML is required: python -m pip install 'PyYAML>=6,<7'") from exc

MAX_DEFINITION_BYTES = 1_048_576
MAX_MANIFEST_BYTES = 1_048_576
MAX_MAPPING_BYTES = 131_072
MAX_DEFINITIONS = 2_000
MAX_TOTAL_SOURCE_BYTES = 67_108_864
MAX_TOTAL_ENTRIES = 20_000
SHA = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class AuditError(Exception):
    """A source or configuration cannot be inventoried safely."""


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader with anchors/aliases and overwritten keys forbidden."""

    def compose_node(self, parent: Any, index: Any) -> yaml.Node:
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            raise AuditError("YAML aliases and anchors are not allowed")
        return super().compose_node(parent, index)


def unique_mapping(loader: UniqueKeyLoader, node: yaml.MappingNode) -> dict:
    loader.flatten_mapping(node)
    result: dict = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str) or key in result:
            raise AuditError("duplicate or non-string YAML mapping key")
        result[key] = loader.construct_object(value_node, deep=True)
    return result


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def bounded_read(path: Path, limit: int) -> bytes:
    if path.is_symlink():
        raise AuditError(f"symlink refused: {path}")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            payload = stream.read(limit + 1)
    except OSError as exc:
        raise AuditError(f"cannot read {path}: {exc.strerror}") from exc
    if len(payload) > limit:
        raise AuditError(f"file exceeds {limit} bytes: {path}")
    return payload


def scan(root: Path, subdir: str, suffix: str) -> list[Path]:
    start = root / subdir
    if not start.is_dir() or start.is_symlink():
        raise AuditError(f"missing or symlinked {subdir} directory")
    files: list[Path] = []
    for current, dirs, names in os.walk(start, followlinks=False):
        for name in dirs + names:
            if (Path(current) / name).is_symlink():
                raise AuditError(f"symlink refused under {subdir}: {Path(current, name).relative_to(root)}")
        dirs.sort()
        for name in sorted(names):
            if name.lower().endswith(suffix):
                path = Path(current) / name
                if not path.is_file():
                    raise AuditError(f"not a regular definition: {path.relative_to(root)}")
                files.append(path)
                if len(files) > MAX_DEFINITIONS:
                    raise AuditError(f"too many {suffix} definitions")
    return sorted(files, key=lambda p: p.relative_to(root).as_posix())


def git_revision(root: Path) -> str:
    dotgit = root / ".git"
    if not dotgit.is_dir() or dotgit.is_symlink():
        raise AuditError("source must be a direct git checkout (.git directory required)")
    try:
        head = bounded_read(dotgit / "HEAD", 256).decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise AuditError("invalid git HEAD encoding") from exc
    if head.startswith("ref: "):
        ref = head[5:]
        if not ref.startswith("refs/") or any(p in ("", ".", "..") for p in ref.split("/")):
            raise AuditError("invalid git HEAD reference")
        loose = dotgit.joinpath(*ref.split("/"))
        if any(parent.is_symlink() for parent in (loose, *loose.parents) if parent != root and root in parent.parents):
            raise AuditError("symlink refused in git reference")
        if loose.is_file():
            head = bounded_read(loose, 256).decode("ascii").strip()
        else:
            try:
                packed = bounded_read(dotgit / "packed-refs", 4_194_304).decode("ascii")
            except UnicodeDecodeError as exc:
                raise AuditError("invalid git packed-refs encoding") from exc
            matches = [line.split(" ", 1)[0] for line in packed.splitlines() if line.endswith(" " + ref)]
            if len(matches) != 1:
                raise AuditError("git HEAD reference not found in packed-refs")
            head = matches[0]
    if not SHA.fullmatch(head):
        raise AuditError("invalid git HEAD SHA")
    return head


def json_object(data: bytes, label: str) -> dict:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise AuditError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    try:
        obj = json.loads(data, object_pairs_hook=no_duplicates)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AuditError(f"invalid JSON in {label}: {exc}") from exc
    if not isinstance(obj, dict):
        raise AuditError(f"{label} must be a JSON object")
    return obj


def parse_definition(root: Path, path: Path, kind: str) -> dict:
    relative = path.relative_to(root).as_posix()
    payload = bounded_read(path, MAX_DEFINITION_BYTES)
    try:
        doc = yaml.load(payload.decode("utf-8-sig"), Loader=UniqueKeyLoader)
    except (UnicodeDecodeError, yaml.YAMLError, AuditError, RecursionError) as exc:
        raise AuditError(f"invalid YAML at {relative}: {exc}") from exc
    group = "Targets" if kind == "target" else "Processors"
    field = "Path" if kind == "target" else "Executable"
    if not isinstance(doc, dict) or not isinstance(doc.get(group), list):
        raise AuditError(f"{relative}: expected {group} list")
    if not isinstance(doc.get("Id"), str) or not doc["Id"].strip() or len(doc["Id"]) > 128:
        raise AuditError(f"{relative}: missing or oversized Id")
    if any(c in doc["Id"] for c in ("/", "\\", "\n", "\r")):
        raise AuditError(f"{relative}: invalid Id")
    version = doc.get("Version", "")
    if isinstance(version, bool) or not isinstance(version, (str, int, float)) or len(str(version)) > 128:
        raise AuditError(f"{relative}: invalid Version")
    refs: list[str] = []
    entries = doc[group]
    if len(entries) > 1_000:
        raise AuditError(f"{relative}: too many entries")
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get(field), str) or not entry[field]:
            raise AuditError(f"{relative}: invalid {field} at entry {index}")
        value = entry[field]
        if len(value) > 4096:
            raise AuditError(f"{relative}: oversized {field} at entry {index}")
        if value.casefold().endswith(".tkape" if kind == "target" else ".mkape"):
            # KAPE references are bare filenames; not source paths or executable arguments.
            if "/" in value or "\\" in value or value in (".", ".."):
                raise AuditError(f"{relative}: non-basename reference at entry {index}")
            refs.append(value)
    return {
        "path": relative,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "kind": kind,
        "id": doc["Id"],
        "version": str(version),
        "enabled": "!disabled" not in (part.casefold() for part in path.relative_to(root).parts),
        "entry_count": len(entries),
        "reference_names": refs,  # removed before output
        "references": [],
        "compound": bool(refs),
        "classification": "acquisition-only" if kind == "target" else "external-execution-not-supported",
        "native_parser_mappings": [],
    }


def canonical_cycle(nodes: list[str]) -> tuple[str, ...]:
    # Directed cycle with final == first. Rotate, never reverse edges.
    body = nodes[:-1]
    rotated = [tuple(body[i:] + body[:i]) for i in range(len(body))]
    return min(rotated)


def graph_diagnostics(records: list[dict]) -> list[dict]:
    diagnostics: list[dict] = []
    for kind in ("target", "module"):
        selected = [item for item in records if item["kind"] == kind]
        names: dict[str, dict] = {}
        for item in selected:
            name = Path(item["path"]).name.casefold()
            if name in names:
                raise AuditError(f"ambiguous {kind} basename: {names[name]['path']} and {item['path']}")
            names[name] = item
        for item in selected:
            for name in item.pop("reference_names"):
                destination = names.get(name.casefold())
                if destination is None:
                    diagnostics.append({"code": "missing-reference", "source": item["path"], "reference": name})
                    continue
                item["references"].append(destination["path"])
                if item["enabled"] and not destination["enabled"]:
                    diagnostics.append({"code": "enabled-references-disabled", "source": item["path"], "destination": destination["path"]})
            item["references"].sort()
        paths = {item["path"]: item for item in selected}
        state: dict[str, int] = {}
        cycles: set[tuple[str, ...]] = set()
        # Iterative depth-first walk: self-loops and large compound chains stay bounded.
        for start in sorted(paths):
            if state.get(start):
                continue
            active: list[str] = [start]
            positions: dict[str, int] = {start: 0}
            state[start] = 1
            stack = [(start, iter(paths[start]["references"]))]
            while stack:
                current, successors = stack[-1]
                try:
                    neighbor = next(successors)
                except StopIteration:
                    state[current] = 2
                    positions.pop(current)
                    active.pop()
                    stack.pop()
                    continue
                if neighbor not in paths:
                    continue
                if state.get(neighbor) == 1:
                    cycle = active[positions[neighbor]:] + [neighbor]
                    cycles.add(canonical_cycle(cycle))
                elif not state.get(neighbor):
                    state[neighbor] = 1
                    positions[neighbor] = len(active)
                    active.append(neighbor)
                    stack.append((neighbor, iter(paths[neighbor]["references"])))
        for cycle in sorted(cycles):
            diagnostics.append({"code": "cycle", "kind": kind, "definitions": list(cycle) + [cycle[0]]})
    return sorted(diagnostics, key=lambda obj: json.dumps(obj, sort_keys=True))


def add_reviewed_mappings(records: list[dict], mapping_path: Path | None, manifest_root: Path | None) -> None:
    if (mapping_path is None) != (manifest_root is None):
        raise AuditError("--mapping-file requires --manifest-root (and vice versa)")
    if mapping_path is None or manifest_root is None:
        return
    mappings = json_object(bounded_read(mapping_path, MAX_MAPPING_BYTES), "mapping file").get("mappings")
    if not isinstance(mappings, list):
        raise AuditError("mapping file requires a mappings list")
    if not manifest_root.is_dir() or manifest_root.is_symlink():
        raise AuditError("manifest root must be a real local directory")
    manifests = scan(manifest_root, "techniques", "technique.json")
    known_ids: set[str] = set()
    for manifest in manifests:
        doc = json_object(bounded_read(manifest, MAX_MANIFEST_BYTES), str(manifest.relative_to(manifest_root)))
        ident = doc.get("id")
        if not isinstance(ident, str) or ident in known_ids:
            raise AuditError(f"missing/duplicate native technique id: {manifest.relative_to(manifest_root)}")
        known_ids.add(ident)
    by_path = {record["path"]: record for record in records}
    seen: set[tuple[str, str]] = set()
    for index, mapping in enumerate(mappings):
        if not isinstance(mapping, dict):
            raise AuditError(f"invalid mapping {index}")
        path, expected, ident = (mapping.get(name) for name in ("definition", "definition_sha256", "technique_id"))
        if not all(isinstance(value, str) for value in (path, expected, ident)) or not SHA256.fullmatch(expected):
            raise AuditError(f"invalid mapping identity/hash at index {index}")
        record = by_path.get(path)
        if record is None or record["kind"] != "target" or record["sha256"] != expected:
            raise AuditError(f"unrecognized or changed target at mapping {index}: {path}")
        if mapping.get("scope") != "partial" or ident not in known_ids:
            raise AuditError(f"mapping {index}: only reviewed partial target mappings to existing techniques are allowed")
        if not isinstance(mapping.get("reviewed_by"), str) or not mapping["reviewed_by"].strip():
            raise AuditError(f"mapping {index}: reviewed_by required")
        if not isinstance(mapping.get("evidence"), str) or not mapping["evidence"].strip():
            raise AuditError(f"mapping {index}: evidence required")
        if (path, ident) in seen:
            raise AuditError(f"duplicate mapping at index {index}")
        seen.add((path, ident))
        record["native_parser_mappings"].append({"technique_id": ident, "scope": "partial"})
        record["classification"] = "partial-native-parser-evidence"
    for record in records:
        record["native_parser_mappings"].sort(key=lambda entry: entry["technique_id"])


def inventory(root: Path, expected_revision: str | None = None, mapping_path: Path | None = None,
              manifest_root: Path | None = None) -> dict:
    if not root.is_dir() or root.is_symlink():
        raise AuditError("source root must be a real local checkout directory")
    revision = git_revision(root)
    if expected_revision is not None and revision != expected_revision:
        raise AuditError(f"unexpected source revision: {revision}")
    inputs = [(path, kind)
              for subdir, suffix, kind in (("Targets", ".tkape", "target"), ("Modules", ".mkape", "module"))
              for path in scan(root, subdir, suffix)]
    if sum(path.stat().st_size for path, _ in inputs) > MAX_TOTAL_SOURCE_BYTES:
        raise AuditError("total definition source bytes exceed limit")
    records = [parse_definition(root, path, kind) for path, kind in inputs]
    if sum(item["entry_count"] for item in records) > MAX_TOTAL_ENTRIES:
        raise AuditError("total definition entries exceed limit")
    records.sort(key=lambda item: item["path"])
    ids: dict[str, str] = {}
    for item in records:
        ident = item["id"].casefold()
        if ident in ids:
            raise AuditError(f"duplicate definition Id: {ids[ident]} and {item['path']}")
        ids[ident] = item["path"]
    diagnostics = graph_diagnostics(records)
    add_reviewed_mappings(records, mapping_path, manifest_root)
    count = lambda kind, enabled: sum(item["kind"] == kind and item["enabled"] == enabled for item in records)
    digest = hashlib.sha256()
    for item in records:
        digest.update(item["path"].encode("utf-8") + b"\0" + bytes.fromhex(item["sha256"]))
    return {
        "schema_version": 1,
        "source": {"repository": "EricZimmerman/KapeFiles", "git_revision": revision,
                   "definition_tree_sha256": digest.hexdigest()},
        "summary": {
            "targets": {"total": count("target", True) + count("target", False),
                        "enabled": count("target", True), "disabled": count("target", False)},
            "modules": {"total": count("module", True) + count("module", False),
                        "enabled": count("module", True), "disabled": count("module", False)},
            "diagnostics": {code: sum(item["code"] == code for item in diagnostics)
                            for code in ("cycle", "missing-reference", "enabled-references-disabled")},
            "reviewed_partial_targets": sum(bool(item["native_parser_mappings"]) for item in records),
        },
        "definitions": records,
        "diagnostics": diagnostics,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kape-root", required=True, type=Path, help="local direct KapeFiles git checkout (no download)")
    parser.add_argument("--expected-revision", help="optional pinned 40-character lowercase git HEAD SHA")
    parser.add_argument("--mapping-file", type=Path, help="explicit, manually reviewed partial target mappings")
    parser.add_argument("--manifest-root", type=Path, help="Martyrdom repository root, required with mapping file")
    parser.add_argument("--strict", action="store_true", help="exit 2 after emitting JSON for any graph diagnostics")
    args = parser.parse_args(argv)
    if args.expected_revision is not None and not SHA.fullmatch(args.expected_revision):
        parser.error("--expected-revision must be a lowercase 40-character SHA")
    try:
        report = inventory(args.kape_root, args.expected_revision, args.mapping_file, args.manifest_root)
    except AuditError as exc:
        print(f"kape-coverage: {exc}", file=sys.stderr)
        return 2
    json.dump(report, sys.stdout, indent=2, sort_keys=True, ensure_ascii=True)
    sys.stdout.write("\n")
    if report["diagnostics"]:
        print(f"kape-coverage: {len(report['diagnostics'])} graph diagnostics (see report)", file=sys.stderr)
    return 2 if args.strict and report["diagnostics"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
