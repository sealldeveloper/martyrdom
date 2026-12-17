#!/usr/bin/env python3
"""Discover, validate, test, and build Martyrdom technique packages."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]
TECHNIQUES = ROOT / "techniques"
SCHEMA = TECHNIQUES / "manifest.schema.json"


@dataclass(frozen=True)
class Technique:
    directory: Path
    manifest_path: Path
    manifest: dict

    @property
    def identifier(self) -> str:
        return str(self.manifest.get("id", self.directory.name))

    @property
    def has_cargo(self) -> bool:
        return (self.directory / "Cargo.toml").is_file()


def discover(selected: set[str] | None = None) -> list[Technique]:
    techniques: list[Technique] = []
    manifest_paths = sorted(TECHNIQUES.glob("*/technique.json"))
    manifest_directories = {path.parent for path in manifest_paths}
    missing = sorted(
        path.relative_to(ROOT).as_posix()
        for path in TECHNIQUES.iterdir()
        if path.is_dir() and path not in manifest_directories
    )
    if missing:
        raise SystemExit(f"technique directories missing technique.json: {', '.join(missing)}")
    for manifest_path in manifest_paths:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise SystemExit(f"invalid {manifest_path.relative_to(ROOT)}: {error}") from error
        technique = Technique(manifest_path.parent, manifest_path, manifest)
        if selected and technique.identifier not in selected and technique.directory.name not in selected:
            continue
        techniques.append(technique)
    if selected:
        found = {item.identifier for item in techniques} | {item.directory.name for item in techniques}
        missing = sorted(selected - found)
        if missing:
            raise SystemExit(f"unknown techniques: {', '.join(missing)}")
    return techniques


def validate(techniques: Iterable[Technique]) -> None:
    try:
        from jsonschema import Draft202012Validator
    except ImportError as error:
        raise SystemExit("manifest validation requires the Python 'jsonschema' package") from error

    try:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"invalid manifest schema: {error}") from error
    validator = Draft202012Validator(schema)
    seen: set[str] = set()
    failures = 0
    for technique in techniques:
        errors = sorted(
            validator.iter_errors(technique.manifest),
            key=lambda item: (
                tuple(str(part) for part in item.absolute_path),
                tuple(str(part) for part in item.absolute_schema_path),
                item.message,
            ),
        )
        identifier = technique.identifier
        if identifier in seen:
            print(f"FAIL {identifier}: duplicate technique id", file=sys.stderr)
            failures += 1
        seen.add(identifier)
        if errors:
            failures += 1
            for error in errors:
                location = ".".join(str(part) for part in error.absolute_path) or "<root>"
                print(f"FAIL {identifier} {location}: {error.message}", file=sys.stderr)
        else:
            print(f"OK   {identifier}: manifest")
    if failures:
        raise SystemExit(1)


def cargo(techniques: Iterable[Technique], arguments: list[str], dry_run: bool = False) -> None:
    failures: list[str] = []
    env = os.environ.copy()
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "target" / "techniques"))
    for technique in techniques:
        if not technique.has_cargo:
            print(f"SKIP {technique.identifier}: no Cargo.toml")
            continue
        command = ["cargo", *arguments]
        print(f"RUN  {technique.identifier}: {' '.join(command)}", flush=True)
        if dry_run:
            continue
        result = subprocess.run(command, cwd=technique.directory, env=env, check=False)
        if result.returncode:
            failures.append(technique.identifier)
    if failures:
        raise SystemExit(f"failed techniques: {', '.join(failures)}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("list", "validate", "check", "test", "build"))
    parser.add_argument("technique", nargs="*", help="technique id or directory name")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="list output format")
    parser.add_argument("--dry-run", action="store_true", help="print Cargo commands without executing them")
    args = parser.parse_args()
    techniques = discover(set(args.technique) or None)

    if args.command == "list":
        rows = [
            {
                "id": technique.identifier,
                "mode": technique.manifest.get("mode", "?"),
                "path": technique.directory.relative_to(ROOT).as_posix(),
                "rust": technique.has_cargo,
            }
            for technique in techniques
        ]
        if args.format == "json":
            print(json.dumps(rows, sort_keys=True, separators=(",", ":")))
        else:
            for row in rows:
                print(f"{row['id']}\t{row['mode']}\t{row['path']}\t{'rust' if row['rust'] else 'external'}")
    elif args.command == "validate":
        validate(techniques)
    elif args.command == "check":
        validate(techniques)
        cargo(techniques, ["check", "--all-targets", "--locked"], args.dry_run)
    elif args.command == "test":
        validate(techniques)
        cargo(techniques, ["test", "--all-targets", "--locked"], args.dry_run)
    elif args.command == "build":
        validate(techniques)
        cargo(techniques, ["build", "--release", "--all-targets", "--locked"], args.dry_run)


if __name__ == "__main__":
    main()
