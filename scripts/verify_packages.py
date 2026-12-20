#!/usr/bin/env python3
"""List and verify Martyrdom's independent Rust packages without a root workspace."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, order=True)
class Package:
    relative_path: str
    group: str
    name: str

    @property
    def directory(self) -> Path:
        return ROOT / self.relative_path

    @property
    def manifest_path(self) -> Path:
        return self.directory / "Cargo.toml"


def _load_package(path: Path, group: str) -> Package:
    manifest_path = path / "Cargo.toml"
    try:
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise SystemExit(f"unable to read {manifest_path.relative_to(ROOT)}: {error}") from error
    name = manifest.get("package", {}).get("name")
    if not isinstance(name, str) or not name:
        raise SystemExit(f"{manifest_path.relative_to(ROOT)} has no package.name")
    if not (path / "Cargo.lock").is_file():
        raise SystemExit(f"{path.relative_to(ROOT)} has no Cargo.lock; locked CI would be non-deterministic")
    return Package(path.relative_to(ROOT).as_posix(), group, name)


def discover() -> list[Package]:
    candidates: list[tuple[Path, str]] = []
    launcher_dir = ROOT / "apps" / "launcher"
    if (launcher_dir / "Cargo.toml").is_file():
        candidates.append((launcher_dir, "launcher"))
    candidates.extend((path.parent, "crates") for path in sorted((ROOT / "crates").glob("*/Cargo.toml")))
    candidates.extend((path.parent, "techniques") for path in sorted((ROOT / "techniques").glob("*/Cargo.toml")))
    packages = sorted(_load_package(path, group) for path, group in candidates)
    names: dict[str, str] = {}
    for package in packages:
        previous = names.setdefault(package.name, package.relative_path)
        if previous != package.relative_path:
            raise SystemExit(
                f"duplicate Rust package name {package.name!r}: {previous}, {package.relative_path}"
            )
    return packages


def select(packages: Iterable[Package], group: str, shard_index: int | None, shard_count: int | None) -> list[Package]:
    selected = [package for package in packages if group == "all" or package.group == group]
    if (shard_index is None) != (shard_count is None):
        raise SystemExit("--shard-index and --shard-count must be supplied together")
    if shard_count is not None:
        if shard_count < 1:
            raise SystemExit("--shard-count must be at least 1")
        if shard_index is None or not 0 <= shard_index < shard_count:
            raise SystemExit(f"--shard-index must be between 0 and {shard_count - 1}")
        selected = [package for index, package in enumerate(selected) if index % shard_count == shard_index]
    if not selected:
        raise SystemExit("package selection is empty")
    return selected


def command_for(package: Package, action: str, locked: bool) -> list[str]:
    if action == "fmt":
        return ["cargo", "fmt", "--all", "--", "--check"]
    command = ["cargo", action, "--all-targets"]
    if locked:
        command.append("--locked")
    return command


def run(packages: Sequence[Package], actions: Sequence[str], locked: bool, dry_run: bool) -> None:
    failures: list[str] = []
    env = os.environ.copy()
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "target" / "packages"))
    for package in packages:
        for action in actions:
            command = command_for(package, action, locked)
            print(f"RUN  {package.relative_path}: {' '.join(command)}", flush=True)
            if dry_run:
                continue
            result = subprocess.run(command, cwd=package.directory, env=env, check=False)
            if result.returncode:
                failures.append(f"{package.relative_path}:{action}")
                break
    if failures:
        raise SystemExit(f"failed package actions: {', '.join(failures)}")


def print_list(packages: Sequence[Package], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps([package.__dict__ for package in packages], sort_keys=True, separators=(",", ":")))
        return
    for package in packages:
        print(f"{package.group}\t{package.name}\t{package.relative_path}")


def print_matrix(group: str, shard_count: int) -> None:
    packages = [package for package in discover() if group == "all" or package.group == group]
    if not packages:
        raise SystemExit("package selection is empty")
    shard_count = min(shard_count, len(packages))
    include = []
    for shard_index in range(shard_count):
        shard = select(packages, "all", shard_index, shard_count)
        include.append(
            {
                "shard_index": shard_index,
                "shard_count": shard_count,
                "label": f"{group}-{shard_index + 1}-of-{shard_count}",
                "package_count": len(shard),
            }
        )
    print(json.dumps({"include": include}, sort_keys=True, separators=(",", ":")))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="list independent packages")
    list_parser.add_argument("--group", choices=("all", "launcher", "crates", "techniques"), default="all")
    list_parser.add_argument("--format", choices=("text", "json"), default="text")
    list_parser.add_argument("--shard-index", type=int)
    list_parser.add_argument("--shard-count", type=int)

    matrix_parser = subparsers.add_parser("matrix", help="emit a compact GitHub Actions shard matrix")
    matrix_parser.add_argument("--group", choices=("all", "launcher", "crates", "techniques"), required=True)
    matrix_parser.add_argument("--shards", type=int, required=True)

    run_parser = subparsers.add_parser("run", help="run Cargo actions independently in selected packages")
    run_parser.add_argument("--group", choices=("all", "launcher", "crates", "techniques"), default="all")
    run_parser.add_argument("--shard-index", type=int)
    run_parser.add_argument("--shard-count", type=int)
    run_parser.add_argument(
        "--action",
        action="append",
        choices=("fmt", "check", "test"),
        dest="actions",
        help="repeat to run multiple actions in order (default: check, test)",
    )
    run_parser.add_argument("--dry-run", action="store_true", help="print commands without executing Cargo")
    run_parser.add_argument("--no-locked", action="store_true", help="do not pass --locked to check/test")

    args = parser.parse_args()
    if args.command == "matrix":
        if args.shards < 1:
            parser.error("--shards must be at least 1")
        print_matrix(args.group, args.shards)
        return

    packages = select(discover(), args.group, args.shard_index, args.shard_count)
    if args.command == "list":
        print_list(packages, args.format)
        return
    run(packages, args.actions or ["check", "test"], not args.no_locked, args.dry_run)


if __name__ == "__main__":
    main()
