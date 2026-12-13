#!/usr/bin/env python3
"""Fail CI if the native desktop's normal dependency tree gains a web wrapper.

This is a dependency guard, not evidence that GUI routes are feature-complete,
that no code can open a socket, or that a binary runs on every target OS.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

BANNED_RUNTIME_CRATES = frozenset(
    {
        "axum",
        "axum-core",
        "tower-http",
        "tauri",
        "tauri-runtime",
        "tauri-runtime-wry",
        "wry",
        "web-view",
        "webview2-com",
    }
)


def forbidden_packages(tree: str) -> set[str]:
    """Consume `cargo tree --prefix none --format '{p}'` package lines."""
    found: set[str] = set()
    for raw in tree.splitlines():
        package, marker, _rest = raw.partition(" v")
        if marker and package in BANNED_RUNTIME_CRATES:
            found.add(package)
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tree-file", type=Path, help="inspect a captured cargo-tree fixture instead of running Cargo"
    )
    args = parser.parse_args()
    if args.tree_file is not None:
        tree = args.tree_file.read_text(encoding="utf-8")
    else:
        desktop = Path(__file__).resolve().parents[1]
        result = subprocess.run(
            [
                "cargo", "tree", "--offline", "--locked", "--edges", "normal",
                "--prefix", "none", "--format", "{p}", "-p", "martyrdom-desktop",
            ],
            cwd=desktop,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            print(result.stderr or "cargo tree failed", file=sys.stderr)
            return result.returncode
        tree = result.stdout
    bad = sorted(forbidden_packages(tree))
    if bad:
        print("Native desktop runtime must not include a web transport/wrapper: " + ", ".join(bad), file=sys.stderr)
        return 1
    print("Native desktop normal dependency tree contains no banned web transport or wrapper packages.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
