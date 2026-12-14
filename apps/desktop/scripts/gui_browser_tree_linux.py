#!/usr/bin/env python3
"""Disposable real-window Linux/X11 browser-profile navigation acceptance.

Requires a freshly built native GUI and seed_native_web_tree example. The
fixture contains synthetic *indexed* metadata, not original browser evidence;
this checks UI scoping, parsed-artifact versus evidence-file navigation and
restart behavior, not acquisition/parsers or Windows/macOS parity. No HTTP
server, browser engine or network is involved.
"""

import argparse
from contextlib import closing
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import gui_os_accounts_linux as accounts
import gui_smoke_linux as gui
import gui_strings_linux as screen

SEEDER = accounts.ROOT / "apps/api/target/debug/examples/seed_native_web_tree"
CASE = "native-web-tree-fixture"
SOURCE_A = "native-browser-source-a"
SOURCE_B = "native-browser-source-b"


def snapshot(app, working, name):
    shot, lines = screen.screenshot(app, working, name)
    text = " ".join(word[0] for line in lines for word in line)
    for problem in ("browser profiles unavailable", "workspace unavailable", "could not open"):
        assert problem not in text, f"visible native error: {problem}"
    return shot, lines


def point(app, working, name, label, **region):
    def visible():
        position = accounts.shown(app, working, f"{name}-probe.png", label, **region)
        assert position, f"{name}: {label!r} not visible in {region}"
        return position
    return gui.until(visible, 50)


def open_case(app, working):
    gui.click(point(app, working, "case", "synthetic indexed",
                    x_max=255, y_min=100, y_max=300))
    gui.click(point(app, working, "sources", "data sources", x_max=255,
                    y_min=100, y_max=190))


def open_tree(app, working):
    # Unlike the Web Artifacts tab, this view stays visible at compact widths.
    gui.click(point(app, working, "browser-view", "browser data", x_max=255,
                    y_min=200, y_max=450))
    point(app, working, "browser-heading", "web artifacts", x_min=270,
          x_max=800, y_min=95, y_max=145)


def select_source(app, working, label):
    gui.click(point(app, working, "source-" + label.split()[0].lower(), label,
                    x_max=255, y_min=170, y_max=330))
    open_tree(app, working)


def profile(app, working, scope_id, count):
    def loaded():
        shot, lines = snapshot(app, working, f"{scope_id}-tree-probe.png")
        assert screen.find(lines, f"{count} profile{'s' if count != 1 else ''}", x_min=270, y_min=120, y_max=180), (
            "browser profile count differs from the selected source")
        entry = screen.find(lines, "default", x_min=270, y_min=150, y_max=740)
        assert entry, "Default profile not visible"
        assert screen.find(lines, scope_id, x_min=270, y_min=entry[1] - 12, y_max=entry[1] + 12), (
            "Default profile does not belong to the selected source")
        opposite = SOURCE_B if scope_id == SOURCE_A else SOURCE_A
        assert not screen.find(lines, opposite, x_min=270, y_min=150, y_max=740), (
            "another source's browser profile is visible")
        shot.replace(working / f"{scope_id}-tree.png")
        return entry
    return gui.until(loaded, 65)


def expand_and_route(app, working, scope_id):
    gui.click(profile(app, working, scope_id, 2 if scope_id == SOURCE_A else 1))
    history = point(app, working, f"{scope_id}-history", "history", x_min=270,
                    x_max=800, y_min=180, y_max=450)
    gui.click(history)
    expected = 2 if scope_id == SOURCE_A else 1
    titles = ("alice-history-one", "alice-history-two") if scope_id == SOURCE_A else ("bob-history",)

    def parsed(name):
        def loaded():
            shot, lines = snapshot(app, working, f"{scope_id}-{name}-probe.png")
            assert screen.find(lines, scope_id, x_min=270, y_min=95, y_max=135), (
                "parsed History did not retain the selected browser profile filter")
            assert screen.find(lines, f"page 1 {expected} row{'s' if expected != 1 else ''}", x_min=270, y_min=200), (
                "parsed History selection did not load exact scoped artifact page")
            for title in titles:
                assert screen.find(lines, title, x_min=270, y_min=180), title
            for title in ({"alice-history-one", "alice-history-two", "bob-history"} - set(titles)):
                assert not screen.find(lines, title, x_min=270, y_min=180), (
                    f"cross-source parsed artifact: {title}")
            shot.replace(working / f"{scope_id}-{name}.png")
            return True
        gui.until(loaded, 65)
    parsed("parsed")
    more = point(app, working, f"{scope_id}-toolbar-more", "more", y_max=45)
    gui.click(more)
    gui.click(point(app, working, f"{scope_id}-toolbar-refresh", "refresh",
                    x_min=more[0] - 20, x_max=more[0] + 130, y_min=50, y_max=400))
    parsed("parsed-after-refresh")  # A toolbar refresh must retain the exact profile filter.

    # Return to the tree, then open original indexed source files through the
    # separate navigation route. This is not a read of original evidence bytes.
    open_tree(app, working)
    # Several categories have identical buttons; use the one on History's row.
    gui.click(point(app, working, f"{scope_id}-source-files", "source files",
                    x_min=history[0] + 30, y_min=history[1] - 12, y_max=history[1] + 12))

    def evidence():
        shot, lines = snapshot(app, working, f"{scope_id}-evidence-probe.png")
        assert screen.find(lines, scope_id, x_min=270, y_min=95, y_max=135), (
            "indexed source files do not belong to the selected source")
        assert screen.find(lines, "page 1 1 row", x_min=270, y_min=200), (
            "original-evidence navigation did not load a one-file scoped page")
        assert screen.find(lines, "history", x_min=270, x_max=450, y_min=200), (
            "History evidence-file row is missing")
        shot.replace(working / f"{scope_id}-evidence.png")
        return True
    gui.until(evidence, 65)


def check_seed(workspace, seeder):
    with closing(sqlite3.connect(workspace / "control.sqlite")) as db:
        case = db.execute("SELECT id, name FROM cases").fetchall()
        sources = db.execute("SELECT id, file_count, artifact_count FROM data_sources "
                             "ORDER BY id").fetchall()
    assert case == [(CASE, "Synthetic indexed browser profiles")], case
    assert sources == [(SOURCE_A, 3, 3), (SOURCE_B, 1, 1)], sources
    # Python's DuckDB library may predate the Rust library's on-disk format.
    # Reopen through the *same* versioned coordinator, which validates the
    # projection and exact artifact/evidence queries without a database hack.
    subprocess.run((str(seeder), "--check", str(workspace)), check=True,
                   capture_output=True, text=True, timeout=60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=gui.BINARY)
    parser.add_argument("--seeder", type=pathlib.Path, default=SEEDER)
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="archive synthetic GUI screenshots using exclusive create")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    for path in (args.binary, args.seeder):
        if not path.is_file():
            raise SystemExit(f"Build required executable: {path}")
    for tool in ("xdotool", "magick", "tesseract", "import"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing Linux GUI test tool: {tool}")

    with tempfile.TemporaryDirectory(prefix="martyrdom-browser-gui-") as temp:
        working = pathlib.Path(temp)
        (working / "home").mkdir()
        (working / "empty-catalog").mkdir()
        workspace = working / "workspace"
        subprocess.run((str(args.seeder), str(workspace)), check=True, timeout=60,
                       capture_output=True, text=True)
        check_seed(workspace, args.seeder)
        app = accounts.launch(args.binary, workspace, working, "initial")
        try:
            point(app, working, "ready", "new case", y_max=45)
            open_case(app, working)
            select_source(app, working, "Alice browser source")
            expand_and_route(app, working, SOURCE_A)
            select_source(app, working, "Bob browser source")
            expand_and_route(app, working, SOURCE_B)
            screen.stop(app)
            check_seed(workspace, args.seeder)  # Only after the GUI releases its workspace.
            if args.evidence_dir:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                for source_id in (SOURCE_A, SOURCE_B):
                    for suffix in ("tree", "parsed", "parsed-after-refresh", "evidence"):
                        with (working / f"{source_id}-{suffix}.png").open("rb") as source, \
                             (args.evidence_dir / f"linux-browser-{source_id}-{suffix}.png").open("xb") as dest:
                            shutil.copyfileobj(source, dest)
            print("PASS: browser tree kept indexed profiles isolated by source and routed "
                  "parsed History separately from indexed source files (synthetic Linux/X11 only)")
        except Exception:
            destination = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-browser-gui-failure-"))
            for pattern in ("*.png", "*.stderr"):
                for source in working.glob(pattern):
                    shutil.copy2(source, destination / source.name)
            print(f"Browser GUI acceptance failed; screenshots/logs: {destination}",
                  file=sys.stderr)
            raise
        finally:
            screen.stop(app)


if __name__ == "__main__":
    main()
