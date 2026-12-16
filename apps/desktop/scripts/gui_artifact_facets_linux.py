#!/usr/bin/env python3
"""Real Linux/X11 acceptance for native artifact facets and exact-type navigation.

Uses only the disposable indexed account fixture; this does not test original
acquisition bytes, Windows/macOS, or full artifact/technique parity. Build the
API fixture and desktop binary first, then run under xvfb-run 1350x900x24.
"""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import gui_os_accounts_linux as accounts
import gui_smoke_linux as gui
import gui_strings_linux as screen


def snapshot(app, working, name):
    shot, lines = screen.screenshot(app, working, name)
    text = " ".join(word[0] for line in lines for word in line)
    for problem in ("artifact facets unavailable", "could not open", "workspace unavailable"):
        assert problem not in text, f"visible native error: {problem}"
    return shot, lines


def observed(app, working, name, count, total_count):
    def loaded():
        shot, lines = snapshot(app, working, name + "-probe.png")
        suffix = "" if total_count == 1 else "s"
        total = screen.find(lines, f"{total_count} observed artifact{suffix}", x_min=325, x_max=1000,
                            y_min=155, y_max=500)
        assert total, "facet total does not match source scope"
        # Isolate the modal controls below the total from the dimmed table.
        # Sparse full-screen OCR skips the selected type's tinted button.
        x, y = 330, total[1] + 40
        crop = working / "observed-buttons.png"
        gui.run("magick", str(shot), "-crop", f"260x100+{x}+{y}", "+repage",
                "-resize", "300%", "-colorspace", "Gray", "-normalize", "-negate",
                "-threshold", "48%", str(crop))
        words = screen.run("tesseract", str(crop), "stdout", "--psm", "6", "tsv")
        controls = []
        for row in words.splitlines()[1:]:
            fields = row.split("\t", 11)
            if len(fields) == 12 and fields[11].strip():
                left, top, width, height = (int(v) / 3 for v in fields[6:10])
                controls.append((fields[11], x + left, y + top, width, height))
        heading = screen.find([controls], "observed types", y_max=y + 35)
        assert heading, "observed findings section missing"
        point = screen.find([controls], f"account {count} os.account", y_min=heading[1] + 3)
        assert point, "os.account not visible as an observed, navigable type"
        shot.replace(working / f"{name}.png")
        return point
    return gui.until(loaded, 60)


def navigate(app, working, name, count, names):
    gui.click(gui.until(lambda: accounts.shown(app, working, "artifacts-tab-probe.png",
                                              "artifacts", x_min=275, x_max=600,
                                              y_min=50, y_max=95), 40))
    gui.click(gui.until(lambda: accounts.shown(app, working, "groups-probe.png",
                                              "artifact groups", x_min=275, x_max=600,
                                              y_min=95, y_max=145), 45))
    # The Alice source also contains one non-account artifact. Assert the
    # full scoped total separately from the exact os.account row count.
    total_count = count + int("alice" in names)
    gui.click(observed(app, working, name + "-facet", count, total_count))
    def loaded():
        shot, lines = snapshot(app, working, name + "-rows-probe.png")
        assert not screen.find(lines, "observed types", x_min=325, y_min=160), (
            "facet selection did not dismiss the modal")
        apply = screen.find(lines, "filter type", x_min=400, y_min=95, y_max=145)
        assert apply, "exact type filter missing"
        # Isolate the filter; full-window OCR merges it with the adjacent button.
        crop = working / 'exact-filter.png'
        gui.run('magick', str(shot), '-crop', '263x21+396+100', '+repage',
                '-resize', '400%', '-negate', '-colorspace', 'Gray', '-normalize', str(crop))
        observed_type = screen.run('tesseract', str(crop), 'stdout', '--psm', '6').strip()
        assert observed_type == 'os.account', f'Unexpected exact filter: {observed_type!r}'
        suffix = "" if count == 1 else "s"
        assert screen.find(lines, f"{count} result{suffix}", x_min=275, y_min=125, y_max=165), (
            "artifact results have not finished loading")
        assert screen.find(lines, f"page 1 {count} row{suffix}",
                           x_min=275, y_min=155, y_max=520), (
            "facet selection did not load the expected bounded artifact page")
        # Item is now the first column, not the second. Verify exact identities.
        gui.run('magick', str(shot), '-crop', f'130x{28*count}+280+199', '+repage',
                '-resize', '400%', '-negate', '-colorspace', 'Gray', '-normalize', str(crop))
        items = screen.run('tesseract', str(crop), 'stdout', '--psm', '6').lower().split()
        assert sorted(items) == sorted(names), f'Unexpected scoped items: {items!r}'
        shot.replace(working / f"{name}-rows.png")
        return True
    gui.until(loaded, 60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=gui.BINARY)
    parser.add_argument("--seeder", type=pathlib.Path, default=accounts.SEEDER)
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="archive synthetic GUI screenshots with exclusive create")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    for path in (args.binary, args.seeder):
        if not path.is_file():
            raise SystemExit(f"Build required executable: {path}")
    for tool in ("xdotool", "magick", "tesseract", "import"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing Linux GUI test tool: {tool}")
    with tempfile.TemporaryDirectory(prefix="martyrdom-facets-gui-") as temp:
        working = pathlib.Path(temp)
        (working / "home").mkdir()
        (working / "empty-catalog").mkdir()
        workspace = working / "workspace"
        subprocess.run((str(args.seeder), str(workspace)), check=True, timeout=60,
                       capture_output=True, text=True)
        accounts.check_seed(workspace, args.seeder)
        app = accounts.launch(args.binary, workspace, working, "initial")
        try:
            gui.until(lambda: accounts.shown(app, working, "ready-probe.png", "new case",
                                             x_min=950, y_max=55), 60)
            accounts.open_case(app, working)
            navigate(app, working, "case", 3, ("alice", "alex", "bob"))
            accounts.select_source(app, working, "alice fixture source", accounts.SOURCE_A,
                                   from_artifacts=True)
            navigate(app, working, "alice", 2, ("alice", "alex"))
            accounts.select_source(app, working, "bob fixture source", accounts.SOURCE_B,
                                   from_artifacts=True)
            navigate(app, working, "bob", 1, ("bob",))
            screen.stop(app)
            accounts.check_seed(workspace, args.seeder)  # Only after GUI releases workspace.
            app = accounts.launch(args.binary, workspace, working, "restart")
            gui.until(lambda: accounts.shown(app, working, "restart-ready.png", "new case",
                                             x_min=950, y_max=55), 60)
            accounts.open_case(app, working)
            # The last selected source is part of the per-case workspace. A
            # restart must restore Bob, not silently widen to the case scope.
            navigate(app, working, "restart-bob", 1, ("bob",))
            accounts.select_source(app, working, "all data sources", "all case sources",
                                   from_artifacts=True)
            navigate(app, working, "restart-case", 3, ("alice", "alex", "bob"))
            screen.stop(app)
            accounts.check_seed(workspace, args.seeder)
            if args.evidence_dir:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                for name in ("case", "alice", "bob", "restart-bob", "restart-case"):
                    for suffix in ("-facet", "-rows"):
                        with (working / f"{name}{suffix}.png").open("rb") as source, \
                             (args.evidence_dir / f"linux-facets-{name}{suffix}.png").open("xb") as dest:
                            shutil.copyfileobj(source, dest)
            print("PASS: native artifact facet counts and exact-type navigation stayed scoped "
                  "across two indexed sources, persisted Bob scope across restart, and "
                  "explicit all-source navigation (synthetic Linux/X11 fixture only)")
        except Exception:
            destination = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-facets-gui-failure-"))
            for pattern in ("*.png", "*.stderr"):
                for source in working.glob(pattern):
                    shutil.copy2(source, destination / source.name)
            print(f"Artifact facet GUI acceptance failed; screenshots/logs: {destination}",
                  file=sys.stderr)
            raise
        finally:
            screen.stop(app)


if __name__ == "__main__":
    main()
