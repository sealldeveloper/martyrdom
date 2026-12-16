#!/usr/bin/env python3
"""Zoom recovery controls in a disposable native Linux/X11 case (synthetic only).

Checks selection, opt-in, password masking, and normal/compact layouts. Does not
claim any real Zoom database or cryptographic interoperability has been tested.
"""
import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import gui_analysis_recovery_linux as base
import gui_smoke_linux as gui
import gui_strings_linux as screen


def save(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as stream, destination.open("xb") as output:
        shutil.copyfileobj(stream, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=gui.BINARY)
    parser.add_argument("--evidence-dir", type=pathlib.Path)
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    for executable in (args.binary, base.SEEDER):
        if not executable.is_file():
            raise SystemExit(f"build required executable: {executable}")
    with tempfile.TemporaryDirectory(prefix="martyrdom-zoom-gui-") as temporary:
        work = pathlib.Path(temporary)
        (work / "home").mkdir()
        workspace = work / "workspace"
        catalog = work / "catalog"
        base.make_catalog(catalog)
        subprocess.run((str(base.SEEDER), str(workspace)), check=True,
                       capture_output=True, text=True, timeout=60)
        app = base.launch(args.binary, workspace, catalog, work)
        try:
            def ready():
                if app.poll() is not None:
                    raise AssertionError(f"native app exited: {app.returncode}")
                found = subprocess.run(("xdotool", "search", "--onlyvisible", "--name", "Martyrdom"),
                                       capture_output=True, text=True, timeout=10)
                return found.stdout.strip() if found.returncode == 0 else None
            gui.until(ready, 50)
            base.open_analysis(app, work)
            for attempt in range(3):
                _, selection = base.snapshot(app, work, f"zoom-selection-{attempt}.png")
                if base.find(selection, "10 compatible techniques", x_min=300, y_min=100):
                    break
                button = base.point(app, work, "zoom-select-all", "all compatible", x_min=300,
                                    y_min=100, y_max=400)
                gui.click(button)
                base.run("xdotool", "sleep", "0.25")
            else:
                raise AssertionError("All compatible techniques did not select Zoom")
            option = base.scroll_to(app, work, "zoom windows native databases", x_min=300, y_min=80)
            assert option, "Zoom checkbox not displayed"
            before, _ = base.snapshot(app, work, "zoom-default-off.png")
            gui.click((option[0], option[1] + 6))
            base.run("xdotool", "sleep", "0.25")
            field = base.scroll_to(app, work, "recovered zoom database passphrase", x_min=300, y_min=80)
            gui.click((field[0] + 90, field[1] + 27))
            base.type_text(base.ZOOM_MARKER)
            normal, lines = base.snapshot(app, work, "zoom-normal.png")
            assert base.find(lines, "recovered zoom database passphrase", x_min=300, y_min=80)
            base.assert_masked(normal, work, base.ZOOM_MARKER)
            window = base.run("xdotool", "search", "--onlyvisible", "--name", "Martyrdom").splitlines()[-1]
            base.run("xdotool", "windowsize", window, "1024", "768")
            base.run("xdotool", "windowmove", window, "0", "0")
            # OCR must exclude the unused black Xvfb root after window resizing.
            # The shared scroll helper assumes a fixed 1350x900 viewport.
            compact, compact_lines = screen.screenshot(app, work, "zoom-compact.png",
                                                     viewport=(1024, 768))
            compact_option = screen.find(compact_lines, "zoom windows native databases",
                                         x_min=100, y_min=65, x_max=1024, y_max=768)
            compact_field = screen.find(compact_lines, "recovered zoom database passphrase",
                                        x_min=100, y_min=65, x_max=1024, y_max=768)
            assert compact_option, "Zoom checkbox not visible in compact viewport"
            assert compact_field, "Zoom passphrase control not visible in compact viewport"
            base.assert_masked(compact, work, base.ZOOM_MARKER)
            if args.evidence_dir:
                save(before, args.evidence_dir / "zoom-default-off.png")
                save(normal, args.evidence_dir / "zoom-normal.png")
                save(compact, args.evidence_dir / "zoom-compact.png")
            print("PASS: native Zoom opt-in, masked field, normal and compact layouts (synthetic Linux/X11)")
        except Exception:
            destination = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-zoom-gui-failure-"))
            for pattern in ("*.png", "*.stderr", "*.stdout"):
                for source in work.glob(pattern):
                    shutil.copy2(source, destination / source.name)
            print(f"Zoom GUI acceptance failed; screenshots/logs: {destination}", file=sys.stderr)
            raise
        finally:
            screen.stop(app)


if __name__ == "__main__":
    main()
