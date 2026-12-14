#!/usr/bin/env python3
"""Real Linux/X11 acceptance for native one-field secret reveal controls.

This uses only the disposable indexed fixture from seed_native_accounts. It
checks the Operating System account Credentials tab plus generic artifact
inspection for os.system_secret and app.credential. The script never prints
synthetic secret values and never opens original evidence or a network service.

From apps/desktop after building the API example and desktop binary:
  xvfb-run -a -s '-screen 0 1350x900x24' python3 scripts/gui_secret_reveal_linux.py
"""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

import gui_os_accounts_linux as accounts
import gui_smoke_linux as gui
import gui_strings_linux as screen


MARKERS = {
    "nt": "ntfieldcanary",
    "lm": "lmfieldcanary",
    "system": "systemfieldcanary",
    "app": "appfieldcanary",
}


def snapshot(app, working, name):
    shot, lines = screen.screenshot(app, working, name)
    assert app.poll() is None, "native desktop exited during secret GUI acceptance"
    return shot, lines


def marker_visible(lines, name, *, x_min=0, y_min=0, x_max=1350, y_max=900):
    return screen.find(lines, MARKERS[name], x_min=x_min, x_max=x_max,
                       y_min=y_min, y_max=y_max)


def assert_markers_hidden(lines, *allowed):
    allowed = set(allowed)
    for name in MARKERS:
        if name not in allowed:
            assert not marker_visible(lines, name), "a non-selected secret value is visible"


def archive(shot, working, name):
    shot.replace(working / f"{name}.png")


def window_id(app):
    rows = gui.run("xdotool", "search", "--onlyvisible", "--all", "--pid", str(app.pid),
                   "--name", "Martyrdom").strip().splitlines()
    assert rows, "native Martyrdom window is not visible"
    return rows[-1]


def resize(app, width, height):
    win = window_id(app)
    gui.run("xdotool", "windowfocus", "--sync", win)
    gui.run("xdotool", "windowmove", win, "0", "0")
    gui.run("xdotool", "windowsize", "--sync", win, str(width), str(height))
    time.sleep(.5)


def field_point(lines, names, *, x_min=275, y_min=200, x_max=1325, y_max=850):
    for name in names:
        point = screen.find(lines, name, x_min=x_min, x_max=x_max,
                            y_min=y_min, y_max=y_max)
        if point:
            return point
    return None


def scroll_for_field(app, working, names, screenshot_name, *, x=1050, y=720,
                     x_min=275, y_min=200, x_max=1325, y_max=850,
                     wheel_button="5", wheel_steps=2):
    for attempt in range(10):
        shot, lines = snapshot(app, working, f"{screenshot_name}-{attempt}.png")
        point = field_point(lines, names, x_min=x_min, y_min=y_min,
                            x_max=x_max, y_max=y_max)
        if point:
            return shot, lines, point
        gui.run("xdotool", "mousemove", str(x), str(y))
        for _ in range(wheel_steps):
            gui.run("xdotool", "click", wheel_button)
        time.sleep(.25)
    raise AssertionError("secret field did not become visible after bounded scrolling")


def compact_field(app, working, names, screenshot_name):
    """Locate a compact credential row with contrast-preserving regional OCR."""
    for attempt in range(10):
        for name in names:
            point = screen.visible(
                app, working, f"{screenshot_name}-{attempt}-{name}.png", name,
                x_min=275, y_min=300, x_max=795, y_max=450)
            if point:
                shot, lines = snapshot(app, working, f"{screenshot_name}-{attempt}.png")
                return shot, lines, point
        gui.run("xdotool", "mousemove", "690", "470")
        gui.run("xdotool", "click", "5")
        time.sleep(.25)
    raise AssertionError("compact secret field did not become visible after bounded scrolling")


def hover_eye(app, working, field, expected_tooltips, name, *, width=1350):
    """Find the icon-only eye by its real egui tooltip without clicking it."""
    candidates = [field[0] + offset for offset in (45, 65, 85, 95, 105, 125, 155, 190)]
    candidates.extend(width - offset for offset in (20, 24, 30, 42, 62, 82, 112, 152, 202, 262, 332, 412))
    candidates.extend(range(width - 480, 300, -70))
    for y in (field[1], field[1] + 7, field[1] + 13):
        for x in candidates:
            if x <= field[0] + 45:
                continue
            gui.run("xdotool", "mousemove", str(x), str(y))
            time.sleep(.55)
            _, lines = snapshot(app, working, f"{name}-hover.png")
            for tooltip in expected_tooltips:
                if screen.find(lines, tooltip, x_min=250, y_min=100):
                    return x, y
    raise AssertionError("per-field eye tooltip was not found")


def wait_marker(app, working, name, visible, screenshot_name, *, allowed=()):
    def ready():
        shot, lines = snapshot(app, working, f"{screenshot_name}-probe.png")
        found = bool(marker_visible(lines, name))
        if found != visible:
            return False
        assert_markers_hidden(lines, *(set(allowed) | ({name} if visible else set())))
        archive(shot, working, screenshot_name)
        return True
    gui.until(ready, 40)


def wait_compact_marker(app, working, name, visible, screenshot_name):
    """Verify a secret transition in the compact viewport with regional OCR."""
    def ready():
        found = bool(screen.visible(
            app, working, f"{screenshot_name}-contrast.png", MARKERS[name],
            x_min=275, y_min=300, x_max=795, y_max=450))
        if found != visible:
            return False
        shot, lines = snapshot(app, working, f"{screenshot_name}-probe.png")
        assert_markers_hidden(lines, *((name,) if visible else ()))
        archive(shot, working, screenshot_name)
        return True
    gui.until(ready, 40)


def open_alice_credentials(app, working):
    accounts.open_accounts(app, working)
    accounts.check_scope(app, working, "all case sources")
    accounts.select_source(app, working, "alice fixture source", accounts.SOURCE_A)
    alice = accounts.verify_alice(app, working)
    gui.click(alice)
    gui.until(lambda: accounts.detail_id(snapshot(app, working, "alice-selected.png")[1], "alice"), 40)
    accounts.select_tab(app, working, "credentials")


def normal_account_reveal(app, working):
    open_alice_credentials(app, working)

    def masked():
        shot, lines = snapshot(app, working, "account-masked-probe.png")
        nt = field_point(lines, ("nt_hash", "nthash"), y_min=240)
        if not nt:
            gui.run("xdotool", "mousemove", "1080", "700")
            gui.run("xdotool", "click", "5")
            return False
        assert_markers_hidden(lines)
        archive(shot, working, "account-fields-masked")
        return nt

    nt = gui.until(masked, 45)
    nt_eye = hover_eye(app, working, nt, ("reveal nt_hash", "reveal nthash"), "account-nt")
    gui.click(nt_eye)
    wait_marker(app, working, "nt", True, "account-nt-revealed")

    # One eye must reveal only one field. Selecting LM replaces the retained NT value.
    _, lines, lm = scroll_for_field(
        app, working, ("lm_hash", "lmhash"), "account-lm",
        wheel_button="4", wheel_steps=1)
    lm_eye = hover_eye(app, working, lm, ("reveal lm_hash", "reveal lmhash"), "account-lm")
    gui.click(lm_eye)
    wait_marker(app, working, "lm", True, "account-lm-revealed")

    # The same selected eye hides the field.
    _, lines, lm = scroll_for_field(
        app, working, ("lm_hash", "lmhash"), "account-lm-hide",
        wheel_button="4", wheel_steps=1)
    lm_eye = hover_eye(app, working, lm, ("hide lm_hash", "hide lmhash"), "account-lm-hide")
    gui.click(lm_eye)
    wait_marker(app, working, "lm", False, "account-fields-hidden")

    # Changing tabs clears transient plaintext.
    accounts.select_tab(app, working, "overview")
    accounts.select_tab(app, working, "credentials")
    shot, lines = snapshot(app, working, "account-tab-reset-probe.png")
    assert_markers_hidden(lines)
    archive(shot, working, "account-tab-reset")


def missing_account_state(app, working):
    accounts.select_tab(app, working, "overview")
    _, lines = snapshot(app, working, "alex-row-probe.png")
    alex = accounts.identity(lines, "alex")
    assert alex, "Alex fixture account is not visible"
    gui.click(alex)
    gui.until(lambda: accounts.detail_id(snapshot(app, working, "alex-selected.png")[1], "alex"), 35)
    accounts.select_tab(app, working, "credentials")

    def missing():
        shot, lines = snapshot(app, working, "account-missing-probe.png")
        point = screen.find(lines, "no secret value was emitted", x_min=275, y_min=250)
        if not point:
            gui.run("xdotool", "mousemove", "1080", "700")
            gui.run("xdotool", "click", "5", "click", "5")
            return False
        assert_markers_hidden(lines)
        archive(shot, working, "account-missing")
        return True
    gui.until(missing, 40)


def compact_account_reveal(app, working):
    # Return to Alice, then prove the same one-field interaction under the
    # narrow responsive layout and a scrolled credential detail.
    accounts.select_tab(app, working, "overview")
    _, lines = snapshot(app, working, "alice-compact-row-probe.png")
    alice = accounts.identity(lines, "alice")
    assert alice, "Alice fixture account is not visible"
    gui.click(alice)
    accounts.select_tab(app, working, "credentials")
    resize(app, 800, 520)
    gui.click(gui.until(lambda: screen.visible(
        app, working, "compact-details-probe.png", "details",
        x_min=275, y_min=90, x_max=780, y_max=135), 30))
    shot, lines, nt = compact_field(
        app, working, ("nt_hash", "nthash"), "compact-account-field")
    assert_markers_hidden(lines)
    archive(shot, working, "compact-account-masked")
    # In the narrow viewport the right-aligned eye sits against the window
    # edge, so its tooltip is intentionally clipped. Click the painted eye
    # aligned with the OCR-confirmed row and verify the exact value transition.
    gui.click((778, nt[1] + 4))
    wait_compact_marker(app, working, "nt", True, "compact-account-revealed")
    _, _, nt = compact_field(
        app, working, ("nt_hash", "nthash"), "compact-account-hide")
    gui.click((778, nt[1] + 4))
    wait_compact_marker(app, working, "nt", False, "compact-account-hidden")
    resize(app, 1350, 850)


def open_artifacts(app, working):
    gui.click(gui.until(lambda: accounts.shown(
        app, working, "artifacts-tab-probe.png", "artifacts",
        x_min=275, x_max=620, y_min=50, y_max=95), 40))
    gui.until(lambda: accounts.shown(
        app, working, "artifact-filter-probe.png", "filter type",
        x_min=275, x_max=850, y_min=90, y_max=150), 40)


def filter_artifact(app, working, artifact_type, expected_item):
    def input_point():
        shot, lines = snapshot(app, working, "artifact-filter-input.png")
        point = screen.find(lines, "exact type", x_min=275, x_max=720, y_min=90, y_max=150)
        if point:
            return point
        # Once populated, target the input immediately left of Filter type.
        button = screen.find(lines, "filter type", x_min=420, x_max=850,
                             y_min=90, y_max=150)
        return (button[0] - 145, button[1]) if button else None
    point = gui.until(input_point, 30)
    gui.click(point)
    gui.run("xdotool", "key", "ctrl+a")
    gui.run("xdotool", "type", "--clearmodifiers", "--delay", "20", artifact_type)
    gui.run("xdotool", "key", "Return")

    def loaded():
        shot, lines = snapshot(app, working, "artifact-row-probe.png")
        assert_markers_hidden(lines)
        result = screen.find(lines, "1 result", x_min=275, y_min=120, y_max=180)
        item = None
        for label in expected_item:
            item = screen.find(lines, label, x_min=275, y_min=165, y_max=480)
            if item:
                break
        if result and item:
            return item
        return False
    item = gui.until(loaded, 50)
    gui.click(item)
    time.sleep(.4)


def generic_field(app, working, names, probe, *, width=1350, allowed=()):
    shot, lines, field = scroll_for_field(
        app, working, names, probe, x=width - 90, y=780 if width > 900 else 470,
        x_min=260 if width > 900 else 20, y_min=350 if width > 900 else 180,
        # Keep generic field-label OCR in the inspector's left label column;
        # otherwise the explanatory sentence's word "value" wins first.
        x_max=430 if width > 900 else width - 15,
        y_max=835 if width > 900 else 510)
    assert_markers_hidden(lines, *allowed)
    return shot, lines, field


def generic_reveal(app, working, artifact_type, row_labels, field_names, marker, prefix):
    filter_artifact(app, working, artifact_type, row_labels)
    shot, lines, field = generic_field(app, working, field_names, prefix + "-field")
    archive(shot, working, prefix + "-masked")
    eye = hover_eye(app, working, field,
                    ("reveal only this sensitive value", f"reveal {field_names[0]}",
                     "reveal value", "reveal /attributes/value"),
                    prefix)
    gui.click(eye)
    wait_marker(app, working, marker, True, prefix + "-revealed")
    _, _, field = generic_field(app, working, field_names, prefix + "-hide-field",
                                allowed=(marker,))
    eye = hover_eye(app, working, field,
                    ("hide this sensitive value", f"hide {field_names[0]}",
                     "hide value", "hide /attributes/value"),
                    prefix + "-hide")
    gui.click(eye)
    wait_marker(app, working, marker, False, prefix + "-hidden")


def generic_error_state(app, working):
    # The app credential contains a deliberately oversized synthetic field.
    # The field remains masked; the exact reveal endpoint rejects its payload.
    shot, lines, field = generic_field(
        app, working, ("oversized value", "oversized_value"), "app-error-field")
    assert_markers_hidden(lines)
    eye = hover_eye(app, working, field,
                    ("reveal only this sensitive value", "reveal oversized value",
                     "reveal oversized_value", "reveal /attributes/oversized_value"),
                    "app-error")
    gui.click(eye)

    def rejected():
        shot, lines = snapshot(app, working, "app-error-probe.png")
        error = (screen.find(lines, "reveal unavailable", x_min=275, y_min=300)
                 or screen.find(lines, "exceeds the reveal limit", x_min=275, y_min=300))
        if not error:
            return False
        assert_markers_hidden(lines)
        archive(shot, working, "app-reveal-error")
        return True
    gui.until(rejected, 40)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=gui.BINARY)
    parser.add_argument("--seeder", type=pathlib.Path, default=accounts.SEEDER)
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="archive synthetic screenshots with exclusive create")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    for path in (args.binary, args.seeder):
        if not path.is_file():
            raise SystemExit(f"Build required executable: {path}")
    for tool in ("xdotool", "magick", "tesseract", "import"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing Linux GUI test tool: {tool}")

    with tempfile.TemporaryDirectory(prefix="martyrdom-secret-reveal-gui-") as temp:
        working = pathlib.Path(temp)
        (working / "home").mkdir()
        (working / "empty-catalog").mkdir()
        workspace = working / "workspace"
        subprocess.run((str(args.seeder), "--secrets", str(workspace)), check=True, timeout=90,
                       capture_output=True, text=True)
        accounts.check_seed(workspace, args.seeder, include_secret_uat=True)
        app = accounts.launch(args.binary, workspace, working, "secret-reveal")
        try:
            gui.until(lambda: accounts.shown(app, working, "ready-probe.png", "new case",
                                             x_min=950, y_max=55), 60)
            accounts.open_case(app, working)
            normal_account_reveal(app, working)
            missing_account_state(app, working)
            compact_account_reveal(app, working)
            open_artifacts(app, working)
            generic_reveal(app, working, "os.system_secret",
                           ("sensitive record", "synthetic machine secret", "machine-secret"),
                           ("value",), "system", "system")
            generic_reveal(app, working, "app.credential",
                           ("sensitive record", "synthetic signal session", "signal"),
                           ("value",), "app", "app")
            generic_error_state(app, working)
            screen.stop(app)
            accounts.check_seed(workspace, args.seeder, include_secret_uat=True)

            if args.evidence_dir:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                names = (
                    "account-fields-masked", "account-nt-revealed",
                    "account-lm-revealed", "account-fields-hidden", "account-tab-reset",
                    "account-missing", "compact-account-masked",
                    "compact-account-revealed", "compact-account-hidden",
                    "system-masked", "system-revealed", "system-hidden",
                    "app-masked", "app-revealed", "app-hidden", "app-reveal-error",
                )
                for name in names:
                    with (working / f"{name}.png").open("rb") as source, \
                         (args.evidence_dir / f"linux-secret-reveal-{name}.png").open("xb") as dest:
                        shutil.copyfileobj(source, dest)
            print("PASS: native account and generic artifact views kept synthetic secrets masked, "
                  "revealed only the selected field, hid/reset transient values, displayed the "
                  "missing and rejected-reveal states, and remained operable in normal and compact "
                  "Linux/X11 layouts")
        except Exception:
            destination = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-secret-reveal-failure-"))
            for pattern in ("*.png", "*.stderr"):
                for source in working.glob(pattern):
                    shutil.copy2(source, destination / source.name)
            print(f"Native secret reveal GUI acceptance failed; synthetic screenshots/logs: {destination}",
                  file=sys.stderr)
            raise
        finally:
            screen.stop(app)


if __name__ == "__main__":
    main()
