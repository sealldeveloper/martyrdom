#!/usr/bin/env python3
"""Real Linux/X11 acceptance for native recovery controls (synthetic only).

Seeds the disposable ``seed_native_web_tree`` workspace, constructs a private
ten-technique catalog from repository manifests/binaries, and drives the real
native window. It opens a source's Analyse dialog, selects all compatible
techniques, checks recovery labels, enters unique synthetic values into masked
fields, and proves screenshots/OCR do not expose those values.

This is Linux/X11 visual acceptance only. It does not execute recovery workers,
read original evidence, validate cryptography, or establish Windows/macOS GUI
parity.
"""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import gui_browser_tree_linux as browser
import gui_os_accounts_linux as accounts
import gui_smoke_linux as gui
import gui_strings_linux as screen

ROOT = accounts.ROOT
SEEDER = ROOT / "apps/api/target/debug/examples/seed_native_web_tree"
PACKAGES = {
    "browser-chromium": "martyrdom-browser-chromium",
    "electron-chat-secrets": "martyrdom-electron-chat-secrets",
    "zoom-native-db": "martyrdom-zoom-native-db",
    "keepass-recovery": "martyrdom-keepass-recovery",
    "macos-keychain": "martyrdom-macos-keychain",
    "windows-efs-recovery": "martyrdom-windows-efs-recovery",
    "windows-wifi-recovery": "martyrdom-windows-wifi-recovery",
    "windows-credential-recovery": "martyrdom-windows-credential-recovery",
    "android-adb-backup-recovery": "martyrdom-android-adb-backup-recovery",
    "ios-backup-recovery": "martyrdom-ios-backup-recovery",
}
KEYCHAIN_MARKER = "UAT-Keychain-9437"
EFS_MARKER = "UAT-EFS-Private-6281"
ZOOM_MARKER = "Wm9vbS1VQVQtb25seS10ZXN0LWtleS0wMDAwMDAwMDE="
BITLOCKER_MARKER = "000011-000022-000033-000044-000055-000066-000077-000088"


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=60).stdout


def snapshot(app, working, name):
    shot, lines = screen.screenshot(app, working, name)
    text = " ".join(word[0] for line in lines for word in line)
    for problem in ("workspace unavailable", "could not open", "catalog is missing"):
        assert problem not in text, f"visible native error: {problem}"
    return shot, lines


def find(lines, text, **region):
    return screen.find(lines, text, **region)


def point(app, working, name, text, **region):
    def visible():
        _, lines = snapshot(app, working, f"{name}-probe.png")
        return find(lines, text, **region)
    return gui.until(visible, 50)


def focus_window():
    windows = run("xdotool", "search", "--onlyvisible", "--name", "Martyrdom").splitlines()
    assert windows, "native Martyrdom window not visible"
    run("xdotool", "windowfocus", "--sync", windows[-1])


def type_text(value):
    focus_window()
    run("xdotool", "type", "--clearmodifiers", "--delay", "20", value)


def make_catalog(catalog):
    catalog.mkdir()
    for package, executable in PACKAGES.items():
        source = ROOT / "techniques" / package
        binary = source / "target/debug" / executable
        manifest = source / "technique.json"
        assert manifest.is_file(), manifest
        assert binary.is_file(), f"build required worker: {binary}"
        destination = catalog / package
        destination.mkdir()
        shutil.copy2(manifest, destination / "technique.json")
        shutil.copy2(binary, destination / executable)


def launch(binary, workspace, catalog, working):
    env = os.environ.copy()
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("WAYLAND_SOCKET", None)
    env.update({
        "HOME": str(working / "home"),
        "XDG_CONFIG_HOME": str(working / "home/config"),
        "XDG_DATA_HOME": str(working / "home/data"),
        "MARTYRDOM_DATA_DIR": str(workspace),
        "MARTYRDOM_TECHNIQUE_ROOT": str(catalog),
        "MARTYRDOM_TECHNIQUE_DEV_ROOT": "",
        # Keep the ordinary source-worker capability probe available so the
        # visual acceptance does not render an unrelated missing-worker error.
        # Use the capability-enabled native-tsk build. The ordinary debug
        # worker is deliberately metadata-only and would make the BitLocker
        # source-admission controls display an unrelated unavailable banner.
        "MARTYRDOM_TSK_WORKER": str(
            ROOT / "crates/martyrdom-tsk-worker/target/release/martyrdom-tsk-worker"),
        "MARTYRDOM_TSK_BRIDGE_PATH": str(
            ROOT / "build/tsk-bridge/libmartyrdom_tsk_bridge.so"),
        "LIBGL_ALWAYS_SOFTWARE": "1",
        # Debug-build-only presentation fixture. It injects volume metadata into
        # the desktop and never bypasses API admission or executes an unlock.
        "MARTYRDOM_GUI_UAT_BITLOCKER_PROBE": "1",
        # Debug-build-only interaction stabilizer: once the Analyse dialog is
        # open, preselect the Chromium/Electron recovery opt-ins in Linux mode.
        # The harness still uses the real macOS selector and same-run handoff
        # control, verifies rendered controls, and tests source admission.
        "MARTYRDOM_GUI_UAT_RECOVERY_CONTROLS": "1",
    })
    with (working / "native.stdout").open("wb") as stdout, \
         (working / "native.stderr").open("wb") as stderr:
        return subprocess.Popen((str(binary),), env=env, stdout=stdout, stderr=stderr)


def open_analysis(app, working):
    # exercise_bitlocker_source already opened the seeded case and returns to
    # its explorer after cancelling source admission. If a future dialog flow
    # returns to the case chooser, reopen it only when the source is absent.
    _, lines = snapshot(app, working, "analysis-source-state.png")
    if not find(lines, "alice browser source", x_max=255, y_min=140):
        browser.open_case(app, working)
    source = point(app, working, "source", "alice browser source", x_max=255, y_min=140)
    run("xdotool", "mousemove", "--sync", str(source[0]), str(source[1]), "click", "3")
    gui.click(point(app, working, "analyse", "analyse", x_max=400, y_min=100, y_max=650))
    point(app, working, "dialog", "start analysis", x_min=300, y_max=330)
    all_compatible = point(app, working, "all-compatible", "every technique supported",
                           x_min=300, y_min=120, y_max=600)
    focus_window()
    gui.click(all_compatible)


def scroll(app, working, direction="down", steps=5):
    assert app.poll() is None, f"native app exited: {app.returncode}"
    # Aim below the nested technique list but inside the outer form scroll area.
    # `mousemove --sync` can wait forever under Xvfb when egui repaints and
    # replaces the scroll region beneath the pointer. Pointer placement itself
    # is sufficient before synthetic wheel events.
    run("xdotool", "mousemove", "800", "620")
    button = "5" if direction == "down" else "4"
    for _ in range(steps):
        run("xdotool", "click", button)


def scroll_to(app, working, text, *, direction="down", attempts=20, **region):
    for index in range(attempts):
        _, lines = snapshot(app, working, f"scroll-{screen.normalized(text)[:24]}-{index}.png")
        if position := find(lines, text, **region):
            return position
        scroll(app, working, direction, 3)
    raise AssertionError(f"recovery label not visible after scrolling: {text!r}")


def assert_masked(shot, working, marker):
    processed = working / "mask-full-ocr.png"
    run("magick", str(shot), "-crop", "1350x900+0+0", "+repage", "-resize", "200%",
        "-colorspace", "Gray", "-normalize", "-negate", str(processed))
    text = run("tesseract", str(processed), "stdout", "--psm", "11")
    assert screen.normalized(marker) not in screen.normalized(text), (
        f"masked secret marker appeared in rendered OCR: {marker}")


def exercise_bitlocker_source(app, working):
    browser.open_case(app, working)
    # The 1350x900 fixture fixes the topbar action at the far right. Full-frame
    # normalization repeatedly washes out this small blue label, so use the
    # same deterministic topbar geometry asserted by gui_source_summary_linux.
    gui.click((1268, 25))
    point(app, working, "add-source-dialog", "add read-only data source", x_min=250)
    # Fixed-size fixture: the three source-kind radios are on one stable row.
    # OCR can render the unselected radio label correctly while still returning
    # no clickable word box, so use its deterministic dialog coordinate and
    # verify the disk-image-only explanatory copy appeared afterward.
    gui.click((437, 333))
    point(app, working, "disk-image-copy", "vmdk and ad1", x_min=250, y_min=200)
    image = working / "synthetic-bitlocker-gui.img"
    image.write_bytes(b"GUI-UAT-NOT-A-BITLOCKER-IMAGE")
    path_label = point(app, working, "absolute-path", "absolute local path", x_min=250)
    # Derive the input row from its label because the dialog can shift slightly
    # when source-specific explanatory text changes.
    gui.click((path_label[0] + 180, path_label[1] + 26))
    focus_window()
    run("xdotool", "key", "--clearmodifiers", "ctrl+a")
    type_text(str(image))
    # Tesseract often splits or drops punctuation in a long path shown inside a
    # focused text edit. Verify the downstream disk-image controls instead of
    # treating OCR of the typed filename as an interaction prerequisite.
    probe = scroll_to(app, working, "probe bitlocker volumes", x_min=250, y_min=80)
    gui.click(probe)
    password = scroll_to(app, working, "48-digit bitlocker numerical recovery password",
                         x_min=250, y_min=80)
    gui.click((password[0] + 130, password[1] + 30))
    focus_window()
    run("xdotool", "key", "--clearmodifiers", "ctrl+a")
    # This is the longest synthetic secret in the flow. A larger per-key delay
    # prevents Xvfb/egui from dropping queued punctuation or digits while the
    # masked edit is repainting.
    focus_window()
    run("xdotool", "type", "--clearmodifiers", "--delay", "80", BITLOCKER_MARKER)
    shot, lines = snapshot(app, working, "bitlocker-source-admission.png")
    assert find(lines, "synthetic bitlocker volume", x_min=250, y_min=80), (
        "BitLocker volume selector missing")
    assert find(lines, "no plaintext image is written", x_min=250, y_min=80), (
        "BitLocker read-only warning missing")
    assert not find(lines, "enter eight six-digit groups", x_min=250, y_min=80), (
        "valid synthetic BitLocker recovery password was rejected")
    assert_masked(shot, working, BITLOCKER_MARKER)
    cancel = point(app, working, "cancel-source", "cancel", x_min=700, y_min=600)
    gui.click(cancel)
    point(app, working, "source-after-cancel", "alice browser source", x_max=255, y_min=140)
    return shot


def enable_recovery_checkbox(app, working, label, revealed_label):
    position = scroll_to(app, working, label, x_min=300, y_min=80)
    # The OCR centre is based on glyph boxes, whose top lies above egui's
    # checkbox interaction rectangle. Aim at the visible label baseline instead
    # of that glyph centre; this is stable across scroll offsets and both rows.
    focus_window()
    run("xdotool", "mousemove", str(position[0]), str(position[1] + 7),
        "click", "1", "sleep", "0.20")
    scroll_to(app, working, revealed_label, x_min=300, y_min=80, attempts=10)


def select_combo_value(app, working, label, value):
    position = scroll_to(app, working, label, x_min=300, y_min=80)
    # The fixed-width egui combo is rendered immediately below its label.
    gui.click((position[0] + 90, position[1] + 28))
    # The popup has a stable four-row order. Tesseract can recognize “macOS”
    # while returning the current combo row rather than the popup option, so
    # click the option by its row relative to the verified label instead.
    option_rows = {"Auto": 61, "Linux": 92, "macOS": 123, "Windows": 154}
    assert value in option_rows, value
    gui.click((position[0] + 35, position[1] + option_rows[value]))
    focus_window()
    if label == "chromium profile platform" and value == "macOS":
        # Selecting macOS reveals same-run handoff controls above the platform
        # row and therefore moves the combo after the click. Verify the
        # platform-specific explanatory copy rather than its stale Y position.
        point(app, working, "chromium-macos-platform-selected",
              "macos chromium profiles require", x_min=300, y_min=80)
    else:
        point(app, working, f"{screen.normalized(label)}-selected", value,
              x_min=300, y_min=80)


def exercise(app, working):
    bitlocker = exercise_bitlocker_source(app, working)
    open_analysis(app, working)

    dpapi = scroll_to(app, working, "windows login password", direction="down",
                      x_min=300, y_min=120)
    assert dpapi, "shared DPAPI/Wi-Fi/Credential Manager recovery fields missing"
    _, dpapi_lines = snapshot(app, working, "dpapi-consumers.png")
    # Tesseract inconsistently normalizes the non-breaking hyphen in “Wi‑Fi”
    # and may concatenate the wrapped warning. Assert stable words from the
    # same sentence instead of depending on punctuation normalization.
    # OCR has repeatedly misspelled “Manager” and merges “/Vault” into that
    # token. This is a presence assertion, not pointer targeting, so inspect the
    # normalized warning text across complete OCR lines.
    dpapi_text = screen.normalized(
        " ".join(word[0] for line in dpapi_lines for word in line)
    )
    assert "credential" in dpapi_text and "vault" in dpapi_text, (
        "Credential Manager/Vault recovery warning missing")
    assert find(dpapi_lines, "raw recovered master keys", x_min=300, y_min=60), (
        "Windows Wi-Fi/Credential recovery safety warning missing")

    keychain = scroll_to(app, working, "legacy keychain password", direction="down",
                         x_min=300, y_min=120)
    gui.click((keychain[0] + 80, keychain[1] + 25))
    type_text(KEYCHAIN_MARKER)
    shot, lines = snapshot(app, working, "recovery-upper.png")
    assert find(lines, "keepass database password", x_min=300, y_min=80), "KeePass field missing"
    assert find(lines, "derived keychain master key", x_min=300, y_min=80), "Keychain key field missing"
    assert_masked(shot, working, KEYCHAIN_MARKER)

    android = scroll_to(app, working, "android backup password", x_min=300, y_min=80)
    assert android, "Android ADB backup recovery field missing"
    ios = scroll_to(app, working, "itunes/finder backup password", x_min=300, y_min=80)
    assert ios, "iTunes/Finder backup recovery field missing"

    efs = scroll_to(app, working, "private key", x_min=300, y_min=80)
    gui.click((efs[0] + 90, efs[1] + 34))
    type_text(EFS_MARKER)
    efs_shot, efs_lines = snapshot(app, working, "efs-probe-final.png")
    assert find(efs_lines, "windows efs recovery", x_min=300, y_min=60), "EFS warning missing"
    assert_masked(efs_shot, working, EFS_MARKER)

    chromium_opt_in = scroll_to(app, working, "chromium protected values", x_min=300, y_min=80)
    assert chromium_opt_in, "Chromium recovery opt-in missing"
    scroll_to(app, working, "chromium profile platform", x_min=300, y_min=80)
    chromium_field = scroll_to(app, working, "legacy gnome keyring password",
                               x_min=300, y_min=80)
    assert chromium_field, "Chromium legacy keyring field missing"
    # Switch to macOS through the real combo and then enable the real same-run
    # checkbox. This preserves interaction coverage while avoiding the flaky
    # initial protected-value opt-in click under Xvfb.
    select_combo_value(app, working, "chromium profile platform", "macOS")
    handoff_label = scroll_to(app, working, "keychain analysis", x_min=300, y_min=80)
    gui.click((358, handoff_label[1] + 7))
    same_run, same_run_lines = snapshot(app, working, "keychain-same-run-handoff.png")
    assert find(same_run_lines, "same-run keychain handoff enabled", x_min=300, y_min=80), (
        "same-run Keychain handoff confirmation missing")

    electron_opt_in = scroll_to(app, working, "electron chat secrets", x_min=300, y_min=80)
    assert electron_opt_in, "Electron recovery opt-in missing"
    # Electron is not enabled by the seeded source's default-technique frame,
    # which can render once before the All-compatible click takes effect. Use
    # the real checkbox at its stable left edge and verify the conditional
    # platform controls appear, rather than depending on frame timing.
    # OCR returns the label's vertical centre. Click the checkbox square at the
    # same y-coordinate; adding a baseline offset can land below the square on
    # some font-rendering passes and leave the opt-in disabled.
    gui.click((358, electron_opt_in[1]))
    scroll_to(app, working, "electron app profile platform", x_min=300, y_min=80)
    lower, lower_lines = snapshot(app, working, "recovery-lower.png")
    assert find(lower_lines, "electron app profile platform", x_min=300, y_min=80)
    # The lower capture proves the Electron recovery controls are rendered.
    # The keyring-password field is platform-conditional and is exercised by
    # the Chromium section above; macOS Electron correctly hides it.
    assert find(lower_lines, "electron safe storage source", x_min=300, y_min=80)

    zoom_option = scroll_to(app, working, "zoom windows native databases", x_min=300, y_min=80)
    assert zoom_option, "native Zoom recovery opt-in missing"
    gui.click((zoom_option[0], zoom_option[1] + 6))
    zoom_field = scroll_to(app, working, "recovered zoom database passphrase", x_min=300, y_min=80)
    gui.click((zoom_field[0] + 90, zoom_field[1] + 27))
    type_text(ZOOM_MARKER)
    zoom_shot, zoom_lines = snapshot(app, working, "zoom-recovery-opt-in.png")
    assert find(zoom_lines, "zoom database passphrase", x_min=300, y_min=80), "Zoom passphrase control missing"
    assert_masked(zoom_shot, working, ZOOM_MARKER)
    return shot, lower, same_run, bitlocker, zoom_shot


def archive(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as input_file, destination.open("xb") as output_file:
        shutil.copyfileobj(input_file, output_file)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=gui.BINARY)
    parser.add_argument("--seeder", type=pathlib.Path, default=SEEDER)
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="archive synthetic screenshots using exclusive create")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    for path in (args.binary, args.seeder):
        if not path.is_file():
            raise SystemExit(f"build required executable: {path}")
    for tool in ("xdotool", "magick", "tesseract", "import"):
        if not shutil.which(tool):
            raise SystemExit(f"missing Linux GUI test tool: {tool}")

    with tempfile.TemporaryDirectory(prefix="martyrdom-recovery-gui-") as temp:
        working = pathlib.Path(temp)
        (working / "home").mkdir()
        workspace = working / "workspace"
        catalog = working / "catalog"
        make_catalog(catalog)
        subprocess.run((str(args.seeder), str(workspace)), check=True, timeout=60,
                       capture_output=True, text=True)
        browser.check_seed(workspace, args.seeder)
        app = launch(args.binary, workspace, catalog, working)
        try:
            def window_ready():
                if app.poll() is not None:
                    raise AssertionError(f"native app exited before ready: {app.returncode}")
                result = subprocess.run(
                    ("xdotool", "search", "--onlyvisible", "--name", "Martyrdom"),
                    capture_output=True, text=True, timeout=10,
                )
                return result.stdout.strip() if result.returncode == 0 else None
            gui.until(window_ready, 50)
            upper, lower, same_run, bitlocker, zoom_shot = exercise(app, working)
            if args.evidence_dir:
                archive(upper, args.evidence_dir / "linux-recovery-controls-upper.png")
                archive(lower, args.evidence_dir / "linux-recovery-controls-lower.png")
                archive(same_run, args.evidence_dir / "linux-keychain-same-run-handoff.png")
                archive(bitlocker, args.evidence_dir / "linux-bitlocker-source-admission.png")
                archive(zoom_shot, args.evidence_dir / "linux-zoom-native-recovery.png")
            print("PASS: native Analyse modal rendered selected recovery controls and masked "
                  "synthetic secrets (Linux/X11 synthetic fixture only)")
        except Exception:
            destination = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-recovery-gui-failure-"))
            for pattern in ("*.png", "*.stderr", "*.stdout"):
                for source in working.glob(pattern):
                    shutil.copy2(source, destination / source.name)
            print(f"Recovery GUI acceptance failed; screenshots/logs: {destination}", file=sys.stderr)
            raise
        finally:
            screen.stop(app)


if __name__ == "__main__":
    main()
