#!/usr/bin/env python3
"""Disposable REAL-window Linux/X11 Strings inspector acceptance (no HTTP).

Run only after rebuilding martyrdom-desktop, for example:
  xvfb-run -a -s '-screen 0 1350x900x24' python3 apps/desktop/scripts/gui_strings_linux.py

This uses synthetic bytes in a private evidence directory, a separate private
workspace/HOME, OS pointer and keyboard events, screenshots plus OCR, SQLite
source admission checks, and X11 clipboard inspection. It is NOT cross-OS
verification, a full-file strings search, or proof that a rapid A->B->A switch
actually raced an in-flight worker (pure native state tests cover stale replies).
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import gui_smoke_linux as gui

CASE_NAME = "Strings 001"
SOURCE_NAME = "Synthetic files 001"
WINDOW = 65_536
ALPHA_NAME = "alpha.bin"
BETA_NAME = "beta.bin"


def fixture():
    """Only known harmless marker strings, bounded bytes and NUL separators."""
    alpha = bytearray(WINDOW + 80)
    alpha[1:13] = b"LATIN-ALPHA\0"
    utf8 = "UTF8-VALUE-é\0".encode()
    alpha[64:64 + len(utf8)] = utf8
    alpha[128:149] = b"\0" + "WIDE-TEXT".encode("utf-16le") + b"\0\0"
    # Starts before the first logical window ends and finishes in its overlap.
    alpha[WINDOW - 6:WINDOW + 10] = b"WINDOW-MATCH-ONE"
    alpha[WINDOW + 24:WINDOW + 38] = b"SECOND-RESULT\0"
    beta = b"\0ONLY-SECOND-FILE\0"
    return {ALPHA_NAME: bytes(alpha), BETA_NAME: beta}


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=45).stdout


def focus_window():
    windows = run("xdotool", "search", "--onlyvisible", "--name", "Martyrdom").splitlines()
    assert windows, "native Martyrdom window not visible"
    run("xdotool", "windowfocus", "--sync", windows[-1])


def type_text(value):
    run("xdotool", "type", "--clearmodifiers", "--delay", "25", value)


def normalized(value):
    return "".join(char for char in value.lower() if char.isalnum())


def case_field_looks_typed(recognized, expected):
    """Accept a caret-distorted final glyph; SQLite must still prove the exact name.

    egui draws the blinking caret against the last `1`, which Tesseract
    repeatedly reads as `4]`. This only confirms input reached the field,
    not its identity; persist_case/ready_source checks retain that guarantee.
    """
    prefix = normalized(expected)[:-1]
    actual = normalized(recognized)
    return len(prefix) >= 4 and actual.startswith(prefix) and len(actual) >= len(prefix)


def screenshot(app, working, name, *, viewport=(1350, 900)):
    assert app.poll() is None, f"native app exited: {app.returncode}"
    shot = gui.capture(working, name)
    processed = working / "full-ocr.png"
    # Exclude the unused Xvfb root around a resized window before normalization.
    run("magick", str(shot), "-crop", f"{viewport[0]}x{viewport[1]}+0+0", "+repage", "-resize", "200%",
        "-colorspace", "Gray", "-normalize", "-negate", str(processed))
    lines = {}
    ocr = run("tesseract", str(processed), "stdout", "--psm", "11", "tsv")
    for row in ocr.splitlines()[1:]:
        fields = row.split("\t", 11)
        if len(fields) != 12 or not fields[11].strip():
            continue
        try:
            key = tuple(map(int, fields[:5]))
            x, y, width, height = map(int, fields[6:10])
        except ValueError:
            continue
        lines.setdefault(key, []).append((fields[11].lower(), x / 2, y / 2,
                                              width / 2, height / 2))
    return shot, list(lines.values())


def find(lines, text, *, x_min=0, x_max=1350, y_min=0, y_max=900):
    """OCR text from one screen line, constrained to the intended GUI region."""
    desired = normalized(text)
    for line in lines:
        words = [word for word in line if x_min <= word[1] + word[3] / 2 <= x_max
                 and y_min <= word[2] + word[4] / 2 <= y_max]
        for width in range(1, min(len(words), 5) + 1):
            for start in range(len(words) - width + 1):
                group = words[start:start + width]
                recognized = normalized(" ".join(word[0] for word in group))
                # Never aim a pointer at a neighboring control merely because
                # a larger OCR group contains the requested label. A single
                # filename token may retain an extension after its stem.
                if recognized != desired and not (width == 1 and recognized.startswith(desired)):
                    continue
                x = (group[0][1] + group[-1][1] + group[-1][3]) / 2
                y = group[0][2] + group[0][4] / 2
                return int(x), int(y)
    return None


def visible(app, working, screenshot_name, text, **region):
    if (region.get("y_max", 900) <= 55
            or (region.get("x_max", 1350) <= 800 and region.get("y_max", 900) <= 450)
            or (region.get("x_max", 1350) <= 255 and region.get("y_max", 900) <= 500)):
        # Full-screen normalization washes out tiny toolbar/dialog labels and
        # the case explorer after restart. Read these regions separately for
        # contrast, still locating controls on a freshly captured real frame.
        assert app.poll() is None, f"native app exited: {app.returncode}"
        shot = gui.capture(working, screenshot_name)
        return find(gui.words(shot, working, topbar=region.get("y_max", 900) <= 55),
                    text, **region)
    _, lines = screenshot(app, working, screenshot_name)
    return find(lines, text, **region)


def assert_no_error(lines):
    text = " ".join(" ".join(word[0] for word in line) for line in lines)
    for marker in ("strings worker exceeded", "bounded strings preview was shortened",
                   "evidence source changed", "workspace unavailable", "could not open"):
        assert marker not in text, f"visible native Strings error: {marker}"


def persist_case(db):
    if not db.is_file():
        return None
    with sqlite3.connect(db) as connection:
        rows = connection.execute("SELECT id,name FROM cases").fetchall()
    assert len(rows) <= 1, "unexpected case in disposable workspace"
    if not rows:
        return None
    assert rows[0][1] == CASE_NAME, f"unexpected case {rows[0][1]!r}"
    return rows[0][0]


def ready_source(db, case_id, source_dir):
    with sqlite3.connect(db) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute("SELECT id,case_id,name,path,canonical_path,kind,status,"
                                  "file_count,technique_ids_json,error FROM data_sources").fetchall()
        assert len(rows) <= 1, "unexpected source in disposable workspace"
        if not rows:
            return None
        row = dict(rows[0])
        jobs = connection.execute("SELECT status,error FROM jobs WHERE data_source_id=?",
                                  (row["id"],)).fetchall()
    assert row["case_id"] == case_id and row["name"] == SOURCE_NAME
    assert row["path"] == str(source_dir)
    assert row["canonical_path"] == str(source_dir.resolve())
    assert row["kind"] == "directory"
    assert json.loads(row["technique_ids_json"]) == [], "unexpected technique execution"
    assert not row["error"] and row["status"] not in ("failed", "cancelled"), row
    assert all(not job["error"] and job["status"] not in ("failed", "cancelled") for job in jobs)
    if row["status"] != "ready":
        return None
    # The index includes the directory root plus precisely the two test files.
    assert row["file_count"] == 3, f"expected 3 indexed entries: {row}"
    assert jobs and all(job["status"] == "complete" for job in jobs)
    return row


def check_original(source_dir, expected):
    assert set(path.name for path in source_dir.iterdir()) == set(expected)
    for name, (bytes_, digest) in expected.items():
        actual = (source_dir / name).read_bytes()
        assert actual == bytes_, f"original synthetic bytes changed: {name}"
        assert hashlib.sha256(actual).hexdigest() == digest, f"original SHA-256 changed: {name}"


def open_new_case_dialog(app, working):
    """Retry a focus-consuming first click only while no case field is visible."""
    def field_or_click():
        field = visible(app, working, "case-dialog.png", "case name",
                        x_max=800, y_min=50, y_max=330)
        if field:
            return field
        button = visible(app, working, "new-case.png", "new case", y_max=55)
        if button:
            focus_window()
            gui.click(button)
        return None
    return gui.until(field_or_click, 60)


def click_control(app, working, name, label, x, y, width, height):
    """Read the button interior separately: full-frame OCR loses filled buttons."""
    def button():
        assert app.poll() is None, f"native app exited: {app.returncode}"
        shot = gui.capture(working, f"{name}.png")
        crop = working / f"{name}-button.png"
        run("magick", str(shot), "-crop", f"{width}x{height}+{x}+{y}", "+repage",
            "-resize", "400%", "-colorspace", "Gray", "-normalize", "-negate", str(crop))
        text = run("tesseract", str(crop), "stdout", "--psm", "7")
        assert normalized(text) == normalized(label), f"expected {label}, saw {text!r}"
        return x + width // 2, y + height // 2
    gui.click(gui.until(button, 30))


def create_case(app, working, db):
    # The current shell centers the modal and places the input below its label.
    gui.until(lambda: visible(app, working, "ready.png", "no cases yet",
                              x_max=255, y_min=80, y_max=400), 60)
    focus_window()
    gui.click(gui.until(lambda: visible(app, working, "new-case.png", "new case", y_max=55), 30))
    def case_field():
        shot = gui.capture(working, "case-dialog.png")
        return find(gui.words(shot, working, wide=True), "case name", x_min=330, y_min=300, y_max=420)
    field = gui.until(case_field, 30)
    gui.click((field[0] + 110, field[1] + 35))
    focus_window()
    type_text(CASE_NAME)
    # Inspect the cropped field: a toolbar title alone must not count as typed input.
    def filled():
        assert app.poll() is None, f"native app exited: {app.returncode}"
        shot = gui.capture(working, "case-filled.png")
        crop = working / "case-field.png"
        run("magick", str(shot), "-crop", f"230x24+354+{field[1] + 22}",
            "+repage", "-resize", "400%", "-colorspace", "Gray", "-normalize", "-negate",
            str(crop))
        text = run("tesseract", str(crop), "stdout", "--psm", "6")
        assert case_field_looks_typed(text, CASE_NAME), "case name was not typed into its field"
        return True
    gui.until(filled, 30)
    click_control(app, working, "submit-case", "Create case", 918, 528, 80, 23)
    return gui.until(lambda: persist_case(db), 30)


def add_source(app, working, db, case_id, source_dir):
    gui.until(lambda: visible(app, working, "active-case.png", CASE_NAME, x_max=400, y_max=55), 60)
    focus_window()
    click_control(app, working, "add-source", "Add data source", 1197, 10, 142, 25)
    def fields():
        shot = gui.capture(working, "source-dialog.png")
        lines = gui.words(shot, working, wide=True)
        path = find(lines, "absolute local path", x_max=800, y_min=300, y_max=410)
        name = find(lines, "display name", x_max=800, y_min=380, y_max=460)
        assert path and name and name[1] > path[1]
        return path, name
    path, name = gui.until(fields, 30)
    gui.click((path[0] + 65, path[1] + 25))
    focus_window()
    type_text(str(source_dir))
    gui.click((name[0] + 75, name[1] + 25))
    type_text(SOURCE_NAME)
    click_control(app, working, "source-filled", "Add source", 920, 546, 78, 22)
    return gui.until(lambda: ready_source(db, case_id, source_dir), 120)


def expand_inspector(app, working):
    """Drag the actual native splitter upward before checking below-fold rows."""
    _, lines = screenshot(app, working, "inspector-before-resize.png")
    heading = find(lines, "inspector", x_min=430, x_max=600, y_min=400, y_max=830)
    assert heading, "inspector resize anchor not visible"
    if heading[1] <= 570:
        return
    focus_window()
    # The splitter is just above the INSPECTOR heading, not on the tab row.
    # The GUI samples pointer state once per rendered frame. An instantaneous
    # press/move/release inside one X11 batch can finish before egui ever sees
    # a held button, leaving the divider unchanged despite valid coordinates.
    run("xdotool", "mousemove", "--sync", "900", str(heading[1] - 10),
        "sleep", "0.20", "mousedown", "1", "sleep", "0.30",
        "mousemove", "--sync", "900", "645", "sleep", "0.30",
        "mousemove", "--sync", "900", "470", "sleep", "0.30", "mouseup", "1")
    def enlarged():
        _, after = screenshot(app, working, "inspector-after-resize.png")
        actual = find(after, "inspector", x_min=430, x_max=600, y_min=300, y_max=830)
        assert actual and actual[1] < heading[1] - 100, "inspector splitter did not move"
        return actual
    gui.until(enlarged, 20)


def select_indexed_file(app, working, filename):
    """Click the filename itself and verify Metadata before switching to Strings."""
    row = gui.until(lambda: visible(app, working, f"{filename}-row.png", filename,
                                    x_min=280, x_max=420, y_min=175, y_max=320), 60)
    gui.click(row)
    gui.until(lambda: visible(app, working, f"{filename}-selected.png", "indexed file",
                              x_min=280, x_max=370, y_min=350, y_max=650), 30)
    gui.click(gui.until(lambda: visible(app, working, f"{filename}-tab.png", "strings",
                                        x_min=515, x_max=600, y_min=350, y_max=650), 30))
    gui.until(lambda: visible(app, working, f"{filename}-strings.png", "filter text",
                              x_min=275, x_max=350, y_min=350, y_max=800), 30)


def verify_menus(app, working):
    """Check every option in reading order on a single frame per popup."""
    for menu, options in (
        ("encodings", ("Latin / ASCII", "UTF-8", "UTF-16 LE", "UTF-16 BE")),
        ("scripts", ("Latin", "Cyrillic", "Greek", "Arabic", "Hebrew", "Devanagari",
                     "Han", "Hiragana", "Katakana", "Hangul", "Common / numeric", "Other scripts")),
    ):
        x, y = gui.until(lambda: visible(app, working, f"{menu}-button.png", menu,
                                         x_min=275, x_max=435, y_min=400, y_max=750), 30)
        gui.click((x, y))
        def opened():
            _, lines = screenshot(app, working, f"{menu}.png")
            assert_no_error(lines)
            last_y = 50
            for label in options:
                point = find(lines, label, x_min=x - 20, x_max=x + 100, y_min=last_y + 15, y_max=820)
                assert point, f"{menu}: missing or overlapping {label}"
                last_y = point[1]
            return True
        gui.until(opened, 20)
        run("xdotool", "key", "Escape")


def set_search(app, working, text, name):
    field_label = gui.until(lambda: visible(app, working, f"{name}-filter-label.png", "filter text",
                                            x_min=275, y_min=350, y_max=850), 30)
    gui.click((field_label[0] + 102, field_label[1]))
    focus_window()
    run("xdotool", "key", "--clearmodifiers", "ctrl+a")
    if text:
        type_text(text)
    else:
        run("xdotool", "key", "BackSpace")
    apply = gui.until(lambda: visible(app, working, f"{name}-apply.png", "apply search",
                                      x_min=440, y_min=field_label[1] - 25,
                                      y_max=field_label[1] + 45), 30)
    gui.click(apply)


def verify_row(app, working, text, name, *, expected_offset=None, expected_encoding=None):
    """Require matching rendered row; when requested also OCR its absolute offset."""
    expanded_for_result = False

    def rendered():
        nonlocal expanded_for_result
        shot, lines = screenshot(app, working, f"{name}-probe.png")
        assert_no_error(lines)
        filter_label = find(lines, "filter text", x_min=275, y_min=350, y_max=850)
        assert filter_label, "Strings query toolbar is not visibly rendered"
        # Search text itself is echoed in the filter input. Require a separate
        # result BELOW the toolbar, never accept the input as a matching row.
        # Two encodings can decode the same bytes at adjacent offsets. Check
        # every visually matched *result line*, never the filter input or the
        # first row's offset when the intended encoding is on the next line.
        candidates = [point for line in lines
                      if (point := find([line], text, x_min=440,
                                        y_min=filter_label[1] + 70, y_max=850))]
        if not candidates and not expanded_for_result:
            heading = find(lines, "inspector", x_min=430, x_max=600, y_min=400, y_max=830)
            if heading and heading[1] > 570:
                # A query response can change intrinsic panel height *after*
                # the tab-switch drag. Expose actual result pixels first.
                expand_inspector(app, working)
                expanded_for_result = True
        assert candidates, f"missing rendered Strings row (not merely filter input): {text!r}"
        if expected_offset is not None or expected_encoding is not None:
            crop = working / f"{name}-offset-crop.png"
            inspected = []
            matched = False
            for _, row_y in candidates:
                # OCR of the real zero glyph can read 8 at 700% even when
                # its visible 400% rendering reads 0. Try both actual screen
                # scales, still requiring the full u64 offset, encoding and
                # value on the SAME result row rather than correcting digits.
                for scale in (400, 700):
                    for shift in (0, 1, 2):
                        top = max(0, min(row_y - 11 + shift, 900 - 21))
                        run("magick", str(shot), "-crop", f"840x21+278+{top}", "+repage",
                            "-resize", f"{scale}%", "-colorspace", "Gray", "-normalize", "-negate", str(crop))
                        printed = run("tesseract", str(crop), "stdout", "--psm", "7")
                        inspected.append(printed.strip())
                        # Never join adjacent OCR rows or omit leading zeroes.
                        compact = re.sub(r"[^0-9a-fx]", "", printed.lower().replace("o", "0"))
                        if (normalized(text) in normalized(printed)
                            and (expected_offset is None
                                 or f"0x{expected_offset:016x}" in compact)
                            and (expected_encoding is None
                                 or normalized(expected_encoding) in normalized(printed))):
                            matched = True
                            break
                    if matched:
                        break
                if matched:
                    break
            assert matched, f"rendered row did not match expected offset/encoding: {inspected!r}"
        shot.replace(working / f"{name}.png")
        return True
    gui.until(rendered, 75)


def verify_empty_window(app, working, name):
    def rendered():
        shot, lines = screenshot(app, working, f"{name}-probe.png")
        assert_no_error(lines)
        assert find(lines, "no matches in this window", x_min=275, y_min=350), (
            "filtered first window did not visibly report zero matches")
        shot.replace(working / f"{name}.png")
        return True
    gui.until(rendered, 75)


def clipboard_csv():
    try:
        return subprocess.run(("xclip", "-selection", "clipboard", "-o"), check=True,
                              capture_output=True, text=True, timeout=5).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def launch(binary, working, env):
    with (working / "app.stdout").open("wb") as stdout, \
         (working / "app.stderr").open("wb") as stderr:
        return subprocess.Popen([str(binary)], env=env, stdout=stdout, stderr=stderr)


def stop(app):
    if app.poll() is None:
        app.terminate()
    try:
        app.wait(timeout=8)
    except subprocess.TimeoutExpired:
        app.kill()
        app.wait(timeout=8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=gui.BINARY,
                        help="freshly rebuilt native binary; default apps/desktop/target/debug/martyrdom-desktop")
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="save only synthetic screenshots; exclusive create, no overwrites")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    if not args.binary.is_file():
        raise SystemExit(f"Build the native binary first: {args.binary}")
    for tool in ("xdotool", "magick", "tesseract", "import", "xclip"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing Linux GUI acceptance tool: {tool}")

    with tempfile.TemporaryDirectory(prefix="martyrdom-strings-gui-") as temp:
        working = pathlib.Path(temp)
        source_dir = working / "synthetic-source"
        source_dir.mkdir()
        content = fixture()
        expected = {}
        for name, bytes_ in content.items():
            (source_dir / name).write_bytes(bytes_)
            expected[name] = (bytes_, hashlib.sha256(bytes_).hexdigest())
        home = working / "private-home"
        home.mkdir()
        for name in ("config", "cache", "data"):
            (home / name).mkdir()
        workspace = working / "workspace"
        catalog = working / "empty-technique-catalog"
        catalog.mkdir()
        env = os.environ.copy()
        for variable in ("WAYLAND_DISPLAY", "WAYLAND_SOCKET"):
            env.pop(variable, None)
        env.update({
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / "config"),
            "XDG_CACHE_HOME": str(home / "cache"),
            "XDG_DATA_HOME": str(home / "data"),
            "POSTMORTEM_DATA_DIR": str(workspace),
            "POSTMORTEM_TECHNIQUE_ROOT": str(catalog),
            "POSTMORTEM_TECHNIQUE_DEV_ROOT": "",
            "LIBGL_ALWAYS_SOFTWARE": "1",
        })
        app = launch(args.binary, working, env)
        try:
            case_id = create_case(app, working, workspace / "control.sqlite")
            source = add_source(app, working, workspace / "control.sqlite", case_id, source_dir)
            assert source["status"] == "ready"
            check_original(source_dir, expected)
            # The case is already active. Require its file rows without a manual refresh.
            select_indexed_file(app, working, ALPHA_NAME)
            verify_menus(app, working)
            set_search(app, working, "LATIN-ALPHA", "latin")
            verify_row(app, working, "LATIN-ALPHA", "latin-row", expected_offset=1)

            set_search(app, working, "UTF8-VALUE", "utf8")
            verify_row(app, working, "UTF8-VALUE", "utf8-row", expected_offset=64,
                       expected_encoding="utf-8")
            set_search(app, working, "WIDE-TEXT", "utf16")
            verify_row(app, working, "WIDE-TEXT", "utf16-row", expected_offset=129,
                       expected_encoding="utf-16le")
            set_search(app, working, "WINDOW-MATCH", "boundary")
            verify_row(app, working, "WINDOW-MATCH", "boundary-row")

            set_search(app, working, "SECOND-RESULT", "second-first")
            verify_empty_window(app, working, "second-first")
            gui.click(gui.until(lambda: visible(app, working, "next-window.png", "next window",
                                            x_min=440, y_min=350, y_max=850), 30))
            verify_row(app, working, "SECOND-RESULT", "second-next", expected_offset=WINDOW + 24)
            gui.click(gui.until(lambda: visible(app, working, "previous-window.png", "previous",
                                            x_min=440, y_min=350, y_max=850), 30))
            verify_empty_window(app, working, "previous-empty")
            check_original(source_dir, expected)

            set_search(app, working, "LATIN-ALPHA", "export")
            verify_row(app, working, "LATIN-ALPHA", "export-page", expected_offset=1)
            gui.click(gui.until(lambda: visible(app, working, "export-button.png", "copy current page csv",
                                            x_min=275, y_min=350, y_max=850), 30))
            # The OCR pointer helper deliberately matches at most five words;
            # the actual banner is longer. Confirm its exact short prefix,
            # then verify the real X11 clipboard below rather than trusting
            # the banner alone.
            gui.until(lambda: visible(app, working, "clipboard-notice.png",
                                      "copied csv for this",
                                      x_min=0, x_max=1100, y_max=145), 30)
            header = "byte_offset,hex_offset,byte_length,encoding,scripts,truncated,text"
            try:
                csv = gui.until(lambda: value if (value := clipboard_csv()) and value.startswith(header)
                                else None, 30)
            except AssertionError as error:
                screenshot(app, working, "clipboard-after-click.png")
                result = subprocess.run(("xclip", "-selection", "clipboard", "-o"),
                                        capture_output=True, text=True, timeout=5)
                raise AssertionError(
                    f"native copy notice appeared, but X11 clipboard did not contain current-page CSV: "
                    f"exit={result.returncode}, prefix={result.stdout[:180]!r}, "
                    f"error={result.stderr[:180]!r}") from error
            assert '"1","0x0000000000000001"' in csv and "LATIN-ALPHA" in csv
            assert "SECOND-RESULT" not in csv and "ONLY-SECOND-FILE" not in csv, (
                "CSV included strings outside the current filtered page")
            assert len(csv.splitlines()) <= 501, "export exceeded the 500-row current-page cap"
            check_original(source_dir, expected)

            # Selection A->B->A may or may not race a worker on this host.
            select_indexed_file(app, working, BETA_NAME)
            set_search(app, working, "ONLY-SECOND-FILE", "beta")
            verify_row(app, working, "ONLY-SECOND-FILE", "beta-row")
            select_indexed_file(app, working, ALPHA_NAME)
            set_search(app, working, "LATIN-ALPHA", "alpha-return")
            verify_row(app, working, "LATIN-ALPHA", "alpha-return-row", expected_offset=1)
            _, lines = screenshot(app, working, "alpha-final.png")
            assert not find(lines, "ONLY-SECOND-FILE", x_min=440, y_min=350), (
                "wrong-file strings remained visible after A->B->A switch")
            check_original(source_dir, expected)
            if args.evidence_dir:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                for name in ("encodings", "scripts", "latin-row", "utf8-row", "utf16-row", "boundary-row", "second-first",
                             "second-next", "previous-empty", "export-page", "beta-row", "alpha-return-row"):
                    with (working / f"{name}.png").open("rb") as src, \
                         (args.evidence_dir / f"linux-strings-{name}.png").open("xb") as dst:
                        shutil.copyfileobj(src, dst)
            print("PASS: real Linux/X11 native Strings tab rendered Encodings and Scripts menus, "
                  "synthetic Latin/UTF-8/UTF-16 "
                  "and bounded cross-window rows with byte offsets; current-page CSV clipboard, "
                  "A->B->A view, SQLite admission and original SHA-256 verified (no HTTP). "
                  "No cross-OS or whole-file-search claim.")
        except Exception:
            saved = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-strings-gui-failure-"))
            for path in working.glob("*.png"):
                shutil.copy2(path, saved / path.name)
            for path in working.glob("*.stderr"):
                shutil.copy2(path, saved / path.name)
            print(f"Native Strings GUI acceptance failed; synthetic screenshots/logs: {saved}", file=sys.stderr)
            raise
        finally:
            stop(app)


if __name__ == "__main__":
    main()
