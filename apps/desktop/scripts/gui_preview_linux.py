#!/usr/bin/env python3
"""Disposable real-window Linux/X11 native Preview/Application acceptance; no HTTP.

Run only with a freshly rebuilt native binary, e.g. from apps/desktop:
  xvfb-run -a -s '-screen 0 1350x900x24' python3 scripts/gui_preview_linux.py

This checks real rendered fixture pixels and literal HTML source, not merely labels,
SQLite records, or decoder unit tests. It cannot establish Windows/macOS behavior,
network isolation, every image format, or parity with the web application's viewers.
"""

import argparse
import hashlib
import os
import pathlib
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import zlib

import gui_smoke_linux as gui
import gui_strings_linux as screen

CASE_NAME = "Preview 001"
SOURCE_NAME = "Preview fixture 001"
PNG_NAME = "colorchecker.png"
HTML_NAME = "sourcecanary.html"
LARGE_HTML_NAME = "large.html"
WIDTH, HEIGHT = 96, 64
MAX_IMAGE_BYTES, MAX_HTML_BYTES = 4 * 1024 * 1024, 1024 * 1024
# Opaque 48 x 32 quadrants. Saturated colors are absent from the native dark UI.
COLORS = ((245, 32, 35), (32, 245, 35), (35, 38, 245), (245, 235, 35))
HTML = (b"<script>PREVIEW CANARY 7391</script>\n"
        b"<div>Literal HTML source, not a rendered page.</div>\n")
LARGE_HTML = HTML + b"x" * (MAX_HTML_BYTES - len(HTML) + 123)


def png_chunk(name, payload):
    return (struct.pack(">I", len(payload)) + name + payload
            + struct.pack(">I", zlib.crc32(name + payload)))


def png_fixture():
    rows = bytearray()
    for y in range(HEIGHT):
        rows.append(0)  # PNG filter: none
        for x in range(WIDTH):
            rows.extend(COLORS[(y >= HEIGHT // 2) * 2 + (x >= WIDTH // 2)])
    ihdr = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr)
            + png_chunk(b"IDAT", zlib.compress(bytes(rows))) + png_chunk(b"IEND", b""))


def visible(app, working, name, text, **region):
    return screen.visible(app, working, name, text, **region)


def check_original(source_dir, expected):
    assert set(item.name for item in source_dir.iterdir()) == set(expected)
    for name, (bytes_, digest) in expected.items():
        actual = (source_dir / name).read_bytes()
        assert actual == bytes_, f"original fixture bytes changed: {name}"
        assert hashlib.sha256(actual).hexdigest() == digest, f"original SHA-256 changed: {name}"


def persisted_case(db):
    if not db.is_file():
        return None
    with sqlite3.connect(db) as connection:
        cases = connection.execute("SELECT id, name FROM cases").fetchall()
    assert len(cases) <= 1, "unexpected case in disposable workspace"
    if not cases:
        return None
    assert cases[0][1] == CASE_NAME, f"unexpected case: {cases[0][1]!r}"
    return cases[0][0]


def ready_source(db, case_id, source_dir):
    with sqlite3.connect(db) as connection:
        connection.row_factory = sqlite3.Row
        sources = connection.execute(
            "SELECT id,case_id,name,path,canonical_path,kind,status,file_count,error "
            "FROM data_sources"
        ).fetchall()
        assert len(sources) <= 1, "unexpected source in disposable workspace"
        if not sources:
            return None
        source = dict(sources[0])
        jobs = connection.execute(
            "SELECT status,error FROM jobs WHERE data_source_id=?", (source["id"],)
        ).fetchall()
    assert source["case_id"] == case_id and source["name"] == SOURCE_NAME
    assert source["path"] == str(source_dir)
    assert source["canonical_path"] == str(source_dir.resolve())
    assert source["kind"] == "directory"
    assert not source["error"] and source["status"] not in ("failed", "cancelled"), source
    assert all(not job["error"] and job["status"] not in ("failed", "cancelled") for job in jobs)
    if source["status"] != "ready":
        return None
    assert source["file_count"] == 4, "expected root directory and exactly three fixture files"
    assert jobs and all(job["status"] == "complete" for job in jobs)
    return source


def control(app, working, name, label, x, y, width):
    """Read a single toolbar/modal control against its own background."""
    assert app.poll() is None, f"native app exited: {app.returncode}"
    shot = gui.capture(working, f"{name}-probe.png")
    crop = working / f"{name}-label.png"
    screen.run("magick", str(shot), "-crop", f"{width}x24+{x}+{y - 12}", "+repage",
               "-resize", "400%", "-colorspace", "Gray", "-normalize", "-negate", str(crop))
    text = screen.run("tesseract", str(crop), "stdout", "--psm", "7")
    assert screen.normalized(label) == screen.normalized(text), f"expected {label}, saw {text!r}"
    return x + width // 2, y


def create_case(app, working, db):
    def open_dialog():
        shot = gui.capture(working, "case-dialog.png")
        field = screen.find(gui.words(shot, working, wide=True), "case name",
                            x_min=330, x_max=550, y_min=300, y_max=430)
        if field:
            return field
        toolbar = gui.words(shot, working, topbar=True)
        button = screen.find(toolbar, "new case", y_max=55)
        if button and screen.find(toolbar, "select case", y_max=55):
            screen.focus_window()
            # A focus-only first click can leave the pointer on the button;
            # mousemove --sync would then block waiting for motion.
            screen.run("xdotool", "mousemove", str(button[0]), str(button[1]), "click", "1")

    field = gui.until(open_dialog, 60)
    gui.click((field[0] + 110, field[1] + 35))
    screen.focus_window()
    screen.type_text(CASE_NAME)

    def submit():
        assert app.poll() is None, f"native app exited: {app.returncode}"
        shot = gui.capture(working, "case-filled-probe.png")
        processed = working / "case-field.png"
        screen.run("magick", str(shot), "-crop", f"230x24+{field[0] - 27}+{field[1] + 24}",
                   "+repage", "-resize", "400%", "-colorspace", "Gray", "-normalize",
                   "-negate", str(processed))
        recognized = screen.run("tesseract", str(processed), "stdout", "--psm", "6")
        assert screen.case_field_looks_typed(recognized, CASE_NAME), "case name field short read"
        return control(app, working, "create", "Create case", 918, 539, 80)

    gui.click(gui.until(submit, 30))
    return gui.until(lambda: persisted_case(db), 30)


def submit_source(app, working, source_dir, *, single_technique=False, enter_path=None):
    add_source = gui.until(lambda: control(app, working, "add-source", "Add data source",
                                           1227, 24, 109), 60)
    screen.focus_window()
    gui.click(add_source)

    def fields():
        shot = gui.capture(working, "source-dialog-probe.png")
        lines = gui.words(shot, working, wide=True)
        path = screen.find(lines, "absolute local path", x_max=800, y_min=75, y_max=380)
        name = screen.find(lines, "display name", x_max=800, y_min=75, y_max=480)
        assert path and name and name[1] > path[1], "source form did not render"
        return path, name

    path, name = gui.until(fields, 30)
    gui.click((path[0] + 65, path[1] + 25))
    screen.focus_window()
    (enter_path or screen.type_text)(str(source_dir))
    gui.click((name[0] + 75, name[1] + 25))
    screen.type_text(SOURCE_NAME)
    # The techniques summary can wrap, moving the footer below the fields.
    footer_y = name[1] + 161
    if single_technique:
        # Only used by the isolated one-worker fixture at 1350x900.
        def compatible():
            shot = gui.capture(working, 'compatible.png')
            lines = gui.words(shot, working, wide=True)
            return screen.find(lines, 'all compatible techniques', y_min=150, y_max=750)

        gui.click(gui.until(compatible, 30))
        footer_y = 588
    button = gui.until(lambda: control(app, working, "source-filled", "Add source",
                                       920, footer_y, 76), 30)
    submitted = time.monotonic()
    gui.click(button)
    return submitted


def add_source(app, working, db, case_id, source_dir):
    submit_source(app, working, source_dir)
    return gui.until(lambda: ready_source(db, case_id, source_dir), 120)


def select_file(app, working, filename):
    stem = filename.split(".")[0]
    # Target the Name column, not the duplicate filename under Path.
    row = gui.until(lambda: visible(app, working, f"{stem}-file-probe.png", stem,
                                    x_min=275, x_max=510, y_min=160, y_max=400), 60)
    gui.click(row)
    # Selecting a new file resets the inspector to Metadata; this is deliberate.
    gui.until(lambda: visible(app, working, f"{stem}-metadata-probe.png", "indexed metadata",
                              x_min=275, y_min=400, y_max=830), 30)


def choose_tab(app, working, tab):
    x_min, x_max = (365, 450) if tab == "Preview" else (580, 680)
    gui.click(gui.until(lambda: visible(app, working, f"{tab.lower()}-tab-probe.png", tab,
                                    x_min=x_min, x_max=x_max, y_min=300, y_max=850), 30))
    marker = "native preview" if tab == "Preview" else "native application"
    gui.until(lambda: visible(app, working, f"{tab.lower()}-ready-probe.png", marker,
                              x_min=255, y_min=80, y_max=900), 30)


def assert_no_error(lines):
    text = " ".join(" ".join(word[0] for word in line) for line in lines)
    for marker in ("workspace unavailable", "native worker is busy", "native preview refused",
                   "read-only source changed", "could not open", "partial preview is forbidden",
                   "preview request changed"):
        assert marker not in text, f"visible native preview error: {marker}"


def preview_before_read(app, working, name):
    _, lines = screen.screenshot(app, working, f"{name}-before-probe.png")
    assert_no_error(lines)
    assert screen.find(lines, "load preview", x_min=255, y_min=100), "Load preview button absent"
    assert screen.find(lines, "choose load preview", x_min=255, y_min=100), (
        "preview was not waiting for explicit evidence read")
    assert not screen.find(lines, "read-only local image", x_min=255, y_min=100), (
        "image was displayed before explicit Load preview")
    assert not screen.find(lines, "literal utf-8 html source only", x_min=255, y_min=100), (
        "HTML source was displayed before explicit Load preview")


def load_preview(app, working, name):
    gui.click(gui.until(lambda: visible(app, working, f"{name}-load-probe.png", "load preview",
                                        x_min=255, y_min=100), 30))


def near(a, b):
    return all(abs(left - right) <= 18 for left, right in zip(a, b))


def image_dimensions_visible(lines):
    """Require source pixel dimensions near the native image toolbar, not file text."""
    return any(
        re.search(r"96x?64px", screen.normalized(" ".join(
            word[0] for word in row if word[1] >= 255 and word[2] >= 100)))
        for row in lines
    )


def image_quadrants_visible(shot, working, label_y, *, width=WIDTH, height=HEIGHT,
                            colors=COLORS):
    """Locate an actual adjacent four-color image, not text saying it exists."""
    # Anchor to the actual rendered heading. Clamping to HEIGHT * 10
    # accidentally started the crop at y=640 for images near the bottom of
    # an 850px window, omitting their lower quadrants despite visible pixels.
    top = max(100, min(900 - height - 12, label_y + 10))
    crop_width, crop_height = 900, min(210, 900 - top)
    assert crop_height >= height, "image was not visible below its on-screen heading"
    # RGB:- is a bounded raw screenshot crop, not an image-decoder fixture read.
    raw = subprocess.run(
        ("magick", str(shot), "-crop", f"{crop_width}x{crop_height}+255+{top}",
         "+repage", "-depth", "8", "RGB:-"),
        check=True, capture_output=True, timeout=20,
    ).stdout
    assert len(raw) == crop_width * crop_height * 3, "cropped screenshot dimensions changed"

    def pixel(x, y):
        offset = (y * crop_width + x) * 3
        return raw[offset:offset + 3]

    for y in range(crop_height - height + 1):
        for x in range(crop_width - width + 1):
            centers = ((x + width // 4, y + height // 4),
                       (x + 3 * width // 4, y + height // 4),
                       (x + width // 4, y + 3 * height // 4),
                       (x + 3 * width // 4, y + 3 * height // 4))
            if not all(near(pixel(px, py), color) for (px, py), color in zip(centers, colors)):
                continue
            # Require 4 coherent patch interiors: isolated UI accent pixels or
            # OCR-reported dimensions cannot satisfy a rendered-image check.
            for (px, py), color in zip(centers, colors):
                hits = sum(near(pixel(px + dx, py + dy), color)
                           for dy in range(-5, 6, 2) for dx in range(-5, 6, 2))
                if hits < 30:
                    break
            else:
                return True
    return False


def verify_png(app, working, name):
    def rendered():
        shot, lines = screen.screenshot(app, working, f"{name}-probe.png")
        assert_no_error(lines)
        label = screen.find(lines, "read-only local image", x_min=255, y_min=100)
        assert label, "PNG preview image heading absent"
        assert image_dimensions_visible(lines), "PNG decoded dimensions absent or wrong"
        assert image_quadrants_visible(shot, working, label[1]), (
            "four quadrant colors did not appear together in the rendered GUI screenshot")
        shot.replace(working / f"{name}.png")
        return True

    gui.until(rendered, 75)


def verify_rotated_png(app, working, name):
    """Exercise the actual Rotate right control and check rotated framebuffer pixels."""
    control = gui.until(lambda: visible(app, working, f"{name}-rotate-control.png",
                                          "rotate right", x_min=255, y_min=100), 30)
    gui.click(control)

    def rotated():
        shot, lines = screen.screenshot(app, working, f"{name}-rotated-probe.png")
        assert_no_error(lines)
        label = screen.find(lines, "read-only local image", x_min=255, y_min=100)
        assert label, "rotated PNG heading absent"
        assert image_quadrants_visible(
            shot, working, label[1], width=HEIGHT, height=WIDTH,
            colors=(COLORS[2], COLORS[0], COLORS[3], COLORS[1]),
        ), "Rotate right did not rotate the actual rendered quadrant pixels"
        shot.replace(working / f"{name}-rotated.png")
        return True

    gui.until(rotated, 75)


def script_canary_visible(shot, working, script_y):
    """Read the actual on-screen source line, not the HTML fixture or a label.

    Full-frame OCR merges the `<script>` prefix into the PREVIEW token, so the
    strict token-group finder cannot isolate the script body even when it is
    visibly printed. OCR a small screenshot crop and require the *whole* tag.
    """
    top = max(0, min(900 - 42, script_y - 13))
    expected = HTML.splitlines()[0].decode("ascii")
    crop = working / "html-script-source-crop.png"
    for scale in (200, 300, 400):
        screen.run("magick", str(shot), "-crop", f"860x42+275+{top}", "+repage",
                   "-resize", f"{scale}%", "-colorspace", "Gray", "-normalize",
                   "-negate", str(crop))
        printed = screen.run("tesseract", str(crop), "stdout", "--psm", "6")
        if expected in printed:
            return True
    return False


def verify_html(app, working, name, total_size=len(HTML)):
    def rendered():
        shot, lines = screen.screenshot(app, working, f"{name}-probe.png")
        assert_no_error(lines)
        heading = next((" ".join(word[0] for word in row) for row in lines
                        if screen.find([row], "literal utf-8 html source only",
                                       x_min=255, y_min=100)), "")
        assert heading, "raw HTML source heading absent"
        assert str(min(total_size, MAX_HTML_BYTES)) in heading, "bounded HTML source byte count absent"
        assert str(total_size) in heading, "original HTML byte count absent"
        if total_size > MAX_HTML_BYTES:
            assert "truncated" in heading, "large HTML prefix was not labelled truncated"
        script = screen.find(lines, "script", x_min=275, y_min=100)
        assert script, "the literal script element was not visible as text"
        assert script_canary_visible(shot, working, script[1]), (
            "script-body canary was not printed; rendered HTML would hide it")
        assert not screen.find(lines, "read-only local image", x_min=255, y_min=100), (
            "stale image was displayed in HTML source preview")
        shot.replace(working / f"{name}.png")
        return True

    gui.until(rendered, 75)


def verify_ingest_details(app, working):
    """A standalone ingest has no technique rows to populate the drawer."""
    win = gui.run('xdotool', 'search', '--onlyvisible', '--all', '--pid', str(app.pid),
                  '--name', 'Martyrdom').strip().splitlines()[-1]
    gui.click((35, 806))
    gui.run('xdotool', 'windowsize', '--sync', win, '800', '520')
    for _ in range(10):
        gui.run('xdotool', 'key', 'ctrl+equal')
        time.sleep(.2)

    def check(name, *labels):
        assert app.poll() is None, 'desktop exited in Details'
        path = gui.capture(working, name + '.png')
        region = working / 'progress-body.png'
        gui.run('magick', str(path), '-crop', '706x272+47+185', '+repage', '-resize', '225%',
                '-colorspace', 'Gray', '-negate', str(region))
        text = gui.run('tesseract', str(region), 'stdout', '--psm', '6').lower()
        for label in labels:
            assert label in text, f'{name}: missing {label!r} in {text!r}'
        return True

    gui.until(lambda: check('ingest-current', 'complete', 'indexed 4 entries in 1 durable batch',
                            'created:', 'started:', 'finished:'), 10)
    gui.click((245, 144))
    gui.until(lambda: check('ingest-history', 'jobs (1)', 'complete'), 10)
    gui.run('xdotool', 'key', 'Escape')
    gui.run('xdotool', 'key', 'ctrl+0')
    print('PASS: standalone ingest shows status, counts and timestamps at 200%; History opens Jobs')


def launch(binary, working, env, name):
    with (working / f"{name}.stdout").open("wb") as stdout, \
         (working / f"{name}.stderr").open("wb") as stderr:
        return subprocess.Popen([str(binary)], env=env, stdout=stdout, stderr=stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=gui.BINARY,
                        help="freshly rebuilt native binary (default apps/desktop/target/debug/martyrdom-desktop)")
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="save only synthetic screenshots; refuse to overwrite existing files")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    if not args.binary.is_file():
        raise SystemExit(f"Build the native binary first: {args.binary}")
    for tool in ("xdotool", "magick", "tesseract", "import"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing Linux GUI test tool: {tool}")

    with tempfile.TemporaryDirectory(prefix="martyrdom-preview-gui-") as temp:
        working = pathlib.Path(temp)
        source_dir = working / "synthetic-source"
        source_dir.mkdir()
        expected = {PNG_NAME: png_fixture(), HTML_NAME: HTML, LARGE_HTML_NAME: LARGE_HTML}
        assert len(expected[PNG_NAME]) < MAX_IMAGE_BYTES
        assert len(expected[HTML_NAME]) < MAX_HTML_BYTES < len(expected[LARGE_HTML_NAME])
        for name, payload in expected.items():
            (source_dir / name).write_bytes(payload)
        expected = {name: (payload, hashlib.sha256(payload).hexdigest())
                    for name, payload in expected.items()}
        home = working / "private-home"
        home.mkdir()
        for name in ("config", "cache", "data"):
            (home / name).mkdir()
        workspace = working / "workspace"
        technique_root = working / "empty-technique-catalog"
        technique_root.mkdir()
        env = os.environ.copy()
        for key in ("WAYLAND_DISPLAY", "WAYLAND_SOCKET"):
            env.pop(key, None)
        env.update({
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / "config"),
            "XDG_CACHE_HOME": str(home / "cache"),
            "XDG_DATA_HOME": str(home / "data"),
            "MARTYRDOM_DATA_DIR": str(workspace),
            "MARTYRDOM_TECHNIQUE_ROOT": str(technique_root),
            "MARTYRDOM_TECHNIQUE_DEV_ROOT": "",
            # Pin a private 4 MiB per-range cap, not an inherited host override.
            # Both fixtures are far smaller than their specific decoder caps.
            "MARTYRDOM_MAX_CONTENT_BYTES": str(MAX_IMAGE_BYTES),
            "LIBGL_ALWAYS_SOFTWARE": "1",
        })
        db = workspace / "control.sqlite"
        app = launch(args.binary, working, env, "initial")
        try:
            case_id = create_case(app, working, db)
            source = add_source(app, working, db, case_id, source_dir)
            check_original(source_dir, expected)
            # The newly created case is already active after ingest.
            select_file(app, working, PNG_NAME)
            choose_tab(app, working, "Preview")
            preview_before_read(app, working, "png-preview")
            load_preview(app, working, "png-preview")
            verify_png(app, working, "png-preview")
            verify_rotated_png(app, working, "png-preview")
            check_original(source_dir, expected)

            select_file(app, working, HTML_NAME)
            choose_tab(app, working, "Application")
            preview_before_read(app, working, "html-application")
            load_preview(app, working, "html-application")
            verify_html(app, working, "html-application")
            check_original(source_dir, expected)

            # Both native inspector tabs dispatch their own worker request;
            # switching away and back never reuses the other file's texture.
            select_file(app, working, PNG_NAME)
            choose_tab(app, working, "Application")
            preview_before_read(app, working, "png-application")
            load_preview(app, working, "png-application")
            verify_png(app, working, "png-application")
            select_file(app, working, HTML_NAME)
            choose_tab(app, working, "Preview")
            preview_before_read(app, working, "html-preview")
            load_preview(app, working, "html-preview")
            verify_html(app, working, "html-preview")
            check_original(source_dir, expected)

            # The web viewer exposes a bounded 1 MiB prefix of larger HTML;
            # this checks that the native worker accepts the original size,
            # returns the real total, and visibly labels the partial source.
            select_file(app, working, LARGE_HTML_NAME)
            choose_tab(app, working, "Preview")
            preview_before_read(app, working, "large-html-preview")
            load_preview(app, working, "large-html-preview")
            verify_html(app, working, "large-html-preview", len(LARGE_HTML))
            check_original(source_dir, expected)

            screen.stop(app)
            app = launch(args.binary, working, env, "restart")
            assert gui.until(lambda: persisted_case(db), 30) == case_id
            assert gui.until(lambda: ready_source(db, case_id, source_dir), 30) == source
            case = gui.until(lambda: visible(app, working, "reopen-case-probe.png", CASE_NAME,
                                              x_max=255, y_min=50, y_max=500), 60)
            screen.focus_window()
            gui.click(case)
            select_file(app, working, PNG_NAME)
            choose_tab(app, working, "Preview")
            preview_before_read(app, working, "restart-png-preview")
            load_preview(app, working, "restart-png-preview")
            verify_png(app, working, "restart-png-preview")
            verify_ingest_details(app, working)
            check_original(source_dir, expected)
            if args.evidence_dir is not None:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                for name in ("png-preview", "png-preview-rotated", "html-application", "png-application",
                             "html-preview", "large-html-preview", "restart-png-preview",
                             "ingest-current", "ingest-history"):
                    with (working / f"{name}.png").open("rb") as source_file, \
                         (args.evidence_dir / f"linux-{name}.png").open("xb") as destination:
                        shutil.copyfileobj(source_file, destination)
            print("PASS: real Linux/X11 native Preview/Application explicitly loaded bounded PNG "
                  "and literal HTML including a visibly truncated large-source prefix, displayed "
                  "the PNG's actual four-color quadrants before/after Rotate right and raw script-body canary; "
                  "SQLite case/source and original bytes/SHA-256 persisted "
                  "through GUI restart (no HTTP). No cross-OS/full-viewer-parity claim.")
        except Exception:
            saved = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-preview-gui-failure-"))
            for path in working.glob("*.png"):
                shutil.copy2(path, saved / path.name)
            for path in working.glob("*.stderr"):
                shutil.copy2(path, saved / path.name)
            print(f"Native Preview GUI acceptance failed; synthetic screenshots/logs: {saved}",
                  file=sys.stderr)
            raise
        finally:
            screen.stop(app)


if __name__ == "__main__":
    main()
