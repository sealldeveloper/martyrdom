#!/usr/bin/env python3
"""Disposable X11 admission + four-tab source-summary acceptance (no HTTP).

Run only after rebuilding the native binary. This drives a real window with OS
pointer/keyboard events; SQLite checks alone never count as a rendered UI pass.
The fixture is a new, private directory containing one non-sensitive file.
"""

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import gui_smoke_linux as gui

CASE_NAME = "Summary 001"
SOURCE_NAME = "Fixture 001"
PAYLOAD = b"Synthetic, non-sensitive source-summary GUI acceptance.\n"


def visible(lines, *tokens, x_min=0, x_max=800, y_min=0, y_max=450):
    """Locate an OCR phrase in one actual screen line and constrain its position."""
    joined = "".join(tokens)
    for line in lines:
        for index in range(len(line)):
            # Tesseract sometimes merges the two words on a compact egui
            # button ("Addsource"). Match only the entire merged token, not
            # a substring of a neighboring, unrelated toolbar control.
            word = line[index]
            merged = "".join(character for character in word[0] if character.isalnum())
            if len(tokens) > 1 and merged == joined:
                x = word[1] + word[3] / 2
                y = word[2] + word[4] / 2
                if x_min <= x <= x_max and y_min <= y <= y_max:
                    return int(x), int(y)
            match = line[index : index + len(tokens)]
            if len(match) != len(tokens) or [item[0].strip("*.,:()[]|\"'“”‘’") for item in match] != list(tokens):
                continue
            x = (match[0][1] + match[-1][1] + match[-1][3]) / 2
            y = match[0][2] + match[0][4] / 2
            if x_min <= x <= x_max and y_min <= y <= y_max:
                return int(x), int(y)
    return None


def assert_no_status_error(lines):
    # Don't click screen coordinates while the snapshot refresh is still
    # inserting/removing its status row: that moves the tab strip between the
    # screenshot and the OS pointer event. Also reject stale/failed summaries.
    if any(word[0].strip("*.,:").startswith("refreshing")
           and word[1] >= 255 and 110 <= word[2] <= 220
           for line in lines for word in line):
        raise AssertionError("source-summary refresh is still moving the tab strip")
    # SQLite additionally checks exact source/job status and error fields.
    text = " ".join(" ".join(word[0] for word in line) for line in lines)
    for phrase in ("workspace unavailable", "source summary unavailable", "refresh failed",
                   "invalid source summary", "summary response belongs", "partial live summary",
                   "could not open"):
        assert phrase not in text, f"visible UI status error: {phrase}"


def screenshot_lines(app, working, name, *, topbar=False, wide=False):
    assert app.poll() is None, f"native app exited: {app.returncode}"
    shot = gui.capture(working, name)
    lines = gui.words(shot, working, topbar=topbar, wide=wide)
    assert_no_status_error(lines)
    return shot, lines


def focus_window():
    windows = gui.run("xdotool", "search", "--onlyvisible", "--name", "Martyrdom").splitlines()
    assert windows, "native Martyrdom window not visible"
    gui.run("xdotool", "windowfocus", "--sync", windows[-1])


def type_text(value):
    gui.run("xdotool", "type", "--clearmodifiers", "--delay", "30", value)


def one_case(db):
    if not db.is_file():
        return None
    with sqlite3.connect(db) as connection:
        rows = connection.execute("SELECT id, name FROM cases").fetchall()
    assert len(rows) <= 1, "unexpected cases in disposable workspace"
    if not rows:
        return None
    assert rows[0][1] == CASE_NAME, f"unexpected persisted case: {rows[0][1]!r}"
    return rows[0][0]


def one_ready_source(db, case_id, original):
    with sqlite3.connect(db) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id,case_id,name,path,canonical_path,kind,status,file_count,technique_ids_json,error "
            "FROM data_sources"
        ).fetchall()
        assert len(rows) <= 1, "unexpected sources in disposable workspace"
        if not rows:
            return None
        source = dict(rows[0])
        jobs = connection.execute(
            "SELECT status,error FROM jobs WHERE data_source_id=?", (source["id"],)
        ).fetchall()
    assert source["case_id"] == case_id, "source attached to wrong case"
    assert source["name"] == SOURCE_NAME, "typed source name was not admitted"
    assert source["path"] == str(original), "typed absolute path was not admitted"
    assert source["canonical_path"] == str(original.resolve()), "unexpected canonical source path"
    assert source["kind"] == "directory", "wrong source kind"
    assert json.loads(source["technique_ids_json"]) == [], "synthetic catalog unexpectedly ran techniques"
    assert not source["error"], f"source error: {source['error']}"
    assert source["status"] not in ("failed", "cancelled"), f"source status error: {source['status']}"
    for job in jobs:
        assert not job["error"] and job["status"] not in ("failed", "cancelled"), (
            f"ingest job error: {job['status']}: {job['error']}"
        )
    if source["status"] != "ready":
        return None
    # Directory ingest catalogs the root itself plus the one synthetic file.
    assert source["file_count"] == 2, f"expected 2 indexed entries, got {source['file_count']}"
    assert jobs and all(job["status"] == "complete" for job in jobs), "ready source has unfinished ingest job"
    return source


def check_original(path, expected_hash):
    data = path.read_bytes()
    assert data == PAYLOAD, "original synthetic evidence bytes changed or short read"
    assert hashlib.sha256(data).hexdigest() == expected_hash, "original evidence digest changed"


def read_line(shot, working, crop, *, normalize=False):
    """OCR a field or button separately from the surrounding dialog."""
    processed = working / "line-ocr.png"
    gui.run("magick", str(shot), "-crop", crop, "+repage", "-resize", "400%",
            "-colorspace", "Gray", *(["-normalize"] if normalize else []), "-negate", str(processed))
    return gui.run("tesseract", str(processed), "stdout", "--psm", "7").strip().lower()


def create_case(app, working, db):
    def ready_button():
        _, lines = screenshot_lines(app, working, "ready-probe.png", topbar=True)
        # New case is disabled until the workspace has opened.
        if visible(lines, "select", "case", y_max=45):
            return visible(lines, "new", "case", x_max=1350, y_max=45)

    gui.click(gui.until(ready_button, 60))
    focus_window()

    def case_field():
        _, lines = screenshot_lines(app, working, "case-dialog-probe.png", wide=True)
        return visible(lines, "case", "name", y_min=250, y_max=400)

    x, y = gui.until(case_field)
    gui.click((x + 110, y + 31))
    focus_window()
    type_text(CASE_NAME)

    def create_button():
        shot, lines = screenshot_lines(app, working, "case-filled-probe.png", wide=True)
        # The field is below its label. Exclude the focus border from OCR.
        text = read_line(shot, working, f"230x22+{x - 26}+{y + 22}", normalize=True)
        assert "summary001" in "".join(c for c in text if c.isalnum()), "case field short read"
        # The blue submit button needs different contrast from the dialog title.
        if read_line(shot, working, f"78x24+{x + 538}+{y + 165}") == "create case":
            return x + 577, y + 177
        return visible(lines, "create", "case", x_min=850, x_max=1050, y_min=460, y_max=610)

    gui.until(create_button)
    # Submit directly from the focused case name, without clicking the button.
    gui.run('xdotool', 'key', 'Return')
    case_id = gui.until(lambda: one_case(db), 30)

    def selected_case():
        _, lines = screenshot_lines(app, working, "case-created-probe.png", topbar=True)
        return visible(lines, "summary", "001", x_min=175, x_max=390, y_max=45)

    gui.until(selected_case)
    return case_id


def add_source(app, working, db, case_id, original):
    def toolbar_button():
        shot, _ = screenshot_lines(app, working, "source-toolbar-probe.png", topbar=True)
        if read_line(shot, working, "104x22+1226+12") == "add data source":
            return 1278, 23

    gui.click(gui.until(toolbar_button))
    focus_window()

    def source_fields():
        _, lines = screenshot_lines(app, working, "source-dialog-probe.png")
        path_label = visible(lines, "absolute", "local", "path", y_min=300, y_max=400)
        name_label = visible(lines, "display", "name", y_min=350, y_max=450)
        assert path_label and name_label and name_label[1] > path_label[1], "source form labels absent"
        return path_label, name_label

    path_label, name_label = gui.until(source_fields)
    # Text edits immediately follow their labels vertically; never use Browse.
    gui.click((path_label[0] + 65, path_label[1] + 25))
    focus_window()
    type_text(str(original))
    gui.click((name_label[0] + 75, name_label[1] + 25))
    type_text(SOURCE_NAME)

    def submit_button():
        shot, lines = screenshot_lines(app, working, "source-filled-probe.png", wide=True)
        if read_line(shot, working, "76x22+920+546") == "add source":
            return 958, 557
        return visible(lines, "add", "source", x_min=850, x_max=1050, y_min=500, y_max=610)

    gui.click(gui.until(submit_button))
    source = gui.until(lambda: one_ready_source(db, case_id, original), 120)
    return source


def select_case_and_source(app, working, *, reopened=False):
    # Admission selects the new case and collapses Cases. On restart the
    # persisted case must first be selected from the explorer.
    if reopened:
        def case_row():
            _, lines = screenshot_lines(app, working, "select-case-probe.png")
            return visible(lines, "summary", "001", x_max=255, y_min=60)

        gui.click(gui.until(case_row, 60))

    def sources_section():
        _, lines = screenshot_lines(app, working, "data-sources-probe.png")
        assert visible(lines, "summary", "001", x_min=175, x_max=390, y_max=45), "case not selected"
        return visible(lines, "data", "sources", x_max=255, y_min=65)

    gui.click(gui.until(sources_section, 60))

    def source_row():
        _, lines = screenshot_lines(app, working, "select-source-probe.png")
        return visible(lines, "fixture", "001", x_max=255, y_min=65)

    gui.click(gui.until(source_row, 60))

    def summary_button():
        _, lines = screenshot_lines(app, working, "select-summary-probe.png")
        return visible(lines, "source", "summary", x_min=255, y_min=50, y_max=200)

    gui.click(gui.until(summary_button))


# Sparse OCR can discard the highlighted tab as a graphical element. Read
# inside each button's border on the settled 1350x900 navigation row instead.
# The click target is the center of the same crop whose full text we verify.
SUMMARY_TABS = {
    "overview": (284, 66, "overview"),
    "storage": (362, 94, "storage & files"),
    "activity": (469, 106, "activity & results"),
    "ingest": (588, 84, "ingest status"),
}


def tab_center(shot, working, token):
    left, width, label = SUMMARY_TABS[token]
    text = read_line(shot, working, f"{width}x20+{left}+260", normalize=True)
    assert text == label, f"expected tab {label!r}, read {text!r}"
    return left + width // 2, 270


def check_empty_facets(shot, working, page):
    """The directory fixture has files but no disk metadata, timeline or accounts."""
    expected, hidden = {
        "overview": (("files1", "allocated2"), ("derivedfiles", "deleted", "browseaccounts")),
        "storage": (("filetypedistribution", "textplain1file"),
                    ("sectorsize", "device serial", "volumes", "textplaintextplain")),
        "activity": (("noeventshavebeenindexed",),
                     ("opentimeline", "recentactivity", "notableresults", "browserevidence")),
    }[page]
    crop = working / "summary-body.png"
    gui.run("magick", str(shot), "-crop", "720x480+280+300", "+repage", "-resize", "200%",
            "-colorspace", "Gray", "-normalize", "-negate", str(crop))
    text = gui.run("tesseract", str(crop), "stdout", "--psm", "6")
    visible_text = "".join(char for char in text.lower() if char.isalnum())
    for phrase in expected:
        assert phrase in visible_text, f"{page}: missing {phrase}: {text}"
    for phrase in hidden:
        assert phrase.replace(" ", "") not in visible_text, f"{page}: unexpected {phrase}: {text}"


def verify_tab(app, working, page, heading):
    """Require a page-specific heading in an actual screenshot, not just tab text."""
    def rendered():
        shot, lines = screenshot_lines(app, working, f"{page}-probe.png")
        assert visible(lines, "data", "source", "summary", x_min=255, y_min=65), "summary heading absent"
        assert visible(lines, "fixture", "001", x_min=255, y_min=60), "source identity absent in summary"
        assert visible(lines, "ready", x_min=255, y_min=65, y_max=350), "ready source status absent"
        for token in SUMMARY_TABS:
            tab_center(shot, working, token)
        assert visible(lines, *heading, x_min=255, y_min=292), f"{page} content did not render"
        if page in ("overview", "storage", "activity"):
            check_empty_facets(shot, working, page)
        shot.replace(working / f"{page}.png")
        return True

    gui.until(rendered, 75)


def click_tab(app, working, token):
    def tab_position():
        shot, _ = screenshot_lines(app, working, f"{token}-tab-probe.png")
        tab_center(shot, working, "overview")
        return tab_center(shot, working, token)

    gui.click(gui.until(tab_position, 30))


def verify_files_count_navigation(app, working):
    """Click the numeric summary link, then require the corresponding result row.

    A rendered label alone does not prove native in-process routing. Select the
    number next to the Source totals `Files:` label, not the toolbar's Files tab
    or the unlinked number in the summary identity line.
    """
    def count_link():
        _, lines = screenshot_lines(app, working, "files-count-link-probe.png")
        for line in lines:
            for index, word in enumerate(line[:-1]):
                next_word = line[index + 1]
                if word[0].strip("*.,:") != "files" or next_word[0].strip("*.,:") != "1":
                    continue
                y = word[2] + word[4] / 2
                if 255 <= word[1] <= 780 and 240 <= y <= 445 and abs(next_word[2] - word[2]) <= 8:
                    return int(next_word[1] + next_word[3] / 2), int(next_word[2] + next_word[4] / 2)
        return None

    gui.click(gui.until(count_link, 30))

    def routed_files():
        shot, lines = screenshot_lines(app, working, "files-count-result-probe.png")
        # Require the file in the Name column, not the synthetic-source root.
        assert visible(lines, "1", "result", x_min=275, y_min=115, y_max=165), "expected one result"
        assert visible(lines, "synthetic-note.txt", x_min=275, x_max=515,
                       y_min=185, y_max=280), "linked file row absent"
        button = visible(lines, "file", "filters", x_min=275, y_min=90, y_max=125)
        assert button, "file filters button absent"
        shot.replace(working / "files-from-summary.png")
        return button

    gui.click(gui.until(routed_files, 45))

    def routed_filter():
        # The filter controls now live in a modal. Inspect without changing
        # them; isolate the combo text from the label, border and dropdown.
        shot, lines = screenshot_lines(app, working, "files-filter-probe.png")
        kind = visible(lines, "file", "kind", x_min=400, y_min=320)
        assert kind, "file filter controls absent"
        value = read_line(shot, working, f"88x20+{kind[0] + 60}+{kind[1] - 10}")
        assert value == "file", f"summary Files link lost its kind=file filter: {value!r}"
        assert read_line(shot, working, "42x20+868+329") == "done", "filter Done button absent"
        shot.replace(working / "files-filter.png")
        return 889, 339

    gui.click(gui.until(routed_filter, 30))

    def summary_button():
        _, lines = screenshot_lines(app, working, "return-to-summary-probe.png")
        return visible(lines, "source", "summary", x_min=255, y_min=50, y_max=200)

    gui.click(gui.until(summary_button, 30))
    verify_tab(app, working, "overview-after-count-link", ("source", "totals"))


def launch(working, env, suffix):
    with (working / f"{suffix}.stdout").open("wb") as stdout, \
         (working / f"{suffix}.stderr").open("wb") as stderr:
        return subprocess.Popen([str(gui.BINARY)], env=env, stdout=stdout, stderr=stderr)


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
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="optionally save only accepted synthetic screenshots; refuse overwrites")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    if not gui.BINARY.is_file():
        raise SystemExit(f"Build the native executable first: {gui.BINARY}")
    for tool in ("xdotool", "magick", "tesseract", "import"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing Linux GUI test tool: {tool}")

    with tempfile.TemporaryDirectory(prefix="martyrdom-summary-gui-") as temp:
        working = pathlib.Path(temp)
        original = working / "synthetic-source"
        original.mkdir()
        evidence = original / "synthetic-note.txt"
        evidence.write_bytes(PAYLOAD)
        expected_hash = hashlib.sha256(PAYLOAD).hexdigest()
        workspace = working / "workspace"
        db = workspace / "control.sqlite"
        # Catalog discovery accepts an empty, explicitly configured root. This
        # prevents installed/development parser defaults (and their external
        # workers) from influencing the admission/summary acceptance fixture.
        technique_root = working / "empty-technique-catalog"
        technique_root.mkdir()
        env = os.environ.copy()
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("WAYLAND_SOCKET", None)
        env["POSTMORTEM_DATA_DIR"] = str(workspace)
        env["POSTMORTEM_TECHNIQUE_ROOT"] = str(technique_root)
        env["POSTMORTEM_TECHNIQUE_DEV_ROOT"] = ""
        env["LIBGL_ALWAYS_SOFTWARE"] = "1"
        app = launch(working, env, "initial")
        try:
            case_id = create_case(app, working, db)
            source = add_source(app, working, db, case_id, original)
            check_original(evidence, expected_hash)
            select_case_and_source(app, working)
            verify_tab(app, working, "overview", ("source", "totals"))
            verify_files_count_navigation(app, working)
            for tab, page, heading in (
                ("storage", "storage", ("source", "geometry")),
                ("activity", "activity", ("timeline", "coverage")),
                ("ingest", "ingest", ("ingest", "modules")),
            ):
                click_tab(app, working, tab)
                verify_tab(app, working, page, heading)
            check_original(evidence, expected_hash)
            stop(app)
            app = launch(working, env, "restart")
            assert gui.until(lambda: one_case(db), 30) == case_id, "case changed after restart"
            assert gui.until(lambda: one_ready_source(db, case_id, original), 30) == source, (
                "source metadata did not survive restart"
            )
            select_case_and_source(app, working, reopened=True)
            verify_tab(app, working, "reopened-overview", ("source", "totals"))
            check_original(evidence, expected_hash)
            if args.evidence_dir is not None:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                for page in ("overview", "files-from-summary", "files-filter", "overview-after-count-link",
                             "storage", "activity", "ingest", "reopened-overview"):
                    with (working / f"{page}.png").open("rb") as src, \
                         (args.evidence_dir / f"linux-{page}.png").open("xb") as dst:
                        shutil.copyfileobj(src, dst)
            print("PASS: native X11 source admission; 2 indexed entries; original bytes/SHA-256 "
                  "unchanged; summary count link opens the matching Files result; four summary "
                  "pages visibly rendered; persisted after restart (no HTTP).")
        except Exception:
            # The fixture contains no user evidence. Preserve only synthetic
            # screenshots/logs on failure so OCR and window-startup issues can
            # be diagnosed after TemporaryDirectory removes its contents.
            retained = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-summary-gui-failure-"))
            for pattern in ("*.png", "*.stderr"):
                for source_file in working.glob(pattern):
                    shutil.copy2(source_file, retained / source_file.name)
            print(f"Synthetic GUI failure screenshots/logs: {retained}", file=sys.stderr)
            raise
        finally:
            stop(app)


if __name__ == "__main__":
    main()
