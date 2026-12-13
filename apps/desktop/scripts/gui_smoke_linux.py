#!/usr/bin/env python3
"""Disposable real-window X11 smoke test; run with xvfb-run after building.

Uses a private workspace, OS-level pointer/keyboard input, a real GUI screenshot,
and the resulting SQLite case record. No API server or researcher evidence is used.
This is one Linux interaction check, NOT a cross-platform parity certificate.
"""

import argparse
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[3]
BINARY = ROOT / "apps/desktop/target/debug/martyrdom-desktop"


def run(*args, env=None):
    return subprocess.run(args, check=True, env=env, capture_output=True, text=True).stdout


def words(snapshot, working, topbar=False, *, wide=False):
    # Dark-theme labels need contrast enhancement; crop the tiny toolbar
    # separately so its contrast is not washed out by the dialog and background.
    processed = working / "labels.png"
    crop = "1350x80+0+0" if topbar else ("1350x650+0+0" if wide else "800x450+0+0")
    run("magick", str(snapshot), "-crop", crop, "+repage", "-resize", "200%",
        "-colorspace", "Gray", "-normalize", "-negate",
        *(["-threshold", "48%"] if topbar or wide else []), str(processed))
    lines = {}
    for row in run("tesseract", str(processed), "stdout", "--psm", "11", "tsv").splitlines()[1:]:
        fields = row.split("\t", 11)
        if len(fields) != 12 or not fields[11].strip():
            continue
        try:
            key = tuple(map(int, fields[:5]))
            x, y, w, h = map(int, fields[6:10])
        except ValueError:
            continue
        lines.setdefault(key, []).append((fields[11].lower(), x / 2, y / 2, w / 2, h / 2))
    return list(lines.values())


def label(lines, *tokens, min_y=0, max_y=450):
    for line in lines:
        for i in range(len(line) - len(tokens) + 1):
            subset = line[i : i + len(tokens)]
            if [item[0].strip("*.,:") for item in subset] == list(tokens):
                x = (subset[0][1] + subset[-1][1] + subset[-1][3]) / 2
                y = (subset[0][2] + subset[0][4] / 2)
                if min_y <= y <= max_y:
                    return int(x), int(y)
    return None


def capture(working, name):
    snapshot = working / name
    run("import", "-window", "root", str(snapshot))
    return snapshot


def click(xy):
    if xy is None:
        raise AssertionError("expected visible UI label was not found in actual screenshot")
    run("xdotool", "mousemove", "--sync", str(xy[0]), str(xy[1]), "click", "1")


def until(action, timeout=30):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            result = action()
            if result:
                return result
        except (AssertionError, sqlite3.OperationalError) as error:
            last_error = error
        time.sleep(0.2)
    raise AssertionError(f"GUI did not reach expected state: {last_error}")


def check_analysis_windows(working):
    """Open each real More-menu workspace and look for its unique body text."""
    for slug, menu, body in [
        ("coverage", "evidence coverage", "unfinished"),
        ("snapshots", "snapshot comparison", "matching digests"),
        ("gallery", "advanced media gallery", "similarity groups"),
    ]:
        def toolbar():
            shot = capture(working, f"{slug}-toolbar.png")
            return label(words(shot, working, topbar=True), "more", max_y=45)

        def find_text(stage, text):
            shot = capture(working, f"{slug}-{stage}.png")
            lines = words(shot, working, wide=True)
            if stage == "menu":
                assert not label(lines, "investigation", "notebook", min_y=45, max_y=640), \
                    "Investigation Notebook still visible in More"
            return label(lines, *text.split(), min_y=45, max_y=640)

        click(until(toolbar, 12))
        click(until(lambda: find_text("menu", menu), 12))
        until(lambda: find_text("window", body), 12)
        print(f"PASS: opened {menu} and located {body}", flush=True)


def drawer_edges(image, lines, counts):
    """Match bars to unique synthetic finding counts, not overlapping scroll positions."""
    from itertools import groupby
    edges = []
    for count in counts:
        xy = label(lines, str(count), 'finding' if count == 1 else 'findings',
                   min_y=80, max_y=325)
        assert xy, f'Missing drawer row with {count} findings'
        center = xy[1] + 460  # bottom crop origin
        color = (224, 128, 134) if count == 0 else (114, 189, 145)
        starts = []
        for y in range(center - 6, center + 7):
            # Status labels share the fill colours. Only count contiguous spans.
            pixels = (image.getpixel((x, y)) for x in range(100, 800))
            for rgb, group in groupby(enumerate(pixels, 100), key=lambda p: p[1]):
                if rgb == color:
                    xs = [x for x, _ in group]
                    if len(xs) >= 60:
                        starts.append(xs[0])
        assert len(starts) >= 3, f'Missing or clipped progress bar for {count} findings'
        edges.append(min(starts))
    return edges


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--progress-dock", action="store_true", help="exercise the bottom analysis drawer with a disposable job")
    parser.add_argument("--analysis-windows", action="store_true",
                        help="also verify native case workspaces before restart")
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="save only synthetic-case GUI screenshots; refuse overwrites")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run, e.g. xvfb-run -a -s '-screen 0 1350x900x24' python3 scripts/gui_smoke_linux.py")
    if not BINARY.is_file():
        raise SystemExit(f"Build the native executable first: {BINARY}")
    for tool in ("xdotool", "magick", "tesseract", "import"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing Linux GUI test tool: {tool}")
    with tempfile.TemporaryDirectory(prefix="martyrdom-native-gui-") as temp:
        working = pathlib.Path(temp)
        # Inherited launcher overrides can point outside the disposable workspace,
        # even if POSTMORTEM_DATA_DIR is changed below.
        env = {k: v for k, v in os.environ.items() if not k.startswith('POSTMORTEM_')}
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("WAYLAND_SOCKET", None)
        env["POSTMORTEM_DATA_DIR"] = str(working / "workspace")
        env["POSTMORTEM_TECHNIQUE_DEV_ROOT"] = str(ROOT / "techniques")
        env["LIBGL_ALWAYS_SOFTWARE"] = "1"
        app = subprocess.Popen([str(BINARY)], env=env, stdout=(working / "stdout").open("wb"),
                               stderr=(working / "stderr").open("wb"))
        try:
            def ready():
                if app.poll() is not None:
                    raise AssertionError(f"native app exited before ready: {app.returncode}")
                toolbar = words(capture(working, "ready.png"), working, topbar=True)
                # New case is visible but disabled while the core is opening.
                if label(toolbar, "select", "case", max_y=45) is None:
                    return None
                return label(toolbar, "new", "case", max_y=45)

            new_case = until(ready, 60)
            window = run("xdotool", "search", "--onlyvisible", "--name", "Martyrdom").splitlines()[-1]
            run("xdotool", "windowfocus", "--sync", window)
            click(new_case)

            def dialog():
                labels = words(capture(working, "dialog.png"), working, wide=True)
                return label(labels, "case", "name", min_y=250, max_y=400)

            name_label = until(dialog)
            click((name_label[0] + 110, name_label[1] + 31))
            run("xdotool", "windowfocus", "--sync", window)
            name = "GUI smoke 001"
            run("xdotool", "type", "--clearmodifiers", "--delay", "35", name)
            def filled():
                snapshot = capture(working, "filled.png")
                processed = working / "field.png"
                # Exclude the field border from single-line OCR.
                x, y = name_label[0] - 26, name_label[1] + 22
                run("magick", str(snapshot), "-crop", f"230x22+{x}+{y}", "+repage",
                    "-resize", "400%", "-colorspace", "Gray", "-normalize", "-negate",
                    str(processed))
                recognized = run("tesseract", str(processed), "stdout", "--psm", "7")
                normalized = "".join(ch for ch in recognized.lower() if ch.isalnum())
                assert "guismoke001" in normalized, "typing did not reach the case-name field"
                # The blue submit button needs separate contrast from the dark panel.
                bx, by = name_label[0] + 538, name_label[1] + 165
                button = working / "submit.png"
                run("magick", str(snapshot), "-crop", f"78x24+{bx}+{by}", "+repage",
                    "-resize", "400%", "-colorspace", "Gray", "-negate", str(button))
                if run("tesseract", str(button), "stdout", "--psm", "7").strip().lower() == "create case":
                    return bx + 39, by + 12
                return label(words(snapshot, working, wide=True), "create", "case", min_y=460, max_y=610)
            submit = until(filled)

            click(submit)

            db = working / "workspace" / "control.sqlite"

            def persisted():
                if not db.exists():
                    return False
                with sqlite3.connect(db) as conn:
                    rows = conn.execute("SELECT name FROM cases").fetchall()
                return rows == [(name,)]

            until(persisted)
            until(lambda: label(words(capture(working, "created.png"), working),
                                "gui", "smoke", min_y=0, max_y=450))

            if args.analysis_windows:
                check_analysis_windows(working)

            # A UI-only row is not persistence. Reopen the SAME disposable
            # workspace after closing the first GUI and verify the row again.
            app.terminate()
            app.wait(timeout=8)
            if args.progress_dock:
                with sqlite3.connect(db) as conn:
                    case_id, stamp = conn.execute('SELECT id,created_at FROM cases').fetchone()
                    source = str(working / 'synthetic-source')
                    pathlib.Path(source).mkdir()
                    conn.execute("INSERT INTO data_sources(id,case_id,name,path,canonical_path,kind,status,created_at,updated_at) VALUES('fixture',?,'Sample drive',?,?,'directory','ready',?,?)", (case_id,source,source,stamp,stamp))
                    conn.execute("INSERT INTO jobs(id,case_id,data_source_id,status,phase,processed,total,message,created_at) VALUES('prior',?,'fixture','cancelled','Analysis',0,71,'Earlier attempt','2020-01-01T00:00:00Z')", (case_id,))
                    conn.execute("INSERT INTO jobs(id,case_id,data_source_id,status,phase,processed,total,message,created_at) VALUES('parent',?,'fixture','failed','Analysis',4,10,'Fixture stopped',?)", (case_id,stamp))
                    conn.execute("UPDATE jobs SET error=? WHERE id='parent'", ('One technique failed\n' + 'Diagnostic detail\n' * 20,))
                    for i, technique in enumerate(('Documents', 'Snapshots', 'Media', 'Print history', 'Recent activity', 'Records', 'Metadata', 'Archives', 'Images', 'Annotations')):
                        conn.execute("INSERT INTO jobs(id,case_id,data_source_id,parent_job_id,technique_id,technique_version,status,phase,processed,total,message,created_at) VALUES(?,?,'fixture','parent',?,'1',?,'Reading',?,10,?,?)", (f'child{i}', case_id, technique, 'failed' if i == 0 else 'complete', 4 if i == 0 else 10, 'Unsupported file' if i == 0 else 'Finished', stamp))
                        conn.execute("INSERT INTO module_runs(id,case_id,data_source_id,job_id,module_id,module_version,config_hash,status,processed,artifact_count,message,created_at) VALUES(?,?,'fixture',?,?,'1','synthetic',?,?,?,?,?)", (f'run{i}', case_id, f'child{i}', technique, 'failed' if i == 0 else 'complete', 4 if i == 0 else 10, i, 'Synthetic run', stamp))
            app = subprocess.Popen([str(BINARY)], env=env,
                                   stdout=(working / "restart.stdout").open("wb"),
                                   stderr=(working / "restart.stderr").open("wb"))
            # On restart the persisted case row itself proves the case list loaded.
            def reopened():
                if app.poll() is not None:
                    raise AssertionError(f"native app exited during restart: {app.returncode}")
                return label(words(capture(working, "after-restart.png"), working),
                             "gui", "smoke", min_y=0, max_y=450)
            until(reopened, 60)
            assert persisted(), "the case did not survive restart"
            if args.progress_dock:
                click(label(words(working / 'after-restart.png', working), 'gui', 'smoke'))
                from PIL import Image

                def bottom(stage, token, counts=None):
                    shot = capture(working, stage + '.png')
                    crop = working / 'bottom.png'
                    if token == 'details':
                        # Exclude the focus outline, which changes after the first click.
                        run('magick', str(shot), '-crop', '49x18+14+800', '+repage', '-resize', '500%', '-colorspace', 'Gray', '-negate', str(crop))
                        text = run('tesseract', str(crop), 'stdout', '--psm', '7').strip().lower()
                        return (35,808) if text == 'details' else None
                    run('magick', str(shot), '-crop', '1350x440+0+460', '+repage', str(crop))
                    lines = words(crop, working, wide=True)
                    if counts is not None:
                        with Image.open(shot) as image:
                            return drawer_edges(image.convert('RGB'), lines, counts)
                    xy = label(lines, *token.split())
                    return (xy[0],xy[1]+460) if xy else None

                def check_drawer_rows(stage):
                    # The Current tab scrolls. Check all ten bars across two views
                    # and return to the summary before interacting with its controls.
                    edges = until(lambda: bottom(stage, None, range(5)), 12)
                    run('xdotool', 'mousemove', '1100', '680', 'click', '--repeat', '3', '5')
                    edges += until(lambda: bottom(stage + '-end', None, range(5, 10)), 12)
                    assert max(edges) - min(edges) <= 2, f'Misaligned progress bars: {edges}'
                    run('xdotool', 'click', '--repeat', '3', '4')

                toggle = until(lambda: bottom('collapsed', 'details'), 12)
                click(toggle)
                until(lambda: bottom('expanded', 'retry'), 12)
                # The run snapshot arrives separately from the summary jobs.
                check_drawer_rows('expanded')
                # Target the error control, not the separate Hide details button.
                error_toggle = until(lambda: bottom('summary', 'error'), 12)
                click(error_toggle)
                until(lambda: bottom('diagnostic', 'diagnostic'), 12)
                # The pointer is already on the toggle; a synchronous move to
                # the same position can wait indefinitely for a motion event.
                run('xdotool', 'click', '1')
                check_drawer_rows('restored')
                click(until(lambda: bottom('history', 'history'), 12))
                until(lambda: bottom('attempts', 'previous attempts'), 12)
                until(lambda: bottom('prior', 'cancelled'), 12)
                click(toggle)
                until(lambda: bottom('closed', 'details'), 12)
                # Measure rendered progress independently of the label. The synthetic
                # failed job stopped at 4/10; expanding must not change its fraction.
                from itertools import groupby
                stages = ('collapsed', 'expanded', 'expanded-end', 'diagnostic',
                          'restored', 'restored-end', 'prior', 'closed')
                for stage in stages:
                    with Image.open(working / (stage + '.png')) as shot:
                        row = shot.convert('RGB').crop((0, 808, 1350, 809))
                        runs = [(rgb, n) for rgb, pixels in groupby(row.getdata())
                                if (n := sum(1 for _ in pixels)) > 120]
                    assert len(runs) == 2, (stage, runs)
                    ((red, green, blue), fill), (_, track) = runs
                    assert red > green and red > blue, (stage, runs)
                    assert abs(fill / (fill + track) - 0.4) < 0.015, (stage, runs)
                print('PASS: Retry appeared, multiline error opened and closed, ten aligned rows restored, '
                      'History showed cancelled attempt, bottom bar stayed at 40%', flush=True)
                if args.evidence_dir:
                    args.evidence_dir.mkdir(parents=True, exist_ok=True)
                    for stage in stages:
                        with (working / (stage+'.png')).open('rb') as src, (args.evidence_dir / (stage+'.png')).open('xb') as dst:
                            shutil.copyfileobj(src,dst)
            if args.evidence_dir is not None:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                for screenshot, name in (("created.png", "linux-case-created.png"),
                                         ("after-restart.png", "linux-case-reopened.png")):
                    with (working / screenshot).open("rb") as source, \
                         (args.evidence_dir / name).open("xb") as destination:
                        shutil.copyfileobj(source, destination)
            print("PASS: native X11 window accepted pointer/keyboard case creation; "
                  "the SQLite record and rendered row persisted after GUI restart (no HTTP server).")
        except Exception:
            print(f"GUI smoke failed; disposable screenshots and logs: {working}", file=sys.stderr)
            # Retain failed evidence for debugging without storing user data.
            destination = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-gui-failure-"))
            for source in working.glob("*.png"):
                shutil.copy2(source, destination / source.name)
            for log in working.glob("*stderr"):
                shutil.copy2(log, destination / log.name)
            print(f"Retained: {destination}", file=sys.stderr)
            raise
        finally:
            app.terminate()
            try:
                app.wait(timeout=8)
            except subprocess.TimeoutExpired:
                app.kill()
                app.wait()


if __name__ == "__main__":
    main()
