"""Time first visible files and completion in a disposable native X11 workspace.

OMP_THREAD_LIMIT=1 xvfb-run -a -s '-screen 0 1350x900x24' python3 \
    scripts/gui_live_ingest_linux.py target/release/martyrdom-desktop
Requires Pillow, Tesseract, ImageMagick and xdotool. No techniques are enabled unless --file-type is supplied.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time

from PIL import ImageGrab
import gui_preview_linux as preview


def read_text(frame, box, working, scale=2):
    crop = frame.crop(box)
    path = working / 'sample.png'
    crop.resize((crop.width * scale, crop.height * scale)).save(path)
    return subprocess.check_output(['tesseract', path, 'stdout', '--psm', '6'],
                                   timeout=5, stderr=subprocess.DEVNULL, text=True).lower()


def measure(app, working, total, start):
    first = None
    # Re-reading unchanged rows with Tesseract delays sampling the next update.
    # Cache only the latest exact pixel content of each fixed region.
    last = {}

    def text(frame, box):
        pixels = frame.crop(box).tobytes()
        if box not in last or last[box][0] != pixels:
            last[box] = (pixels, read_text(frame, box, working))
        return last[box][1]

    while time.monotonic() - start < 150:
        if app.poll() is not None:
            raise RuntimeError('desktop exited during ingestion')
        frame = ImageGrab.grab(xdisplay='')
        elapsed = time.monotonic() - start
        if frame.size != (1350, 900):
            raise ValueError('use a private 1350x900 Xvfb display')
        # Timestamp the screenshot, not the subsequent OCR. Avoid running
        # Tesseract continuously against an empty first row.
        if sum(frame.crop((282, 200, 442, 215)).convert('L').histogram()[111:]) < 220:
            time.sleep(0.025)
            continue
        row = text(frame, (275, 184, 505, 226))
        if not re.search(r'000-live-\d{5}\.txt', row):
            time.sleep(0.025)
            continue
        heading = text(frame, (275, 120, 540, 175)).replace(',', '')
        status = text(frame, (0, 795, 1350, 850)).replace(',', '')
        if first is None:
            first = elapsed
            print(f'first row {first:.3f}s, running={"running" in status}, {heading.strip()}', flush=True)
        if ('000-live-00000.txt' in row and re.search(rf'\b{total}\s+results\b', heading)
                and re.search(r'\bcomplete\b', status) and re.search(rf'\b{total}\b', status)):
            print(f'complete {elapsed:.3f}s, {total} indexed entries', flush=True)
            return
        time.sleep(0.025)
    raise TimeoutError('first row and completed totals not verified within 150 seconds')


def measure_artifacts(app, working, count, start):
    heading_box = (275, 124, 470, 160)
    row_box = (275, 198, 680, 230)
    dock_box = (65, 795, 230, 825)
    clicked = False
    previous = None
    last_count = 0
    first = full = None
    while time.monotonic() - start < 150:
        if app.poll() is not None:
            raise RuntimeError('desktop exited during analysis')
        time.sleep(0.04)
        frame = ImageGrab.grab(xdisplay='')
        elapsed = time.monotonic() - start
        if frame.size != (1350, 900):
            raise ValueError('use a private 1350x900 Xvfb display')
        if not clicked:
            # Wait for the selected Files tab, then for enabled Artifacts text.
            # Before the tabs appear the same area contains filter controls.
            red, _, blue = frame.getpixel((292, 75))[:3]
            if blue - red > 15 and frame.crop((340, 70, 390, 84)).convert('L').getextrema()[1] > 180:
                subprocess.run(['xdotool', 'mousemove', '364', '76', 'click', '1'], check=True, timeout=5)
                print(f'artifacts enabled {elapsed:.3f}s', flush=True)
                clicked = True
            continue
        # Only skip OCR if every pixel used by all three checks is unchanged.
        sample = tuple(frame.crop(box).tobytes() for box in (heading_box, row_box, dock_box))
        if sample == previous:
            continue
        previous = sample
        heading = read_text(frame, heading_box, working).replace(',', '')
        match = re.search(r'indexed artifacts\s+(\d+)\s+results?', heading)
        if not match:
            continue
        # A stable final frame may never be sampled again. Retry the same
        # row at higher resolution without relaxing the filename check.
        for scale in (2, 3, 4):
            row = read_text(frame, row_box, working, scale)
            if re.search(r'file type\s+000-live-\d{5}\.\s*txt\b', row):
                break
        else:
            continue
        visible = int(match[1])
        dock = read_text(frame, dock_box, working)
        if visible > 0 and first is None:
            first = elapsed
        if visible == count and full is None:
            full = elapsed
        if visible != last_count:
            print(f'{elapsed:.3f}s: {visible} artifacts, running={"running" in dock}', flush=True)
            last_count = visible
        if visible == count and re.search(r'\bcomplete\b', dock):
            print(f'complete {elapsed:.3f}s, {visible} artifacts', flush=True)
            print(f'first artifact {first:.3f}s, full count {full:.3f}s, '
                  f'visible completion {elapsed:.3f}s', flush=True)
            return first, full, elapsed
    # Preserve diagnostics before the disposable workspace is removed. Never
    # count a completed database row as proof of a visible desktop result.
    with sqlite3.connect(working / 'workspace/control.sqlite') as connection:
        saved = connection.execute(
            'SELECT status,processed,artifact_count,warning_count FROM module_runs').fetchall()
    heading = read_text(frame, (275, 124, 540, 160), working).strip()
    row = read_text(frame, (275, 198, 680, 230), working).strip()
    dock = read_text(frame, (65, 795, 260, 825), working).strip()
    raise TimeoutError(f'artifact completion not verified within 150 seconds: tab_clicked={clicked}, '
                       f'last_visible_count={last_count}, heading={heading!r}, row={row!r}, dock={dock!r}, runs={saved}')


def enter_source_path(path):
    # A click immediately after the last keystroke can move focus before
    # egui processes that character. End keeps focus in the same field.
    preview.screen.type_text(path)
    preview.screen.run('xdotool', 'key', '--delay', '150', 'End')


def run(binary, count, working, worker=None):
    source = working / 'synthetic-source'
    source.mkdir()
    for i in range(count):
        (source / f'000-live-{i:05}.txt').write_bytes(b'synthetic indexing fixture\n')
    home = working / 'home'
    home.mkdir()
    catalog = working / 'empty-catalog'
    catalog.mkdir()
    workspace = working / 'workspace'
    db = workspace / 'control.sqlite'
    env = os.environ.copy()
    for key in ('WAYLAND_DISPLAY', 'WAYLAND_SOCKET'):
        env.pop(key, None)
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / 'config'),
               XDG_CACHE_HOME=str(home / 'cache'), XDG_DATA_HOME=str(home / 'data'),
               MARTYRDOM_DATA_DIR=str(workspace), MARTYRDOM_TECHNIQUE_ROOT=str(catalog),
               MARTYRDOM_TECHNIQUE_DEV_ROOT='', LIBGL_ALWAYS_SOFTWARE='1')
    if worker:
        package = catalog / 'file-type'
        package.mkdir()
        workers = working / 'bin'
        workers.mkdir()
        shutil.copy2(Path(__file__).resolve().parents[3] / 'techniques/file-type/technique.json', package)
        shutil.copy2(worker, workers / 'martyrdom-file-type')
        env['MARTYRDOM_TECHNIQUE_BIN_DIR'] = str(workers)
    app = preview.launch(binary, working, env, 'live')
    try:
        case = preview.create_case(app, working, db)
        submitted = preview.submit_source(app, working, source, single_technique=bool(worker),
                                          enter_path=enter_source_path)
        if worker:
            measure_artifacts(app, working, count, submitted)
        else:
            measure(app, working, count + 1, submitted)  # root directory included
        with sqlite3.connect(db) as connection:
            # Report execution separately from polling, painting and OCR latency.
            parents = connection.execute(
                'SELECT status, (julianday(completed_at) - julianday(started_at)) * 86400 '
                'FROM jobs WHERE case_id=? AND parent_job_id IS NULL', (case,)).fetchall()
            if (len(parents) != 1 or parents[0][0] != 'complete'
                    or parents[0][1] is None or parents[0][1] < 0):
                raise AssertionError(f'unexpected parent job: {parents}')
            print(f'saved parent duration {parents[0][1]:.3f}s', flush=True)
            if worker:
                runs = connection.execute('SELECT case_id, module_id, status, processed, artifact_count, '
                                          'warning_count FROM module_runs').fetchall()
                if runs != [(case, 'org.martyrdom.file.type', 'complete', count, count, 0)]:
                    raise AssertionError(f'unexpected file-type execution: {runs}')
                duration, = connection.execute(
                    'SELECT (julianday(completed_at) - julianday(started_at)) * 86400 '
                    'FROM module_runs').fetchone()
                if duration is None or duration < 0:
                    raise AssertionError('missing or reversed module timestamps')
                print(f'saved module duration {duration:.3f}s', flush=True)
            rows = connection.execute('SELECT case_id, status, file_count FROM data_sources').fetchall()
            if rows != [(case, 'ready', count + 1)]:
                raise AssertionError('durable source totals disagree with the UI')
    finally:
        preview.screen.stop(app)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--files', type=int, default=12000)
    parser.add_argument('--file-type', type=Path, help='path to the local release file-type worker')
    args = parser.parse_args()
    if not os.environ.get('DISPLAY') or not 1 <= args.files <= 100000:
        parser.error('requires a private X11 display and 1 to 100000 files')
    with tempfile.TemporaryDirectory(prefix='live-ingest-') as temp:
        run(args.binary.resolve(strict=True), args.files, Path(temp), args.file_type)
