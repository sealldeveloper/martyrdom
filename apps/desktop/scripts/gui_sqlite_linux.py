#!/usr/bin/env python3
"""Exercise the native SQLite Explorer with a disposable 67-row database.

Run via xvfb-run -a -s '-screen 0 1350x900x24' in apps/desktop.
No user case, external evidence or configured analysis catalog is used.
"""
import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time

import gui_os_accounts_linux as cases
import gui_preview_linux as preview
import gui_smoke_linux as gui
import gui_strings_linux as screen


def fixture(directory):
    directory.mkdir()
    with closing(sqlite3.connect(directory / 'collection.sqlite')) as db, db:
        db.execute('CREATE TABLE albums(title TEXT, duration INTEGER)')
        db.executemany('INSERT INTO albums VALUES(?, ?)',
                       [(f'Sample Album {i:03}', i * 5) for i in range(67)])
        # A long, alphabetically earlier name must not push albums out of view.
        db.execute('CREATE TABLE "' + 'Long_table_' * 13 + '"(item TEXT)')
    for filename in ('tango.txt', 'zeta.txt'):
        (directory / filename).write_text('Synthetic source')
    originals = {}
    for path in directory.iterdir():
        data = path.read_bytes()
        originals[path.name] = data, hashlib.sha256(data).hexdigest()
    return originals


def check_page(text, second=False, empty=False):
    normalized = screen.normalized(text)
    assert 'title' in normalized and 'duration' in normalized, 'column names not visible'
    expected = 'rows5167' if second else 'rows150'
    assert expected in normalized, f'wrong or missing page range: {text!r}'
    enabled, absent = ('previous', 'next') if second else ('next', 'previous')
    assert enabled in normalized and absent not in normalized, f'wrong pager: {text!r}'
    if empty:
        assert 'nomatchesonthispage' in normalized and 'samplealbum' not in normalized
    else:
        for number in ((50, 51) if second else (0, 1)):
            assert f'samplealbum{number:03}' in normalized, f'missing row {number}: {text!r}'


def check_window(app, work, evidence):
    def capture(name):
        screen.run('xdotool', 'mousemove', '1', '1')
        time.sleep(.35)
        path, lines = screen.screenshot(app, work, name + '.png')
        if evidence:
            shutil.copyfile(path, evidence / path.name)
        return path, lines

    def result(name, second=False, empty=False):
        path, lines = capture(name)
        crop = work / 'page-ocr.png'
        # Exclude the Files pager and similarly named controls above the Inspector.
        screen.run('magick', str(path), '-crop', '415x207+280+538', '+repage',
                   '-resize', '300%', '-colorspace', 'Gray', '-negate', str(crop))
        check_page(screen.run('tesseract', str(crop), 'stdout', '--psm', '6'), second, empty)
        return lines

    def control(lines, label):
        point = screen.find(lines, label, x_min=275, y_min=535, y_max=775)
        assert point, f'{label} not visible inside the Inspector'
        return point

    def click(lines, label):
        x, y = control(lines, label)
        screen.run('xdotool', 'mousemove', str(x), str(y))
        time.sleep(.12)
        screen.run('xdotool', 'click', '1')

    click(capture('metadata')[1], 'sqlite explorer')
    schema = gui.until(lambda: control(capture('schema')[1], 'browse albums'), 12)
    gui.click(schema)
    click(gui.until(lambda: result('first'), 12), 'next')
    click(gui.until(lambda: result('second', True), 12), 'filter this page')
    screen.type_text('nomatch')
    click(gui.until(lambda: result('no-matches', True, True), 12), 'clear')
    click(gui.until(lambda: result('cleared', True), 12), 'previous')
    click(gui.until(lambda: result('back'), 12), 'schema')
    gui.until(lambda: control(capture('schema-again')[1], 'browse albums'), 12)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=gui.BINARY)
    parser.add_argument('--evidence-dir', type=Path)
    args = parser.parse_args()
    if not os.environ.get('DISPLAY'):
        parser.error('Run inside an isolated Xvfb display')
    if args.evidence_dir:
        args.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='native-sqlite-gui-') as temp:
        work = Path(temp)
        source = work / 'fixture'
        originals = fixture(source)
        (work / 'home').mkdir()
        (work / 'empty-catalog').mkdir()
        workspace = work / 'workspace'
        db = workspace / 'control.sqlite'
        app = cases.launch(args.binary, workspace, work, 'sqlite')
        try:
            case_id = preview.create_case(app, work, db)
            preview.add_source(app, work, db, case_id, source)
            preview.select_file(app, work, 'collection.sqlite')
            check_window(app, work, args.evidence_dir)
        finally:
            screen.stop(app)
            preview.check_original(source, originals)
        assert preview.ready_source(db, case_id, source)
    print('PASS: SQLite schema, both pages, empty filter, Clear, Previous and unchanged originals')


if __name__ == '__main__':
    main()
