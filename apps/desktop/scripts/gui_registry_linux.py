#!/usr/bin/env python3
"""Check native Registry menus, search and Files navigation in isolated Xvfb.

Only the repository's generated synthetic hive is admitted to a disposable case.
Run from apps/desktop under xvfb-run -a -s '-screen 0 1350x900x24'.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import time

import gui_os_accounts_linux as cases
import gui_preview_linux as preview
import gui_smoke_linux as gui
import gui_strings_linux as screen


FIXTURE = (Path(__file__).resolve().parents[3] / 'crates/postmortem-registry-view'
           / 'tests/fixtures/sanitized.regf')


def xd(*args):
    return screen.run('xdotool', *map(str, args))


def click(x, y):
    xd('mousemove', x, y)
    time.sleep(.12)
    xd('click', 1)


def check_window(app, work, evidence):
    window = xd('search', '--onlyvisible', '--all', '--pid', app.pid,
                '--name', 'Martyrdom').splitlines()[-1]
    xd('windowfocus', window)
    xd('windowmove', window, 0, 0)

    def capture(name):
        xd('mousemove', 1, 1)
        time.sleep(.36)
        path, lines = screen.screenshot(app, work, name + '.png', viewport=size)
        if evidence:
            shutil.copyfile(path, evidence / path.name)
        return path, lines

    def control(name, text, top=96, bottom=850, left=245, right=1350):
        def visible():
            _, lines = capture(name)
            point = screen.find(lines, text, x_min=left, x_max=right, y_min=top, y_max=bottom)
            assert point, f'{name}: missing {text} in the results pane'
            return point
        return gui.until(visible, 12)

    def region(name, crop, expected, absent=()):
        def check():
            path, _ = capture(name)
            image = work / 'region.png'
            screen.run('magick', str(path), '-crop', crop, '+repage', '-resize', '300%',
                       '-colorspace', 'Gray', '-normalize', '-negate', str(image))
            text = screen.normalized(screen.run('tesseract', str(image), 'stdout', '--psm', '6'))
            for token in expected:
                assert token in text, f'{name}: missing {token} in {text}'
            for token in absent:
                assert token not in text, f'{name}: unexpected {token} in {text}'
            return True
        gui.until(check, 12)

    size = (1350, 850)
    xd('windowsize', window, *size)
    click(*control('files', 'Registry', 50, 96))
    for layout, size in [('wide', (1350, 850)), ('compact', (800, 520))]:
        xd('windowsize', window, *size)
        _, tree = control(layout, 'Registry keys')
        hives = control(layout + '-toolbar', 'Hives', right=350)
        click(*hives)
        region(layout + '-hives', f'510x144+280+{hives[1] + 16}',
               ['hivefile', 'folder', 'synthetic'],
               ['previoushives', 'nexthives', 'onthispage'])
        click(*hives)
        if layout == 'wide':
            region('key-details', f'560x210+637+{tree - 12}',
                   ['lastwrittenutc', 'rawfiletime', 'keycell', 'exactevidenceprovenance'])
        x, y = control(layout + '-page', 'Page size')
        click(x + 65, y)
        region(layout + '-page-sizes', f'78x126+{x + 37}+{y + 17}', ['2550100250'])
        xd('key', 'Escape')
        time.sleep(.3)
        x, y = control(layout + '-search', 'Keys values', bottom=tree)
        click(x, y)
        region(layout + '-scope', f'161x128+{x - 45}+{y + 16}',
               ['keysvaluessafetextkeysvaluenamessafetext'])
        xd('key', 'Escape')
        time.sleep(.3)

    def submit(point, text):
        click(*point)
        xd('key', 'ctrl+a')
        screen.type_text(text)
        xd('key', 'Return')

    # The hit count should be visible beside the heading even at 800 x 520.
    _, root = control('root', 'ROOT', tree, right=590)
    click(288, root)
    click(*control('expanded', 'Software', root))
    search = control('selected', 'Search this hive')
    submit(search, 'Software')
    region('hits', f'490x143+280+{tree - 12}', ['searchresults', 'rootsoftwarefixture', '2hits'],
           ['previoushits', 'nexthits'])
    submit(search, 'NoMatch')
    region('empty', f'490x64+280+{tree - 12}', ['searchresults', 'nomatches'], ['rootsoftware'])
    click(*control('no-matches', 'Key tree'))
    control('tree', 'Software', root)

    size = (1350, 850)
    xd('windowsize', window, *size)
    click(*control('new-tab', 'Tab', right=480))
    address = control('address', 'ROOTSoftware', bottom=275)
    submit(address, 'Software/Fixture')
    control('values', 'Greeting', left=600)
    control('data', 'Hello fixture', left=600)
    click(*control('tabs', 'Close tab'))
    control('restored-tab', 'No values on this page', left=600)
    scope = control('search-scope', 'Keys values')
    click(*scope)
    click(*control('safe-scope', 'Safe text', scope[1] + 70))
    xd('key', 'ctrl+f')
    time.sleep(.2)
    xd('key', 'ctrl+a')
    screen.type_text('Hello')
    xd('key', 'Return')
    _, results = control('safe-hit', 'Search results')
    region('safe-result', f'342x94+280+{results - 12}',
           ['valuedata', 'rootsoftwarefixture', 'hellofixture', '1hit'])
    size = (800, 520)
    xd('windowsize', window, *size)
    click(*control('open', 'Open source'))
    control('exact', 'Return to filtered files', 95, 145)
    for _ in range(4):
        xd('key', 'ctrl+plus')
        time.sleep(.18)
    control('zoomed', 'File filters are suspended', 150, 255)
    click(*control('zoomed-return', 'Return to filtered files', 126, 191))
    control('restored', 'File filters', 126, 191)
    xd('key', 'ctrl+0')
    control('returned-files', 'a.txt', 176, 254)
    # The compact pane fits two of the four entries. Scroll to the last two.
    xd('mousemove', 344, 216, 'click', '--repeat', 3, 5)
    time.sleep(.5)
    control('scrolled-files', 'Synthetic', 176, 254)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=gui.BINARY)
    parser.add_argument('--evidence-dir', type=Path)
    args = parser.parse_args()
    if not os.environ.get('DISPLAY'):
        parser.error('Run inside an isolated Xvfb display')
    if args.evidence_dir:
        args.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='native-registry-gui-') as temp:
        work = Path(temp)
        source = work / 'source'
        source.mkdir()
        originals = {}
        for name, data in [('Synthetic' + '-data' * 38 + '.regf', FIXTURE.read_bytes()),
                           ('a.txt', b'A'), ('z.txt', b'Z')]:
            (source / name).write_bytes(data)
            originals[name] = data, hashlib.sha256(data).hexdigest()
        (work / 'home').mkdir()
        (work / 'empty-catalog').mkdir()
        workspace = work / 'case'
        db = workspace / 'control.sqlite'
        app = cases.launch(args.binary, workspace, work, 'registry')
        try:
            case_id = preview.create_case(app, work, db)
            preview.add_source(app, work, db, case_id, source)
            check_window(app, work, args.evidence_dir)
        finally:
            if args.evidence_dir:
                for shot in work.glob('source-*-probe.png'):
                    shutil.copyfile(shot, args.evidence_dir / shot.name)
            screen.stop(app)
            preview.check_original(source, originals)
        assert preview.ready_source(db, case_id, source)
    print('PASS: Registry dropdowns, tree, search, zoomed Files return and unchanged originals')


if __name__ == '__main__':
    main()
