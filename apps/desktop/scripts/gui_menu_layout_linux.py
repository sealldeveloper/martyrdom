#!/usr/bin/env python3
"""Check menu lifetimes and nested file filters on a disposable native case.

Run via xvfb-run -a -s '-screen 0 1350x900x24' after building the desktop
and the API's seed_native_web_tree example. Never opens the live workspace.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

import gui_browser_tree_linux as browser
import gui_os_accounts_linux as cases
import gui_smoke_linux as gui
import gui_strings_linux as screen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=gui.BINARY)
    parser.add_argument('--seeder', type=Path, default=browser.SEEDER)
    parser.add_argument('--evidence-dir', type=Path)
    args = parser.parse_args()
    if not os.environ.get('DISPLAY'):
        parser.error('Run inside a private Xvfb display')
    if args.evidence_dir:
        args.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='native-menu-check-') as temp:
        working = Path(temp)
        workspace = working / 'workspace'
        (working / 'home').mkdir()
        (working / 'empty-catalog').mkdir()
        subprocess.run([args.seeder, workspace], check=True, timeout=60, capture_output=True)
        browser.check_seed(workspace, args.seeder)
        app = cases.launch(args.binary, workspace, working, 'menu')
        try:
            def shot(name):
                gui.run('xdotool', 'mousemove', '3', '40')
                time.sleep(.35)
                path, lines = screen.screenshot(app, working, name + '.png', viewport=(width, height))
                if args.evidence_dir:
                    shutil.copyfile(path, args.evidence_dir / path.name)
                return lines

            def locate(name, label, **region):
                def find():
                    result = screen.find(shot(name), label, **region)
                    assert result, f'{label} not rendered in {name}'
                    return result
                return gui.until(find, 10)

            def region_text(name, rect, psm='6'):
                crop = working / 'region-ocr.png'
                gui.run('magick', str(working / (name + '.png')), '-crop', rect,
                        '+repage', '-resize', '300%', '-colorspace', 'Gray', '-negate', str(crop))
                return gui.run('tesseract', str(crop), 'stdout', '--psm', psm).strip().lower()

            def close():
                gui.run('xdotool', 'key', 'Escape')
                time.sleep(.3)

            def click(x, y):
                gui.run('xdotool', 'mousemove', str(x), str(y))
                time.sleep(.12)
                gui.run('xdotool', 'click', '1')
                time.sleep(.3)

            browser.point(app, working, 'ready', 'new case', y_max=50)
            win = gui.run('xdotool', 'search', '--onlyvisible', '--all', '--pid', str(app.pid), '--name', 'Martyrdom').strip().splitlines()[-1]
            gui.run('xdotool', 'windowfocus', win)
            gui.run('xdotool', 'windowmove', win, '0', '0')
            browser.open_case(app, working)
            for width, height in ((800, 520), (1350, 850)):
                gui.run('xdotool', 'windowsize', '--sync', win, str(width), str(height))
                time.sleep(.6)
                prefix = f'{width}x{height}'
                # The compact toolbar places More directly after the case picker.
                # Verify the resulting menu labels rather than relying on OCR of
                # the small outlined button adjacent to the picker's chevron.
                toolbar = (289 if width == 800 else 430, 24)
                shot(prefix + '-toolbar')
                for index, label in enumerate(('advanced media gallery', 'snapshot comparison', 'evidence coverage')):
                    name = prefix + '-' + label.split()[0]
                    click(*toolbar)
                    shot(name + '-menu')
                    # Isolate menu text from the table and the heading underneath it.
                    menu_crop = working / 'menu-ocr.png'
                    gui.run('magick', str(working / (name + '-menu.png')), '-crop',
                            f'216x147+{toolbar[0] - 18}+41', '+repage', '-resize', '300%',
                            '-colorspace', 'Gray', '-negate', str(menu_crop))
                    menu_text = gui.run('tesseract', str(menu_crop), 'stdout', '--psm', '6')
                    assert 'investigation notebook' not in menu_text.lower(), menu_text
                    assert label in menu_text.lower(), f'{label} absent from More: {menu_text!r}'
                    click(toolbar[0] + 50, 72 + index * 30)
                    # The windows keep their positions after resizing. Read
                    # the title alone, without the triangles and close icon.
                    title_box = '360x38+220+19'
                    def check_title():
                        shot(name)
                        title = region_text(name, title_box, '7')
                        assert title == label, f'{name}: unexpected title {title!r}'
                        return True
                    gui.until(check_title, 10)
                    close()
                    lines = shot(name + '-closed')
                    assert label not in region_text(name + '-closed', title_box, '7')
                    assert not screen.find(lines, label), f'{label} still visible after Escape'
                    print(f'PASS: {prefix} opened and dismissed {label}', flush=True)
                # File filters was once a popup; opening an inner ComboBox
                # silently closed the parent. Require both levels in one frame.
                trigger = locate(prefix + '-files', 'file filters', x_min=270, y_min=90, y_max=135)
                click(*trigger)
                # After resizing the workbench, the modal needs a layout pass to
                # recenter. Confirm the actual heading at the new size before
                # sending the first nested click.
                locate(prefix + '-filter-form', 'filter indexed files',
                       x_min=width//2-244, x_max=width//2-90,
                       y_min=height//2-103, y_max=height//2-70)
                for column, row, option in [(-105, -43, 'directories'), (120, -43, 'derived'),
                                            (-105, -11, 'deleted'), (-105, 21, 'image')]:
                    name = prefix + '-' + option
                    click(width // 2 + column, height // 2 + row)
                    lines = shot(name)
                    if option == 'image' and width == 800:
                        # The raised list covers part of the title, but the
                        # dialog's Done action remains on the opposite side.
                        assert 'done' in region_text(name, '45x23+592+162', '7'), 'form disappeared'
                    else:
                        assert screen.find(lines, 'filter indexed files', y_max=height//2), f'{option}: form disappeared'
                    region = dict(x_min=width//2+column-80, x_max=width//2+column+100,
                                  y_min=height//2+row+12)
                    # Check the entire MIME list, including the last two rows
                    # that used to be clipped. The compact menu flips upward.
                    if option == 'image':
                        rect = '107x248+248+13' if width == 800 else '107x248+523+466'
                        families = region_text(name, rect).split()
                        assert families == ['all', 'application', 'image', 'audio', 'video',
                                            'text', 'font', 'model'], families
                    elif not screen.find(lines, option, **region):
                        # Full-frame OCR can merge dropdown rows into text behind
                        # the popup. Check only the menu column, never a sidebar.
                        raw = working / (name + '.png')
                        crop = working / 'dropdown.png'
                        x = width // 2 + column - 52
                        y = height // 2 + row + 14
                        gui.run('magick', str(raw), '-crop', f'112x139+{x}+{y}',
                                '+repage', '-resize', '300%', '-colorspace', 'Gray', '-negate', str(crop))
                        menu = gui.run('tesseract', str(crop), 'stdout', '--psm', '6')
                        assert option in menu.lower().split(), f'{option}: dropdown not visible: {menu!r}'
                    close()
                    locate(name + '-closed', 'filter indexed files', y_max=height//2)
                if width == 800:
                    # These files have browser artifacts but no file tags.
                    # An enabled dropdown with only 'All' is misleading.
                    tags = region_text(prefix + '-filter-form', '129x29+457+233')
                    assert 'no tags in scope' in tags, tags
                    click(526, 280)
                    gui.run('xdotool', 'type', '--delay', '25', 'application/x-no-match')
                    gui.run('xdotool', 'key', 'Return')
                    shot('mime-applied')
                    assert 'clear mime' in region_text('mime-applied', '110x26+455+299')
                    close()
                    locate('mime-empty', 'no matching results', x_min=280)
                    click(*trigger)
                    locate('mime-reopened', 'filter indexed files', y_max=height//2)
                    assert 'clear mime' in region_text('mime-reopened', '110x26+455+299')
                    click(533, 174)  # Clear filters
                    close()
                    locate('mime-restored', '4 results', x_min=275, y_min=122, y_max=157)
                else:
                    close()
                assert not screen.find(shot(prefix + '-done'), 'filter indexed files'), 'filter form did not close'
                print(f'PASS: {prefix} nested file filters open and dismiss independently', flush=True)

            # The catalog and its nested menu share a foreground layer. The
            # second opening used to be drawn behind the dialog, even with no
            # intervening resize. Check the actual choices, not just focus.
            click(365, 75)
            for attempt in (1, 2):
                name = f'{prefix}-catalog-{attempt}'
                click(*locate(name + '-toolbar', 'artifact groups', x_min=275, y_min=95, y_max=140))
                locate(name, '4 observed artifacts', x_min=325, y_min=280, y_max=390)
                click(490, 399)
                for state in ('open', 'dismissed'):
                    if state == 'dismissed':
                        close()
                    filename = name + '-' + state
                    lines = shot(filename)
                    assert screen.find(lines, '4 observed artifacts', x_min=325, y_min=280, y_max=390), 'catalog disappeared'
                    crop = working / 'group-options.png'
                    gui.run('magick', str(working / (filename + '.png')), '-crop', '108x69+432+412',
                            '+repage', '-resize', '300%', '-colorspace', 'Gray', '-negate', str(crop))
                    text = gui.run('tesseract', str(crop), 'stdout', '--psm', '6').lower()
                    for option in ('all groups', 'browser'):
                        assert (option in text) == (state == 'open'), f'{filename}: unexpected menu: {text!r}'
                close()
                assert not screen.find(shot(name + '-closed'), '4 observed artifacts'), 'catalog did not close'
            print('PASS: repeated catalog openings keep the group menu above its dialog', flush=True)

            def open_quick_search():
                # Give the application a frame with the modifier still held.
                # A synthetic chord can otherwise arrive entirely in one frame.
                gui.run('xdotool', 'keydown', 'ctrl')
                try:
                    gui.run('xdotool', 'key', 'k')
                    time.sleep(.15)
                finally:
                    gui.run('xdotool', 'keyup', 'ctrl')

            open_quick_search()
            locate('quick-search', 'quick search', x_min=330, y_min=110)
            gui.run('xdotool', 'type', '--delay', '70', 'History')
            gui.run('xdotool', 'key', 'Return')
            for width, height in ((1350, 850), (800, 520)):
                if width == 800:
                    gui.run('xdotool', 'windowsize', '--sync', win, str(width), str(height))
                name = f'{width}x{height}-search-results'
                left = width // 2 - 326
                def verify_results():
                    lines = shot(name)
                    first = screen.find(lines, 'files 3', x_min=left, x_max=left+135, y_min=120)
                    assert first, 'file section missing from Quick Search'
                    second = screen.find(lines, 'artifacts 3', x_min=left, x_max=left+135, y_min=first[1]+60)
                    assert second, 'artifact section hidden below file results'
                    for top, bottom in ((first[1], second[1]), (second[1], height-20)):
                        # Distinct hits with identical paths must be attributable
                        # to their sources and visible in one unscrolled frame.
                        labels = [word for line in lines for word in line
                                  if word[0] in ('alice', 'bob') and left < word[1] < left+44
                                  and top < word[2] < bottom]
                        assert sorted(w[0] for w in labels) == ['alice', 'alice', 'bob'], f'{name}: clipped or ambiguous results'
                        ys = sorted(w[2] for w in labels)
                        assert min(ys[1]-ys[0], ys[2]-ys[1]) >= 22, 'overlapping search results'
                    return True
                gui.until(verify_results, 12)
                print(f'PASS: {name} showed all six source-labelled matches', flush=True)
            close()
            dismissed = shot('search-dismissed')
            assert not screen.find(dismissed, 'quick search'), 'Quick Search did not close'
            inspector_before = screen.find(dismissed, 'inspector', x_min=275, x_max=360, y_min=280)
            assert inspector_before, 'Inspector missing before zoom'

            # Keep the source disclosure open while the enlarged text forces
            # the compact splitter. Next used to wrap under the status bar.
            def zoom_in(steps):
                gui.run('xdotool', 'keydown', 'ctrl')
                try:
                    for _ in range(steps):
                        gui.run('xdotool', 'key', 'equal')
                        time.sleep(.2)
                finally:
                    gui.run('xdotool', 'keyup', 'ctrl')

            zoom_in(4)
            shot('zoom-artifacts')
            tree = region_text('zoom-artifacts', '228x128+8+209')
            assert all(text in tree for text in ('all data sources', 'alice', 'bob')), tree
            pager = region_text('zoom-artifacts', '380x42+257+420')
            assert all(text in pager for text in ('previous', 'page', 'next')), pager
            click(315, 440)
            shot('zoom-page-sizes')
            sizes = region_text('zoom-page-sizes', '76x162+268+253')
            assert sizes.split() == ['50', '100', '250', '500'], sizes
            close()

            # At 200% the viewport is 400 points wide. Check that the two
            # panes no longer compete and Escape only closes the top menu.
            zoom_in(6)
            def check_tabs(name):
                shot(name)
                text = region_text(name, '505x60+19+115').replace(' ', '')
                assert 'files' in text and 'artifacts' in text and 'moreviews' in text, text

            def check_explorer(name):
                shot(name)
                text = region_text(name, '750x256+20+110')
                for label in ('case explorer', 'back to results', 'all data sources'):
                    assert label in text, f'{name}: {label} missing: {text}'

            check_tabs('single-artifacts')
            toolbar = region_text('single-artifacts', '420x60+10+16')
            assert 'explorer' in toolbar and 'more' in toolbar, toolbar
            click(65, 45)
            check_explorer('single-explorer')
            click(380, 48)
            shot('single-more')
            tools = region_text('single-more', '430x236+165+84')
            assert 'advanced media gallery' in tools and 'snapshot comparison' in tools, tools
            assert 'investigation notebook' not in tools, tools
            close()
            check_explorer('single-menu-dismissed')
            close()
            check_tabs('single-escape')
            click(65, 45)
            check_explorer('single-reopened')
            click(670, 142)
            check_tabs('single-back')
            print('PASS: 200% zoom separates Explorer and results, preserving source disclosure and Escape order', flush=True)

            # At maximum scale the exact-type field moves into a popup. Test
            # that it really filters the table, not just the button highlight.
            def check_count(name, expected):
                def verify():
                    shot(name)
                    text = region_text(name, '104x53+218+195')
                    assert text == f'{expected} results', f'{name}: {text!r}'
                    return True
                gui.until(verify, 10)

            click(181, 217)
            click(200, 328)
            gui.run('xdotool', 'type', '--delay', '35', 'web.history')
            gui.run('xdotool', 'key', 'Return')
            check_count('single-filtered', 3)
            click(175, 218)
            click(*locate('single-type-reopened', 'clear', x_min=400, x_max=760, y_min=299, y_max=375))
            check_count('single-cleared', 4)
            click(72, 217)
            shot('single-groups')
            observed = region_text('single-groups', '400x120+55+270')
            assert 'web.bookmark' in observed and 'web.history' in observed, observed
            close()
            check_tabs('single-catalog-dismissed')
            print('PASS: 200% exact type filter applies and clears; both observed types are visible without scrolling', flush=True)

            # Opening a tool from the modal Inspector must not leave the tool
            # behind the backdrop, waiting for an extra Escape to reveal it.
            click(71, 150)
            locate('single-files', 'bookmarks', x_max=221, y_min=300)
            click(99, 330)
            shot('single-selected')
            assert 'inspector' in region_text('single-selected', '126x46+474+128')
            click(526, 149)
            shot('single-inspector')
            assert 'view file history' in region_text('single-inspector', '440x48+54+311')
            click(178, 333)
            shot('single-biography')
            assert 'file biography' in region_text('single-biography', '576x62+105+47')
            close()
            shot('single-returned')
            assert 'inspector' in region_text('single-returned', '126x46+474+128')
            click(179, 148)
            gui.run('xdotool', 'key', 'ctrl+0')
            locate('zoom-reset', 'artifact groups', x_min=270, y_min=95, y_max=140)
            inspector_after = locate('zoom-reset', 'inspector', x_min=275, x_max=360, y_min=280)
            assert abs(inspector_before[1] - inspector_after[1]) <= 3, 'zoom changed Inspector height'
            print('PASS: 140% zoom retains sources, page controls and all four page sizes', flush=True)

            # Verify the destination, not just the dialog. The two Default/History
            # files have identical names and paths but belong to different sources.
            for kind, source, title in (('files', 'bob', 'history'),
                                        ('artifacts', 'alice', 'alice-history-two')):
                # Fast chords must work even on a busy frame.
                gui.run('xdotool', 'key', '--delay', '1', 'ctrl+k')
                name = f'quick-{source}-{kind}'
                def choose_hit():
                    lines = shot(name + '-hits')
                    assert region_text(name + '-hits', '184x40+68+72') == 'quick search', 'Ctrl+K did not reopen Quick Search'
                    heading = screen.find(lines, 'artifacts 3', x_min=70, x_max=200, y_min=240)
                    assert heading, 'previous Quick Search results were not retained'
                    top, bottom = (201, heading[1]-10) if kind == 'files' else (heading[1]+10, 450)
                    for line in lines:
                        point = screen.find([line], source, x_min=74, x_max=132, y_min=top, y_max=bottom)
                        if point and screen.find([line], title, x_min=185, x_max=695):
                            return point
                    raise AssertionError(f'{name}: target row missing')
                click(*gui.until(choose_hit, 10))
                def verify_inspector():
                    lines = shot(name + '-inspector')
                    assert not screen.find(lines, 'quick search'), 'selection did not dismiss dialog'
                    heading = screen.find(lines, 'inspector', x_min=275, x_max=360, y_min=280)
                    assert heading, f'{name}: Inspector missing'
                    # The user-adjustable splitter can move during zoom. Test
                    # inside the visible Inspector, never the results above it.
                    area = dict(x_min=275, y_min=heading[1]+30, y_max=height-34)
                    assert screen.find(lines, source + ' browser source', **area), f'{name}: wrong or hidden source in Inspector'
                    assert screen.find(lines, title, **area), f'{name}: wrong item'
                    return True
                gui.until(verify_inspector, 10)
                print(f'PASS: {name} opened the matching item and displayed its origin', flush=True)
        finally:
            screen.stop(app)
        browser.check_seed(workspace, args.seeder)


if __name__ == '__main__':
    main()
