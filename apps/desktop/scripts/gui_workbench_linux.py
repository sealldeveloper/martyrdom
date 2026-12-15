#!/usr/bin/env python3
"""Real native window visual regression fixture. Run under a private 1920x1080 Xvfb."""
import argparse
import os
from pathlib import Path
import sqlite3
import subprocess
from contextlib import closing
import tempfile
import time

from gui_smoke_linux import BINARY, ROOT, run, until, click


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=False, parents=True)
    with tempfile.TemporaryDirectory(prefix='martyrdom-visual-') as temp:
        root = Path(temp)
        env = {k: v for k, v in os.environ.items() if not k.startswith(('MARTYRDOM_', 'WAYLAND_'))}
        env.update(MARTYRDOM_DATA_DIR=str(root / 'workspace'), LIBGL_ALWAYS_SOFTWARE='1',
                   MARTYRDOM_TECHNIQUE_ROOT=str(ROOT / 'techniques'))
        app = subprocess.Popen([BINARY], cwd=root, env=env)
        try:
            def window():
                if app.poll() is not None:
                    raise RuntimeError('Native application exited')
                result = subprocess.run(['xdotool', 'search', '--onlyvisible', '--all', '--pid', str(app.pid), '--name', 'Martyrdom'], text=True, capture_output=True)
                return result.stdout.strip().splitlines()[-1] if result.stdout.strip() else None
            wid = until(window)
            run('xdotool', 'windowfocus', wid)
            run('xdotool', 'windowmove', wid, '0', '0')

            def capture(name):
                time.sleep(0.6)
                path = args.output / (name + '.png')
                run('import', '-window', wid, str(path))
                return path

            capture('initial')
            click((1140, 24))
            capture('create')
            click((450, 383))
            run('xdotool', 'type', '--delay', '30', 'Synthetic progress A')
            capture('filled')
            click((947, 542))
            def created():
                with closing(sqlite3.connect(root / 'workspace/control.sqlite')) as db:
                    return db.execute('SELECT name FROM cases').fetchall() == [('Synthetic progress A',)]
            until(created, timeout=8)
            run('xdotool', 'mousemove', '10', '8')
            for w, h in [(1350,850), (1920,1080), (1024,768), (800,520)]:
                run('xdotool', 'windowsize', '--sync', wid, str(w), str(h))
                image = capture(f'{w}x{h}-workbench')
                assert run('magick', 'identify', '-format', '%wx%h', str(image)) == f'{w}x{h}'
                # A new case should offer its first source, not report a failed
                # search or display an empty, disabled Inspector.
                def read_body(path):
                    crop = root / 'body.png'
                    run('magick', str(path), '-crop', f'{w-280}x{h-96}+275+53',
                        '+repage', '-resize', '200%', '-colorspace', 'Gray', '-negate', str(crop))
                    return run('tesseract', str(crop), 'stdout', '--psm', '11').lower()
                body = read_body(image)
                assert 'no data sources' in body, body
                # Isolate the white text on the blue button from its icon.
                center = (w // 2 + 135, h // 2 + 27)
                label = root / 'add-label.png'
                run('magick', str(image), '-crop', f'103x24+{center[0]-43}+{center[1]-12}',
                    '+repage', '-resize', '400%', '-colorspace', 'Gray', '-normalize', '-negate', str(label))
                assert run('tesseract', str(label), 'stdout', '--psm', '7').strip() == 'Add data source'
                assert not any(s in body for s in ('inspector', 'file filters', 'no matching results')), body
                click((w-210, 24))
                dialog = capture(f'{w}x{h}-modal')
                # The modal backdrop must dim both the toolbar and body. Check
                # a blank area of the header, outside the overlay and logo.
                def pixel(path):
                    return run('magick', str(path), '-format', '%[pixel:p{3,7}]', 'info:').strip()
                assert pixel(dialog) != pixel(image), f'Modal did not open at width {w}'
                run('xdotool','key','Escape')
                time.sleep(.25)
            # Click the in-pane action, not the identically named toolbar button.
            click(center)
            source = capture('empty-add-source')
            label = root / 'source.png'
            run('magick', str(source), '-resize', '200%', '-colorspace', 'Gray', '-negate', str(label))
            assert 'read-only data source' in run('tesseract', str(label), 'stdout', '--psm', '11').lower()
            run('xdotool', 'key', 'Escape')
            time.sleep(.3)

            def expect_text(image, rect, expected):
                crop = root / 'case-form.png'
                run('magick', str(image), '-crop', rect, '+repage', '-resize', '200%',
                    '-colorspace', 'Gray', '-normalize', '-negate', str(crop))
                text = run('tesseract', str(crop), 'stdout', '--psm', '6').lower()
                assert expected in text, (image.name, expected, text)

            # At 200% zoom only the fields should scroll. Neither the title
            # nor the action bar should be pushed outside the 800x520 window.
            for mode, title, action in [('new', 'create case', 'create case'),
                                        ('edit', 'edit case', 'save changes')]:
                if mode == 'new':
                    click((585, 24))
                else:
                    click((290, 24))  # More
                    time.sleep(.3)
                    click((330, 249))  # Edit case, below the Manage cases heading
                time.sleep(.3)
                for _ in range(10):
                    run('xdotool', 'key', 'ctrl+equal')
                    time.sleep(.2)
                for position, field in [('top', 'case name'), ('bottom', 'description')]:
                    if position == 'bottom':
                        run('xdotool', 'mousemove', '378', '184', 'click', '--repeat', '6', '5')
                    form = capture(f'{mode}-zoom-{position}')
                    expect_text(form, '680x83+60+35', title)
                    expect_text(form, '660x238+65+140', field)
                    expect_text(form, '138x58+430+410', 'cancel')
                    expect_text(form, '160x60+570+410', action)
                run('xdotool', 'mousemove', '378', '184', 'click', '--repeat', '6', '4')
                time.sleep(.4)
                # Focus starts in Case name. Reverse navigation should bring
                # the label back into view, not just a clipped input border.
                for key, field in [('Tab', 'description'), ('shift+Tab', 'case name')]:
                    for _ in range(3):
                        run('xdotool', 'key', key)
                        time.sleep(.2)
                    focused = capture(f'{mode}-zoom-{key}')
                    expect_text(focused, '660x248+65+134', field)
                run('xdotool', 'key', 'Escape')
                time.sleep(.3)
                run('xdotool', 'key', 'ctrl+0')
                time.sleep(.4)
            assert created(), 'Expected only the original synthetic case'
            with closing(sqlite3.connect(root / 'workspace/control.sqlite')) as db:
                assert db.execute('SELECT COUNT(*) FROM data_sources').fetchone() == (0,)
            print('PASS: empty case, first-source action, four sizes, modal backdrop and 200% case forms')
        finally:
            app.terminate()
            app.wait(timeout=10)


if __name__ == '__main__':
    main()
