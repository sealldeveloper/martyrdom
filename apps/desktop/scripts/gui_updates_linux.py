#!/usr/bin/env python3
"""Real native X11 update-window smoke test; never downloads or installs packages.

Run after a debug build under xvfb-run. The preview is compiled out of release
builds and disables every update action. --live-check additionally exercises the
manual check against public GitHub metadata (no package download).
"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

import gui_smoke_linux as gui


def labels(working, name):
    snapshot = gui.capture(working, name)
    processed = working / 'ocr.png'
    # Crop the egui window so the black X11 desktop does not wash out its
    # disabled preview text during contrast normalization.
    gui.run('magick', str(snapshot), '-crop', '480x500+0+0', '+repage',
            '-resize', '300%', '-colorspace', 'Gray', '-normalize', '-negate',
            '-threshold', '55%', str(processed))
    return gui.run('tesseract', str(processed), 'stdout', '--psm', '6').lower()


def launch(binary, working, preview):
    workspace = working / ('preview-workspace' if preview else 'manual-workspace')
    workspace.mkdir()
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith('MARTYRDOM_')}
    environment.update(MARTYRDOM_DATA_DIR=str(workspace),
                       MARTYRDOM_TECHNIQUE_DEV_ROOT=str(gui.ROOT / 'techniques'),
                       MARTYRDOM_DISABLE_UPDATE_CHECK='1', LIBGL_ALWAYS_SOFTWARE='1')
    environment.pop('WAYLAND_DISPLAY', None)
    environment.pop('WAYLAND_SOCKET', None)
    args = [str(binary)] + (['--preview-update-window'] if preview else [])
    log = (working / ('preview.log' if preview else 'manual.log')).open('wb')
    process = subprocess.Popen(args, env=environment, stdout=log, stderr=subprocess.STDOUT)
    return process, log


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=gui.BINARY)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--live-check', action='store_true')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='updates-', dir=args.output.resolve()) as temporary:
        working = Path(temporary)
        app, log = launch(args.binary.resolve(), working, True)
        try:
            def preview_ready():
                assert app.poll() is None, 'native app exited before preview'
                text = labels(working, 'preview-probe.png')
                return '99.0.0' in text and 'software updates' in text
            gui.until(preview_ready, timeout=60)
            snapshot = gui.capture(working, 'preview-final.png')
            (args.output / 'update-available.png').write_bytes(snapshot.read_bytes())
        finally:
            stop(app)
            log.close()
            for path in working.glob('preview*'):
                if path.is_file():
                    (args.output / path.name).write_bytes(path.read_bytes())

        app, log = launch(args.binary.resolve(), working, False)
        try:
            def open_menu():
                assert app.poll() is None, 'native app exited before menu test'
                shot = gui.capture(working, 'menu-probe.png')
                words = gui.words(shot, working, wide=True)
                item = (gui.label(words, 'software', 'updates') or
                        gui.label(words, 'software', 'updates…'))
                if item:
                    gui.click(item)
                    return True
                more = gui.label(gui.words(shot, working, topbar=True), 'more', max_y=80)
                if more:
                    gui.click(more)
                return False
            gui.until(open_menu, timeout=60)
            gui.until(lambda: 'installed version' in labels(working, 'manual-probe.png'), timeout=30)
            if args.live_check:
                def click_check():
                    shot = gui.capture(working, 'check-probe.png')
                    # Verify the fixed button rectangle before clicking it;
                    # full-screen sparse OCR misses this small bordered label.
                    crop = working / 'check-button.png'
                    gui.run('magick', str(shot), '-crop', '126x28+28+130', '+repage',
                            '-resize', '400%', '-colorspace', 'Gray', '-normalize',
                            '-negate', str(crop))
                    text = gui.run('tesseract', str(crop), 'stdout', '--psm', '7').lower()
                    if ''.join(c for c in text if c.isalnum()) == 'checkforupdates':
                        gui.click((90, 145))
                        return True
                    return False
                gui.until(click_check, timeout=20)
                def checked():
                    text = labels(working, 'checked-probe.png')
                    return 'up to date' in text or 'is available' in text
                gui.until(checked, timeout=90)
            snapshot = gui.capture(working, 'manual-final.png')
            (args.output / 'update-manual-check.png').write_bytes(snapshot.read_bytes())
            assert app.poll() is None
        finally:
            stop(app)
            log.close()
            for path in working.glob('manual*'):
                if path.is_file():
                    (args.output / path.name).write_bytes(path.read_bytes())
    print('PASS: native update prompt and manual menu; no package downloaded or installed')


if __name__ == '__main__':
    main()
