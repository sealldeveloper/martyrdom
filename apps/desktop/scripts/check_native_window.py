#!/usr/bin/env python3
"""Launch a debug native window twice, using only a disposable workspace."""
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing


ROOT = Path(__file__).resolve().parents[3]


def main():
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'apps/desktop/target'))
    binary = (target / 'debug' / ('martyrdom-desktop.exe' if os.name == 'nt' else 'martyrdom-desktop')).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='Martyrdom window ') as temp:
        root = Path(temp).resolve()
        workspace = root / 'Disposable case data'
        env = {key: value for key, value in os.environ.items()
               if not key.upper().startswith('POSTMORTEM_')}
        # A nested Xvfb display must not accidentally send its windows to the
        # logged-in Wayland session. Keep genuine Wayland-only launches intact.
        if (sys.platform.startswith('linux') and env.get('DISPLAY')
                and 'xvfb-run.' in env.get('XAUTHORITY', '')):
            env.pop('WAYLAND_DISPLAY', None)
            env.pop('WAYLAND_SOCKET', None)
            env.setdefault('LIBGL_ALWAYS_SOFTWARE', '1')
        env['POSTMORTEM_DATA_DIR'] = str(workspace)
        env['POSTMORTEM_TECHNIQUE_ROOT'] = str(ROOT / 'techniques')
        for count, mode in enumerate(('empty', 'reopened')):
            result = subprocess.run([binary, f'--check-{mode}-window'], cwd=root,
                                    env=env, capture_output=True, text=True,
                                    errors='replace', timeout=90)
            if result.returncode or f'MARTYRDOM_WINDOW_READY cases={count}' not in result.stdout.splitlines():
                raise SystemExit(f'{mode} window failed ({result.returncode})\n{result.stdout}\n{result.stderr}')
            if not count:
                # The app has shut down. Seed only its freshly initialized database.
                database = (workspace / 'control.sqlite').resolve(strict=True)
                if database.parent != workspace:
                    raise SystemExit('Control database outside temporary workspace')
                with closing(sqlite3.connect(database)) as db, db:
                    db.execute('INSERT INTO cases(id, name, created_at, updated_at) VALUES(?,?,?,?)',
                               ('native-window-fixture', 'Native window fixture',
                                '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'))
                cases = workspace / 'cases'
                sources = cases / 'native-window-fixture' / 'sources'
                (sources / 'sample-source').mkdir(parents=True)
                if sys.platform == 'darwin':
                    for directory in (cases, sources):
                        (directory / '.DS_Store').touch()
        print(f'PASS: {sys.platform} native window rendered with an empty and a reopened case list.')


if __name__ == '__main__':
    main()
