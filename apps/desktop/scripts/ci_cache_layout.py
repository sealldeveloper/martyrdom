"""Bounded diagnostics for disposable GUI Cargo cache paths; never read artifacts."""
import itertools
import json
import os
from pathlib import Path


def describe(path, *, entries=False):
    result = {'path': str(path)}
    try:
        result.update(resolved=str(path.resolve()), exists=path.exists(),
                      directory=path.is_dir(), symlink=path.is_symlink())
        info = path.lstat()
        result.update(mode=oct(info.st_mode), size=info.st_size)
        # Never enumerate through a symlink or traverse an unexpected parent.
        if entries and result['directory'] and not result['symlink'] and path.resolve() == path:
            with os.scandir(path) as iterator:
                names = [entry.name for entry in itertools.islice(iterator, 24)]
                result['entries_truncated'] = next(iterator, None) is not None
            result['entries'] = sorted(names)
    except (OSError, RuntimeError) as error:
        result['error'] = str(error)
    return result


def report_gui_layout(root, platform, arch, phase):
    if platform not in ('linux', 'macos', 'windows') or arch not in ('x86_64', 'aarch64'):
        raise ValueError('Unexpected GUI cache platform/architecture')
    target = Path(root).resolve() / platform / arch / 'gui'
    report = {'phase': phase,
              'cargo_environment': {key: os.environ.get(key) for key in
                                    ('CARGO_BUILD_BUILD_DIR', 'CARGO_TARGET_DIR', 'CARGO_HOME')},
              'target': describe(target, entries=True),
              'release': describe(target / 'release', entries=True),
              'deps': describe(target / 'release/deps')}
    print('GUI cache layout: ' + json.dumps(report, sort_keys=True), flush=True)
    return report
