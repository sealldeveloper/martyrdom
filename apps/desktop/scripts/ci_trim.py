"""Trim disposable Cargo build trees after packaging in Actions."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess


def trim_objects(folder):
    if folder.resolve() != folder:
        raise RuntimeError('Unexpected link in Cargo target')
    members = set()
    for library in folder.glob('*.a'):
        if library.is_symlink() or not library.is_file():
            return
        with library.open('rb') as stream:
            if stream.read(8) != b'!<arch>\n':
                return  # Thin archives reference the original objects.
        members.update(subprocess.check_output(['ar', 't', library], text=True).splitlines())
    for obj in folder.glob('*.o'):
        if obj.name in members and not obj.is_symlink():
            obj.unlink()


def trim(root, platform, arch):
    release = root.resolve() / 'desktop-cargo' / platform / arch / 'gui' / 'release'
    if not release.is_dir() or release.resolve() != release:
        raise RuntimeError('Expected disposable Cargo target')
    if platform in ('linux', 'macos'):
        for folder in release.glob('build/libduckdb-sys-*/out'):
            trim_objects(folder)
    # The checkout, not an earlier cache, must supply local crate outputs.
    remove_local(release)


def trim_workers(root, platform, arch):
    target = root.resolve() / 'desktop-cargo' / platform / arch / 'workers'
    if target.resolve() != target or not target.is_dir():
        raise RuntimeError('Expected disposable worker target')
    # Cargo --target separates host build scripts from target libraries.
    for release in [target / 'release', *target.glob('*/release')]:
        if release.resolve() != release:
            raise RuntimeError('Unexpected link in Cargo target')
        remove_local(release)


def remove_local(release):
    for pattern in ('martyrdom-*', 'martyrdom_*', 'deps/martyrdom_*', 'deps/libmartyrdom_*',
                    '.fingerprint/martyrdom-*', 'build/martyrdom-*'):
        for path in release.glob(pattern):
            if path.resolve() != path:
                raise RuntimeError('Unexpected link in Cargo target')
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=('linux', 'macos', 'windows'))
    parser.add_argument('arch', choices=('x86_64', 'aarch64'))
    parser.add_argument('--workers', action='store_true')
    args = parser.parse_args()
    operation = trim_workers if args.workers else trim
    operation(Path(os.environ['RUNNER_TEMP']), args.platform, args.arch)
