"""Trim disposable Cargo build trees during cache migration or after packaging."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess

from ci_cache_layout import metadata_directories, report_gui_layout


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


def discard_incomplete_gui(workspace, root, platform, arch):
    # A failed cache extraction can leave truncated libraries with valid
    # fingerprints. Only discard this job's disposable GUI target.
    expected = workspace / '.ci-cache' / 'gui'
    if not workspace.is_absolute() or root != expected:
        raise RuntimeError('Expected GUI cache under Actions workspace')
    discard_target(workspace, platform, arch, workers=False)


def discard_target(base, platform, arch, *, workers):
    parts = (('desktop-cargo', platform, arch, 'workers') if workers else
             ('.ci-cache', 'gui', platform, arch, 'gui'))
    if not base.is_absolute() or base.parent == base:
        raise RuntimeError('Expected absolute disposable cache base')
    target = base.resolve()
    for part in parts:
        if part in ('', '.', '..') or Path(part).name != part:
            raise RuntimeError('Invalid cache path')
        target /= part
        if target.is_symlink() or target.resolve() != target:
            raise RuntimeError('Unexpected link in cache')
    if target.exists():
        shutil.rmtree(target)
        print(f'Discarded incomplete {parts[-1]} cache extraction')


def trim(root, platform, arch, *, local_only=False):
    release = root.resolve() / platform / arch / 'gui' / 'release'
    if not release.is_dir() or release.resolve() != release:
        raise RuntimeError('Expected disposable Cargo target')
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        report_gui_layout(root, platform, arch, 'before trim')
    timings = release.parent / 'cargo-timings'
    if not local_only and timings.is_dir() and timings.resolve() == timings:
        shutil.rmtree(timings)
    if not local_only and platform in ('linux', 'macos'):
        # Validate modern build parents before globbing legacy build-script out.
        try:
            modern = metadata_directories(release)
        except ValueError as error:
            raise RuntimeError('Unexpected link in Cargo target') from error
        for folder in release.glob('build/libduckdb-sys-*/out'):
            trim_objects(folder)
        for folder in modern:
            if folder.parent.parent.name == 'libduckdb-sys':
                trim_objects(folder)
    # The checkout, not an earlier cache, must supply local crate outputs.
    remove_local(release)
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        report_gui_layout(root, platform, arch, 'after trim')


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
    # Validate parents before glob can enumerate them, even with no matches.
    for parent in (release, release / 'deps', release / '.fingerprint', release / 'build'):
        if parent.is_symlink() or parent.resolve() != parent:
            raise RuntimeError('Unexpected link in Cargo target')
    for pattern in ('martyrdom-*', 'martyrdom_*', 'libmartyrdom_*', 'deps/martyrdom_*', 'deps/libmartyrdom_*',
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--workers', action='store_true')
    mode.add_argument('--local-only', action='store_true')
    mode.add_argument('--discard-incomplete-gui', action='store_true')
    mode.add_argument('--discard-incomplete-workers', action='store_true')
    args = parser.parse_args()
    if args.discard_incomplete_workers:
        discard_target(Path(os.environ['RUNNER_TEMP']), args.platform, args.arch, workers=True)
    elif args.discard_incomplete_gui:
        discard_incomplete_gui(Path(os.environ['GITHUB_WORKSPACE']), Path(os.environ['MARTYRDOM_GUI_CARGO_CACHE']),
                               args.platform, args.arch)
    elif args.workers:
        trim_workers(Path(os.environ['RUNNER_TEMP']), args.platform, args.arch)
    else:
        trim(Path(os.environ['MARTYRDOM_GUI_CARGO_CACHE']), args.platform, args.arch, local_only=args.local_only)
