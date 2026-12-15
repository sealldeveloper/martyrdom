"""Losslessly compact duplicate Rust metadata in a disposable Unix CI cache."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import mmap
import os
from pathlib import Path
import sys
import tempfile

from ci_cache_layout import report_gui_layout


def compact(deps):
    def inspect_one(meta):
        lib = meta.with_suffix('.rlib')
        if meta.is_symlink() or not meta.is_file() or lib.is_symlink() or not lib.is_file() or not lib.stat().st_size:
            return None
        data = meta.read_bytes()
        if not data:
            return None
        with lib.open('rb') as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as raw:
            offset = raw.find(data[:64])
            # A window exactly as long as the metadata compares every byte
            # without copying a second multi-megabyte slice out of the mmap.
            if offset < 0 or raw.find(data, offset, offset + len(data)) != offset:
                return None
        return meta.name, [offset, len(data), hashlib.sha256(data).hexdigest(), meta.stat().st_mtime_ns]

    # Keep all mutations serial and only start after every read has succeeded.
    files = list(deps.glob('*.rmeta'))
    if len(files) < 32:
        records = dict(filter(None, map(inspect_one, files)))
    else:
        with ThreadPoolExecutor(max_workers=4) as pool:
            records = dict(filter(None, pool.map(inspect_one, files)))
    with (deps / 'metadata-v1.json').open('x', encoding='ascii') as stream:
        json.dump(records, stream)
    for name in records:
        (deps / name).unlink()
    return len(records)


def restore(deps, *, output=None):
    index = deps / 'metadata-v1.json'
    if not index.exists() or index.is_symlink():
        return 0
    try:
        records = json.loads(index.read_text(encoding='ascii'))
    except ValueError:
        records = {}
    if not isinstance(records, dict):
        records = {}
    # A single private directory keeps every rename atomic on the same filesystem.
    with tempfile.TemporaryDirectory(dir=deps) as tmp:
        count = _restore_records(deps, records, Path(tmp))
    index.unlink()
    # A matching key alone doesn't establish that all indexed files restored.
    if output and count and count == len(records):
        with open(output, 'a', encoding='utf-8') as out:
            print(f'restored={count}', file=out)
    return count


def _restore_records(deps, records, staging):
    # Derive all paths from actual libraries, never from cached JSON keys.
    def restore_one(lib):
        meta = lib.with_suffix('.rmeta')
        if lib.is_symlink() or not lib.is_file() or meta.exists() or meta.is_symlink():
            return 0
        record = records.get(meta.name)
        if not isinstance(record, list) or len(record) != 4:
            return 0
        offset, size, digest, stamp = record
        if not all(type(n) is int for n in (offset, size, stamp)):
            return 0
        if not (0 <= stamp < 2**63 and 0 <= offset and 0 < size <= lib.stat().st_size - offset):
            return 0
        with lib.open('rb') as src:
            src.seek(offset)
            data = src.read(size)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            return 0  # Missing metadata makes Cargo rebuild this crate.
        stage = staging / meta.name
        stage.write_bytes(data)
        # Actions uses tar --posix (PAX). Keep subsecond precision just like
        # the neighboring dependency fingerprints and .rlib files.
        os.utime(stage, ns=(stamp, stamp))
        stage.replace(meta)
        return 1

    libs = deps.glob('*.rlib')
    if len(records) < 32:
        return sum(map(restore_one, libs))
    # Each library has a distinct destination. Join all writes before staging
    # cleanup, including when a write fails and the index is kept for retry.
    with ThreadPoolExecutor(max_workers=4) as pool:
        return sum(pool.map(restore_one, libs))


def worker_metadata(root, operation):
    # Explicit --target splits native libraries and host build dependencies.
    if root.resolve() != root or not root.is_dir():
        raise ValueError('Expected disposable worker target')
    dirs = [root / 'release/deps', *root.glob('*/release/deps')]
    if any(path.resolve() != path for path in dirs):
        raise ValueError('Unexpected link in worker dependencies')
    return sum(operation(path) for path in dirs if path.is_dir())


if __name__ == '__main__':
    operation, arch, *options = sys.argv[1:]
    if arch not in ('x86_64', 'aarch64'):
        raise ValueError('Unexpected runner architecture')
    action = {'compact': compact, 'restore': restore}[operation]
    if options in (['--workers'], ['--workers', 'linux'], ['--workers', 'macos']):
        platform = options[1] if len(options) == 2 else 'linux'
        root = Path(os.environ['RUNNER_TEMP']).resolve() / 'desktop-cargo' / platform / arch
        count = worker_metadata(root / 'workers', action)
    elif options in ([], ['linux'], ['macos']):
        platform = options[0] if options else 'linux'
        deps = Path(os.environ['MARTYRDOM_GUI_CARGO_CACHE']).resolve() / platform / arch / 'gui/release/deps'
        if deps.resolve() != deps or not deps.is_dir():
            print('GUI metadata arguments:', repr(sys.argv[1:]), flush=True)
            report_gui_layout(Path(os.environ['MARTYRDOM_GUI_CARGO_CACHE']), platform, arch,
                              'metadata ' + operation + ' precondition failed')
            raise ValueError('Expected disposable Cargo dependencies')
        count = restore(deps, output=os.environ.get('GITHUB_OUTPUT')) if operation == 'restore' else compact(deps)
    else:
        raise ValueError('Unexpected metadata options')
    print(operation, count, 'metadata files')
