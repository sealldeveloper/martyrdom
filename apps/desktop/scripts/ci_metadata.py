"""Losslessly compact duplicate Rust metadata in a disposable Linux CI cache."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import sys
import tempfile


def compact(deps):
    records = {}
    for meta in deps.glob('*.rmeta'):
        lib = meta.with_suffix('.rlib')
        if meta.is_symlink() or not meta.is_file() or lib.is_symlink() or not lib.is_file() or not lib.stat().st_size:
            continue
        data = meta.read_bytes()
        if not data:
            continue
        with lib.open('rb') as src, mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ) as raw:
            offset = raw.find(data[:64])
            if offset < 0 or raw[offset:offset + len(data)] != data:
                continue
        records[meta.name] = [offset, len(data), hashlib.sha256(data).hexdigest(), meta.stat().st_mtime_ns]
    with (deps / 'metadata-v1.json').open('x', encoding='ascii') as stream:
        json.dump(records, stream)
    for name in records:
        (deps / name).unlink()
    return len(records)


def restore(deps):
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
    return count


def _restore_records(deps, records, staging):
    count = 0
    # Derive all paths from actual libraries, never from cached JSON keys.
    for lib in deps.glob('*.rlib'):
        meta = lib.with_suffix('.rmeta')
        if lib.is_symlink() or not lib.is_file() or meta.exists() or meta.is_symlink():
            continue
        record = records.get(meta.name)
        if not isinstance(record, list) or len(record) != 4:
            continue
        offset, size, digest, stamp = record
        if not all(type(n) is int for n in (offset, size, stamp)):
            continue
        if not (0 <= stamp < 2**63 and 0 <= offset and 0 < size <= lib.stat().st_size - offset):
            continue
        with lib.open('rb') as src:
            src.seek(offset)
            data = src.read(size)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            continue  # Missing metadata makes Cargo rebuild this crate.
        stage = staging / meta.name
        stage.write_bytes(data)
        # GNU tar stores Cargo's other timestamps at second precision.
        seconds = stamp // 1_000_000_000
        os.utime(stage, (seconds, seconds))
        stage.replace(meta)
        count += 1
    return count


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
    root = Path(os.environ['RUNNER_TEMP']).resolve() / 'desktop-cargo/linux' / arch
    action = {'compact': compact, 'restore': restore}[operation]
    if options == ['--workers']:
        count = worker_metadata(root / 'workers', action)
    elif not options:
        deps = root / 'gui/release/deps'
        if deps.resolve() != deps or not deps.is_dir():
            raise ValueError('Expected disposable Cargo dependencies')
        count = action(deps)
    else:
        raise ValueError('Unexpected metadata options')
    print(operation, count, 'metadata files')
