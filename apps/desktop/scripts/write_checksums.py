#!/usr/bin/env python3
"""Write SHA256SUMS for a completed distribution without altering its packages.

Checksums bind downloaded bytes, not publisher identity or build provenance.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import tempfile


def write_checksums(dist: Path) -> Path:
    if dist.is_symlink() or not dist.is_dir():
        raise ValueError('Expected a regular distribution directory')
    destination = dist / 'SHA256SUMS'
    if destination.exists() or destination.is_symlink():
        raise ValueError('Refusing to replace existing SHA256SUMS')
    files = sorted(dist.iterdir(), key=lambda path: path.name)
    if not files:
        raise ValueError('No distribution files to hash')
    rows = []
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'Not a regular distribution file: {path.name}')
        if any(character in path.name for character in '\r\n\\'):
            raise ValueError('Unsupported checksum filename')
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        rows.append(f'{digest}  {path.name}\n')
    # Publish only a complete manifest, on the same filesystem as dist.
    with tempfile.TemporaryDirectory(prefix='checksums-', dir=dist.parent) as temporary:
        staged = Path(temporary) / 'SHA256SUMS'
        staged.write_text(''.join(rows), encoding='utf-8', newline='\n')
        staged.replace(destination)
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dist', type=Path)
    args = parser.parse_args()
    print(write_checksums(args.dist))


if __name__ == '__main__':
    main()
