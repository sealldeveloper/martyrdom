"""Safely restage and validate a previously built Linux release archive."""
import argparse
import json
from pathlib import Path
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import package_native_release as packaging


def stage(archive: Path, output: Path, arch: str) -> dict:
    if output.name != 'Martyrdom' or output.exists() or output.is_symlink():
        raise ValueError('Bundle output must be a new Martyrdom directory')
    with tarfile.open(archive, 'r:gz') as stream:
        members = stream.getmembers()
        if not members or len(members) > 10000:
            raise ValueError('Unexpected archive member count')
        total = sum(member.size for member in members)
        if total > 4 * 1024 ** 3:
            raise ValueError('Archive exceeds the bundle size bound')
        for member in members:
            parts = Path(member.name).parts
            if not parts or parts[0] != 'Martyrdom' or '..' in parts or member.name.startswith('/'):
                raise ValueError('Unexpected archive member path')
            if not (member.isfile() or member.isdir()):
                raise ValueError('Only regular files and directories are allowed')
        output.parent.mkdir(parents=True, exist_ok=True)
        stream.extractall(output.parent, filter='data')
    binary_dir = output / 'bin'
    catalog = output / 'share/martyrdom/techniques'
    gui = binary_dir / packaging.GUI_NAME
    if packaging.native_arch(gui, 'linux') != arch:
        raise ValueError('GUI architecture does not match the requested target')
    count = 0
    for manifest in catalog.glob('*/technique.json'):
        data = json.loads(manifest.read_text(encoding='utf-8'))
        programs = data.get('executable')
        if not isinstance(programs, list) or len(programs) != 1:
            raise ValueError('Unexpected worker executable declaration')
        name = programs[0]
        if not isinstance(name, str) or Path(name).name != name or '\\' in name:
            raise ValueError('Worker must be a portable basename')
        worker = binary_dir / name
        if packaging.native_arch(worker, 'linux') != arch:
            raise ValueError(f'Worker architecture does not match: {name}')
        count += 1
    if count != packaging.EXPECTED_WORKERS:
        raise ValueError(f'Expected {packaging.EXPECTED_WORKERS} workers, got {count}')
    return {'native_archive_verified': True, 'architecture': arch, 'worker_count': count}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--arch', choices=('x86_64', 'aarch64'), required=True)
    args = parser.parse_args()
    print(json.dumps(stage(args.archive, args.output, args.arch), sort_keys=True))
