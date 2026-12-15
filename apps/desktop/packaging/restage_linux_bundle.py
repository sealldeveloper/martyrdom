"""Safely restage and validate a previously built Linux release archive."""
import argparse
import json
from pathlib import Path
import platform
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import package_native_release as packaging
import ci_package


def stage(archive: Path, output: Path, arch: str) -> dict:
    if output.name != 'Martyrdom' or output.exists() or output.is_symlink():
        raise ValueError('Bundle output must be a new Martyrdom directory')
    output = output.absolute()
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
    # Reuse the normal release preflight, not a weaker count-only manifest check.
    entries = packaging.collect(catalog, binary_dir, 'linux', packaging.EXPECTED_WORKERS)
    for _, worker, name, _ in entries:
        if packaging.native_arch(worker, 'linux') != arch:
            raise ValueError(f'Worker architecture does not match: {name}')
    report = packaging.auditor.audit(gui, catalog, binary_dir, 'linux', output)
    if not report['resource_audit_passed'] or report['counts'].get('catalogued') != packaging.EXPECTED_WORKERS:
        raise ValueError('Restaged resource audit failed: ' + '; '.join(report['blockers']))
    cpu = platform.machine().lower()
    host_arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(cpu, cpu)
    if not sys.platform.startswith('linux') or host_arch != arch:
        raise ValueError('Backend runtime verification requires a matching native Linux host')
    # A prior successful build is not a substitute for exercising what was
    # actually downloaded and restaged on this packaging runner.
    ci_package.verify_bitlocker_runtime(binary_dir)
    ci_package.verify_volatility(binary_dir, 'linux')
    return {
        'native_archive_verified': True, 'resource_audit_passed': True,
        'runtime_capabilities_verified': True, 'architecture': arch,
        'worker_count': len(entries),
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--arch', choices=('x86_64', 'aarch64'), required=True)
    args = parser.parse_args()
    print(json.dumps(stage(args.archive, args.output, args.arch), sort_keys=True))
