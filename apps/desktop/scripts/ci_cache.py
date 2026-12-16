"""Build cache identities for the native packaging workflow (before version stamping)."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib


def compiler_id(rust_version, env, manifest_profile):
    profile = {k: v for k, v in env.items() if k.startswith('CARGO_PROFILE_RELEASE_')}
    # Cargo rejects otherwise identical registry units if the source path moves.
    settings = json.dumps([manifest_profile, profile, env.get('CARGO_HOME')], sort_keys=True).encode()
    return hashlib.sha256(rust_version + settings).hexdigest()[:20]


def cache_ids(desktop, rust_version, env):
    manifest = tomllib.loads((desktop / 'Cargo.toml').read_text(encoding='utf-8'))
    lock = tomllib.loads((desktop / 'Cargo.lock').read_text(encoding='utf-8'))
    package = manifest['package']
    entry, = (p for p in lock['package'] if p['name'] == package['name'] and 'source' not in p)
    if entry.pop('version') != package.pop('version'):
        raise ValueError('Desktop lockfile version mismatch')
    compiler = compiler_id(rust_version, env, manifest.get('profile', {}))
    inputs = json.dumps([manifest, lock], sort_keys=True).encode()
    return compiler, hashlib.sha256(inputs).hexdigest()


if __name__ == '__main__':
    version = subprocess.check_output(['rustc', '+stable', '-vV'])
    # Bundled DuckDB is compiled from C++. Cargo does not track an in-place
    # upgrade of the system compiler when restoring its static archive.
    if sys.platform == 'linux':
        for tool in ('cc', 'c++', 'ld.lld'):
            version += subprocess.check_output([tool, '--version'])
    elif sys.platform == 'darwin':
        version += subprocess.check_output(['c++', '--version'])
        version += subprocess.check_output(['xcrun', '--sdk', 'macosx', '--show-sdk-build-version'])
    elif sys.platform == 'win32':
        # MSVC and the Windows SDK are selected implicitly by Cargo. Scope
        # compiled objects to the hosted image, not just the runner label.
        image = os.environ.get('ImageVersion') or os.environ['GITHUB_RUN_ID']
        version += image.encode()
    home = str(Path.home() / '.cargo')
    settings = dict(os.environ, CARGO_HOME=home)
    compiler, gui = cache_ids(Path(__file__).resolve().parents[1], version, settings)
    # Standalone workers never inherit the desktop manifest's profile.
    worker_compiler = compiler_id(version, settings, {})
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as out:
        if sys.platform == 'win32':
            print('image-known=' + ('true' if os.environ.get('ImageVersion') else 'false'), file=out)
        print(f'id={compiler}', file=out)
        print(f'worker-id={worker_compiler}', file=out)
        print(f'gui={gui}', file=out)
        print(f'cargo-home={home}', file=out)
    with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as env:
        cache = Path(os.environ['RUNNER_TEMP']).resolve() / 'desktop-cargo'
        print(f'MARTYRDOM_GUI_CARGO_CACHE={cache}', file=env)
        print('CARGO_BUILD_JOBS=' + str(min(4, os.cpu_count() or 2)), file=env)
