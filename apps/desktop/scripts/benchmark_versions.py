"""Compare warm Linux GUI version rebuilds without stamping the real checkout."""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import sys
import subprocess
import tempfile
import time
import tomllib

import ci_package


def benchmark(root, scratch, rounds, cached=False):
    original = root / 'apps/desktop'
    package = tomllib.loads((original / 'Cargo.toml').read_text(encoding='utf-8'))['package']
    from build_cached_version import desktop_build_script
    script = desktop_build_script(original, package)
    desktop = scratch / 'apps/desktop'
    desktop.mkdir(parents=True)
    if script is not None:
        (desktop / 'build.rs').write_bytes(script)
    for name in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy2(root / 'apps/desktop' / name, desktop / name)
    for name in ('src', 'assets', 'skills', 'resources'):
        shutil.copytree(root / 'apps/desktop' / name, desktop / name)
    for name in ('apps/api', 'crates', 'techniques', 'native'):
        (scratch / name).symlink_to(root / name, target_is_directory=True)
    shutil.copy2(root / 'Makefile', scratch / 'Makefile')
    # Keep compiler temporaries off RAM-backed /tmp on large builds.
    (scratch / 'tmp').mkdir()
    env = dict(os.environ, CARGO_TARGET_DIR=str(desktop / 'target'), TMPDIR=str(scratch / 'tmp'),
               DESKTOP_PARALLEL_API='0')
    env.pop('BUILD_VERSION', None)
    if cached:
        (desktop / 'scripts').mkdir()
        shutil.copy2(root / 'apps/desktop/scripts/build_cached_version.py', desktop / 'scripts')
    request = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {}}) + '\n'
    version = tomllib.loads((desktop / 'Cargo.toml').read_text())['package']['version']
    patch = 100 if version != '1.0.100' else 101
    standard, fast = 'build-desktop', 'build-desktop-fast'
    if cached:
        standard, fast = fast, 'build-desktop-version'
    timings = {standard: [], fast: []}
    # Warm both configurations and exclude those runs from the comparison.
    order = [standard, fast] + [standard, fast, fast, standard] * rounds
    for i, target in enumerate(order):
        version = ci_package.set_version(desktop, f'1.0.{patch + i}')
        before = os.times()
        start = time.monotonic()
        # Keep stdout machine-readable, including when Make echoes commands.
        subprocess.run(['make', target], cwd=scratch, env=env, check=True, stdout=sys.stderr)
        elapsed = time.monotonic() - start
        after = os.times()
        cpu = (after.children_user - before.children_user
               + after.children_system - before.children_system)
        binary = desktop / 'target/release/martyrdom-desktop'
        if target == 'build-desktop-version':
            binary = desktop / 'target/version-build/versions' / version / binary.name
        reply = subprocess.check_output([binary, '--mcp'], input=request, text=True, timeout=30)
        if json.loads(reply)['result']['serverInfo']['version'] != version:
            raise RuntimeError(f'Wrong version for {target}: expected {version}')
        if i >= 2:
            timings[target].append(elapsed)
        print(json.dumps(dict(target=target, version=version, seconds=elapsed, cpu_seconds=round(cpu, 3),
                              warmup=i < 2, binary_bytes=binary.stat().st_size)), flush=True)
    print(json.dumps({'median_seconds': {k: statistics.median(v) for k, v in timings.items()}}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cached', action='store_true', help='Compare fast and cached launcher builds instead')
    parser.add_argument('--rounds', type=int, default=1)
    parser.add_argument('--scratch-parent', type=Path, required=True,
                        help='Existing directory with space for a fresh Cargo target')
    args = parser.parse_args()
    if not 1 <= args.rounds <= 100:
        parser.error('use 1 to 100 rounds')
    with tempfile.TemporaryDirectory(prefix='version-build-', dir=args.scratch_parent.resolve()) as tmp:
        benchmark(Path(__file__).resolve().parents[3], Path(tmp), args.rounds, args.cached)
