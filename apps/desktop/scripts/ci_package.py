"""Build a versioned native distribution in a disposable Actions checkout."""
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import time
import tomllib

import build_native_workers as workers
import bundle_memprocfs
import bundle_volatility
import package_native_release as packaging


BITLOCKER_PACKAGE_PLATFORMS = frozenset({'linux'})
TSK_WORKER_NAME = 'martyrdom-tsk-worker'
TSK_BRIDGE_NAME = 'libmartyrdom_tsk_bridge.so'


def set_version(desktop, version):
    manifest = desktop / 'Cargo.toml'
    old = tomllib.loads(manifest.read_text(encoding='utf-8'))['package']['version']
    version = version or old
    if not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}', version):
        raise ValueError('Use a numeric version such as 1.2.0')
    if version != old:
        for path, prefix in [(manifest, ''), (desktop / 'Cargo.lock', 'name = "martyrdom-desktop"\n')]:
            text = path.read_text(encoding='utf-8')
            needle = prefix + f'version = "{old}"'
            if needle not in text:
                raise ValueError(f'Unexpected version in {path}')
            path.write_text(text.replace(needle, prefix + f'version = "{version}"', 1), encoding='utf-8')
    return version


def _prepend_path(directory, current):
    return str(directory) if not current else str(directory) + os.pathsep + current


def verify_bitlocker_runtime(binary_dir):
    """Require the packaged worker and bridge to advertise the reviewed backend."""
    worker = binary_dir / TSK_WORKER_NAME
    request = json.dumps({'type': 'capabilities', 'request_id': 'package-capabilities'}) + '\n'
    environment = dict(os.environ)
    environment.pop('MARTYRDOM_TSK_BRIDGE_PATH', None)
    environment.pop('LD_LIBRARY_PATH', None)
    probe = subprocess.run([worker], env=environment, timeout=30, input=request,
                           text=True, encoding='utf-8', capture_output=True, check=True)
    frames = [json.loads(line) for line in probe.stdout.splitlines() if line.strip()]
    capabilities = next((frame['capabilities'] for frame in frames
                         if frame.get('type') == 'capabilities'), None)
    if not capabilities or not capabilities.get('backend_available') \
            or not capabilities.get('supports_bitlocker_recovery_password') \
            or not capabilities.get('bitlocker_random_access_only'):
        raise RuntimeError('Packaged TSK worker could not load the bundled read-only BitLocker bridge')


def stage_linux_bitlocker_runtime(root, build, bundle, binary_dir, cargo):
    """Build and stage the Linux-only reviewed TSK/libbde runtime and launcher."""
    bridge_source = root / 'native/tsk-bridge'
    worker_manifest = root / 'crates/martyrdom-tsk-worker/Cargo.toml'
    vendor_prefix = build / 'tsk-vendor'
    bridge_build = build / 'tsk-bridge'
    worker_target = build / 'tsk-worker'
    build_environment = {
        **os.environ,
        'MARTYRDOM_VENDOR_PREFIX': str(vendor_prefix),
    }
    subprocess.run(['bash', bridge_source / 'vendor/build.sh'], env=build_environment, check=True)
    subprocess.run(['cmake', '-S', bridge_source, '-B', bridge_build, '-G', 'Ninja',
                    '-DCMAKE_BUILD_TYPE=Release', '-DCMAKE_SKIP_RPATH=ON',
                    '-DMARTYRDOM_REQUIRE_NATIVE_BACKEND=ON',
                    f'-DMARTYRDOM_VENDOR_PREFIX={vendor_prefix}'], check=True)
    subprocess.run(['cmake', '--build', bridge_build, '--parallel',
                    os.environ.get('CARGO_BUILD_JOBS', '2')], check=True)
    runtime_environment = {
        **os.environ,
        'LD_LIBRARY_PATH': _prepend_path(bridge_build,
                                         _prepend_path(vendor_prefix / 'lib',
                                                       os.environ.get('LD_LIBRARY_PATH', ''))),
    }
    subprocess.run(['ctest', '--test-dir', bridge_build, '--output-on-failure'],
                   env=runtime_environment, check=True)
    subprocess.run([cargo, 'fetch', '--locked', '--manifest-path', worker_manifest], check=True)
    subprocess.run([cargo, 'build', '--locked', '--release', '--features', 'native-tsk',
                    '--manifest-path', worker_manifest, '--target-dir', worker_target], check=True)

    worker = binary_dir / TSK_WORKER_NAME
    real_worker = binary_dir / (TSK_WORKER_NAME + '-real')
    shutil.copy2(worker_target / f'release/{TSK_WORKER_NAME}', real_worker)
    shutil.copy2(bridge_build / TSK_BRIDGE_NAME, binary_dir)
    # Copy regular files under their ELF SONAMEs. The launcher supplies a private
    # lookup path, so neither absolute build RPATHs nor system TSK/libbde can win.
    shutil.copy2(vendor_prefix / 'lib/libtsk.so.23.0.1', binary_dir / 'libtsk.so.23')
    shutil.copy2(vendor_prefix / 'lib/libbde.so.1.0.0', binary_dir / 'libbde.so.1')
    provenance = bundle / 'share/martyrdom/tsk-bridge'
    shutil.copytree(vendor_prefix / 'share/doc/martyrdom-tsk-bridge', provenance)

    worker.write_text("""#!/bin/sh
set -eu
binary_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export MARTYRDOM_TSK_BRIDGE_PATH="$binary_dir/libmartyrdom_tsk_bridge.so"
if [ -n "${LD_LIBRARY_PATH:-}" ]; then
    export LD_LIBRARY_PATH="$binary_dir:$LD_LIBRARY_PATH"
else
    export LD_LIBRARY_PATH="$binary_dir"
fi
exec "$binary_dir/martyrdom-tsk-worker-real" "$@"
""", encoding='utf-8', newline='\n')
    worker.chmod(0o755)
    verify_bitlocker_runtime(binary_dir)


def verify_volatility(binary_dir, platform):
    """Exercise the packaged worker, not an engine on the build runner's PATH."""
    suffix = '.exe' if platform == 'windows' else ''
    worker = binary_dir / ('martyrdom-volatility' + suffix)
    engine = binary_dir / 'volatility' / ('vol' + suffix)
    request = {'type': 'start', 'protocol': 'martyrdom.plugin/v1', 'run_id': 'packaging',
               'config': {'volatilityVersion': 3}}
    probe = subprocess.run([worker], env={**os.environ, 'PATH': ''}, timeout=30,
                           input=json.dumps(request) + '\n{"type":"finish"}\n',
                           text=True, encoding='utf-8', capture_output=True, check=True)
    capability = json.loads(probe.stdout)['capability']
    if not (capability['available'] and capability['offline_enforced']
            and engine.samefile(capability['invocation'])):
        raise RuntimeError('Worker could not start the bundled offline Volatility 3 engine')


def build_gui(cargo, desktop, build, platform, arch):
    # Reuse only Cargo intermediates, never an already-staged release bundle.
    # Cargo still checks locked dependencies and source freshness every time.
    target_dir = build / 'gui'
    cache = os.environ.get('MARTYRDOM_GUI_CARGO_CACHE')
    if cache:
        if not Path(cache).is_absolute():
            raise ValueError('MARTYRDOM_GUI_CARGO_CACHE must be an absolute path')
        target_dir = Path(cache) / platform / arch / 'gui'
    fast = platform == 'linux' and os.environ.get('MARTYRDOM_GUI_FAST') == '1'
    command = [cargo, 'rustc' if fast else 'build', '--locked', '--release', '--bin',
               packaging.GUI_NAME, '--manifest-path', desktop / 'Cargo.toml', '--target-dir', target_dir]
    if fast:
        # Apply these flags only to the desktop crate: dependency cache keys
        # remain compatible with standard builds and release thin-LTO remains.
        command.extend(['--', '-C', 'link-arg=-fuse-ld=lld', '-C', 'codegen-units=8'])
    subprocess.run(command, check=True)
    exe = packaging.GUI_NAME + ('.exe' if platform == 'windows' else '')
    binary = target_dir / 'release' / exe
    if cache:
        packaging.safe_existing(binary, 'cached desktop binary')
        expected = tomllib.loads((desktop / 'Cargo.toml').read_text(encoding='utf-8'))['package']['version']
        request = {
            'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
            'params': {
                'protocolVersion': '2025-03-26',
                'clientInfo': {'name': 'release-cache-check', 'version': '1'},
                'capabilities': {},
            },
        }
        reply = subprocess.check_output([binary, '--mcp'], input=json.dumps(request) + '\n',
                                        text=True, encoding='utf-8', timeout=30)
        if json.loads(reply)['result']['serverInfo']['version'] != expected:
            raise RuntimeError('Cached desktop version does not match the release manifest')
    return binary


def sign_macos_bundle(bundle):
    """Sign nested code first; text notices belong in Contents/Resources."""
    code_root = bundle / 'Contents/MacOS'
    macho_magic = {
        b'\xcf\xfa\xed\xfe', b'\xfe\xed\xfa\xcf',
        b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xce',
        b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca',
        b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca',
    }
    code = []
    for path in code_root.rglob('*'):
        if path.is_symlink():
            raise RuntimeError(f'Unexpected code symlink in native bundle: {path}')
        if not path.is_file():
            continue
        with path.open('rb') as stream:
            magic = stream.read(4)
        if magic not in macho_magic:
            raise RuntimeError(f'Non-Mach-O resource in Contents/MacOS; move it to Resources: {path}')
        code.append(path)
    # codesign recognizes CFBundleExecutable as the containing app, so signing
    # it can validate sibling workers too (notably on Intel macOS). Sign every
    # other leaf first, then the main executable, then seal the outer bundle.
    main_executable = code_root / 'martyrdom-desktop'
    for path in sorted(code, key=lambda value: (
            value == main_executable, -len(value.parts), str(value))):
        subprocess.run(['codesign', '--force', '--sign', '-', path], check=True)
        subprocess.run(['codesign', '--verify', '--strict', path], check=True)
    subprocess.run(['codesign', '--force', '--sign', '-', bundle], check=True)
    subprocess.run(['codesign', '--verify', '--deep', '--strict', bundle], check=True)


def main(platform, arch):
    root = Path(__file__).resolve().parents[3]
    desktop = root / 'apps/desktop'
    catalog = root / 'techniques'
    build, dist = root / 'build', root / 'dist'
    build.mkdir()
    dist.mkdir()
    version = set_version(desktop, os.environ.get('BUILD_VERSION', ''))
    name = f'Martyrdom-{version}-{platform}-{arch}'
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        print(f'name={name}', file=output)

    def tool(program):
        return Path(subprocess.check_output(['rustup', 'which', program], text=True).strip()).resolve(strict=True)

    cargo, rustc = tool('cargo'), tool('rustc')
    # Keep all Cargo subprocesses on the resolved compiler rather than invoking
    # rustup concurrently through PATH during GUI/bridge dependency builds.
    os.environ['RUSTC'] = str(rustc)
    target = workers.toolchain_host(rustc)
    if platform != workers.host_platform() or workers.target_arch(target, platform) != arch:
        raise RuntimeError(f'Unexpected runner: {target}')
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as out:
            print(f'### {name}\n', file=out)
            cache_status = os.environ.get('DESKTOP_CACHE_STATUS', 'unknown')
            jobs = os.environ.get('CARGO_BUILD_JOBS', 'auto')
            print(f'Cargo dependency cache: **{cache_status}** · Cargo jobs: **{jobs}**\n', file=out)
    started = time.monotonic()
    inventory = workers.inventory(catalog)
    for item in inventory:
        subprocess.run([cargo, 'fetch', '--locked', '--target', target,
                        '--manifest-path', item['cargo_manifest']], check=True)
    fetched = time.monotonic()
    binaries = build / 'workers'
    workers.build(catalog, binaries, platform, target, cargo, rustc)
    compiled = time.monotonic()
    gui = build_gui(cargo, desktop, build, platform, arch)
    linked = time.monotonic()
    bundle = build / ('Martyrdom.app' if platform == 'macos' else 'Martyrdom')
    packaging.stage(gui, catalog, binaries, bundle, platform)
    binary_dir = bundle / {'linux': 'bin', 'windows': '.', 'macos': 'Contents/MacOS'}[platform]
    if platform in BITLOCKER_PACKAGE_PLATFORMS:
        stage_linux_bitlocker_runtime(root, build, bundle, binary_dir, cargo)
    bundle_memprocfs.stage(platform, arch, binary_dir)
    bundle_volatility.stage(platform, arch, binary_dir)
    verify_volatility(binary_dir, platform)
    staged = time.monotonic()
    if platform == 'macos':
        info = bundle / 'Contents/Info.plist'
        properties = plistlib.loads(info.read_bytes())
        properties.update(CFBundleShortVersionString=version, CFBundleVersion=os.environ['GITHUB_RUN_NUMBER'])
        info.write_bytes(plistlib.dumps(properties))
        sign_macos_bundle(bundle)
        # Re-signing a frozen helper must not break its embedded Python archive.
        verify_volatility(binary_dir, platform)
        subprocess.run(['codesign', '--verify', '--deep', '--strict', bundle], check=True)
        subprocess.run(['ditto', '-c', '-k', '--keepParent', bundle, dist / f'{name}.zip'], check=True)
        subprocess.run(['hdiutil', 'create', '-volname', 'Martyrdom', '-srcfolder', bundle,
                        '-format', 'UDZO', dist / f'{name}.dmg'], check=True)
    else:
        archive = 'zip' if platform == 'windows' else 'gztar'
        shutil.make_archive(str(dist / name), archive, root_dir=build, base_dir=bundle.name)

    if summary:
        with open(summary, 'a', encoding='utf-8') as out:
            print('Phase | Seconds\n--- | ---:', file=out)
            print(f'Worker dependency fetch | {fetched - started:.1f}', file=out)
            print(f'Worker compilation | {compiled - fetched:.1f}', file=out)
            print(f'Desktop build and version check | {linked - compiled:.1f}', file=out)
            print(f'Staging and runtime checks | {staged - linked:.1f}', file=out)
            print(f'Archive and signing | {time.monotonic() - staged:.1f}', file=out)


if __name__ == '__main__':
    main(*sys.argv[1:])
