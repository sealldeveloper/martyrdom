"""Build a versioned native distribution in a disposable Actions checkout."""
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tomllib

import build_native_workers as workers
import bundle_memprocfs
import bundle_volatility
import package_native_release as packaging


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
    target = workers.toolchain_host(rustc)
    if platform != workers.host_platform() or workers.target_arch(target, platform) != arch:
        raise RuntimeError(f'Unexpected runner: {target}')
    inventory = workers.inventory(catalog)
    for item in inventory:
        subprocess.run([cargo, 'fetch', '--locked', '--target', target,
                        '--manifest-path', item['cargo_manifest']], check=True)
    binaries = build / 'workers'
    workers.build(catalog, binaries, platform, target, cargo, rustc)
    subprocess.run([cargo, 'build', '--locked', '--release', '--bin', packaging.GUI_NAME,
                    '--manifest-path', desktop / 'Cargo.toml', '--target-dir', build / 'gui'], check=True)
    exe = packaging.GUI_NAME + ('.exe' if platform == 'windows' else '')
    bundle = build / ('Martyrdom.app' if platform == 'macos' else 'Martyrdom')
    packaging.stage(build / 'gui/release' / exe, catalog, binaries, bundle, platform)
    binary_dir = bundle / {'linux': 'bin', 'windows': '.', 'macos': 'Contents/MacOS'}[platform]
    bundle_memprocfs.stage(platform, arch, binary_dir)
    bundle_volatility.stage(platform, arch, binary_dir)
    verify_volatility(binary_dir, platform)
    if platform == 'macos':
        info = bundle / 'Contents/Info.plist'
        properties = plistlib.loads(info.read_bytes())
        properties.update(CFBundleShortVersionString=version, CFBundleVersion=os.environ['GITHUB_RUN_NUMBER'])
        info.write_bytes(plistlib.dumps(properties))
        subprocess.run(['codesign', '--force', '--sign', '-', bundle], check=True)
        subprocess.run(['codesign', '--verify', '--deep', '--strict', bundle], check=True)
        subprocess.run(['ditto', '-c', '-k', '--keepParent', bundle, dist / f'{name}.zip'], check=True)
        subprocess.run(['hdiutil', 'create', '-volname', 'Martyrdom', '-srcfolder', bundle,
                        '-format', 'UDZO', dist / f'{name}.dmg'], check=True)
    else:
        archive = 'zip' if platform == 'windows' else 'gztar'
        shutil.make_archive(str(dist / name), archive, root_dir=build, base_dir=bundle.name)


if __name__ == '__main__':
    main(*sys.argv[1:])
