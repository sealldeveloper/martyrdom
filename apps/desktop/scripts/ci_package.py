"""Build a versioned native distribution in a disposable Actions checkout."""
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tomllib

import build_native_workers as workers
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
