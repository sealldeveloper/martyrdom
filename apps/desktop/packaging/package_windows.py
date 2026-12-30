#!/usr/bin/env python3
"""Build and smoke-test a Windows installer (per-user default, selectable install directory) alongside the portable ZIP."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time


def quoted(path):
    value = str(Path(path).resolve())
    if any(c in value for c in '\"\r\n'):
        raise ValueError('Unsupported installer path')
    return '"' + value.replace('{', '{{') + '"'


def installer_script(bundle, dist, icon, version, arch):
    if arch not in ('x86_64', 'aarch64') or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise ValueError('Unsupported version or architecture')
    architecture = {'x86_64': 'x64compatible', 'aarch64': 'arm64'}[arch]
    name = f'Martyrdom-{version}-windows-{arch}-setup'
    # Architecture-specific identities prevent an ARM installer overwriting an
    # x64 installation whose uninstaller still owns the same files.
    return f'''[Setup]
AppId=org.martyrdom.Martyrdom.{arch}
AppName=Martyrdom
AppVersion={version}
AppPublisher=Martyrdom contributors
DefaultDirName={{autopf}}\\Martyrdom-{arch}
DefaultGroupName=Martyrdom ({arch})
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline dialog
DisableDirPage=no
AlwaysShowDirOnReadyPage=yes
AppendDefaultDirName=yes
ArchitecturesAllowed={architecture}
ArchitecturesInstallIn64BitMode={architecture}
OutputDir={quoted(dist)}
OutputBaseFilename={name}
SetupIconFile={quoted(icon)}
UninstallDisplayIcon={{app}}\\martyrdom-desktop.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
[Files]
Source: {quoted(bundle / '*')}; DestDir: "{{app}}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{{autoprograms}}\\Martyrdom"; Filename: "{{app}}\\martyrdom-desktop.exe"; WorkingDir: "{{app}}"; IconFilename: "{{app}}\\martyrdom-desktop.exe"; Comment: "Martyrdom Digital Forensics Workbench"; AppUserModelID: "org.martyrdom.Martyrdom.{arch}"
Name: "{{autodesktop}}\\Martyrdom ({arch})"; Filename: "{{app}}\\martyrdom-desktop.exe"; WorkingDir: "{{app}}"; IconFilename: "{{app}}\\martyrdom-desktop.exe"; Comment: "Martyrdom Digital Forensics Workbench"; AppUserModelID: "org.martyrdom.Martyrdom.{arch}"; Tasks: desktopicon
[Registry]
Root: HKA; Subkey: "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\martyrdom-desktop.exe"; ValueType: string; ValueName: ""; ValueData: "{{app}}\\martyrdom-desktop.exe"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\martyrdom-desktop.exe"; ValueType: string; ValueName: "Path"; ValueData: "{{app}}"
Root: HKA; Subkey: "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\Martyrdom.exe"; ValueType: string; ValueName: ""; ValueData: "{{app}}\\martyrdom-desktop.exe"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\Martyrdom.exe"; ValueType: string; ValueName: "Path"; ValueData: "{{app}}"
[Run]
Filename: "{{app}}\\martyrdom-desktop.exe"; Description: "Launch Martyrdom"; Flags: nowait postinstall skipifsilent
'''


def find_compiler(explicit=None):
    if explicit:
        return str(Path(explicit).resolve(strict=True))
    found = shutil.which('ISCC.exe') or shutil.which('iscc')
    if found:
        return found
    for version in (7, 6):
        for variable in ('ProgramFiles(x86)', 'ProgramFiles'):
            candidate = Path(os.environ.get(variable, '')) / f'Inno Setup {version}/ISCC.exe'
            if candidate.is_file():
                return str(candidate)
    raise RuntimeError('Inno Setup 6 or newer is required (ISCC.exe not found)')


def wait_for_uninstall(installed, timeout=120):
    # Inno's uninstaller relaunches from a temporary copy. The original
    # process can exit before that copy removes the installation and itself.
    deadline = time.monotonic() + timeout
    while installed.exists():
        if time.monotonic() >= deadline:
            raise RuntimeError(f'Uninstaller did not remove installation: {installed}')
        time.sleep(0.25)


def finish_phase(label, start):
    now = time.monotonic()
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        print(f'Windows installer: {label} | {now - start:.2f}s', flush=True)
    return now


def is_windows():
    return os.name == 'nt'


def smoke_test(installer, bundle, smoke_root=None):
    if not is_windows():
        raise RuntimeError('Installer smoke test requires Windows')
    if smoke_root is not None:
        os.makedirs(smoke_root, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='martyrdom-installer-', dir=smoke_root) as temporary:
        home = Path(temporary)
        installed = home / 'custom-dir-1'
        relocated = home / 'custom-dir-2'
        started = time.monotonic()
        install_log = home / 'install-1.log'
        subprocess.run([str(installer), '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-',
                        '/CURRENTUSER', '/TASKS=', f'/DIR={installed}', f'/LOG={install_log}'],
                       check=True, timeout=300)
        uninstaller = installed / 'unins000.exe'
        relocated_uninstaller = relocated / 'unins000.exe'
        try:
            installed_at = finish_phase('Install (custom dir 1)', started)
            # Every staged file, including all workers and runtime resources,
            # must survive installation byte-for-byte in the chosen directory.
            for source in bundle.rglob('*'):
                if source.is_file():
                    target = installed / source.relative_to(bundle)
                    with source.open('rb') as left, target.open('rb') as right:
                        if hashlib.file_digest(left, 'sha256').digest() != hashlib.file_digest(right, 'sha256').digest():
                            raise RuntimeError(f'Installed file differs: {source.relative_to(bundle)}')
            verified_at = finish_phase('Verify payload', installed_at)
            env = {**os.environ, 'HOME': str(home), 'USERPROFILE': str(home),
                   'APPDATA': str(home / 'appdata'), 'LOCALAPPDATA': str(home / 'localappdata')}
            reply = subprocess.check_output([str(installed / 'martyrdom-desktop.exe'), '--version'],
                                            text=True, encoding='utf-8',
                                            timeout=40, env=env, cwd=home)
            if not reply.strip().startswith('martyrdom '):
                raise RuntimeError('Installed GUI initialization failed')
            if not uninstaller.is_file():
                raise RuntimeError('Installer omitted its uninstaller')
            init_at = finish_phase('Initialize installed GUI', verified_at)
            # Verify reinstalling can target a different custom directory instead
            # of silently reusing the previous installation path.
            relocate_log = home / 'install-2.log'
            subprocess.run([str(installer), '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-',
                            '/CURRENTUSER', '/TASKS=', f'/DIR={relocated}', f'/LOG={relocate_log}'],
                           check=True, timeout=300)
            relocated_exe = relocated / 'martyrdom-desktop.exe'
            if not relocated_exe.is_file() or not relocated_uninstaller.is_file():
                raise RuntimeError(f'Relocated custom-directory install failed: {relocated}')
            relocated_reply = subprocess.check_output([str(relocated_exe), '--version'],
                                                      text=True, encoding='utf-8',
                                                      timeout=40, env=env, cwd=home)
            if not relocated_reply.strip().startswith('martyrdom '):
                raise RuntimeError('Relocated GUI initialization failed')
            finish_phase('Install & verify custom dir 2', init_at)
        finally:
            for target_dir, target_unins in ((relocated, relocated_uninstaller), (installed, uninstaller)):
                if target_unins.is_file():
                    removing = time.monotonic()
                    subprocess.run([str(target_unins), '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART'],
                                   check=True, timeout=120)
                    wait_for_uninstall(target_dir)
                    finish_phase(f'Uninstall ({target_dir.name})', removing)
        print(f'Installer custom-directory installation ({installed} and {relocated}), complete payload, and GUI initialization verified')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--dist', type=Path, required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--arch', choices=('x86_64', 'aarch64'), required=True)
    parser.add_argument('--iscc')
    parser.add_argument('--smoke-test', action='store_true')
    parser.add_argument('--smoke-root', type=Path,
                        help='Optional base directory (e.g. D:\\martyrdom-smoke) for custom-directory smoke installs')
    args = parser.parse_args()
    bundle = args.bundle.resolve(strict=True)
    dist = args.dist.resolve(strict=True)
    if not (bundle / 'martyrdom-desktop.exe').is_file():
        raise RuntimeError('Missing staged Windows desktop executable')
    icon = Path(__file__).resolve().parent.parent / 'assets/martyrdom-icon.ico'
    with tempfile.TemporaryDirectory(prefix='martyrdom-inno-') as temporary:
        script = Path(temporary) / 'martyrdom.iss'
        script.write_text(installer_script(bundle, dist, icon, args.version, args.arch), encoding='utf-8-sig')
        started = time.monotonic()
        subprocess.run([find_compiler(args.iscc), '/Qp', str(script)], check=True)
        finish_phase('Compile', started)
    output = dist / f'Martyrdom-{args.version}-windows-{args.arch}-setup.exe'
    with output.open('rb') as stream:
        if stream.read(2) != b'MZ' or output.stat().st_size < 1024:
            raise RuntimeError('Installer compiler did not produce a valid executable')
    if args.smoke_test:
        smoke_test(output, bundle, smoke_root=args.smoke_root)
    print(output)


if __name__ == '__main__':
    main()
