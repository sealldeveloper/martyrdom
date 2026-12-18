"""Stage pinned official Sleuth Kit Windows CLI tools (with libewf E01 support)."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile

VERSION = '4.15.0'
ARCHIVE_NAME = f'sleuthkit-{VERSION}-win32.zip'
URL = f'https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-{VERSION}/{ARCHIVE_NAME}'
SHA256 = 'c2ebab8105b893d97bd8ce35b88e01985e2a106efc97f03adf95840a631b20ce'
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
ROOT_PREFIX = f'sleuthkit-{VERSION}-win32/'

REQUIRED_EXECUTABLES = (
    'tsk_loaddb.exe',
    'icat.exe',
    'fls.exe',
    'istat.exe',
    'blkcat.exe',
    'img_stat.exe',
    'mmls.exe',
)
EXCLUDED_DLLS = {'libtsk_jni.dll', 'is_image_supported_lib.dll'}
LICENSE_MEMBERS = (
    'licenses/cpl1.0.txt',
    'licenses/IBM-LICENSE',
    'README.txt',
    'README-win32.txt',
)


def download(url=URL, sha256=SHA256):
    with urllib.request.urlopen(url, timeout=90) as response:
        data = response.read(MAX_ARCHIVE_BYTES + 1)
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError(f'Archive exceeds {MAX_ARCHIVE_BYTES}-byte limit: {url}')
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        raise ValueError(f'SHA256 mismatch for {url}: got {actual}, expected {sha256}')
    return data


def _safe_basename(member, prefix):
    if not member.startswith(prefix):
        return None
    rel = member[len(prefix):]
    if not rel or '/' in rel or '\\' in rel or rel in ('.', '..'):
        return None
    return rel


def stage(platform, arch, binary_dir, *, archive_bytes=None):
    if platform != 'windows' or arch not in ('x86_64', 'aarch64'):
        return False
    destination = binary_dir / 'tsk'
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    data = archive_bytes if archive_bytes is not None else download()
    bin_prefix = ROOT_PREFIX + 'bin/'
    required_set = set(REQUIRED_EXECUTABLES)
    found_execs = set()

    with tempfile.TemporaryDirectory(dir=binary_dir) as tmp:
        root = Path(tmp) / 'tsk'
        root.mkdir()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = set(archive.namelist())
            for member in sorted(names):
                name = _safe_basename(member, bin_prefix)
                if not name:
                    continue
                lower = name.lower()
                include = (
                    lower in required_set
                    or (lower.endswith('.dll') and lower not in EXCLUDED_DLLS)
                )
                if not include:
                    continue
                target = root / name
                with archive.open(member) as source, target.open('xb') as output:
                    shutil.copyfileobj(source, output)
                if lower in required_set:
                    found_execs.add(lower)
            missing = sorted(required_set - found_execs)
            if missing:
                raise RuntimeError(f'Sleuth Kit archive missing required executables: {missing}')
            for rel in LICENSE_MEMBERS:
                member = ROOT_PREFIX + rel
                if member not in names:
                    raise RuntimeError(f'Sleuth Kit archive missing notice: {member}')
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, target.open('xb') as output:
                    shutil.copyfileobj(source, output)
        notices = [
            f'The Sleuth Kit {VERSION} (CPL 1.0 / IBM Public License): https://github.com/sleuthkit/sleuthkit',
            'Selected Windows CLI tools and runtime DLLs (including libewf) staged for disk-image indexing.',
            '',
            URL,
            f'SHA256: {SHA256}',
        ]
        (root / 'NOTICE.txt').write_text('\n'.join(notices) + '\n', encoding='utf-8')
        root.rename(destination)
    return True


def verify(binary_dir):
    """Run the bundled tsk_loaddb.exe with an empty PATH to prove DLL closure."""
    loaddb = binary_dir / 'tsk' / 'tsk_loaddb.exe'
    if not loaddb.is_file():
        raise RuntimeError(f'Missing bundled Sleuth Kit executable: {loaddb}')
    env = {k: v for k, v in os.environ.items() if k.upper() != 'PATH'}
    env['PATH'] = ''
    probe = subprocess.run(
        [str(loaddb), '-V'],
        env=env,
        timeout=30,
        text=True,
        encoding='utf-8',
        capture_output=True,
        check=True,
    )
    if 'The Sleuth Kit' not in (probe.stdout + probe.stderr):
        raise RuntimeError(f'Unexpected tsk_loaddb -V output: {probe.stdout!r}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=['linux', 'windows', 'macos'])
    parser.add_argument('arch', choices=['x86_64', 'aarch64'])
    parser.add_argument('binary_dir', type=Path, help='Existing directory containing martyrdom-desktop')
    args = parser.parse_args()
    if stage(args.platform, args.arch, args.binary_dir) and os.name == 'nt':
        verify(args.binary_dir)
