"""Stage pinned PyPI wheel members without importing or executing downloaded code."""
import argparse
import hashlib
import io
from pathlib import Path
import shutil
import tempfile
import urllib.request
import zipfile

HELPER = Path(__file__).resolve().parents[1] / 'resources/memory/snapshot.py'
BASE = 'https://files.pythonhosted.org/packages/'
# Paths and SHA256 values from https://pypi.org/pypi/{project}/{version}/json.
# Include the required LeechCore dependency, not just the top-level binding.
WHEELS = {
    ('linux', 'x86_64'): (
        ('46/58/56015560efa77e9e5071813b1f9a8ec870c62a70f9551abab72ee5909eb9/'
         'memprocfs-5.19.4-cp36-abi3-manylinux1_x86_64.whl',
         '8232c4fb9c9e023e2397cdfd3a5a542607e31a03cc9bac7668b04412076e7497',
         'memprocfs.py info.db vmm.so vmmpyc.abi3.so'),
        ('97/ca/850f46035a9e2ee6f3197d411113f289024e5239e35dab87e340c00bf225/'
         'leechcorepyc-2.23.3-cp36-abi3-manylinux1_x86_64.whl',
         'bcd75aa423a078fb512e18262e66ebd34a34c0b92e2aca915756d38439acdd28',
         'leechcore.so leechcorepyc.abi3.so libMSCompression.so'),
    ),
    ('windows', 'x86_64'): (
        ('38/f5/152b18d057b500f0cacce84fd883d8cb51a515e4e61f4da797de36c5504e/'
         'memprocfs-5.19.4-cp36-abi3-win_amd64.whl',
         '27f9aeb58015eee4496b644cfa40da5c09ef1743f30913b69f5e40e402ef1fa8',
         'memprocfs.py info.db vmm.dll vmmpyc.pyd vcruntime140.dll LICENSE.txt '
         'license_dbghelp.txt license_info_all.txt license_lz4.txt license_vmmyara.txt '
         'redist_dbghelp.txt redist_vcruntime.txt'),
        ('0f/34/8088a157ba8f6fad670869ec23d418a398ad5e8bb0b785400fc2a216cab4/'
         'leechcorepyc-2.23.3-cp36-abi3-win_amd64.whl',
         '683b7aa6bd513c1c30071c9526288d2291a671db281038b6e0e2eb8072ade6b0',
         'leechcore.dll leechcorepyc.pyd vcruntime140.dll'),
    ),
}


def download(path, sha256):
    with urllib.request.urlopen(BASE + path, timeout=60) as response:
        data = response.read(8 * 1024 * 1024 + 1)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError(f'SHA256 mismatch: {path}')
    return data


def stage(platform, arch, binary_dir):
    pins = WHEELS.get((platform, arch))
    if not pins:
        print(f'No pinned MemProcFS wheels for {platform}/{arch}; skipping snapshot support.')
        return False
    destination = binary_dir / 'memory'
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    notices = ['MemProcFS (AGPLv3): https://github.com/ufrisk/MemProcFS',
               'LeechCore (GPLv3): https://github.com/ufrisk/LeechCore',
               'Selected files from upstream wheels; optional plugins and drivers omitted.',
               'See python/*.dist-info/LICENSE and bundled third-party notices.']
    with tempfile.TemporaryDirectory(dir=binary_dir) as tmp:
        root = Path(tmp) / 'memory'
        root.mkdir()
        if HELPER.is_symlink() or not HELPER.is_file():
            raise ValueError(f'Missing or unsafe snapshot helper: {HELPER}')
        shutil.copyfile(HELPER, root / 'snapshot.py')
        for path, digest, files in pins:
            package, version, _ = path.rsplit('/', 1)[-1].split('-', 2)
            notices.extend(['', BASE + path, 'SHA256: ' + digest])
            # Only locally specified names are used for output paths. Never
            # install plugins, device drivers, .pth files or setup scripts.
            with zipfile.ZipFile(io.BytesIO(download(path, digest))) as wheel:
                members = [f'{package}/{name}' for name in ['__init__.py', *files.split()]]
                members += [f'{package}-{version}.dist-info/{name}'
                            for name in ('LICENSE', 'METADATA', 'WHEEL')]
                for member in members:
                    target = root / 'python' / member
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with wheel.open(member) as source, target.open('xb') as output:
                        shutil.copyfileobj(source, output)
        (root / 'NOTICE.txt').write_text('\n'.join(notices) + '\n', encoding='utf-8')
        root.rename(destination)
    return True


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=['linux', 'windows', 'macos'])
    parser.add_argument('arch', choices=['x86_64', 'aarch64'])
    parser.add_argument('binary_dir', type=Path, help='Existing directory containing martyrdom-desktop')
    args = parser.parse_args()
    stage(args.platform, args.arch, args.binary_dir)
