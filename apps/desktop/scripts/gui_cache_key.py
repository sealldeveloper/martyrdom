"""Hash GUI dependency inputs before CI stamps the build version."""
import hashlib
import json
from pathlib import Path
import tomllib


# v1 entries were published even on cancellation. Only migrate successful
# builds whose entire restore chain used the same runner image.
SEED_IMAGES = {
    'ubuntu-24.04': '20261129.29.1',
    'ubuntu-24.04-arm': '20261207.207.1',
    'windows-2025': '20261207.335.1',
    'windows-11-arm': '20261207.238.1',
    'macos-15-intel': '20261207.0896.2',
    'macos-26': '20261207.0551.1',
}


# The successful seed jobs hashed the raw checkout (CRLF on Windows).
# Compare normalized dependencies first so a version bump during migration
# doesn't force a full rebuild or require another hashFiles workspace scan.
SEED_DEPENDENCIES = '2da04c36cdcb005be52df3d5784c1dc9d6f90f71e3f46287d507b5329e91ece0'


def legacy_key(runner, arch, image, version, dependencies):
    if not image or SEED_IMAGES.get(runner) != image or dependencies != SEED_DEPENDENCIES:
        return ''
    manifests = ('aa56995c30c5255fe3e9c8b4c7f106468b20fa1dd10425b61d736fea13e8bef0'
                 if runner.startswith('windows-') else
                 '76dd4e6e20d73d2b0e2a0eab0c5bd055eb0447b13fd7a541da375ee59503539e')
    run = '49465804665' if runner == 'macos-15-intel' else '49460949408'
    compiler = hashlib.sha256(version.encode()).hexdigest()[:16]
    return f'gui-v1-{runner}-{arch}-{compiler}-{manifests}-{run}-1'


def dependency_key(desktop):
    manifest = tomllib.loads((desktop / 'Cargo.toml').read_text(encoding='utf-8'))
    lock = tomllib.loads((desktop / 'Cargo.lock').read_text(encoding='utf-8'))
    package = manifest['package']
    local, = (item for item in lock['package']
              if item['name'] == package['name'] and 'source' not in item)
    if local.pop('version') != package.pop('version'):
        raise ValueError('Desktop manifest and lock versions disagree')
    return hashlib.sha256(json.dumps([manifest, lock], sort_keys=True).encode()).hexdigest()


if __name__ == '__main__':
    print(dependency_key(Path(__file__).resolve().parents[1]))
