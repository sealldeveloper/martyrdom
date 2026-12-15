import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('restage', Path(__file__).with_name('restage_linux_bundle.py'))
restage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restage)


class RestageTests(unittest.TestCase):
    def archive(self, root, arch='x86_64', count=92, unsafe=None):
        header = bytearray(512)
        header[:6] = b'\x7fELF\x02\x01'
        header[18:20] = {'x86_64': 62, 'aarch64': 183}[arch].to_bytes(2, 'little')
        members = {'Martyrdom/bin/martyrdom-desktop': bytes(header)}
        for index in range(count):
            name = f'martyrdom-test-{index}'
            members[f'Martyrdom/bin/{name}'] = bytes(header)
            members[f'Martyrdom/share/martyrdom/techniques/{index}/technique.json'] = json.dumps({'executable': [name]}).encode()
        archive = root / 'bundle.tar.gz'
        with tarfile.open(archive, 'w:gz') as stream:
            for name, data in members.items():
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mode = 0o755 if '/bin/' in name else 0o644
                stream.addfile(item, io.BytesIO(data))
            if unsafe == 'path':
                item = tarfile.TarInfo('../escape')
                stream.addfile(item, io.BytesIO())
            if unsafe == 'symlink':
                item = tarfile.TarInfo('Martyrdom/escape')
                item.type = tarfile.SYMTYPE
                item.linkname = '/tmp'
                stream.addfile(item)
        return archive

    def test_both_architectures(self):
        for arch in ('x86_64', 'aarch64'):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result = restage.stage(self.archive(root, arch), root / 'build/Martyrdom', arch)
                self.assertEqual(result['worker_count'], 92)
                self.assertTrue(result['native_archive_verified'])

    def test_wrong_architecture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, 'architecture'):
                restage.stage(self.archive(root), root / 'build/Martyrdom', 'aarch64')

    def test_missing_worker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, 'Expected 92'):
                restage.stage(self.archive(root, count=91), root / 'build/Martyrdom', 'x86_64')

    def test_unsafe_members(self):
        for unsafe in ('path', 'symlink'):
            with self.subTest(unsafe=unsafe), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.assertRaises(ValueError):
                    restage.stage(self.archive(root, unsafe=unsafe), root / 'build/Martyrdom', 'x86_64')
                self.assertFalse((root / 'escape').exists())

    def test_no_clobber(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'build/Martyrdom'
            output.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, 'new Martyrdom'):
                restage.stage(self.archive(root), output, 'x86_64')


if __name__ == '__main__':
    unittest.main()
