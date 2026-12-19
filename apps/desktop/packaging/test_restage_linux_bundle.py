import importlib.util
import io
import json
from pathlib import Path
import tarfile
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('restage', Path(__file__).with_name('restage_linux_bundle.py'))
restage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restage)


@unittest.skipUnless(sys.platform.startswith('linux'), 'native Linux packaging validation')
class RestageTests(unittest.TestCase):
    def archive(self, root, arch='x86_64', count=None, unsafe=None, duplicate=False, invalid=False, nonexecutable=False):
        if count is None:
            count = restage.packaging.EXPECTED_WORKERS
        header = bytearray(512)
        header[:6] = b'\x7fELF\x02\x01'
        header[18:20] = {'x86_64': 62, 'aarch64': 183}[arch].to_bytes(2, 'little')
        members = {'Martyrdom/bin/martyrdom-desktop': bytes(header)}
        for index in range(count):
            name = f'martyrdom-test-{index}'
            members[f'Martyrdom/bin/{name}'] = bytes(header)
            manifest = {
                'protocol': 'martyrdom.plugin/v1', 'id': f'fixture.{index}',
                'name': f'Fixture {index}', 'version': '1.0.0', 'license': 'Apache-2.0',
                'executable': ['martyrdom-test-0' if duplicate and index == 1 else name],
                'mode': 'file', 'selectors': [{'extension': 'fixture'}],
                'outputs': ['fixture.record'], 'network': bool(invalid),
                'limits': {'memoryMb': 64, 'timeoutSeconds': 30, 'maxOutputMb': 1},
            }
            members[f'Martyrdom/share/martyrdom/techniques/{index}/technique.json'] = json.dumps(manifest).encode()
        archive = root / 'bundle.tar.gz'
        with tarfile.open(archive, 'w:gz') as stream:
            for name, data in members.items():
                item = tarfile.TarInfo(name)
                item.size = len(data)
                item.mode = 0o755 if '/bin/' in name else 0o644
                if nonexecutable and name.endswith('/martyrdom-test-0'):
                    item.mode = 0o644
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
                with patch.object(restage.platform, 'machine', return_value=arch), \
                        patch.object(restage.ci_package, 'verify_bitlocker_runtime') as bitlocker, \
                        patch.object(restage.ci_package, 'verify_volatility') as volatility:
                    result = restage.stage(self.archive(root, arch), root / 'build/Martyrdom', arch)
                self.assertEqual(result['worker_count'], restage.packaging.EXPECTED_WORKERS)
                self.assertTrue(result['native_archive_verified'])
                self.assertTrue(result['resource_audit_passed'])
                self.assertTrue(result['runtime_capabilities_verified'])
                bitlocker.assert_called_once_with(root / 'build/Martyrdom/bin')
                volatility.assert_called_once_with(root / 'build/Martyrdom/bin', 'linux')

    def test_wrong_architecture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, 'architecture'):
                restage.stage(self.archive(root), root / 'build/Martyrdom', 'aarch64')

    def test_missing_worker(self):
        expected = restage.packaging.EXPECTED_WORKERS
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, f'expected {expected}'):
                restage.stage(self.archive(root, count=expected - 1), root / 'build/Martyrdom', 'x86_64')

    def test_catalog_and_executable_validation_are_not_weakened(self):
        for options in ({'duplicate': True}, {'invalid': True}, {'nonexecutable': True}):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.assertRaises(ValueError), patch.object(restage.ci_package, 'verify_bitlocker_runtime') as probe:
                    restage.stage(self.archive(root, **options), root / 'build/Martyrdom', 'x86_64')
                probe.assert_not_called()

    def test_backend_failure_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(restage.platform, 'machine', return_value='x86_64'), \
                    patch.object(restage.ci_package, 'verify_bitlocker_runtime', side_effect=RuntimeError('backend unavailable')), \
                    self.assertRaisesRegex(RuntimeError, 'backend unavailable'):
                restage.stage(self.archive(root), root / 'build/Martyrdom', 'x86_64')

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
