import importlib.util
import json
from types import SimpleNamespace
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / 'resources/memory/snapshot.py'
spec = importlib.util.spec_from_file_location('memory_snapshot', SCRIPT)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class FakeVfs:
    def __init__(self):
        self.contents = {'/sys/version.txt': b'10.0.1234', '/pid/4/pid.txt': b'4         \n',
                         '/pid/4/ppid.txt': b'0         \n', '/pid/4/name.txt': b'Example        \n'}
        self.processes = {'4': {'f_isdir': True}}
        self.reads = []

    def list(self, folder):
        if folder == '/pid':
            return self.processes
        assert folder in ('/pid/4', '/sys')
        result = {'unrelated.txt': {'size': 12, 'f_isdir': False}}
        for path, data in self.contents.items():
            parent, name = path.rsplit('/', 1)
            if parent == folder:
                result[name] = {'size': len(data), 'f_isdir': False}
        return result

    def read(self, key, size, offset):
        data = self.contents[key]
        assert size == len(data) and offset == 0
        self.reads.append(key)
        return data


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dump = self.root / 'fixture.raw'
        self.dump.write_bytes(b'synthetic')
        self.dest = self.root / 'out'
        self.dest.mkdir(mode=0o700)
        self.vfs = FakeVfs()
        self.engine = Mock()
        self.engine.return_value.vfs = self.vfs
        self.process = self.engine.return_value.process.return_value
        self.process.pid = 4
        self.process.is_wow64 = False
        self.process.module_list.return_value = []
        self.services = self.engine.return_value.maps.service
        self.services.return_value = {}
        self.manifest = self.dest / 'martyrdom-memprocfs.json'
        loader = patch.object(helper, 'load_engine', return_value=self.engine)
        loader.start()
        self.addCleanup(loader.stop)

    def export(self):
        return helper.snapshot(self.dump, self.dest)

    def test_allowlist_and_flags(self):
        self.assertEqual(self.export(), 5)
        self.assertEqual(json.loads(self.manifest.read_bytes()), {
            'format': 'martyrdom.memprocfs/v1', 'system': {'version': '10.0.1234'},
            'processes': [{'pid': 4, 'ppid': 0, 'process_name': 'Example', 'wow64': False}],
            'modules': [], 'services': []})
        self.engine.assert_called_once_with(['-device', str(self.dump.resolve()), '-disable-symbolserver',
                                             '-disable-symbols', '-disable-python', '-norefresh'])
        self.engine.return_value.close.assert_called_once()
        self.assertCountEqual(self.vfs.reads, self.vfs.contents)
        self.assertEqual({p.relative_to(self.dest).as_posix(): p.read_bytes()
                          for p in self.dest.rglob('*') if p.is_file() and p != self.manifest},
                         {'sys/version.txt': b'10.0.1234', 'pid/4/name.txt': b'Example',
                          'pid/4/pid.txt': b'4', 'pid/4/ppid.txt': b'0'})

    def test_projected_metadata_only(self):
        self.vfs.contents.update({'/pid/4/time-create.txt': b'2025-12-03 15:14:01 UTC\n',
                                  '/pid/4/time-exit.txt': b'2025-13-03 15:14:02 UTC\n',
                                  '/pid/4/cmdline.txt': b'not-exported'})
        self.process.module_list.return_value = [SimpleNamespace(name='Example.dll', image_size=512,
                                                                 path='not-exported')]
        self.services.return_value = {10: {'name': 'Example', 'dwCurrentState': 4, 'pid': 4,
                                           'path': 'not-exported', 'user-acct': 'not-exported'}}
        self.assertEqual(self.export(), 5)
        self.assertNotIn('/pid/4/cmdline.txt', self.vfs.reads)
        data = json.loads(self.manifest.read_bytes())
        self.assertNotIn('not-exported', str(data))
        self.assertNotIn('partial', data)
        self.assertEqual(data['processes'][0]['create_time'], '2025-12-03T15:14:01Z')
        self.assertNotIn('exit_time', data['processes'][0])
        self.assertEqual(data['modules'], [{'pid': 4, 'module_name': 'Example.dll', 'size': 512}])
        self.assertEqual(data['services'], [{'pid': 4, 'service_name': 'Example', 'state': 'running'}])

    def test_invalid_and_unavailable_maps(self):
        self.services.side_effect = Exception('unavailable')
        self.process.module_list.return_value = [SimpleNamespace(name=name, image_size=size) for name, size in
                                                [('../path', 1), ('bad\nname', 2), ('é' * 128, 3),
                                                 ('bad.dll', True), ('ok.dll', 4)]]
        self.export()
        data = json.loads(self.manifest.read_bytes())
        self.assertIs(data['partial'], True)
        self.assertEqual(data['services'], [])
        self.assertEqual(data['modules'], [{'pid': 4, 'module_name': 'ok.dll', 'size': 4}])

    def test_row_caps(self):
        self.services.return_value = {i: {'name': 'Example', 'dwCurrentState': 1} for i in range(2)}
        self.process.module_list.return_value = [SimpleNamespace(name='Example.dll', image_size=1)] * 3
        with patch.object(helper, 'MAX_MODULES', 2), patch.object(helper, 'MAX_SERVICES', 1):
            self.export()
        data = json.loads(self.manifest.read_bytes())
        self.assertIs(data['partial'], True)
        self.assertEqual(len(data['services']), 1)
        self.assertEqual(len(data['modules']), 2)

    def test_inventory_bytes_capped(self):
        self.process.module_list.return_value = [SimpleNamespace(name='A' * 255, image_size=1)] * 32768
        self.export()
        self.assertLessEqual(self.manifest.stat().st_size, 8 * 1024 * 1024)
        data = json.loads(self.manifest.read_bytes())
        self.assertIs(data['partial'], True)
        self.assertTrue(0 < len(data['modules']) < 32768)

    def test_partial_read(self):
        read = self.vfs.read
        self.vfs.read = lambda *args: read(*args)[:-1]
        with self.assertRaises(ValueError):
            self.export()
        self.engine.return_value.close.assert_called_once()
        self.assertFalse(list(self.dest.iterdir()))

    def test_process_paths(self):
        for key in ('../x', '/tmp', '01', '4/5', '4294967296', '５'):
            self.vfs.processes = {key: {'f_isdir': True}}
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.export()
        self.assertFalse(list(self.dest.iterdir()))

    def test_limits(self):
        for key in ('MAX_TOTAL', 'MAX_FILES', 'MAX_PROCESSES'):
            with self.subTest(key=key), patch.object(helper, key, 0), self.assertRaises(ValueError):
                self.export()
        self.vfs.contents['/pid/4/name.txt'] = b'A' * 17
        with self.assertRaises(ValueError):
            self.export()
        self.assertNotIn('/pid/4/name.txt', self.vfs.reads)
        self.assertFalse(list(self.dest.iterdir()))

    def test_invalid_contents(self):
        for key, value in (('/pid/4/name.txt', b'a\nb'), ('/pid/4/name.txt', b'../x'),
                           ('/pid/4/pid.txt', b'5'), ('/sys/version.txt', b'unknown')):
            with self.subTest(key=key), patch.dict(self.vfs.contents, {key: value}), self.assertRaises(ValueError):
                self.export()
        self.assertFalse(list(self.dest.iterdir()))

    def test_not_empty(self):
        (self.dest / 'sys').touch()
        with self.assertRaises(ValueError):
            self.export()
        self.engine.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'POSIX permissions')
    def test_private_directory_and_links(self):
        self.dest.chmod(0o755)
        with self.assertRaises(ValueError):
            self.export()
        self.dest.chmod(0o700)
        link = self.root / 'link'
        link.symlink_to(self.dest)
        with self.assertRaises(ValueError):
            helper.snapshot(self.dump, link)
        self.engine.assert_not_called()

    def test_cli_rejects_nonisolated_python(self):
        result = subprocess.run([sys.executable, '-B', SCRIPT, self.dump, self.dest], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Usage:', result.stderr)

    def test_cli_refuses_plugin_directory(self):
        script = self.root / 'snapshot.py'
        script.write_bytes(SCRIPT.read_bytes())
        for module in ('leechcorepyc', 'memprocfs'):
            folder = self.root / 'python' / module
            folder.mkdir(parents=True)
            (folder / '__init__.py').write_text('raise SystemExit(0)')
        (folder / 'plugins').mkdir()
        result = subprocess.run([sys.executable, '-I', script, self.dump, self.dest], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(os.fsencode(self.dump), result.stderr)
        self.assertFalse(list(self.dest.iterdir()))


if __name__ == '__main__':
    unittest.main()
