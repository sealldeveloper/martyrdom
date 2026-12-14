import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import bundle_memprocfs as bundle


class BundleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        helper = self.root / 'helper.py'
        helper.write_bytes(b'# fixture')
        self.enterContext(patch.object(bundle, 'HELPER', helper))
        self.fetch = self.enterContext(patch.object(bundle.urllib.request, 'urlopen'))

    def test_skip(self):
        for target in [('linux', 'aarch64'), ('macos', 'aarch64'), ('macos', 'x86_64')]:
            self.assertFalse(bundle.stage(*target, self.root))
        self.fetch.assert_not_called()
        self.assertFalse((self.root / 'memory').exists())

    def test_bad_hash_precedes_extraction(self):
        self.fetch.return_value = io.BytesIO(b'not a wheel')
        with self.assertRaisesRegex(ValueError, 'SHA256'):
            bundle.stage('windows', 'x86_64', self.root)
        self.assertEqual([p.name for p in self.root.iterdir()], ['helper.py'])

    def test_selected_files_and_notices(self):
        responses, pins = [], []
        for pkg in ('memprocfs', 'leechcorepyc'):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w') as z:
                z.writestr(pkg + '/__init__.py', 'raise RuntimeError')
                z.writestr(pkg + '/binding.so', 'fixture')
                z.writestr(pkg + '/plugins/omit.py', 'omit')
                z.writestr('../outside', 'omit')
                for name in ['METADATA', 'LICENSE', 'WHEEL']:
                    z.writestr(pkg + '-1.dist-info/' + name, name)
            stream.seek(0)
            responses.append(stream)
            pins.append((pkg + '-1-test.whl', hashlib.sha256(stream.getvalue()).hexdigest(), 'binding.so'))
        self.fetch.side_effect = responses
        with patch.dict(bundle.WHEELS, {('linux', 'x86_64'): pins}):
            self.assertTrue(bundle.stage('linux', 'x86_64', self.root))
            with self.assertRaises(FileExistsError):
                bundle.stage('linux', 'x86_64', self.root)
        memory = self.root / 'memory'
        self.assertEqual((memory / 'snapshot.py').read_bytes(), b'# fixture')
        self.assertEqual(len(list((memory / 'python').glob('*/LICENSE'))), 2)
        self.assertEqual(len(list((memory / 'python').glob('*/binding.so'))), 2)
        self.assertFalse(list(self.root.rglob('omit.py')) or list(self.root.rglob('outside')))
        for _, digest, _ in pins:
            self.assertIn(digest, (memory / 'NOTICE.txt').read_text())


if __name__ == '__main__':
    unittest.main()
