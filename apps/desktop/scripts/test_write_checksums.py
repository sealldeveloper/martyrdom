"""Disposable checks for final-package checksum publication."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from write_checksums import write_checksums


class ChecksumTests(unittest.TestCase):
    def test_sorted_hashes_preserve_package_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            dist = Path(temporary)
            payloads = {'z.zip': b'zip\x00data', 'a package.tar.gz': bytes(range(256))}
            for name, data in payloads.items():
                (dist / name).write_bytes(data)
            manifest = write_checksums(dist)
            expected = ''.join(f'{hashlib.sha256(payloads[name]).hexdigest()}  {name}\n'
                               for name in sorted(payloads))
            self.assertEqual(manifest.read_bytes(), expected.encode())
            for name, data in payloads.items():
                self.assertEqual((dist / name).read_bytes(), data)
            with self.assertRaisesRegex(ValueError, 'replace existing'):
                write_checksums(dist)
            self.assertEqual(manifest.read_bytes(), expected.encode())

    def test_empty_or_nonfile_inputs_never_publish_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            dist = Path(temporary)
            with self.assertRaisesRegex(ValueError, 'No distribution'):
                write_checksums(dist)
            (dist / 'directory').mkdir()
            with self.assertRaisesRegex(ValueError, 'regular distribution file'):
                write_checksums(dist)
            self.assertFalse((dist / 'SHA256SUMS').exists())

    def test_failed_hash_never_publishes_partial_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            dist = Path(temporary)
            (dist / 'a.zip').write_bytes(b'valid')
            (dist / 'b.zip').write_bytes(b'valid')
            with patch('write_checksums.hashlib.file_digest',
                       side_effect=[hashlib.sha256(b'valid'), OSError('read failure')]):
                with self.assertRaisesRegex(OSError, 'read failure'):
                    write_checksums(dist)
            self.assertFalse((dist / 'SHA256SUMS').exists())

    @unittest.skipUnless(os.name == 'posix', 'requires POSIX filename semantics')
    def test_unsupported_checksum_filename(self):
        with tempfile.TemporaryDirectory() as temporary:
            dist = Path(temporary)
            (dist / 'invalid\\name').write_bytes(b'invalid')
            with self.assertRaisesRegex(ValueError, 'Unsupported checksum filename'):
                write_checksums(dist)
            self.assertFalse((dist / 'SHA256SUMS').exists())

    @unittest.skipUnless(os.name == 'posix', 'requires unprivileged symlinks')
    def test_symlinks_are_not_hashed_or_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dist = root / 'dist'
            dist.mkdir()
            original = root / 'original'
            original.write_bytes(b'outside')
            link = dist / 'package.zip'
            link.symlink_to(original)
            with self.assertRaisesRegex(ValueError, 'regular distribution file'):
                write_checksums(dist)
            link.unlink()
            (dist / 'SHA256SUMS').symlink_to(original)
            with self.assertRaisesRegex(ValueError, 'replace existing'):
                write_checksums(dist)
            self.assertEqual(original.read_bytes(), b'outside')

    def test_workflow_hashes_only_successful_builds_before_upload(self):
        workflow = (Path(__file__).resolve().parents[3] /
                    '.github/workflows/build-artifacts.yml').read_text()
        step = workflow.split('      - name: Write distribution checksums\n', 1)[1].split('\n      - ', 1)[0]
        self.assertNotIn('always()', step)
        self.assertIn('test_write_checksums', step)
        self.assertIn('write_checksums.py dist', step)
        self.assertLess(workflow.index('      - name: Write distribution checksums'),
                        workflow.index('      - uses: actions/upload-artifact@v4'))


if __name__ == '__main__':
    unittest.main()
