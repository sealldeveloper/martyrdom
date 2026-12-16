"""Check lossless handling of duplicate Rust build metadata."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ci_metadata


class MetadataTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.meta = self.root / 'libfixture.rmeta'
        self.lib = self.meta.with_suffix('.rlib')
        self.data = bytes(range(128))
        self.meta.write_bytes(self.data)
        self.lib.write_bytes(b'header' + self.data + b'other')

    def test_round_trip_and_timestamp(self):
        stamp = int(self.meta.stat().st_mtime)
        self.assertEqual(ci_metadata.compact(self.root), 1)
        self.assertFalse(self.meta.exists())
        self.assertEqual(ci_metadata.restore(self.root), 1)
        self.assertEqual(self.meta.read_bytes(), self.data)
        self.assertEqual(self.meta.stat().st_mtime, stamp)
        self.assertEqual(ci_metadata.restore(self.root), 0)

    def test_worker_host_and_target_roundtrip(self):
        root = self.root.resolve() / 'workers'
        for folder in (root / 'release/deps', root / 'triple/release/deps'):
            folder.mkdir(parents=True)
            (folder / self.meta.name).write_bytes(self.data)
            (folder / self.lib.name).write_bytes(self.lib.read_bytes())
        self.assertEqual(ci_metadata.worker_metadata(root, ci_metadata.compact), 2)
        self.assertEqual(list(root.rglob('*.rmeta')), [])
        self.assertEqual(ci_metadata.worker_metadata(root, ci_metadata.restore), 2)
        self.assertEqual([p.read_bytes() for p in root.rglob('*.rmeta')], [self.data] * 2)
        self.assertEqual(self.meta.read_bytes(), self.data)

    def test_prefix_only_match_retained(self):
        self.lib.write_bytes(self.data[:64] + b'other')
        self.assertEqual(ci_metadata.compact(self.root), 0)
        self.assertEqual(self.meta.read_bytes(), self.data)

    def test_changed_library_never_publishes_wrong_metadata(self):
        ci_metadata.compact(self.root)
        self.lib.write_bytes(b'x' * 256)
        self.assertEqual(ci_metadata.restore(self.root), 0)
        self.assertFalse(self.meta.exists())

    def test_malformed_index_leaves_metadata_missing_for_cargo(self):
        ci_metadata.compact(self.root)
        index = self.root / 'metadata-v1.json'
        for malformed in ('{', '[]', '{"libfixture.rmeta":[0,"wrong",null,1]}',
                          '{"libfixture.rmeta":[-1,8,"bad",1]}'):
            with self.subTest(malformed=malformed):
                index.write_text(malformed)
                self.assertEqual(ci_metadata.restore(self.root), 0)
                self.assertFalse(self.meta.exists())

    def test_interrupted_restore_can_resume(self):
        other = self.root / 'libother.rmeta'
        other.write_bytes(self.data)
        other.with_suffix('.rlib').write_bytes(self.lib.read_bytes())
        self.assertEqual(ci_metadata.compact(self.root), 2)
        with patch.object(ci_metadata.os, 'utime', side_effect=[None, OSError('interrupted')]):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                ci_metadata.restore(self.root)
        self.assertFalse(any(path.is_dir() for path in self.root.iterdir()))
        self.assertEqual(ci_metadata.restore(self.root), 1)
        for path in (self.meta, other):
            self.assertEqual(path.read_bytes(), self.data)

    def test_existing_metadata_not_overwritten(self):
        ci_metadata.compact(self.root)
        self.meta.write_bytes(b'current')
        self.assertEqual(ci_metadata.restore(self.root), 0)
        self.assertEqual(self.meta.read_bytes(), b'current')
