"""Check lossless handling of duplicate Rust build metadata."""
import os
from pathlib import Path
import subprocess
import sys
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

    def test_only_complete_nonempty_restore_reports_ready(self):
        output = self.root / 'output'
        second = self.root / 'libsecond.rmeta'
        second.write_bytes(self.data)
        second.with_suffix('.rlib').write_bytes(self.data)
        self.assertEqual(ci_metadata.compact(self.root), 2)
        second.with_suffix('.rlib').unlink()
        self.assertEqual(ci_metadata.restore(self.root, output=output), 1)
        self.assertFalse(output.exists())
        self.assertEqual(ci_metadata.compact(self.root), 1)
        self.assertEqual(ci_metadata.restore(self.root, output=output), 1)
        self.assertEqual(output.read_text(), 'restored=1\n')
        self.lib.unlink()
        self.assertEqual(ci_metadata.compact(self.root), 0)
        self.assertEqual(ci_metadata.restore(self.root, output=output), 0)
        self.assertEqual(output.read_text(), 'restored=1\n')

    def test_prefix_match_requires_complete_metadata_at_same_offset(self):
        for content in (self.data[:-1], self.data[:-1] + b'!', self.data[:64] + self.data):
            with self.subTest(size=len(content)):
                self.lib.write_bytes(content)
                self.assertEqual(ci_metadata.compact(self.root), 0)
                self.assertEqual(self.meta.read_bytes(), self.data)
                self.assertEqual(ci_metadata.restore(self.root), 0)

    def test_large_metadata_requires_exact_tail_and_ignores_archive_padding(self):
        data = self.data * 4096 + b'end'
        self.meta.write_bytes(data)
        for position in (262143, 262144, len(data) - 1):
            with self.subTest(position=position):
                changed = bytearray(data)
                changed[position] ^= 1
                self.lib.write_bytes(b'header' + changed + b'padding')
                self.assertEqual(ci_metadata.compact(self.root), 0)
                self.assertEqual(ci_metadata.restore(self.root), 0)
                self.assertEqual(self.meta.read_bytes(), data)
        self.lib.write_bytes(b'header' + data + b'padding')
        self.assertEqual(ci_metadata.compact(self.root), 1)
        self.assertEqual(ci_metadata.restore(self.root), 1)
        self.assertEqual(self.meta.read_bytes(), data)

    def test_round_trip_and_timestamp(self):
        stamp = 1700000000123456789
        os.utime(self.meta, ns=(stamp, stamp))
        stamp = self.meta.stat().st_mtime_ns
        self.assertEqual(ci_metadata.compact(self.root), 1)
        self.assertFalse(self.meta.exists())
        self.assertEqual(ci_metadata.restore(self.root), 1)
        self.assertEqual(self.meta.read_bytes(), self.data)
        self.assertEqual(self.meta.stat().st_mtime_ns, stamp)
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

    def test_actions_cli_keeps_worker_and_gui_roots_separate(self):
        root = self.root.resolve()
        gui = root / 'workspace/.ci-cache/gui'
        temp = root / 'runner'
        env = dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(gui), RUNNER_TEMP=str(temp),
                   GITHUB_OUTPUT=str(root / 'step-output'))
        paths = [gui / 'linux/x86_64/gui/release/deps',
                 temp / 'desktop-cargo/linux/x86_64/workers/release/deps']
        for i, folder in enumerate(paths):
            folder.mkdir(parents=True)
            data = self.data + bytes([i])
            (folder / self.meta.name).write_bytes(data)
            (folder / self.lib.name).write_bytes(b'prefix' + data)
        for i, args in enumerate(([], ['--workers'])):
            for action in ('compact', 'restore'):
                subprocess.run([sys.executable, '-B', ci_metadata.__file__, action, 'x86_64', *args],
                               env=env, check=True, stdout=subprocess.PIPE)
                self.assertEqual((paths[i] / self.meta.name).exists(), action == 'restore')
                self.assertTrue((paths[1 - i] / self.meta.name).exists())
            self.assertEqual((paths[i] / self.meta.name).read_bytes(), self.data + bytes([i]))

        self.assertEqual((root / 'step-output').read_text(), 'restored=1\n')

    def test_macos_worker_roundtrip(self):
        env = dict(os.environ, RUNNER_TEMP=str(self.root.resolve()), GITHUB_OUTPUT='')
        for arch in ('x86_64', 'aarch64'):
            with self.subTest(arch=arch):
                workers = self.root.resolve() / 'desktop-cargo/macos' / arch / 'workers'
                deps = workers / f'{arch}-apple-darwin/release/deps'
                deps.mkdir(parents=True)
                meta = deps / self.meta.name
                meta.write_bytes(self.data)
                (deps / self.lib.name).write_bytes(self.lib.read_bytes())
                for action in ('compact', 'restore'):
                    subprocess.run([sys.executable, '-B', ci_metadata.__file__, action,
                                    arch, '--workers', 'macos'], env=env, check=True)
                    self.assertEqual(meta.exists(), action == 'restore')
                self.assertEqual(meta.read_bytes(), self.data)

    def test_macos_gui_roundtrip_preserves_other_targets(self):
        root = self.root.resolve()
        env = dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(root), GITHUB_OUTPUT='')
        env.pop('RUNNER_TEMP', None)
        for arch in ('x86_64', 'aarch64'):
            deps = root / 'macos' / arch / 'gui/release/deps'
            deps.mkdir(parents=True)
            meta = deps / self.meta.name
            meta.write_bytes(self.data)
            (deps / self.lib.name).write_bytes(self.lib.read_bytes())
            stamp = meta.stat().st_mtime_ns
            for action in ('compact', 'restore'):
                subprocess.run([sys.executable, '-B', ci_metadata.__file__, action, arch, 'macos'],
                               env=env, check=True, stdout=subprocess.PIPE)
                self.assertEqual(meta.exists(), action == 'restore')
                self.assertTrue(self.meta.exists())
            self.assertEqual(meta.read_bytes(), self.data)
            self.assertEqual(meta.stat().st_mtime_ns, stamp)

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

    def test_parallel_read_failure_leaves_all_metadata_intact(self):
        for i in range(40):
            path = self.root / f'libfixture{i}.rmeta'
            path.write_bytes(self.data)
            path.with_suffix('.rlib').write_bytes(b'header' + self.data)
        before = {path: path.read_bytes() for path in self.root.iterdir()}
        read = Path.read_bytes

        def interrupt(path):
            if path.name == 'libfixture20.rmeta':
                raise OSError('interrupted')
            return read(path)

        with patch.object(Path, 'read_bytes', interrupt):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                ci_metadata.compact(self.root)
        self.assertEqual(before, {path: path.read_bytes() for path in self.root.iterdir()})

    def test_parallel_restore_resumes_after_one_write_fails(self):
        expected = {self.meta: self.data}
        for i in range(40):
            path = self.root / f'libfixture{i}.rmeta'
            data = self.data + bytes([i])
            expected[path] = data
            path.write_bytes(data)
            path.with_suffix('.rlib').write_bytes(b'header' + data)
        self.assertEqual(ci_metadata.compact(self.root), len(expected))
        utime = ci_metadata.os.utime

        def interrupt(path, *, ns):
            if path.name == 'libfixture10.rmeta':
                raise OSError('interrupted')
            utime(path, ns=ns)

        with patch.object(ci_metadata.os, 'utime', side_effect=interrupt):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                ci_metadata.restore(self.root)
        self.assertFalse(any(path.is_dir() for path in self.root.iterdir()))
        # The executor may cancel queued writes after the first error.
        missing = sum(not path.exists() for path in expected)
        self.assertGreaterEqual(missing, 1)
        self.assertEqual(ci_metadata.restore(self.root), missing)
        for path, data in expected.items():
            self.assertEqual(path.read_bytes(), data)

    def test_existing_metadata_not_overwritten(self):
        ci_metadata.compact(self.root)
        self.meta.write_bytes(b'current')
        self.assertEqual(ci_metadata.restore(self.root), 0)
        self.assertEqual(self.meta.read_bytes(), b'current')
