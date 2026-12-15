"""Exercise release cache selection in disposable trees only."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import ci_trim


class TrimTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.release = self.root / 'linux/x86_64/gui/release'
        self.folder = self.release / 'build/libduckdb-sys-123/out'
        self.folder.mkdir(parents=True)

    def test_incomplete_restore_only_discards_selected_target(self):
        root = self.root / '.ci-cache/gui'
        target = root / 'linux/x86_64/gui'
        other = root / 'linux/aarch64/gui'
        other.mkdir(parents=True)
        target.mkdir(parents=True)
        (target / 'partial.rlib').touch()
        for _ in range(2):  # interrupted extraction, then an ordinary cold miss
            ci_trim.discard_incomplete_gui(self.root, root, 'linux', 'x86_64')
            self.assertFalse(target.exists())
            self.assertTrue(other.is_dir())
            self.assertTrue(self.release.exists())

    def test_incomplete_worker_restore_is_scoped_and_repeatable(self):
        parent = self.root / 'desktop-cargo/linux/x86_64'
        target = parent / 'workers'
        target.mkdir(parents=True)
        (target / 'partial.rlib').touch()
        sibling = parent / 'gui'
        sibling.mkdir()
        for _ in range(2):
            ci_trim.discard_target(self.root, 'linux', 'x86_64', workers=True)
            self.assertFalse(target.exists())
            self.assertTrue(sibling.is_dir())
        target.symlink_to(sibling, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, 'Unexpected link'):
            ci_trim.discard_target(self.root, 'linux', 'x86_64', workers=True)
        self.assertTrue(sibling.is_dir())

    def test_discard_refuses_unexpected_root_and_linked_parent(self):
        with self.assertRaises(RuntimeError):
            ci_trim.discard_incomplete_gui(self.root, self.root, 'linux', 'x86_64')
        root = self.root / '.ci-cache/gui'
        root.mkdir(parents=True)
        (root / 'linux').symlink_to(self.root / 'linux', target_is_directory=True)
        with self.assertRaises(RuntimeError):
            ci_trim.discard_incomplete_gui(self.root, root, 'linux', 'x86_64')
        self.assertTrue(self.release.exists())

    def test_local_outputs_removed_without_touching_dependencies(self):
        local = ['martyrdom-desktop.exe', 'martyrdom_desktop.pdb', 'libmartyrdom_tsk_worker.rlib',
                 'libmartyrdom_tsk_worker.d', 'deps/libmartyrdom_api-abc.rlib',
                 'deps/martyrdom_desktop-abc.d', '.fingerprint/martyrdom-api-abc/file',
                 'build/martyrdom-abc/file']
        keep = ['deps/libother.rlib', '.fingerprint/other-abc/file', 'build/other/out/file']
        for name in local + keep:
            file = self.release / name
            file.parent.mkdir(exist_ok=True, parents=True)
            file.touch()
        ci_trim.trim(self.root, 'linux', 'x86_64')
        self.assertFalse(any((self.release / name).exists() for name in local))
        self.assertTrue(all((self.release / name).exists() for name in keep))

    @unittest.skipUnless(shutil.which('ar'), 'requires archiver')
    def test_only_archived_objects_are_removed(self):
        for name in ('used.o', 'other.o'):
            (self.folder / name).write_bytes(b'object')
        subprocess.run(['ar', 'rc', 'fixture.a', 'used.o'], cwd=self.folder, check=True)
        ci_trim.trim(self.root, 'linux', 'x86_64')
        self.assertFalse((self.folder / 'used.o').exists())
        self.assertTrue((self.folder / 'other.o').exists())
        self.assertTrue((self.folder / 'fixture.a').exists())

    @unittest.skipUnless(shutil.which('ar'), 'requires archiver')
    def test_modern_duckdb_objects_are_trimmed_without_changing_archive(self):
        folder = self.release / 'build/libduckdb-sys/0123456789abcdef/out'
        folder.mkdir(parents=True)
        (folder / 'used.o').write_bytes(b'object')
        (folder / 'keep.o').write_bytes(b'other object')
        subprocess.run(['ar', 'rc', 'fixture.a', 'used.o'], cwd=folder, check=True)
        archive = (folder / 'fixture.a').read_bytes()
        ci_trim.trim(self.root, 'linux', 'x86_64')
        self.assertFalse((folder / 'used.o').exists())
        self.assertTrue((folder / 'keep.o').exists())
        self.assertEqual((folder / 'fixture.a').read_bytes(), archive)

    def test_linked_dependencies_are_not_traversed_for_removal(self):
        outside = self.root / 'libmartyrdom_api-abc.rlib'
        outside.touch()
        (self.release / 'deps').symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, 'Unexpected link'):
            ci_trim.trim(self.root, 'linux', 'x86_64')
        self.assertTrue(outside.exists())

    def test_local_removal_rejects_linked_parents_even_without_matches(self):
        for name in ('deps', '.fingerprint', 'build'):
            with self.subTest(parent=name):
                release = self.root / ('test-' + name) / 'release'
                release.mkdir(parents=True)
                outside = self.root / ('outside-' + name)
                outside.mkdir()
                (outside / 'keep').write_bytes(b'not a first-party match')
                (release / name).symlink_to(outside, target_is_directory=True)
                with self.assertRaisesRegex(RuntimeError, 'Unexpected link'):
                    ci_trim.remove_local(release)
                self.assertEqual((outside / 'keep').read_bytes(), b'not a first-party match')

    def test_windows_keeps_native_objects_and_removes_local_symbols(self):
        release = self.root / 'windows/aarch64/gui/release'
        folder = release / 'build/libduckdb-sys-123/out'
        folder.mkdir(parents=True)
        for name in ('duckdb.lib', 'used.obj'):
            (folder / name).touch()
        (release / 'deps').mkdir()
        symbols = release / 'deps/martyrdom_desktop-abc.pdb'
        symbols.touch()
        ci_trim.trim(self.root, 'windows', 'aarch64')
        self.assertFalse(symbols.exists())
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ['duckdb.lib', 'used.obj'])

    def test_worker_cache_removes_local_outputs_in_both_profiles(self):
        target = self.root / 'desktop-cargo/linux/x86_64/workers'
        for profile in ('release', 'x86_64-unknown-linux-gnu/release'):
            for name in ('martyrdom-alpha', 'martyrdom-alpha.d', 'deps/martyrdom_alpha-abc.exe',
                         'deps/libmartyrdom_core-abc.rlib', '.fingerprint/martyrdom-alpha-abc/file',
                         'deps/libserde-abc.rlib'):
                path = target / profile / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
        ci_trim.trim_workers(self.root, 'linux', 'x86_64')
        self.assertEqual([p.name for p in target.rglob('*') if p.is_file()], ['libserde-abc.rlib'] * 2)
        self.assertTrue(self.folder.exists())

    def test_thin_archive_keeps_objects(self):
        (self.folder / 'thin.a').write_bytes(b'!<thin>\n')
        (self.folder / 'used.o').touch()
        ci_trim.trim(self.root, 'linux', 'x86_64')
        self.assertTrue((self.folder / 'used.o').exists())
