import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import stage_original_file as staging


@unittest.skipUnless(sys.platform == "linux", "requires Linux no-atime/no-replace semantics")
class StageOriginalFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "original.eml"
        self.payload = b"Subject: synthetic\r\n\r\nBODY-BYTES-ARE-READ\x00\xff"
        self.source.write_bytes(self.payload)
        os.utime(self.source, ns=(1_000_000_000, 2_000_000_000))
        self.destination = self.root / "private" / "copy.eml"
        self.manifest = self.root / "reports" / "manifest.json"

    def stage(self, **kwargs):
        return staging.stage_file(self.source, self.destination, self.manifest, **kwargs)

    def assert_no_partials(self):
        for directory in (self.destination.parent, self.manifest.parent):
            if directory.exists() and not directory.is_symlink():
                self.assertFalse(list(directory.glob(".stage-original-*")))

    def test_streaming_hash_privacy_and_original_atime_are_preserved(self):
        self.payload = b"q" * (staging.CHUNK_BYTES + 79)
        self.source.write_bytes(self.payload)
        os.utime(self.source, ns=(1_000_000_000, 2_000_000_000))
        before = staging._snapshot(self.source.stat())
        real_read, real_open = os.read, os.open
        sizes, original_flags = [], []

        def bounded_read(fd, size):
            sizes.append(size)
            self.assertLessEqual(size, staging.CHUNK_BYTES)
            return real_read(fd, size)

        def record_open(path, flags, *args, **kwargs):
            if path == self.source.name:
                original_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(staging.os, "read", side_effect=bounded_read), \
                mock.patch.object(staging.os, "open", side_effect=record_open), \
                mock.patch.object(staging.os, "link", side_effect=AssertionError("hardlinks forbidden")), \
                mock.patch.object(staging.os, "scandir", side_effect=AssertionError("sibling enumeration forbidden")):
            result = self.stage()
        self.assertEqual(staging._snapshot(self.source.stat()), before)
        self.assertTrue(original_flags and all(flag & os.O_NOATIME and flag & os.O_NOFOLLOW for flag in original_flags))
        self.assertGreater(len(sizes), 3)
        self.assertEqual(result["sourceSha256"], hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(result["sourceSha256"], result["copySha256"])
        self.assertEqual(result["bytes"], len(self.payload))
        self.assertEqual(self.destination.read_bytes(), self.payload)
        self.assertNotEqual(staging._identity(self.source.stat()), staging._identity(self.destination.stat()))
        for parent in (self.destination.parent, self.manifest.parent):
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
        for path in (self.destination, self.manifest):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.stat().st_nlink, 1)
        report = json.loads(self.manifest.read_text())
        self.assertEqual(report, result)
        self.assertIn("all body bytes", report["readScope"])
        self.assert_no_partials()

    def test_source_and_configured_bounds_fail_before_body_read(self):
        with mock.patch.object(staging.os, "read", side_effect=AssertionError("must not read oversized source")):
            with self.assertRaises(staging.StagingError):
                self.stage(max_bytes=len(self.payload) - 1)
            with self.assertRaises(staging.StagingError):
                self.stage(max_bytes=staging.MAX_BYTES + 1)
        self.assertFalse(self.destination.exists())
        self.assertFalse(self.manifest.exists())

    def test_noatime_permission_failure_has_no_fallback(self):
        real_open = os.open
        attempts = []

        def denied(path, flags, *args, **kwargs):
            if path == self.source.name:
                attempts.append(flags)
                raise PermissionError("synthetic O_NOATIME denial")
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(staging.os, "open", side_effect=denied):
            with self.assertRaises(PermissionError):
                self.stage()
        self.assertEqual(len(attempts), 1)
        self.assertTrue(attempts[0] & os.O_NOATIME)
        self.assertFalse(self.destination.exists())

    def test_missing_linux_noatime_support_fails_closed(self):
        with mock.patch.object(staging.sys, "platform", "not-linux"):
            with self.assertRaises(staging.StagingError):
                self.stage()

    def test_source_must_be_owned_regular_file(self):
        with mock.patch.object(staging.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(staging.StagingError):
                self.stage()
        self.source.unlink()
        os.mkfifo(self.source)
        with self.assertRaises(staging.StagingError):
            self.stage()

    def test_all_path_components_and_final_symlinks_are_rejected(self):
        for target in ("source-file", "source-parent", "destination-file", "destination-parent", "manifest-file", "manifest-parent"):
            with self.subTest(target=target), tempfile.TemporaryDirectory(dir=self.root) as name:
                base = Path(name)
                source, destination, manifest = self.source, base / "dest" / "copy", base / "report" / "manifest"
                if target == "source-file":
                    source = base / "source-link"
                    source.symlink_to(self.source)
                elif target == "source-parent":
                    (base / "source-link").symlink_to(self.root, target_is_directory=True)
                    source = base / "source-link" / self.source.name
                elif target.endswith("parent"):
                    real = base / "real"
                    real.mkdir(mode=0o700)
                    link = destination.parent if target == "destination-parent" else manifest.parent
                    link.symlink_to(real, target_is_directory=True)
                else:
                    link = destination if target == "destination-file" else manifest
                    link.parent.mkdir(mode=0o700)
                    link.symlink_to(self.source)
                with self.assertRaises((OSError, staging.StagingError)):
                    staging.stage_file(source, destination, manifest, verify_existing=True)

    def test_existing_parent_must_be_private(self):
        self.destination.parent.mkdir(mode=0o755)
        with self.assertRaises(staging.StagingError):
            self.stage()
        self.assert_no_partials()

    def test_existing_different_copy_and_existing_manifest_are_never_overwritten(self):
        self.destination.parent.mkdir(mode=0o700)
        self.destination.write_bytes(b"foreign")
        self.destination.chmod(0o600)
        for verify in (False, True):
            with self.subTest(verify=verify), self.assertRaises((FileExistsError, staging.StagingError)):
                self.stage(verify_existing=verify)
        self.assertEqual(self.destination.read_bytes(), b"foreign")
        self.destination.unlink()
        self.manifest.parent.mkdir(mode=0o700, exist_ok=True)
        self.manifest.write_bytes(b"existing manifest")
        with self.assertRaises(FileExistsError):
            self.stage()
        self.assertEqual(self.manifest.read_bytes(), b"existing manifest")
        self.assert_no_partials()

    def test_identical_existing_copy_is_verified_without_replacing_inode(self):
        self.destination.parent.mkdir(mode=0o700)
        self.destination.write_bytes(self.payload)
        self.destination.chmod(0o600)
        before = staging._snapshot(self.destination.stat())
        result = self.stage(verify_existing=True)
        self.assertTrue(result["verifiedExisting"])
        self.assertEqual(staging._snapshot(self.destination.stat()), before)
        self.assert_no_partials()

    def test_existing_hardlink_to_original_is_not_a_staged_copy(self):
        self.source.chmod(0o600)
        self.destination.parent.mkdir(mode=0o700)
        os.link(self.source, self.destination)
        with self.assertRaises(staging.StagingError):
            self.stage(verify_existing=True)
        self.assertFalse(self.manifest.exists())
        self.assertEqual(self.destination.stat().st_ino, self.source.stat().st_ino)

    def test_source_metadata_change_and_copy_hash_mismatch_clean_partials(self):
        real_stream = staging._stream
        for changed in ("mtime", "atime", "size", "copy-hash"):
            with self.subTest(changed=changed):
                original = self.source.stat()

                def interfere(fd, maximum, output=None):
                    digest, length = real_stream(fd, maximum, output)
                    if output is not None:
                        if changed == "size":
                            with self.source.open("ab") as stream:
                                stream.write(b"growth")
                        elif changed != "copy-hash":
                            atime = original.st_atime_ns + 100 if changed == "atime" else original.st_atime_ns
                            mtime = original.st_mtime_ns + 100 if changed == "mtime" else original.st_mtime_ns
                            os.utime(self.source, ns=(atime, mtime))
                    elif changed == "copy-hash":
                        digest = "0" * 64
                    return digest, length

                with mock.patch.object(staging, "_stream", side_effect=interfere):
                    with self.assertRaises(staging.StagingError):
                        self.stage()
                self.assertFalse(self.destination.exists())
                self.assertFalse(self.manifest.exists())
                self.assert_no_partials()
                self.source.write_bytes(self.payload)
                os.utime(self.source, ns=(1_000_000_000, 2_000_000_000))

    def test_atomic_publish_races_preserve_foreign_files_and_clean_own_copy(self):
        real_publish = staging._publish
        for race in ("destination", "manifest"):
            with self.subTest(race=race):
                def publish(parent, temporary, destination):
                    target = self.destination.name if race == "destination" else self.manifest.name
                    if destination == target:
                        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
                        os.write(fd, b"raced foreign file")
                        os.close(fd)
                    real_publish(parent, temporary, destination)

                with mock.patch.object(staging, "_publish", side_effect=publish):
                    with self.assertRaises(FileExistsError):
                        self.stage()
                foreign = self.destination if race == "destination" else self.manifest
                self.assertEqual(foreign.read_bytes(), b"raced foreign file")
                other = self.manifest if race == "destination" else self.destination
                self.assertFalse(other.exists())
                self.assert_no_partials()
                foreign.unlink()

    def test_directory_swap_is_detected_and_partial_cleanup_uses_held_fd(self):
        self.destination.parent.mkdir(mode=0o700)
        moved = self.root / "moved-private"
        real_stream = staging._stream
        changed = False

        def swap(fd, maximum, output=None):
            nonlocal changed
            result = real_stream(fd, maximum, output)
            if output is not None and not changed:
                changed = True
                self.destination.parent.rename(moved)
                self.destination.parent.symlink_to(moved, target_is_directory=True)
            return result

        with mock.patch.object(staging, "_stream", side_effect=swap):
            with self.assertRaises(staging.StagingError):
                self.stage()
        self.assertEqual(list(moved.iterdir()), [])
        self.assertTrue(self.destination.parent.is_symlink())
        self.assertFalse(self.manifest.exists())

    def test_postpublication_source_change_rolls_back_owned_publications(self):
        real_publish = staging._publish

        def publish(parent, temporary, name):
            real_publish(parent, temporary, name)
            if name == self.manifest.name:
                current = self.source.stat()
                os.utime(self.source, ns=(current.st_atime_ns, current.st_mtime_ns + 100))

        with mock.patch.object(staging, "_publish", side_effect=publish):
            with self.assertRaises(staging.StagingError):
                self.stage()
        self.assertFalse(self.destination.exists())
        self.assertFalse(self.manifest.exists())
        self.assert_no_partials()

    def test_missing_atomic_nooverwrite_support_fails_closed(self):
        with mock.patch.object(staging.ctypes, "CDLL", return_value=object()):
            with self.assertRaises(staging.StagingError):
                self.stage()
        self.assertFalse(self.destination.exists())
        self.assertFalse(self.manifest.exists())
        self.assert_no_partials()

    def test_final_filename_resembling_temporary_prefix_is_not_removed(self):
        self.destination = self.destination.with_name(".stage-original-explicit-copy")
        self.stage()
        self.assertEqual(self.destination.read_bytes(), self.payload)

    def test_parent_traversal_is_rejected(self):
        with self.assertRaises(staging.StagingError):
            self.source = self.root / ".." / self.root.name / "original.eml"
            self.stage()


if __name__ == "__main__":
    unittest.main()
