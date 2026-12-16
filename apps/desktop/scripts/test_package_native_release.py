"""Isolated synthetic resource fixtures; never builds or touches case evidence."""

import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import package_native_release as package


def binary_header(platform, arch="x86_64"):
    data = bytearray(512)
    if platform == "linux":
        data[:6] = b"\x7fELF\x02\x01"
        data[18:20] = (62 if arch == "x86_64" else 183).to_bytes(2, "little")
    elif platform == "windows":
        data[:2] = b"MZ"
        data[0x3c:0x40] = (128).to_bytes(4, "little")
        data[128:132] = b"PE\0\0"
        data[132:134] = (0x8664 if arch == "x86_64" else 0xaa64).to_bytes(2, "little")
    else:
        data[:4] = b"\xcf\xfa\xed\xfe"
        data[4:8] = (0x01000007 if arch == "x86_64" else 0x0100000c).to_bytes(4, "little")
    return bytes(data)


class NativePackagingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # On macOS the system temp directory may be reached via /var -> /private/var.
        root = Path(self.tmp.name).resolve(strict=True)
        self.app = root / "martyrdom-desktop"
        self.app.write_bytes(b"synthetic native GUI")
        self.app.chmod(0o755)
        self.catalog = root / "catalog"
        self.catalog.mkdir()
        self.workers = root / "workers"
        self.workers.mkdir()
        self.output = root / "dist"
        self.add_resource("alpha", "martyrdom-alpha")
        self.add_resource("beta", "martyrdom-beta")

    def add_resource(self, name, program):
        directory = self.catalog / name
        directory.mkdir()
        manifest = {
            "protocol": "martyrdom.plugin/v1", "id": f"org.martyrdom.{name}",
            "name": name, "version": "0.1.0", "license": "Apache-2.0",
            "executable": [program], "mode": "file", "selectors": [{"extension": "txt"}],
            "outputs": [f"org.martyrdom.{name}.result"], "network": False,
            "limits": {"memoryMb": 64, "timeoutSeconds": 30, "maxOutputMb": 1},
        }
        (directory / "technique.json").write_text(json.dumps(manifest))
        worker = self.workers / program
        worker.write_bytes(b"synthetic worker for " + name.encode())
        worker.chmod(0o751)

    def stage(self, platform="linux", output=None, app=None, catalog=None, workers=None, count=2):
        return package.stage(app or self.app, catalog or self.catalog, workers or self.workers,
                             output or self.output, platform, count, fixture_catalog=True)

    def test_linux_relocated_layout_audit_and_executable_bits(self):
        result = self.stage()
        self.assertEqual(result["worker_count"], 2)
        self.assertFalse(result["releasable"])
        self.assertTrue(result["fixture_catalog"])
        self.assertFalse(result["production_worker_count_verified"])
        if os.name == "posix":
            self.assertTrue((self.output / "bin/martyrdom-desktop").stat().st_mode & 0o111)
            self.assertEqual((self.output / "bin/martyrdom-alpha").stat().st_mode & 0o111, 0o111)
        self.assertTrue((self.output / "share/martyrdom/techniques/alpha/technique.json").is_file())
        self.assertEqual(sorted(p.name for p in (self.output / "bin").iterdir()),
                         ["martyrdom-alpha", "martyrdom-beta", "martyrdom-desktop"])
        # Verify the result is independently auditable after relocation.
        moved = self.output.parent / "relocated"
        self.output.rename(moved)
        report = package.auditor.audit(moved / "bin/martyrdom-desktop",
                                       moved / "share/martyrdom/techniques", moved / "bin", "linux")
        self.assertTrue(report["resource_audit_passed"], report["blockers"])

    def test_count_override_requires_explicit_fixture_flag(self):
        with self.assertRaisesRegex(package.PackagingError, "fixture_catalog"):
            package.stage(self.app, self.catalog, self.workers, self.output, "linux", 2)
        self.assertFalse(self.output.exists())

    def test_copy_time_source_change_fails_and_cleans_staging(self):
        original_copy = package.shutil.copy2
        victim = self.workers / "martyrdom-beta"

        def change_after_copy(source, destination, **kwargs):
            original_copy(source, destination, **kwargs)
            if source == victim:
                victim.write_bytes(b"changed during copy")

        with patch.object(package.shutil, "copy2", side_effect=change_after_copy):
            with self.assertRaisesRegex(package.PackagingError, "changed during copying"):
                self.stage()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.output.parent.glob(".dist.stage-*")), [])

    def symlink(self, link, target, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except OSError as error:
            if getattr(error, "winerror", None) == 1314:
                self.skipTest("runner lacks Windows symlink privilege")
            raise

    def test_repeated_fingerprints_recheck_contents_and_ancestors(self):
        source = self.workers / 'sample'
        source.write_bytes(b'one')
        first = package.fingerprint(source)
        source.write_bytes(b'two')
        self.assertNotEqual(first[-1], package.fingerprint(source)[-1])
        moved = self.workers.rename(self.workers.with_name('moved'))
        self.symlink(self.workers, moved, directory=True)
        with self.assertRaisesRegex(package.PackagingError, 'symlink forbidden'):
            package.fingerprint(source)

    def test_copy_time_symlink_substitution_fails(self):
        original_copy = package.shutil.copy2
        victim = self.workers / "martyrdom-beta"

        def replace_before_copy(source, destination, **kwargs):
            if source == victim:
                victim.unlink()
                self.symlink(victim, self.workers / "martyrdom-alpha")
            original_copy(source, destination, **kwargs)

        with patch.object(package.shutil, "copy2", side_effect=replace_before_copy):
            with self.assertRaisesRegex(package.PackagingError, "symlink forbidden"):
                self.stage()
        self.assertFalse(self.output.exists())

    def test_checkout_catalog_metadata_is_not_copied(self):
        (self.catalog / "README.md").write_text("synthetic metadata")
        (self.catalog / "manifest.schema.json").write_text("{}")
        self.stage()
        self.assertFalse((self.output / "share/martyrdom/techniques/README.md").exists())
        self.assertFalse((self.output / "share/martyrdom/techniques/manifest.schema.json").exists())

    def test_missing_worker_and_manifest_count_fail_before_publish(self):
        (self.workers / "martyrdom-beta").unlink()
        with self.assertRaisesRegex(package.PackagingError, "missing/inaccessible"):
            self.stage()
        self.assertFalse(self.output.exists())
        (self.catalog / "beta/technique.json").unlink()
        with self.assertRaisesRegex(package.PackagingError, "missing/inaccessible"):
            self.stage()
        (self.catalog / "beta").rmdir()
        with self.assertRaisesRegex(package.PackagingError, "expected 2"):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_traversal(self):
        with self.assertRaisesRegex(package.PackagingError, "absolute path without"):
            self.stage(catalog=self.catalog.parent / "elsewhere/../catalog")

    def test_symlink_inputs_output(self):
        root = self.catalog.parent
        manifest = self.catalog / "alpha/technique.json"
        original_manifest = manifest.read_bytes()
        manifest.unlink()
        self.symlink(manifest, self.catalog / "beta/technique.json")
        with self.assertRaisesRegex(package.PackagingError, "symlink forbidden"):
            self.stage()
        manifest.unlink()
        manifest.write_bytes(original_manifest)
        # Fail if a worker is a link, even when it resolves to a regular file.
        source = self.workers / "martyrdom-alpha"
        source.unlink()
        self.symlink(source, self.workers / "martyrdom-beta")
        with self.assertRaisesRegex(package.PackagingError, "symlink forbidden"):
            self.stage()
        self.assertFalse(self.output.exists())
        self.symlink(self.output, root / "innocent")
        with self.assertRaisesRegex(package.PackagingError, "clobber"):
            self.stage()
        self.assertTrue(self.output.is_symlink())
        linked_parent = root / "linked-parent"
        self.symlink(linked_parent, root, directory=True)
        with self.assertRaisesRegex(package.PackagingError, "symlink forbidden"):
            self.stage(output=linked_parent / "new-dist")

    def test_duplicate_worker_casefold_and_server_exclusion(self):
        manifest = self.catalog / "beta/technique.json"
        data = json.loads(manifest.read_text())
        data["executable"] = ["martyrdom-alpha"]
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(package.PackagingError, "duplicate/colliding"):
            self.stage()
        data["executable"] = ["martyrdom-api"]
        manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(package.PackagingError, "not a technique worker"):
            self.stage()
        self.assertFalse(self.output.exists())

    def test_no_clobber_existing_directory_or_file(self):
        self.output.mkdir()
        marker = self.output / "keep"
        marker.write_text("untouched")
        with self.assertRaisesRegex(package.PackagingError, "clobber"):
            self.stage()
        self.assertEqual(marker.read_text(), "untouched")
        self.output.rename(self.output.parent / "old-dist")
        self.output.write_text("untouched")
        with self.assertRaisesRegex(package.PackagingError, "clobber"):
            self.stage()
        self.assertEqual(self.output.read_text(), "untouched")

    def test_concurrent_output_creation_does_not_replace(self):
        publish = package.publish_no_replace

        def competing_job(source, destination):
            destination.mkdir()
            (destination / "keep").write_text("other release")
            publish(source, destination)

        with patch.object(package, "publish_no_replace", side_effect=competing_job):
            with self.assertRaises(OSError):
                self.stage()
        self.assertEqual((self.output / "keep").read_text(), "other release")
        self.assertEqual(list(self.output.parent.glob(".dist.stage-*")), [])

    def test_windows_directory_layout(self):
        self.output = self.output.parent / "Martyrdom Release Ω"
        app = self.app.with_suffix(".EXE")
        self.app.rename(app)
        for worker in list(self.workers.iterdir()):
            worker.rename(worker.with_suffix(".exe"))
        result = self.stage(platform="windows", app=app)
        self.assertTrue(result["resource_audit_passed"])
        self.assertTrue((self.output / "martyrdom-desktop.exe").is_file())
        self.assertTrue((self.output / "martyrdom-alpha.exe").is_file())
        self.assertTrue((self.output / "techniques/beta/technique.json").is_file())

    def test_macos_minimal_app_layout_not_signature(self):
        app = self.output.parent / "Martyrdom.app"
        result = self.stage(platform="macos", output=app)
        self.assertTrue(result["resource_audit_passed"])
        self.assertTrue((app / "Contents/MacOS/martyrdom-beta").is_file())
        self.assertTrue((app / "Contents/Resources/techniques/alpha/technique.json").is_file())
        info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        self.assertEqual(info["CFBundleExecutable"], "martyrdom-desktop")
        self.assertEqual(info["CFBundlePackageType"], "APPL")
        self.assertEqual(info["CFBundleInfoDictionaryVersion"], "6.0")
        self.assertTrue(info["NSHighResolutionCapable"])
        binary = app / "Contents/MacOS" / info["CFBundleExecutable"]
        catalog = app / "Contents/Resources/techniques"
        self.assertTrue(package.auditor.audit(binary, catalog, None, "macos")["resource_audit_passed"])
        info["CFBundleExecutable"] = "wrong-name"
        for raw in (plistlib.dumps(info), b"not a plist"):
            (app / "Contents/Info.plist").write_bytes(raw)
            report = package.auditor.audit(binary, catalog, None, "macos")
            self.assertFalse(report["resource_audit_passed"])
            self.assertIn("Info.plist", " ".join(report["blockers"]))
        with self.assertRaisesRegex(package.PackagingError, r"\.app"):
            self.stage(platform="macos")

    def test_failed_staged_audit_cleans_scratch(self):
        with patch.object(package.auditor, "audit", return_value={"resource_audit_passed": False,
                                                                     "counts": {}, "blockers": ["synthetic failure"]}):
            with self.assertRaisesRegex(package.PackagingError, "synthetic failure"):
                self.stage()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.output.parent.glob(".dist.stage-*")), [])

    def test_native_headers_require_matching_platform_and_architecture(self):
        for platform in ("linux", "windows", "macos"):
            for arch in ("x86_64", "aarch64"):
                with self.subTest(platform=platform, arch=arch):
                    self.app.write_bytes(binary_header(platform, arch))
                    self.assertEqual(package.native_arch(self.app, platform), arch)
                    for other in ({"linux", "windows", "macos"} - {platform}):
                        with self.assertRaisesRegex(package.PackagingError, "not native"):
                            package.native_arch(self.app, other)
        self.app.write_bytes(b"bad binary" + bytes(503))
        with self.assertRaisesRegex(package.PackagingError, "not native"):
            package.native_arch(self.app, "linux")

    def test_full_count_production_stage_rejects_wrong_machine_without_publishing(self):
        for index in range(package.EXPECTED_WORKERS - 2):
            self.add_resource(f"worker-{index:02d}", f"martyrdom-worker-{index:02d}")
        self.app.write_bytes(binary_header("linux"))
        for worker in self.workers.iterdir():
            worker.write_bytes(binary_header("linux"))
        wrong = self.workers / "martyrdom-beta"
        wrong.write_bytes(binary_header("linux", "aarch64"))
        with self.assertRaisesRegex(package.PackagingError, "architecture mismatch"):
            package.stage(self.app, self.catalog, self.workers, self.output, "linux")
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.output.parent.glob(".dist.stage-*")), [])
        wrong.write_bytes(binary_header("linux"))
        result = package.stage(self.app, self.catalog, self.workers, self.output, "linux")
        self.assertEqual(result["worker_count"], package.EXPECTED_WORKERS)
        self.assertTrue(result["production_worker_count_verified"])
        self.assertFalse(result["releasable"])

    def test_default_requires_full_catalog(self):
        with self.assertRaisesRegex(package.PackagingError, f"expected {package.EXPECTED_WORKERS}"):
            package.stage(self.app, self.catalog, self.workers, self.output, "linux")
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
