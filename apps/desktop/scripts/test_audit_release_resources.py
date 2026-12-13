"""Disposable, offline tests for the read-only release-resource auditor."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import stat
from types import SimpleNamespace
import tempfile
import unittest

import audit_release_resources as resource_audit


class AuditReleaseResourcesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve(strict=True)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.catalog = self.bin / "techniques"
        self.catalog.mkdir()
        self.app = self.bin / "martyrdom-desktop"
        self.app.write_bytes(b"dummy desktop app\n")
        self.app.chmod(0o755)

    def manifest(self, directory: str, identifier: str, program: str = "worker", **overrides: object) -> Path:
        package = self.catalog / directory
        package.mkdir()
        data: dict[str, object] = {
            "protocol": "postmortem.plugin/v1",
            "id": identifier,
            "name": "Disposable technique",
            "version": "0.1.0",
            "license": "Apache-2.0",
            "network": False,
            "mode": "file",
            "executable": [program],
            "selectors": [{"basename": "fixture"}],
            "outputs": ["test.artifact"],
            "limits": {"memoryMb": 64, "timeoutSeconds": 10, "maxOutputMb": 1},
        }
        data.update(overrides)
        path = package / "technique.json"
        path.write_text(json.dumps(data))
        return path

    def worker(self, name: str = "worker") -> Path:
        path = self.bin / name
        path.write_bytes(b"dummy worker\n")
        path.chmod(0o755)
        return path

    def audit(self, platform: str = "linux", **overrides: object) -> dict:
        inputs = {"app_binary": self.app, "technique_root": self.catalog,
                  "bin_dir": self.bin, "platform": platform, "install_root": self.root}
        inputs.update(overrides)
        return resource_audit.audit(**inputs)

    def test_hashes_files_but_never_claims_runnable_or_releasable(self) -> None:
        manifest = self.manifest("one", "org.test.one")
        example = self.manifest("example", resource_audit.EXAMPLE_ID, "not-installed-example")
        worker = self.worker()
        result = self.audit()
        self.assertTrue(result["resource_audit_passed"])
        self.assertEqual(result["runtime_catalog_discovery"]["status"], "first_packaged_root")
        self.assertFalse(result["releasable"])
        self.assertEqual(result["counts"]["catalogued"], 1)
        self.assertEqual(result["counts"]["excluded_examples"], 1)
        self.assertEqual(result["packages"][0]["manifest_sha256"], hashlib.sha256(manifest.read_bytes()).hexdigest())
        self.assertEqual(result["packages"][0]["worker"]["sha256"], hashlib.sha256(worker.read_bytes()).hexdigest())
        self.assertEqual(result["app_binary"]["sha256"], hashlib.sha256(self.app.read_bytes()).hexdigest())
        self.assertEqual(result["packages"][0]["status"], "resources_present_unverified")
        self.assertEqual(result["packages"][0]["coordinator_runner"], "file_runner_not_exercised")
        self.assertIsNone(result["packages"][0]["optional_backend"]["requirement"])
        self.assertEqual(result["excluded_example_packages"], [str(example.parent)])
        self.assertTrue(result["release_gates_not_verified"])

    def test_installed_layout_with_spaces_is_audited_without_checkout_paths(self) -> None:
        self.manifest("one", "org.test.one")
        self.worker()
        installed = self.root / "Installed Martyrdom With Spaces"
        installed.mkdir()
        relocated_bin = installed / "bin"
        self.bin.rename(relocated_bin)
        self.bin = relocated_bin
        self.catalog = relocated_bin / "techniques"
        self.app = relocated_bin / "martyrdom-desktop"
        result = self.audit(install_root=installed)
        self.assertTrue(result["resource_audit_passed"])
        self.assertEqual(result["counts"]["workers_present"], 1)
        self.assertEqual(result["runtime_catalog_discovery"]["status"], "first_packaged_root")
        self.assertFalse(result["releasable"])

    def test_all_missing_workers_reported(self) -> None:
        self.manifest("one", "org.test.one", "first")
        self.manifest("two", "org.test.two", "second")
        result = self.audit()
        self.assertFalse(result["resource_audit_passed"])
        self.assertFalse(result["releasable"])
        self.assertEqual(result["counts"]["workers_missing"], 2)
        self.assertEqual(len([b for b in result["blockers"] if "org.test." in b]), 2)

    def test_missing_bin_dir_still_reports_every_expected_worker(self) -> None:
        self.manifest("one", "org.test.one", "first")
        self.manifest("two", "org.test.two", "second")
        result = self.audit(bin_dir=self.root / "missing-bin")
        self.assertFalse(result["resource_audit_passed"])
        self.assertEqual(result["counts"]["workers_missing"], 2)
        self.assertEqual(result["counts"]["catalogued"], 2)

    def test_manifest_limits_and_unknown_fields_fail_closed(self) -> None:
        path = self.manifest("one", "org.test.one")
        raw = json.loads(path.read_text())
        raw["limits"]["memoryMb"] = 0
        path.write_text(json.dumps(raw))
        self.assertEqual(self.audit()["counts"]["unsafe_or_invalid_manifests"], 1)
        raw["limits"]["memoryMb"] = 16
        raw["unknown"] = "silently ignored?"
        path.write_text(json.dumps(raw))
        self.assertEqual(self.audit()["counts"]["unsafe_or_invalid_manifests"], 1)

    def test_catalog_layout_not_auto_discovered_cannot_pass(self) -> None:
        self.manifest("one", "org.test.one")
        self.worker()
        other_root = self.root / "techniques"
        self.catalog.rename(other_root)
        result = self.audit(technique_root=other_root)
        self.assertEqual(result["runtime_catalog_discovery"]["status"], "explicit_configuration_required_or_shadowed")
        self.assertFalse(result["resource_audit_passed"])
        self.assertEqual(result["counts"]["workers_missing"], 0)
        self.assertFalse(result["releasable"])

    def test_duplicate_id_blocks_resource_audit(self) -> None:
        self.manifest("one", "org.test.one")
        self.manifest("two", "org.test.one")
        self.worker()
        result = self.audit()
        self.assertFalse(result["resource_audit_passed"])
        self.assertTrue(any("duplicate technique id" in b for b in result["blockers"]))

    def test_executable_path_traversal_and_windows_hostile_syntax_rejected(self) -> None:
        for bad_name in ("../worker", "sub/worker", r"sub\worker", "C:worker", "CON", "/bin/worker"):
            with self.subTest(name=bad_name):
                path = self.manifest("one", "org.test.one", bad_name)
                result = self.audit()
                self.assertFalse(result["resource_audit_passed"])
                self.assertEqual(result["counts"]["unsafe_or_invalid_manifests"], 1)
                path.unlink()
                path.parent.rmdir()

    def test_argument_path_in_executable_list_is_rejected(self) -> None:
        self.manifest("one", "org.test.one", executable=["worker", "../host/private-input"])
        result = self.audit()
        self.assertFalse(result["resource_audit_passed"])
        self.assertEqual(result["counts"]["unsafe_or_invalid_manifests"], 1)

    def test_unsafe_manifest_and_worker_symlinks_are_rejected(self) -> None:
        manifest = self.manifest("one", "org.test.one")
        self.worker()
        outside = self.root.parent / (self.root.name + "-external-manifest")
        outside.write_bytes(manifest.read_bytes())
        self.addCleanup(outside.unlink)
        manifest.unlink()
        try:
            manifest.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("filesystem cannot create symlinks")
        result = self.audit()
        self.assertFalse(result["resource_audit_passed"])
        self.assertEqual(result["counts"]["unsafe_or_invalid_manifests"], 1)
        manifest.unlink()
        self.manifest("two", "org.test.two")
        worker = self.bin / "worker"
        worker.unlink()
        worker.symlink_to(outside)
        result = self.audit()
        self.assertEqual(result["counts"]["workers_missing"], 1)
        self.assertTrue(any("symlink" in b for b in result["blockers"]))

    def test_package_symlink_is_rejected_not_traversed(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "technique.json").write_text("{}")
        link = self.catalog / "linked"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("filesystem cannot create symlinks")
        result = self.audit()
        self.assertFalse(result["resource_audit_passed"])
        self.assertTrue(any("symlink" in b for b in result["blockers"]))

    @unittest.skipUnless(os.name == "posix", "requires POSIX executable bits")
    def test_nonexecutable_worker_fails_resource_audit(self) -> None:
        self.manifest("one", "org.test.one")
        self.worker().chmod(0o644)
        result = self.audit()
        self.assertEqual(result["counts"]["workers_missing"], 1)
        self.assertIn("executable permission", " ".join(result["blockers"]))

    def test_bin_outside_selected_root_is_refused_even_if_worker_exists(self) -> None:
        self.manifest("one", "org.test.one")
        self.worker()
        with tempfile.TemporaryDirectory() as external:
            result = self.audit(bin_dir=Path(external))
        self.assertFalse(result["resource_audit_passed"])
        self.assertTrue(any("outside selected install root" in b for b in result["blockers"]))

    def test_windows_set_extension_and_optional_backend_are_not_capability_proof(self) -> None:
        self.manifest("one", "org.postmortem.plaso", "worker.bin", mode="data-source")
        self.app.rename(self.bin / "martyrdom-desktop.exe")
        self.app = self.bin / "martyrdom-desktop.exe"
        worker = self.worker("worker.exe")
        result = self.audit(platform="windows")
        self.assertTrue(result["resource_audit_passed"])
        entry = result["packages"][0]
        self.assertEqual(entry["worker"]["path"], str(worker))
        self.assertEqual(entry["coordinator_runner"], "unsupported_data_source_runner")
        self.assertEqual(entry["optional_backend"]["status"], "not_probed")
        self.assertIn("Plaso", entry["optional_backend"]["requirement"])
        self.assertNotIn("runnable", entry["status"])
        self.assertFalse(result["releasable"])

    def test_windows_drive_and_unc_paths_preserve_install_root(self) -> None:
        for root in (PureWindowsPath(r"C:\Program Files\Martyrdom"),
                     PureWindowsPath(r"\\server\share\Programs\Martyrdom")):
            app = root / "martyrdom-desktop.exe"
            self.assertEqual(resource_audit._default_root(app, "windows"), root)
            self.assertEqual(resource_audit._desktop_catalog_candidates(app)[0], root / "techniques")
            self.assertTrue(all(map(resource_audit.windows_component, app.parts[1:])))
        for name in ("aux.txt", "COM1", "LPT².log", "trailing.", "trailing ", "file:stream", r"sub\dir"):
            self.assertFalse(resource_audit.windows_component(name), name)
        junction = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        self.assertTrue(resource_audit.is_link(junction))

    def test_windows_requires_exe_for_app(self) -> None:
        self.manifest("one", "org.test.one")
        self.worker("worker.exe")
        result = self.audit(platform="windows")
        self.assertFalse(result["resource_audit_passed"])
        self.assertIn(".exe extension", " ".join(result["blockers"]))

    def test_macos_app_install_root_inference(self) -> None:
        application = self.root / "Martyrdom.app"
        binary_dir = application / "Contents" / "MacOS"
        resource_dir = application / "Contents" / "Resources" / "techniques"
        binary_dir.mkdir(parents=True)
        resource_dir.mkdir(parents=True)
        self.assertEqual(resource_audit._default_root(binary_dir / "martyrdom", "macos"), application)

    def test_cli_outputs_json_and_nonzero_on_failure(self) -> None:
        self.manifest("one", "org.test.one")
        from contextlib import redirect_stdout
        from io import StringIO
        stream = StringIO()
        with redirect_stdout(stream):
            code = resource_audit.main(["--app-binary", str(self.app), "--technique-root", str(self.catalog),
                                        "--bin-dir", str(self.bin), "--install-root", str(self.root), "--platform", "linux"])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(stream.getvalue())["releasable"])


if __name__ == "__main__":
    unittest.main()
