"""Fixture-only native-worker build tests: mock Cargo, no Rust compilation or live evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import build_native_workers as builder


TARGETS = {
    "linux": ("x86_64-unknown-linux-gnu", "martyrdom-alpha"),
    "windows": ("x86_64-pc-windows-msvc", "martyrdom-alpha.exe"),
    "macos": ("aarch64-apple-darwin", "martyrdom-alpha"),
}


def native_bytes(platform: str, arch: str = "x86_64") -> bytes:
    content = bytearray(512)
    if platform == "linux":
        content[:6] = b"\x7fELF\x02\x01"
        content[18:20] = (62 if arch == "x86_64" else 183).to_bytes(2, "little")
    elif platform == "windows":
        content[:2] = b"MZ"
        content[0x3c:0x40] = (128).to_bytes(4, "little")
        content[128:132] = b"PE\0\0"
        content[132:134] = (0x8664 if arch == "x86_64" else 0xaa64).to_bytes(2, "little")
    elif platform == "macos":
        content[:4] = b"\xcf\xfa\xed\xfe"
        content[4:8] = (0x01000007 if arch == "x86_64" else 0x0100000c).to_bytes(4, "little")
    return bytes(content)


class WorkerBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve(strict=True) / "Build Tools Ω"
        root.mkdir()
        self.catalog = root / "catalog"
        self.catalog.mkdir()
        self.dest = root / "workers"
        self.cargo = root / "cargo.exe"
        self.cargo.write_bytes(b"fixture cargo tool")
        self.cargo.chmod(0o755)
        self.rustc = root / "rustc.exe"
        self.rustc.write_bytes(b"fixture rustc tool")
        self.rustc.chmod(0o755)
        self.add("alpha")
        self.add("beta", explicit=True)
        self.commands = []

    def add(self, name: str, *, explicit=False, identifier=None, program=None):
        package = self.catalog / name
        package.mkdir()
        program = program or "martyrdom-" + name
        data = {
            "protocol": "martyrdom.plugin/v1", "id": identifier or "org.martyrdom." + name,
            "name": name, "version": "0.1.0", "license": "Apache-2.0",
            "executable": [program], "mode": "file", "selectors": [{"extension": "txt"}],
            "outputs": ["org.martyrdom.test.result"], "network": False,
            "limits": {"memoryMb": 64, "timeoutSeconds": 30, "maxOutputMb": 1},
        }
        (package / "technique.json").write_text(json.dumps(data))
        (package / "Cargo.lock").write_text("version = 4\n")
        if explicit:
            (package / "Cargo.toml").write_text(f'[package]\nname = "{program}"\nversion = "0.1.0"\n'
                                                 f'[[bin]]\nname = "{program}"\npath = "src/main.rs"\n')
        else:
            (package / "Cargo.toml").write_text(f'[package]\nname = "{program}"\nversion = "0.1.0"\n')
        (package / "src").mkdir()
        (package / "src/main.rs").write_text("fn main() {}\n")
        return package

    def runner(self, platform="linux", *, ci_target=None, fail=None, fake_platform=None,
               change_source=False, change_rust_source=False):
        target = TARGETS[platform][0]
        native = native_bytes(platform, "aarch64" if target.startswith("aarch64-") else "x86_64")

        def fake_run(cmd, **kwargs):
            self.commands.append((cmd, kwargs))
            if cmd == [str(self.rustc), "-vV"]:
                return SimpleNamespace(stdout="rustc 1.95.0\nhost: " + target + "\n", returncode=0)
            self.assertEqual(cmd[0:5], [str(self.cargo), "build", "--release", "--locked", "--offline"])
            self.assertEqual(cmd[cmd.index("--target") + 1], target)
            self.assertEqual(kwargs["env"]["RUSTC"], str(self.rustc))
            self.assertEqual(kwargs["env"]["CARGO_NET_OFFLINE"], "true")
            program = cmd[cmd.index("--bin") + 1]
            if program == fail:
                return SimpleNamespace(returncode=42)
            output = Path(cmd[cmd.index("--target-dir") + 1]) / target / "release"
            output.mkdir(parents=True, exist_ok=True)
            filename = program + (".exe" if platform == "windows" else "")
            worker = output / filename
            worker.write_bytes(fake_platform or native)
            worker.chmod(0o755)
            if change_source and program == "martyrdom-beta":
                (self.catalog / "alpha/Cargo.lock").write_text("changed during build\n")
            if change_rust_source and program == "martyrdom-beta":
                (self.catalog / "alpha/src/main.rs").write_text("fn main() { panic!(\"changed\") }\n")
            return SimpleNamespace(returncode=0)

        with patch.object(builder, "host_platform", return_value=platform), \
             patch.object(builder.subprocess, "run", side_effect=fake_run):
            return builder.build(self.catalog, self.dest, platform, target, self.cargo, self.rustc,
                                 expected_workers=2, fixture_catalog=True, ci_target=ci_target)

    def test_ci_target_stays_separate_from_publication(self):
        cache = self.dest.parent / 'compiled'
        cache.mkdir()
        marker = cache / 'dependency'
        marker.touch()
        with self.assertRaisesRegex(builder.BuildError, 'separate'):
            self.runner(ci_target=self.catalog)
        report = self.runner(ci_target=cache)
        self.assertTrue(marker.exists())
        self.assertFalse((self.dest / marker.name).exists())
        self.assertEqual(report['worker_count'], 2)
        builds = [cmd for cmd, _ in self.commands if '--target-dir' in cmd]
        self.assertEqual([cmd[cmd.index('--target-dir') + 1] for cmd in builds], [str(cache)] * 2)

    def test_catalog_requires_full_count_unless_explicit_fixture(self):
        with self.assertRaisesRegex(builder.BuildError, f"expected {builder.EXPECTED_WORKERS}"):
            builder.inventory(self.catalog)
        self.assertEqual(len(builder.inventory(self.catalog, 2, True)), 2)
        with self.assertRaisesRegex(builder.BuildError, "fixture"):
            builder.inventory(self.catalog, 2)

    def test_worker_cache_patterns_cover_local_packages(self):
        catalog = Path(__file__).resolve().parents[3] / 'techniques'
        for item in builder.inventory(catalog):
            with self.subTest(program=item['program']):
                self.assertTrue(item['program'].startswith('martyrdom-'))
                manifest = tomllib.loads(item['cargo_manifest'].read_text(encoding='utf-8'))
                self.assertTrue(manifest.get('lib', {}).get('name', 'martyrdom_').startswith('martyrdom_'))
                lock = tomllib.loads(item['lock'].read_text(encoding='utf-8'))
                for package in lock['package']:
                    if 'source' not in package:
                        self.assertTrue(package['name'].startswith('martyrdom-'), package['name'])

    def test_release_catalog_maps_unique_programs(self):
        checkout = Path(__file__).resolve(strict=True).parents[3] / "techniques"
        manifests = sorted(checkout.glob("*/technique.json"))
        manifest_ids = {json.loads(path.read_text(encoding="utf-8"))["id"] for path in manifests}
        items = builder.inventory(checkout)
        self.assertEqual(len(manifests), builder.EXPECTED_WORKERS + 1)
        self.assertEqual(manifest_ids - {"org.martyrdom.example.metadata"},
                         {item["id"] for item in items})

        self.assertEqual(len(items), builder.EXPECTED_WORKERS)
        self.assertEqual(len({item["program"] for item in items}), len(items))
        identifiers = {item["id"] for item in items}
        self.assertEqual(len(identifiers), len(items))
        self.assertIn("org.martyrdom.windows.mft", identifiers)
        programs = {item["id"]: item["program"] for item in items}
        self.assertEqual(programs["org.martyrdom.memory-overview"], "martyrdom-memory-overview")
        self.assertEqual(programs["org.martyrdom.cloud.dropbox-profile"], "martyrdom-dropbox-profile")
        self.assertEqual(programs["org.martyrdom.cloud.onedrive-odl"], "martyrdom-onedrive-odl")
        self.assertEqual(programs["org.martyrdom.cloud.syncthing-config"], "martyrdom-syncthing-config")
        self.assertEqual(programs["org.martyrdom.cloud.rclone-config"], "martyrdom-rclone-config")
        self.assertEqual(programs["org.martyrdom.chat.teams-desktop-config"], "martyrdom-teams-desktop-config")
        self.assertEqual(programs["org.martyrdom.app.zoom-qos"], "martyrdom-zoom-qos")
        self.assertEqual(programs["org.martyrdom.chat.opencode-log"], "martyrdom-opencode-log")
        self.assertEqual(programs["org.martyrdom.chat.telegram-logs"], "martyrdom-telegram-logs")
        self.assertEqual(programs["org.martyrdom.chat.mirc-logs"], "martyrdom-mirc-logs")
        self.assertEqual(programs["org.martyrdom.chat.cline-task-history"], "martyrdom-cline-task-history")
        self.assertEqual(programs["org.martyrdom.chat.skype-classic"], "martyrdom-skype-classic")
        self.assertEqual(programs["org.martyrdom.transfer.filezilla-client"], "martyrdom-filezilla-client")
        self.assertEqual(programs["org.martyrdom.cloud.google-drive-sync-log"], "martyrdom-google-drive-sync-log")
        self.assertEqual(programs["org.martyrdom.cloud.megasync-logs"], "martyrdom-megasync-logs")
        self.assertEqual(programs["org.martyrdom.password.keepassxc-state"], "martyrdom-keepassxc-state")
        self.assertEqual(programs["org.martyrdom.password.keepass2-config"], "martyrdom-keepass2-config")
        self.assertEqual(programs["org.martyrdom.memory-map"], "martyrdom-memory-map")
        self.assertEqual(programs["org.martyrdom.memory-psscan"], "martyrdom-memory-psscan")
        self.assertEqual(programs["org.martyrdom.memory-modules"], "martyrdom-memory-modules")
        self.assertEqual(programs["org.martyrdom.memory-media"], "martyrdom-memory-media")
        self.assertEqual(programs["org.martyrdom.memory-netstrings"], "martyrdom-memory-netstrings")
        self.assertEqual(programs["org.martyrdom.memprocfs"], "martyrdom-memprocfs")
        self.assertEqual(programs["org.martyrdom.memory-filesystem"], "martyrdom-memory-filesystem")
        self.assertNotIn("org.martyrdom.example.metadata", identifiers)

    def test_builds_locked_offline_explicit_native_target_and_hashed_output(self):
        report = self.runner()
        self.assertEqual(report["worker_count"], 2)
        self.assertFalse(report["runnable_verified"])
        self.assertFalse(report["releasable"])
        self.assertIn("MARTYRDOM_TECHNIQUE_BIN_DIR", " ".join(report["runtime_configuration_required"]))
        self.assertEqual(len(self.commands), 3)
        self.assertTrue(all("--bin" in cmd for cmd, _ in self.commands[1:]))
        self.assertEqual(sorted(item.name for item in self.dest.iterdir()),
                         ["build-manifest.json", "martyrdom-alpha", "martyrdom-beta"])
        self.assertEqual(json.loads((self.dest / "build-manifest.json").read_text()), report)
        for worker in report["workers"]:
            self.assertEqual(hashlib.sha256((self.dest / worker["filename"]).read_bytes()).hexdigest(),
                             worker["worker_sha256"])
            self.assertEqual(hashlib.sha256((self.catalog / worker["program"].removeprefix("martyrdom-") /
                                             "technique.json").read_bytes()).hexdigest(),
                             worker["manifest_sha256"])

    def test_windows_and_macos_headers_and_names_are_checked(self):
        for platform in ("windows", "macos"):
            with self.subTest(platform=platform):
                report = self.runner(platform)
                suffix = ".exe" if platform == "windows" else ""
                self.assertEqual(report["platform"], platform)
                self.assertTrue((self.dest / ("martyrdom-alpha" + suffix)).is_file())
                for item in self.dest.iterdir():
                    item.unlink()
                self.dest.rmdir()
                self.commands.clear()

    def test_non_native_target_and_platform_rejected_before_build(self):
        with patch.object(builder, "host_platform", return_value="linux"):
            with self.assertRaisesRegex(builder.BuildError, "must run on a windows host"):
                builder.build(self.catalog, self.dest, "windows", TARGETS["windows"][0], self.cargo, self.rustc,
                              2, True)
            with self.assertRaisesRegex(builder.BuildError, "not a supported linux"):
                builder.build(self.catalog, self.dest, "linux", "x86_64-pc-windows-msvc", self.cargo, self.rustc,
                              2, True)
            with patch.object(builder, "toolchain_host", return_value="aarch64-unknown-linux-gnu"):
                with self.assertRaisesRegex(builder.BuildError, "must equal"):
                    builder.build(self.catalog, self.dest, "linux", TARGETS["linux"][0], self.cargo, self.rustc,
                                  2, True)
        self.assertFalse(self.dest.exists())

    def test_bad_header_fails_closed_without_publishing(self):
        with self.assertRaisesRegex(builder.BuildError, "not a linux/x86_64"):
            self.runner(fake_platform=native_bytes("macos"))
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.dest.parent.glob(".workers.build-*")), [])

    def test_cargo_failure_or_changed_input_never_publishes(self):
        with self.assertRaisesRegex(builder.BuildError, "exit 42"):
            self.runner(fail="martyrdom-beta")
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.dest.parent.glob(".workers.build-*")), [])
        with self.assertRaisesRegex(builder.BuildError, "source changed"):
            self.runner(change_source=True)
        self.assertFalse(self.dest.exists())
        with self.assertRaisesRegex(builder.BuildError, "source changed"):
            self.runner(change_rust_source=True)
        self.assertFalse(self.dest.exists())

    def test_windows_requires_explicit_executable_paths(self):
        self.cargo = self.cargo.rename(self.cargo.with_suffix(".cmd"))
        with self.assertRaisesRegex(builder.BuildError, r"\.exe"):
            self.runner("windows")
        self.assertEqual(self.commands, [])

    def test_nonportable_cargo_binary_paths_are_refused(self):
        manifest = self.catalog / "beta/Cargo.toml"
        original = manifest.read_text()
        for path in ("/src/main.rs", "C:src/main.rs", "src/main.rs:stream", "src/../main.rs"):
            with self.subTest(path=path):
                manifest.write_text(original.replace("src/main.rs", path))
                with self.assertRaisesRegex(builder.BuildError, "unsafe Cargo binary path"):
                    builder.inventory(self.catalog, 2, True)

    def symlink(self, link, target):
        try:
            link.symlink_to(target)
        except OSError as error:
            if getattr(error, "winerror", None) == 1314:
                self.skipTest("runner lacks Windows symlink privilege")
            raise

    def test_existing_destination_is_rejected(self):
        self.dest.mkdir()
        marker = self.dest / "unmodified"
        marker.write_text("present")
        with self.assertRaisesRegex(builder.BuildError, "new no-clobber"):
            self.runner()
        self.assertEqual(marker.read_text(), "present")

    def test_symlink_manifest_is_rejected(self):
        manifest = self.catalog / "alpha/technique.json"
        manifest.unlink()
        self.symlink(manifest, self.catalog / "beta/technique.json")
        with self.assertRaisesRegex(builder.packaging.PackagingError, "symlink forbidden"):
            builder.inventory(self.catalog, 2, True)
        self.assertFalse(self.dest.exists())

    def test_duplicate_mapping_and_mismatched_cargo_are_refused(self):
        beta = self.catalog / "beta/technique.json"
        data = json.loads(beta.read_text())
        data["id"] = "org.martyrdom.alpha"
        beta.write_text(json.dumps(data))
        with self.assertRaisesRegex(builder.BuildError, "duplicate technique"):
            builder.inventory(self.catalog, 2, True)
        data["id"] = "org.martyrdom.beta"
        data["executable"] = ["martyrdom-alpha"]
        beta.write_text(json.dumps(data))
        with self.assertRaisesRegex(builder.BuildError, "duplicate/colliding"):
            builder.inventory(self.catalog, 2, True)
        data["executable"] = ["martyrdom-beta"]
        beta.write_text(json.dumps(data))
        (self.catalog / "beta/Cargo.toml").write_text('[package]\nname = "martyrdom-incorrect"\n')
        with self.assertRaisesRegex(builder.BuildError, "does not match executable"):
            builder.inventory(self.catalog, 2, True)

    def test_symlinked_source_and_build_script_fail_preflight(self):
        source = self.catalog / "alpha/src/main.rs"
        source.unlink()
        self.symlink(source, self.catalog / "beta/src/main.rs")
        with self.assertRaisesRegex(builder.packaging.PackagingError, "symlink forbidden"):
            builder.inventory(self.catalog, 2, True)
        source.unlink()
        source.write_text("fn main() {}\n")
        build_script = self.catalog / "alpha/build.rs"
        self.symlink(build_script, source)
        with self.assertRaisesRegex(builder.packaging.PackagingError, "symlink forbidden"):
            builder.inventory(self.catalog, 2, True)
        self.assertFalse(self.dest.exists())

    def test_missing_lock_or_binary_source_and_unknown_entry_fail_preflight(self):
        lock = self.catalog / "alpha/Cargo.lock"
        lock.unlink()
        with self.assertRaisesRegex(builder.packaging.PackagingError, "missing/inaccessible"):
            builder.inventory(self.catalog, 2, True)
        lock.write_text("version = 4\n")
        (self.catalog / "alpha/src/main.rs").unlink()
        with self.assertRaisesRegex(builder.packaging.PackagingError, "missing/inaccessible"):
            builder.inventory(self.catalog, 2, True)
        (self.catalog / "alpha/src/main.rs").write_text("fn main() {}\n")
        (self.catalog / "unknown.txt").write_text("not allowed")
        with self.assertRaisesRegex(builder.packaging.PackagingError, "expected directory"):
            builder.inventory(self.catalog, 2, True)


if __name__ == "__main__":
    unittest.main()
