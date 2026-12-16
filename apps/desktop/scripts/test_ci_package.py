"""Focused release-orchestration tests; all compilers and native binaries are fixtures."""

from __future__ import annotations

import gzip
import json
import shutil
import subprocess
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import DEFAULT, patch

sys.path.insert(0, str(Path(__file__).parent))
import ci_package


class DesktopBuildTests(unittest.TestCase):
    def test_bad_lock_does_not_partially_stamp_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / 'Cargo.toml'
            original = '[package]\nname = "martyrdom-desktop"\nversion = "1.0.0"\n'
            manifest.write_text(original)
            (root / 'Cargo.lock').write_text('[[package]]\nname = "martyrdom-desktop"\nversion = "1.0.1"\n')
            with self.assertRaises(ValueError):
                ci_package.set_version(root, '2.0.0')
            self.assertEqual(manifest.read_text(), original)

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('pigz'), 'needs Linux pigz')
    def test_parallel_archive_preserves_tar_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / 'Martyrdom'
            bundle.mkdir()
            (bundle / 'file').write_bytes(b'archive fixture')
            (bundle / 'alias').symlink_to('file')
            old = shutil.make_archive(str(root / 'old'), 'gztar', root_dir=root, base_dir=bundle.name)
            new = root / 'new.tar.gz'
            ci_package.linux_archive(bundle, new)
            with gzip.open(old) as a, gzip.open(new) as b:
                self.assertEqual(a.read(), b.read())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux compressor fixture')
    def test_failed_compression_preserves_destination(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, PATH=tmp):
            root = Path(tmp)
            bundle = root / 'bundle'
            bundle.mkdir()
            tool = root / 'pigz'
            tool.write_text('#!/bin/sh\n/bin/cat >/dev/null\nexit 2\n')
            tool.chmod(0o755)
            destination = root / 'package.tar.gz'
            destination.write_bytes(b'previous')
            with self.assertRaises(subprocess.CalledProcessError):
                ci_package.linux_archive(bundle, destination)
            self.assertEqual(destination.read_bytes(), b'previous')

    def test_actions_summary_tracks_distinct_build_phases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            summary = root / 'summary'
            env = dict(GITHUB_OUTPUT=str(root / 'output'), GITHUB_STEP_SUMMARY=str(summary),
                       RUNNER_TEMP=str(root), MARTYRDOM_WORKER_CACHE='1', WORKER_CACHE_STATUS='exact',
                       CARGO_BUILD_JOBS='4', DESKTOP_CACHE_STATUS='partial', DOWNLOAD_CACHE_STATUS='exact')
            with patch.dict(os.environ, env), patch.multiple(ci_package,
                    __file__=str(root / 'apps/desktop/scripts/ci_package.py'),
                    set_version=lambda *args: '1.2.3', workers=DEFAULT, subprocess=DEFAULT,
                    build_gui=DEFAULT, packaging=DEFAULT, bundle_memprocfs=DEFAULT,
                    bundle_volatility=DEFAULT, verify_volatility=DEFAULT, shutil=DEFAULT,
                    time=DEFAULT) as mocks:
                mocks['time'].monotonic.side_effect = [0, 1, 3, 6, 10, 15]
                mocks['subprocess'].check_output.return_value = sys.executable
                mocks['workers'].host_platform.return_value = 'windows'
                mocks['workers'].target_arch.return_value = 'x86_64'
                mocks['workers'].build.side_effect = lambda *args, **kw: kw['cargo_times'].extend([0.5, 1.0])
                ci_package.main('windows', 'x86_64')
                self.assertEqual(mocks['workers'].build.call_args.kwargs['ci_target'],
                                 root / 'desktop-cargo/windows/x86_64/workers')
            text = summary.read_text(encoding='utf-8')
            self.assertIn('Cargo downloads: **exact**', text)
            self.assertIn('Worker dependencies: **exact**', text)
            self.assertIn('2 Cargo builds took **1.5s** (longest **1.0s**); checks and staging took **0.5s**', text)
            self.assertIn('GUI dependencies: **partial**', text)
            self.assertIn('Cargo jobs: **4**', text)
            self.assertEqual([float(line.split('|')[1]) for line in text.splitlines()
                              if ' | ' in line and line[-1].isdigit()], [1, 2, 3, 4, 5])

    def test_summary_counts_actual_registry_reuse(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True), \
                patch.object(ci_package.subprocess, 'run') as run:
            root = Path(tmp)
            summary = root / 'summary'
            os.environ.update(GITHUB_STEP_SUMMARY=str(summary), MARTYRDOM_GUI_FAST='1')
            records = [dict(reason='compiler-artifact', package_id=package, fresh=fresh)
                       for package, fresh in [('registry+a', True), ('registry+b', False), ('path+c', False)]]
            records.extend([dict(reason='build-finished', success=True),
                            dict(reason='compiler-artifact', package_id='registry+missing'),
                            dict(reason='compiler-artifact', package_id=None, fresh=True),
                            dict(reason='compiler-artifact', package_id='registry+bad', fresh='false')])
            run.return_value.stdout = ('wrapper\n' + '\n'.join(map(json.dumps, records))).encode()
            ci_package.build_gui('cargo', root, root, 'linux', 'x86_64')
            command = run.call_args.args[0]
            self.assertLess(command.index('--message-format=json-render-diagnostics'), command.index('--'))
            self.assertIn('**1 reused**, **1 compiled**', summary.read_text())

    def test_default_build_and_linux_fast_cache(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True), \
                patch.object(ci_package.subprocess, 'run') as run, \
                patch.object(ci_package.subprocess, 'check_output') as probe, \
                patch.object(ci_package.packaging, 'safe_existing'):
            root = Path(tmp).resolve()
            build = root / 'build'
            exe = ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')
            self.assertEqual(exe, build / 'gui/release/martyrdom-desktop')
            run.assert_called_once_with(['cargo', 'build', '--locked', '--release', '--bin',
                'martyrdom-desktop', '--manifest-path', root / 'Cargo.toml', '--target-dir', build / 'gui'], check=True)
            probe.assert_not_called()
            (root / 'Cargo.toml').write_text('[package]\nversion = "1.2.3"\n')
            probe.return_value = json.dumps({'result': {'serverInfo': {'version': '1.2.3'}}})
            os.environ.update(MARTYRDOM_GUI_FAST='1', MARTYRDOM_GUI_CARGO_CACHE=str(root / 'cache'))
            exe = ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')
            self.assertEqual(exe, root / 'cache/linux/x86_64/gui/release/martyrdom-desktop')
            self.assertEqual(run.call_args.args[0][1:4], ['rustc', '--locked', '--release'])
            self.assertEqual(run.call_args.args[0][-5:], ['--', '-C', 'link-arg=-fuse-ld=lld', '-C', 'codegen-units=8'])
            exe = ci_package.build_gui('cargo', root, build, 'windows', 'arm64')
            self.assertEqual(exe, root / 'cache/windows/arm64/gui/release/martyrdom-desktop.exe')
            self.assertNotIn('--', run.call_args.args[0])
            os.environ['MARTYRDOM_GUI_CARGO_CACHE'] = 'relative'
            with self.assertRaises(ValueError):
                ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')
            self.assertEqual(run.call_count, 3)
            os.environ['MARTYRDOM_GUI_CARGO_CACHE'] = str(root / 'cache')
            probe.return_value = json.dumps({'result': {'serverInfo': {'version': '1.2.2'}}})
            with self.assertRaisesRegex(RuntimeError, 'version'):
                ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')


class BitLockerPackagingTests(unittest.TestCase):
    def test_native_bridge_packaging_is_explicitly_linux_only(self):
        self.assertEqual(ci_package.BITLOCKER_PACKAGE_PLATFORMS, {"linux"})
        self.assertEqual(ci_package.TSK_WORKER_NAME, "martyrdom-tsk-worker")
        self.assertEqual(ci_package.TSK_BRIDGE_NAME, "libmartyrdom_tsk_bridge.so")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve() / "checkout"
        self.build = self.root / "build"
        self.bundle = self.build / "Martyrdom"
        self.binary_dir = self.bundle / "bin"
        (self.root / "native/tsk-bridge/vendor").mkdir(parents=True)
        (self.root / "native/tsk-bridge/vendor/build.sh").write_text("fixture\n")
        (self.root / "crates/martyrdom-tsk-worker").mkdir(parents=True)
        (self.root / "crates/martyrdom-tsk-worker/Cargo.toml").write_text("[package]\n")
        self.binary_dir.mkdir(parents=True)
        desktop = self.binary_dir / "martyrdom-desktop"
        desktop.write_bytes(b"native desktop fixture")
        desktop.chmod(0o755)
        self.commands = []

    def fake_run(self, command, **kwargs):
        self.commands.append((command, kwargs))
        program = str(command[0])
        if program == "bash":
            prefix = Path(kwargs["env"]["MARTYRDOM_VENDOR_PREFIX"])
            (prefix / "lib").mkdir(parents=True)
            (prefix / "lib/libtsk.so.23.0.1").write_bytes(b"tsk")
            (prefix / "lib/libbde.so.1.0.0").write_bytes(b"bde")
            docs = prefix / "share/doc/martyrdom-tsk-bridge/licenses"
            docs.mkdir(parents=True)
            (docs / "NOTICE").write_text("fixture license\n")
            (docs.parent / "SOURCE_INVENTORY.tsv").write_text("fixture inventory\n")
        elif program == "cmake" and "--build" in command:
            bridge_build = Path(command[command.index("--build") + 1])
            bridge_build.mkdir(parents=True, exist_ok=True)
            (bridge_build / "libmartyrdom_tsk_bridge.so").write_bytes(b"bridge")
        elif program == "cargo" and "build" in command:
            target = Path(command[command.index("--target-dir") + 1]) / "release"
            target.mkdir(parents=True)
            worker = target / "martyrdom-tsk-worker"
            worker.write_bytes(b"worker")
            worker.chmod(0o755)
        elif program.endswith("martyrdom-tsk-worker"):
            capability = {
                "type": "capabilities",
                "request_id": "package-capabilities",
                "capabilities": {
                    "backend_available": True,
                    "supports_bitlocker_recovery_password": True,
                    "bitlocker_random_access_only": True,
                },
            }
            return SimpleNamespace(stdout=json.dumps(capability) + "\n")
        return SimpleNamespace(stdout="")

    def test_linux_runtime_is_built_staged_verified_and_launched_privately(self):
        with patch.object(ci_package.subprocess, "run", side_effect=self.fake_run):
            ci_package.stage_linux_bitlocker_runtime(
                self.root, self.build, self.bundle, self.binary_dir, Path("cargo"))

        names = {path.name for path in self.binary_dir.iterdir()}
        self.assertTrue({"martyrdom-desktop", "martyrdom-tsk-worker",
                         "martyrdom-tsk-worker-real", "libmartyrdom_tsk_bridge.so",
                         "libtsk.so.23", "libbde.so.1"}.issubset(names))
        launcher = (self.binary_dir / "martyrdom-tsk-worker").read_text()
        self.assertIn('MARTYRDOM_TSK_BRIDGE_PATH="$binary_dir/libmartyrdom_tsk_bridge.so"', launcher)
        self.assertIn('LD_LIBRARY_PATH="$binary_dir:$LD_LIBRARY_PATH"', launcher)
        self.assertIn('exec "$binary_dir/martyrdom-tsk-worker-real" "$@"', launcher)
        self.assertTrue((self.bundle / "share/martyrdom/tsk-bridge/licenses/NOTICE").is_file())
        flattened = [[str(value) for value in command] for command, _ in self.commands]
        self.assertTrue(any("-DMARTYRDOM_REQUIRE_NATIVE_BACKEND=ON" in command for command in flattened))
        self.assertTrue(any("-DCMAKE_SKIP_RPATH=ON" in command for command in flattened))
        cargo_build = next(command for command in flattened
                           if command[:2] == ["cargo", "build"])
        self.assertIn("native-tsk", cargo_build)
        probe = next(kwargs for command, kwargs in self.commands
                     if str(command[0]).endswith("martyrdom-tsk-worker"))
        self.assertNotIn("MARTYRDOM_TSK_BRIDGE_PATH", probe["env"])
        self.assertNotIn("LD_LIBRARY_PATH", probe["env"])

    @unittest.skipUnless(os.name == "posix", "packaged worker launcher is Linux/POSIX-only")
    def test_staged_sibling_launcher_discovers_private_bridge_without_external_environment(self):
        with patch.object(ci_package.subprocess, "run", side_effect=self.fake_run):
            ci_package.stage_linux_bitlocker_runtime(
                self.root, self.build, self.bundle, self.binary_dir, Path("cargo"))
        real_worker = self.binary_dir / "martyrdom-tsk-worker-real"
        real_worker.write_text("""#!/bin/sh
binary_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$MARTYRDOM_TSK_BRIDGE_PATH" = "$binary_dir/libmartyrdom_tsk_bridge.so" ] &&
   [ "${LD_LIBRARY_PATH%%:*}" = "$binary_dir" ]; then
  printf '%s\\n' '{"type":"capabilities","capabilities":{"backend_available":true,"supports_bitlocker_recovery_password":true,"bitlocker_random_access_only":true}}'
else
  printf '%s\\n' '{"type":"capabilities","capabilities":{"backend_available":false}}'
fi
""", encoding="utf-8", newline="\n")
        real_worker.chmod(0o755)
        with patch.dict(os.environ, {
            "MARTYRDOM_TSK_BRIDGE_PATH": "/untrusted/external/bridge.so",
            "LD_LIBRARY_PATH": "/untrusted/external/lib",
        }):
            ci_package.verify_bitlocker_runtime(self.binary_dir)

    def test_packaged_capability_probe_fails_closed(self):
        worker = self.binary_dir / "martyrdom-tsk-worker"
        bridge = self.binary_dir / "libmartyrdom_tsk_bridge.so"
        worker.write_bytes(b"worker")
        bridge.write_bytes(b"bridge")
        response = {"type": "capabilities", "capabilities": {
            "backend_available": True,
            "supports_bitlocker_recovery_password": False,
            "bitlocker_random_access_only": True,
        }}
        with patch.object(ci_package.subprocess, "run",
                          return_value=SimpleNamespace(stdout=json.dumps(response) + "\n")):
            with self.assertRaisesRegex(RuntimeError, "could not load"):
                ci_package.verify_bitlocker_runtime(self.binary_dir)


if __name__ == "__main__":
    unittest.main()
