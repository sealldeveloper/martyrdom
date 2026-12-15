"""Focused release-orchestration tests; all compilers and native binaries are fixtures."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import ci_package


class DesktopBuildTests(unittest.TestCase):
    def test_default_build_and_platform_scoped_fast_cache(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True), \
                patch.object(ci_package.subprocess, 'run') as run, \
                patch.object(ci_package.subprocess, 'check_output') as probe, \
                patch.object(ci_package.packaging, 'safe_existing'):
            root = Path(tmp).resolve()
            build = root / 'build'
            exe = ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')
            self.assertEqual(exe, build / 'gui/release/martyrdom-desktop')
            run.assert_called_once_with([
                'cargo', 'build', '--locked', '--release', '--bin', 'martyrdom-desktop',
                '--manifest-path', root / 'Cargo.toml', '--target-dir', build / 'gui',
            ], check=True)
            probe.assert_not_called()
            (root / 'Cargo.toml').write_text('[package]\nversion = "1.2.3"\n')
            probe.return_value = json.dumps({'result': {'serverInfo': {'version': '1.2.3'}}})
            os.environ.update(MARTYRDOM_GUI_FAST='1', MARTYRDOM_GUI_CARGO_CACHE=str(root / 'cache'))
            exe = ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')
            self.assertEqual(exe, root / 'cache/linux/x86_64/gui/release/martyrdom-desktop')
            handshake = json.loads(probe.call_args.kwargs['input'])
            self.assertEqual(handshake['method'], 'initialize')
            self.assertEqual(handshake['params']['protocolVersion'], '2025-03-26')
            self.assertIn('clientInfo', handshake['params'])
            self.assertEqual(handshake['params']['capabilities'], {})
            self.assertEqual(run.call_args.args[0][1:4], ['rustc', '--locked', '--release'])
            self.assertEqual(run.call_args.args[0][-5:], [
                '--', '-C', 'link-arg=-fuse-ld=lld', '-C', 'codegen-units=8',
            ])
            for platform, suffix in [('windows', '.exe'), ('macos', '')]:
                exe = ci_package.build_gui('cargo', root, build, platform, 'aarch64')
                self.assertEqual(exe, root / f'cache/{platform}/aarch64/gui/release/martyrdom-desktop{suffix}')
                self.assertNotIn('--', run.call_args.args[0])
            os.environ['MARTYRDOM_GUI_CARGO_CACHE'] = 'relative'
            with self.assertRaises(ValueError):
                ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')
            self.assertEqual(run.call_count, 4)
            os.environ['MARTYRDOM_GUI_CARGO_CACHE'] = str(root / 'cache')
            probe.return_value = json.dumps({'result': {'serverInfo': {'version': '1.2.2'}}})
            with self.assertRaisesRegex(RuntimeError, 'version'):
                ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')


class MacSigningTests(unittest.TestCase):
    def test_nested_code_is_signed_before_bundle_with_strict_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'Martyrdom.app'
            code = root / 'Contents/MacOS'
            (code / 'volatility').mkdir(parents=True)
            binaries = [code / 'martyrdom-desktop', code / 'martyrdom-worker', code / 'volatility/vol']
            for binary in binaries:
                binary.write_bytes(b'\xcf\xfa\xed\xfe' + bytes(64))
            resources = root / 'Contents/Resources/volatility'
            resources.mkdir(parents=True)
            (resources / 'LICENSE.txt').write_text('fixture notice')
            with patch.object(ci_package.subprocess, 'run') as run:
                ci_package.sign_macos_bundle(root)
            commands = [call.args[0] for call in run.call_args_list]
            signs = [command[-1] for command in commands if '--sign' in command]
            self.assertEqual(signs[0], code / 'volatility/vol')
            self.assertEqual(set(signs[:-1]), set(binaries))
            self.assertEqual(signs[-2], code / 'martyrdom-desktop')
            self.assertEqual(signs.index(code / 'martyrdom-worker'), 1)
            self.assertEqual(signs[-1], root)
            self.assertEqual(commands[-1], ['codesign', '--verify', '--deep', '--strict', root])
            self.assertEqual(len(commands), 8)

    def test_markdown_in_code_directory_fails_before_signing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'Martyrdom.app'
            code = root / 'Contents/MacOS'
            code.mkdir(parents=True)
            (code / 'VOLATILITY.md').write_text('fixture notice')
            with patch.object(ci_package.subprocess, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'move it to Resources'):
                    ci_package.sign_macos_bundle(root)
            run.assert_not_called()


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
        ctest = next(kwargs for command, kwargs in self.commands if str(command[0]) == "ctest")
        self.assertEqual(
            ctest["env"]["LD_LIBRARY_PATH"].split(os.pathsep)[:2],
            [str(self.build / "tsk-bridge"), str(self.build / "tsk-vendor/lib")],
        )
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
