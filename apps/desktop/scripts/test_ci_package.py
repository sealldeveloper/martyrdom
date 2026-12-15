"""Focused release-orchestration tests; all compilers and native binaries are fixtures."""

from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import ci_package


class ProjectLicenseTests(unittest.TestCase):
    def test_license_and_exact_source_reference_stay_outside_macos_code(self):
        for platform, relative in [('linux', 'share/martyrdom'), ('windows', '.'),
                                   ('macos', 'Contents/Resources')]:
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                license_bytes = b'Synthetic GPL license fixture\n'
                (root / 'LICENSE').write_bytes(license_bytes)
                bundle = root / 'bundle'
                commit = 'a' * 64
                with patch.dict(os.environ, GITHUB_SHA=commit):
                    ci_package.stage_project_license(root, bundle, platform)
                resources = bundle / relative
                self.assertEqual((resources / 'LICENSE.txt').read_bytes(), license_bytes)
                notice = (resources / 'SOURCE.txt').read_text()
                self.assertIn('/tree/' + commit, notice)
                self.assertIn('GPL-3.0-only', notice)
                self.assertIn('Third-party', notice)
                self.assertFalse((bundle / 'Contents/MacOS/LICENSE.txt').exists())

    def test_local_build_source_notice_does_not_claim_an_invalid_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'LICENSE').write_text('fixture')
            with patch.dict(os.environ, GITHUB_SHA='invalid revision'):
                ci_package.stage_project_license(root, root / 'bundle', 'windows')
            notice = (root / 'bundle/SOURCE.txt').read_text()
            self.assertNotIn('/tree/', notice)
            self.assertNotIn('invalid revision', notice)


class DesktopBuildTests(unittest.TestCase):
    def test_gui_timings_skip_fresh_units_and_tolerate_format_changes(self):
        with tempfile.TemporaryDirectory() as tmp, patch('builtins.print') as log:
            root = Path(tmp)
            report = root / 'cargo-timings/cargo-timing.html'
            report.parent.mkdir()
            report.write_text('const UNIT_DATA = ' + json.dumps([
                {'name': 'dep', 'mode': 'build', 'duration': 0},
                {'name': 'gui', 'mode': 'todo', 'target': '', 'duration': 2.5},
                {'name': 'native', 'target': ' build-script (run)', 'duration': 4.0},
            ]) + ';')
            ci_package.report_gui_timings(root)
            log.assert_any_call('GUI Cargo: native (build-script (run)) 4.00s')
            log.assert_called_with('GUI Cargo: gui (compile) 2.50s')
            self.assertEqual(log.call_count, 3)
            report.write_text('different format')
            ci_package.report_gui_timings(root)
            log.assert_called_with('GUI Cargo timing breakdown unavailable')

    def test_gui_timing_excludes_overlapping_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp, patch('builtins.print') as log:
            root = Path(tmp)
            report = root / 'cargo-timings/cargo-timing.html'
            report.parent.mkdir()
            for target in (' martyrdom-desktop "bin"', ' bin "martyrdom-desktop"'):
                with self.subTest(target=target):
                    log.reset_mock()
                    report.write_text('const UNIT_DATA = ' + json.dumps([
                        {'name': 'dep', 'start': 1, 'duration': 6},
                        {'name': 'martyrdom-desktop', 'target': ' bin "other"', 'start': 0, 'duration': 5},
                        {'name': 'martyrdom-desktop', 'target': target, 'start': 4, 'duration': 10},
                    ]) + ';')
                    ci_package.report_gui_timings(root)
                    log.assert_any_call('GUI binary: started at 4.00s; final non-overlapping time 7.00s')

    def test_finished_phases_survive_later_failure(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ci_package.time, 'monotonic', side_effect=[12, 45]), \
                patch('builtins.print', wraps=print) as log:
            summary = Path(tmp) / 'summary'
            summary.write_text('Phase | Seconds\n--- | ---:\n')
            end = ci_package.finish_phase('Fetch', 10, summary)
            self.assertEqual(summary.read_text().splitlines()[-1], 'Fetch | 2.0')
            ci_package.finish_phase('Compile', end, summary)
            log.assert_any_call('Build phase: Compile | 33.0s', flush=True)
            self.assertEqual(summary.read_text().splitlines()[-2:], ['Fetch | 2.0', 'Compile | 33.0'])

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('pigz'), 'needs Linux pigz')
    def test_parallel_archive_preserves_tar_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / 'Martyrdom'
            bundle.mkdir()
            app = bundle / 'file'
            app.write_bytes(bytes(range(256)) * 5000 + b'partial block')
            app.chmod(0o755)
            # Exercise tar padding and the next header at copy boundaries.
            for size in (0, 65535, 65536, 65537, 131071, 131072, 131073):
                (bundle / f'entry-{size}').write_bytes(b'x' * size)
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

    def test_four_jobs_only_for_opted_in_exact_linux_cache(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True), \
                patch.object(ci_package.subprocess, 'run') as run, \
                patch.object(ci_package.subprocess, 'check_output') as probe, \
                patch.object(ci_package.packaging, 'safe_existing'), \
                patch.object(ci_package.os, 'access', return_value=True):
            root = Path(tmp).resolve()
            (root / 'Cargo.toml').write_text('[package]\nversion = "1.2.3"\n')
            probe.return_value = json.dumps({'result': {'serverInfo': {'version': '1.2.3'}}})
            os.environ.update(GITHUB_ACTIONS='true', MARTYRDOM_GUI_FAST='1', MARTYRDOM_GUI_CARGO_CACHE=str(root))
            for platform, status, opt, limit, enabled in [
                ('linux', 'exact', '1', '3', True), ('linux', 'cold', '1', '3', False),
                ('linux', 'partial', '1', '3', False), ('linux', 'legacy', '1', '3', False),
                ('linux', 'exact', '0', '3', False), ('linux', 'exact', '1', '2', False),
                ('macos', 'exact', '1', '3', False), ('windows', 'exact', '1', '3', False),
            ]:
                os.environ.update(DESKTOP_CACHE_STATUS=status, GUI_FOUR_JOBS=opt, CARGO_BUILD_JOBS=limit)
                ci_package.build_gui('cargo', root, root, platform, 'x86_64')
                command = run.call_args.args[0]
                self.assertEqual(command[0] == '/usr/bin/time', platform == 'linux')
                self.assertEqual('--jobs' in command, enabled)
                if enabled:
                    self.assertEqual(command[-8:-5], ['--jobs', '4', '--timings'])
                self.assertEqual(os.environ['CARGO_BUILD_JOBS'], limit)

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
            os.environ.update(GITHUB_ACTIONS='true', MARTYRDOM_GUI_FAST='1', MARTYRDOM_GUI_CARGO_CACHE=str(root / 'cache'))
            exe = ci_package.build_gui('cargo', root, build, 'linux', 'x86_64')
            self.assertEqual(exe, root / 'cache/linux/x86_64/gui/release/martyrdom-desktop')
            handshake = json.loads(probe.call_args.kwargs['input'])
            self.assertEqual(handshake['method'], 'initialize')
            self.assertEqual(handshake['params']['protocolVersion'], '2025-03-26')
            self.assertIn('clientInfo', handshake['params'])
            self.assertEqual(handshake['params']['capabilities'], {})
            command = run.call_args.args[0]
            index = command.index('cargo')
            self.assertEqual(command[index+1:index+4], ['rustc', '--locked', '--release'])
            self.assertNotIn('--jobs', command)
            self.assertEqual(run.call_args.args[0][-6], '--timings')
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


class MacArchiveTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'darwin', 'requires native macOS archive tools')
    def test_native_archives_preserve_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dist = root / 'dist'
            dist.mkdir()
            bundle = root / 'Example.app'
            relative = Path('Contents/MacOS/Example')
            executable = bundle / relative
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b'#!/bin/sh\nexit 0\n')
            executable.chmod(0o755)
            resources = bundle / 'Contents/Resources'
            resources.mkdir()
            (resources / 'Empty').mkdir()
            (resources / 'Example Icon.icns').write_bytes(bytes(range(256)))
            (resources / 'current').symlink_to('Example Icon.icns')
            (bundle / 'Contents/Info.plist').write_bytes(b'<plist><dict/></plist>')

            def manifest(contents):
                entries = {}
                for path in contents.rglob('*'):
                    payload = (os.readlink(path) if path.is_symlink() else
                               path.read_bytes() if path.is_file() else None)
                    entries[path.relative_to(contents)] = (path.lstat().st_mode, payload)
                return entries

            expected = manifest(bundle / 'Contents')
            ci_package.macos_archives(bundle, dist, 'Example')
            self.assertEqual(manifest(bundle / 'Contents'), expected)
            extracted = root / 'extracted'
            subprocess.run(['ditto', '-x', '-k', dist / 'Example.zip', extracted], check=True)
            self.assertEqual(manifest(extracted / bundle.name / 'Contents'), expected)

            # Compare against the original single-source command, not an assumed
            # layout: hdiutil decides whether to include the enclosing directory.
            baseline = root / 'baseline.dmg'
            subprocess.run(['hdiutil', 'create', '-volname', 'Martyrdom', '-srcfolder', bundle,
                            '-format', 'UDZO', baseline], check=True)

            def inspect(image):
                subprocess.run(['hdiutil', 'verify', image], check=True)
                mount = root / image.stem
                mount.mkdir(exist_ok=True)
                subprocess.run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', mount, image], check=True)
                try:
                    copies = list(mount.rglob(str(relative)))
                    self.assertEqual(len(copies), 1)
                    copy = copies[0]
                    self.assertEqual(manifest(copy.parents[1]), expected)
                    return copy.relative_to(mount)
                finally:
                    subprocess.run(['hdiutil', 'detach', mount], check=True)

            self.assertEqual(inspect(baseline), inspect(dist / 'Example.dmg'))

    def test_overlap_and_publish_only_completed_archives_in_order(self):
        for failure, expected in [(None, ['zip', 'dmg']), ('ditto', []), ('hdiutil', ['zip'])]:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                dist = root / 'dist'
                dist.mkdir()
                bundle = root / 'Example.app'
                bundle.mkdir()
                barrier = threading.Barrier(2, timeout=5)
                commands = {
                    'ditto': ['-c', '-k', '--keepParent', bundle],
                    'hdiutil': ['create', '-volname', 'Martyrdom', '-srcfolder', bundle, '-format', 'UDZO'],
                }

                def run(command, *, check):
                    tool, *args, output = command
                    self.assertTrue(check)
                    self.assertEqual(args, commands[tool])
                    self.assertFalse(output.is_relative_to(dist))
                    output.write_text(tool)
                    barrier.wait()
                    if failure == tool:
                        raise subprocess.CalledProcessError(7, command)

                with patch.object(ci_package.subprocess, 'run', side_effect=run) as mock:
                    if failure:
                        with self.assertRaises(subprocess.CalledProcessError) as error:
                            ci_package.macos_archives(bundle, dist, 'Example')
                        self.assertEqual(error.exception.cmd[0], failure)
                    else:
                        ci_package.macos_archives(bundle, dist, 'Example')
                self.assertEqual(mock.call_count, 2)
                self.assertCountEqual(root.iterdir(), [bundle, dist])
                self.assertCountEqual(dist.iterdir(), [dist / f'Example.{ext}' for ext in expected])
                for ext, tool in zip(expected, commands):
                    self.assertEqual((dist / f'Example.{ext}').read_text(), tool)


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
            target.mkdir(parents=True, exist_ok=True)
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

    def test_bridge_reuses_gui_dependencies_but_rebuilds_and_verifies_worker(self):
        with patch.dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(self.root / 'cache')):
            target = ci_package.gui_target_dir(self.build, 'linux', 'x86_64')
        self.assertEqual(target, self.root / 'cache/linux/x86_64/gui')
        dependency = target / 'release/deps/fixture.rlib'
        dependency.parent.mkdir(parents=True)
        dependency.write_bytes(b'preserved dependency')
        with patch.object(ci_package.subprocess, 'run', side_effect=self.fake_run):
            ci_package.stage_linux_bitlocker_runtime(
                self.root, self.build, self.bundle, self.binary_dir, Path('cargo'),
                cargo_target=target)
        self.assertEqual(dependency.read_bytes(), b'preserved dependency')
        commands = [[str(value) for value in command] for command, _ in self.commands]
        command = next(command for command in commands if command[:2] == ['cargo', 'build'])
        self.assertEqual(command[command.index('--target-dir') + 1], str(target))
        for flag in ('--locked', '--release', 'native-tsk'):
            self.assertIn(flag, command)
        self.assertNotIn('codegen-units=8', command)
        self.assertTrue(any(command[0] == 'ctest' for command in commands))
        self.assertTrue(any(command[0].endswith('martyrdom-tsk-worker') for command in commands))
        self.assertEqual((self.binary_dir / 'martyrdom-tsk-worker-real').read_bytes(), b'worker')
        with patch.dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=''):
            self.assertEqual(ci_package.gui_target_dir(self.build, 'linux', 'x86_64'), self.build / 'gui')
        with patch.dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE='relative'):
            with self.assertRaisesRegex(ValueError, 'absolute path'):
                ci_package.gui_target_dir(self.build, 'linux', 'x86_64')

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
