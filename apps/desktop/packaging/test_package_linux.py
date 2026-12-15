import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('linux_packaging', Path(__file__).with_name('package_linux.py'))
packaging = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packaging)


@unittest.skipUnless(sys.platform == 'linux', 'Linux packaging workflow')
class PackagingOverlapTests(unittest.TestCase):
    def test_linux_setup_joins_fetch_and_preserves_apt_failures(self):
        root = Path(__file__).resolve().parents[3]
        workflow = (root / '.github/workflows/build-artifacts.yml').read_text(encoding='utf-8')
        step = workflow.split('Linux build dependencies\n', 1)[1].split('      - name:', 1)[0]
        command = textwrap.dedent(step.split('run: |\n', 1)[1])
        for prebuilt in ('', '123'):
            for update, install, fetch in ((0, 0, 0), (0, 0, 13), (9, 0, 13), (0, 7, 0), (0, 7, 13)):
                with self.subTest(prebuilt=prebuilt, update=update, install=install, fetch=fetch), \
                        tempfile.TemporaryDirectory() as tmp:
                    work = Path(tmp)
                    os.mkfifo(work / 'ready')
                    sudo = work / 'sudo'
                    sudo.write_text('#!/bin/bash\nset -e\ntest "$1" = apt-get\necho "$2" >>calls\n'
                                    'if [[ $2 == update ]]; then\n'
                                    '  if [[ -z $PREBUILT_LINUX_RUN ]]; then read -r ack <ready; fi\n'
                                    '  exit "$UPDATE"\nfi\nexit "$INSTALL"\n')
                    python = work / 'python'
                    python.write_text('#!/bin/bash\nset -e\ntest "$*" = "native/tsk-bridge/vendor/vendor.py fetch"\n'
                                      'touch fetched\nif [[ -z $PREBUILT_LINUX_RUN ]]; then echo ok >ready; fi\nexit "$FETCH"\n')
                    for script in (sudo, python):
                        script.chmod(0o755)
                    result = subprocess.run(['bash', '-eo', 'pipefail', '-c', command], cwd=work, timeout=5,
                                            env=dict(PATH=tmp + os.pathsep + os.defpath, PREBUILT_LINUX_RUN=prebuilt,
                                                     UPDATE=str(update), INSTALL=str(install), FETCH=str(fetch)))
                    self.assertEqual(result.returncode, update or install or (0 if prebuilt else fetch))
                    self.assertEqual((work / 'fetched').exists(), not prebuilt)
                    self.assertEqual((work / 'calls').read_text().splitlines(), ['update'] if update else ['update', 'install'])

    def test_workflow_joins_both_tasks_and_propagates_failures(self):
        root = Path(__file__).resolve().parents[3]
        workflow = (root / '.github/workflows/build-artifacts.yml').read_text(encoding='utf-8')
        step = workflow.split('Linux AppImage and Flatpak runtime', 1)[1].split('      - name:', 1)[0]
        command = textwrap.dedent(step.split('run: |\n', 1)[1])
        for arch in ('x86_64', 'aarch64'):
            for image, remote, install in ((0, 0, 0), (17, 0, 0), (0, 23, 0), (0, 0, 31), (17, 0, 31)):
                with self.subTest(arch=arch, image=image, remote=remote, install=install), tempfile.TemporaryDirectory() as tmp:
                    work = Path(tmp)
                    # A FIFO handshake requires both tasks to be running concurrently.
                    os.mkfifo(work / 'ready')
                    script = work / 'apps/desktop/packaging/package_appimage.sh'
                    script.parent.mkdir(parents=True)
                    script.write_text('set -e\ntest "$1" = "$ARCH"\nread -r ack <ready\nexit "$IMAGE"\n')
                    flatpak = work / 'flatpak'
                    flatpak.write_text('#!/bin/bash\nset -e\necho "$1" >>calls\n'
                                       'if [[ $1 == remote-add ]]; then echo ready >ready; exit "$REMOTE"; fi\n'
                                       'exit "$INSTALL"\n')
                    flatpak.chmod(0o755)
                    result = subprocess.run(['bash', '-eo', 'pipefail', '-c', command.replace('${{ matrix.arch }}', arch)],
                                            cwd=work, timeout=5, stdout=subprocess.DEVNULL,
                                            env=dict(PATH=tmp + os.pathsep + os.defpath, ARCH=arch, IMAGE=str(image),
                                                     REMOTE=str(remote), INSTALL=str(install)))
                    self.assertEqual(result.returncode, image or remote or install)
                    self.assertEqual((work / 'calls').read_text().splitlines(),
                                     ['remote-add'] if remote else ['remote-add', 'install'])


class DebDependencyTests(unittest.TestCase):
    def test_python_dependency_follows_bundled_memory_helper(self):
        for has_helper in (False, True):
            with self.subTest(helper=has_helper), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                bundle = root / 'bundle'
                bundle.mkdir()
                if has_helper:
                    helper = bundle / 'bin/memory/snapshot.py'
                    helper.parent.mkdir(parents=True)
                    helper.write_text('# synthetic fixture\n')
                controls = []

                def capture(*args):
                    if args[0] == 'dpkg-deb' and '--build' in args:
                        controls.append((args[-2] / 'DEBIAN/control').read_text())

                with patch.object(packaging, 'copy_payload',
                                  side_effect=lambda bundle, destination, *args: destination.mkdir(parents=True)), \
                        patch.object(packaging, 'run', side_effect=capture):
                    packaging.make_deb(bundle, root / 'fixture.deb', '1.0.0', 'amd64', root)
                self.assertEqual(len(controls), 1)
                dependencies = next(line.removeprefix('Depends: ').split(', ')
                                    for line in controls[0].splitlines() if line.startswith('Depends: '))
                self.assertEqual('python3' in dependencies, has_helper)
                self.assertIn('libgtk-3-0', dependencies)


class PackageTimingTests(unittest.TestCase):
    def test_ci_logs_only_verified_packages_and_stops_on_failure(self):
        argv = ['package_linux.py', '--bundle', '.', '--dist', '.', '--name', 'fixture',
                '--version', '1.0.0', '--arch', 'aarch64']
        with patch.object(sys, 'argv', argv), patch.dict(os.environ, GITHUB_ACTIONS='true'), \
                patch.object(packaging.time, 'monotonic', side_effect=[10, 22, 23]), \
                patch.object(packaging, 'make_deb') as deb, \
                patch.object(packaging, 'make_rpm', side_effect=RuntimeError('verification failed')) as rpm, \
                patch.object(packaging, 'make_flatpak') as flatpak, patch('builtins.print') as log:
            with self.assertRaisesRegex(RuntimeError, 'verification failed'):
                packaging.main()
            self.assertEqual(deb.call_args.args[1:4], (Path.cwd() / 'fixture.deb', '1.0.0', 'arm64'))
            self.assertEqual(rpm.call_args.args[1:4], (Path.cwd() / 'fixture.rpm', '1.0.0', 'aarch64'))
            flatpak.assert_not_called()
            log.assert_called_once_with('Linux package and verification: deb | 12.0s', flush=True)


    def test_overlap_requires_ci_cpu_and_scratch_space(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, GITHUB_ACTIONS='true'), \
                patch.object(os, 'sched_getaffinity', create=True, return_value={0, 1}) as cores, \
                patch.object(packaging.shutil, 'disk_usage') as usage:
            root = Path(directory)
            bundle, dist = root / 'bundle', root / 'dist'
            bundle.mkdir()
            dist.mkdir()
            (bundle / 'asset').write_bytes(bytes(4096))
            usage.return_value.free = 2 * 1024**3
            self.assertFalse(packaging.can_overlap_packages(bundle, dist))
            usage.return_value.free *= 2
            self.assertTrue(packaging.can_overlap_packages(bundle, dist))
            self.assertFalse(packaging.can_overlap_packages(bundle, bundle / 'dist'))
            with patch.dict(os.environ, GITHUB_ACTIONS='false'):
                self.assertFalse(packaging.can_overlap_packages(bundle, dist))
            cores.return_value = {0}
            self.assertFalse(packaging.can_overlap_packages(bundle, dist))
            cores.side_effect = OSError('unavailable')
            self.assertFalse(packaging.can_overlap_packages(bundle, dist))

    def test_deb_failure_prevents_later_package_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            bundle, dist = root / 'bundle', root / 'dist'
            bundle.mkdir()
            dist.mkdir()
            (dist / 'previous.tar.gz').write_bytes(b'previous')
            argv = ['package_linux.py', '--bundle', str(bundle), '--dist', str(dist),
                    '--name', 'fixture', '--version', '1.0.0', '--arch', 'x86_64']

            def flatpak(source, output, *args):
                self.assertNotIn(dist, output.parents)
                output.write_bytes(b'completed')

            with patch.object(sys, 'argv', argv), patch.object(packaging, 'can_overlap_packages', return_value=True), \
                    patch.object(packaging, 'make_deb', side_effect=RuntimeError('deb verification')), \
                    patch.object(packaging, 'make_rpm') as rpm, patch.object(packaging, 'make_flatpak', side_effect=flatpak):
                with self.assertRaisesRegex(RuntimeError, 'deb verification'):
                    packaging.main()
                rpm.assert_not_called()
            self.assertEqual(set(root.iterdir()), {bundle, dist})
            self.assertEqual(list(dist.iterdir()), [dist / 'previous.tar.gz'])
            self.assertEqual((dist / 'previous.tar.gz').read_bytes(), b'previous')

    def test_parallel_packages_keep_unverified_flatpak_out_of_uploads(self):
        for failure in (None, 'rpm', 'flatpak'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                dist = root / 'dist'
                dist.mkdir()
                bundle = root / 'bundle'
                bundle.mkdir()
                ready = threading.Barrier(2, timeout=5)

                def build(source, output, version, arch, assets):
                    self.assertEqual((source, version, arch), (bundle, '1.0.0', 'x86_64'))
                    kind = output.suffix[1:]
                    if kind == 'flatpak':
                        self.assertNotIn(dist, output.parents)
                    output.write_text(kind)
                    ready.wait()
                    self.assertFalse((dist / 'fixture.flatpak').exists())
                    if kind == failure:
                        raise RuntimeError(kind)

                argv = ['package_linux.py', '--bundle', str(bundle), '--dist', str(dist),
                        '--name', 'fixture', '--version', '1.0.0', '--arch', 'x86_64']
                with patch.object(sys, 'argv', argv), patch.object(packaging, 'can_overlap_packages', return_value=True), \
                        patch.object(packaging, 'make_deb'), patch.object(packaging, 'make_rpm', side_effect=build), \
                        patch.object(packaging, 'make_flatpak', side_effect=build):
                    if failure:
                        with self.assertRaisesRegex(RuntimeError, failure):
                            packaging.main()
                        self.assertFalse((dist / 'fixture.flatpak').exists())
                    else:
                        packaging.main()
                        self.assertEqual((dist / 'fixture.flatpak').read_text(), 'flatpak')
                self.assertEqual(set(root.iterdir()), {dist, bundle})


class FlatpakTests(unittest.TestCase):
    def test_ci_flatpak_phase_times_require_successful_verification(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, GITHUB_ACTIONS='true'), \
                patch.object(packaging.time, 'monotonic', side_effect=[1, 11, 41, 46, 51, 61, 91]), \
                patch.object(packaging, 'run') as run, patch('builtins.print') as log:
            root = Path(directory)
            args = (root, root / 'test.flatpak', '1.0.0', 'x86_64', Path(__file__).parent)
            packaging.make_flatpak(*args)
            log.assert_called_once_with('Flatpak phases: builder 10.0s | bundle 30.0s | verification 5.0s', flush=True)
            log.reset_mock()
            run.side_effect = [None] * 4 + [RuntimeError('missing ref')]
            with self.assertRaisesRegex(RuntimeError, 'missing ref'):
                packaging.make_flatpak(*args)
            log.assert_not_called()

    def test_native_icon_directory_matches_png_dimensions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / 'Martyrdom'
            bundle.mkdir()
            destination = root / 'payload'
            packaging.copy_payload(bundle, destination, Path(__file__).parent, '1.0.0')
            icon = destination / f'usr/share/icons/hicolor/256x256/apps/{packaging.APP_ID}.png'
            data = icon.read_bytes()
            self.assertEqual(data[:8], b'\x89PNG\r\n\x1a\n')
            self.assertEqual((int.from_bytes(data[16:20], 'big'), int.from_bytes(data[20:24], 'big')), (256, 256))
            self.assertFalse((destination / 'usr/share/icons/hicolor/512x512').exists())

    def test_state_build_and_manifest_share_one_temporary_directory(self):
        for arch in ('x86_64', 'aarch64'):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bundle = root / 'Martyrdom'
                bundle.mkdir()
                calls = []

                def record(*args, **kwargs):
                    calls.append((args, kwargs))
                    if args[0] != 'flatpak-builder':
                        return
                    state = next(arg for arg in args if str(arg).startswith('--state-dir='))
                    state_path = Path(str(state).split('=', 1)[1])
                    build = Path(args[-2])
                    manifest_path = Path(args[-1])
                    self.assertEqual(state_path.parent, build.parent)
                    self.assertEqual(manifest_path.parent, build.parent)
                    self.assertEqual(kwargs['cwd'], build.parent)
                    self.assertIn(f'--arch={arch}', args)
                    manifest = json.loads(manifest_path.read_text())
                    self.assertEqual(manifest['branch'], 'stable')
                    self.assertEqual(manifest['runtime-version'], '25.08')
                    self.assertEqual(manifest['command'], 'martyrdom')
                    commands = manifest['modules'][0]['build-commands']
                    self.assertTrue(any('/hicolor/256x256/apps/' in command for command in commands))

                with patch.object(packaging, 'run', side_effect=record):
                    packaging.make_flatpak(bundle, root / 'test.flatpak', '1.0.0', arch, Path(__file__).parent)
                self.assertEqual(
                    [str(call[0][0]) for call in calls],
                    ['flatpak-builder', 'flatpak', 'ostree', 'flatpak', 'ostree'],
                )
                self.assertEqual(calls[2][0][2:], ('init', '--mode=archive-z2'))
                self.assertEqual(calls[4][0][-1], f'app/{packaging.APP_ID}/{arch}/stable')


class RpmDependencyTests(unittest.TestCase):
    def test_private_soname_scan_is_limited_to_elf_libraries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            library = root / 'libprivate.so.1'
            library.write_bytes(b'\x7fELF' + bytes(64))
            (root / 'notes.so').write_text('not an ELF library')
            with patch.object(packaging.subprocess, 'check_output', return_value=' (SONAME) Library soname: [libprivate.so.1]\n') as probe:
                self.assertEqual(packaging.bundled_sonames(root), {'libprivate.so.1'})
            self.assertEqual(probe.call_count, 1)

    def test_library_without_soname_is_private_by_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'vmm.so').write_bytes(b'\x7fELF' + bytes(64))
            with patch.object(packaging.subprocess, 'check_output', return_value=' (NEEDED) Shared library: [leechcore.so]\n'):
                self.assertEqual(packaging.bundled_sonames(root), {'vmm.so'})

    def test_unsafe_soname_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'libprivate.so').write_bytes(b'\x7fELF' + bytes(64))
            with patch.object(packaging.subprocess, 'check_output', return_value=' (SONAME) Library soname: [../../escape]\n'):
                with self.assertRaises(ValueError):
                    packaging.bundled_sonames(root)

    def make_fixture_rpm(self, requirements, provides):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = root / 'Martyrdom'
            bundle.mkdir()
            payload = bytes(range(256)) * 2048 + b'partial block'
            (bundle / 'asset').write_bytes(payload)

            def fake_run(*args, **kwargs):
                if args[0] == 'rpmbuild':
                    spec = Path(args[-1])
                    text = spec.read_text()
                    self.assertIn('Source0: martyrdom-payload.tar\n', text)
                    self.assertEqual(text.count('tar -xf'), 1)
                    self.assertIn('tar -xf %{SOURCE0} -C %{buildroot} opt usr\n', text.split('%install\n')[1])
                    self.assertNotIn('cp -a opt usr', text)
                    self.assertFalse((spec.parent.parent / 'payload').exists())
                    self.assertTrue(bundle.is_dir())
                    source = spec.parent.parent / 'SOURCES/martyrdom-payload.tar'
                    with tarfile.open(source, 'r:') as archive:
                        self.assertTrue(archive.getmember('opt/martyrdom').isdir())
                        with archive.extractfile('opt/martyrdom/asset') as asset:
                            self.assertEqual(asset.read(), payload)
                        self.assertEqual(archive.getmember('usr/bin/martyrdom').mode, 0o755)
                    self.assertIn('AutoProv: no', text)
                    self.assertNotIn('AutoReqProv: no', text)
                    self.assertIn('__requires_exclude', text)
                    expression = next(line for line in text.splitlines() if line.startswith('%global __requires_exclude ')).split(' ', 2)[2]
                    self.assertNotIn(chr(92), expression)
                    self.assertIsNotNone(packaging.re.fullmatch(expression, 'libprivate.so.1()(64bit)'))
                    self.assertIsNone(packaging.re.fullmatch(expression, 'libcrypto.so.3()(64bit)'))
                    self.assertIn('libEGL.so.1()(64bit)', text)
                    rpm = spec.parent.parent / 'RPMS/x86_64/martyrdom.rpm'
                    rpm.parent.mkdir(parents=True)
                    rpm.write_bytes(b'fixture rpm')

            def query(command, **kwargs):
                return requirements if '--requires' in command else provides

            with patch.object(packaging, 'bundled_sonames', return_value={'libprivate.so.1'}), \
                    patch.object(packaging, 'run', side_effect=fake_run), \
                    patch.object(packaging.subprocess, 'check_output', side_effect=query):
                packaging.make_rpm(bundle, root / 'out.rpm', '1.0.0', 'x86_64', Path(__file__).parent)

    def test_rpm_keeps_system_abi_requirements_and_no_private_provides(self):
        self.make_fixture_rpm('libc.so.6(GLIBC_2.34)(64bit)\n', 'martyrdom = 1.0.0\n')

    def test_missing_abi_generation_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, 'glibc ABI'):
            self.make_fixture_rpm('/bin/sh\n', 'martyrdom = 1.0.0\n')

    def test_private_dependencies_or_provides_fail_closed(self):
        libc = 'libc.so.6(GLIBC_2.34)(64bit)\n'
        private = 'libprivate.so.1()(64bit)\n'
        for requirements, provides in ((libc + private, ''), (libc, private)):
            with self.subTest(requirements=requirements, provides=provides), self.assertRaisesRegex(RuntimeError, 'Private library'):
                self.make_fixture_rpm(requirements, provides)


if __name__ == '__main__':
    unittest.main()
