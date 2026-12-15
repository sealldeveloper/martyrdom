import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('linux_packaging', Path(__file__).with_name('package_linux.py'))
packaging = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packaging)


class FlatpakTests(unittest.TestCase):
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

            def fake_run(*args, **kwargs):
                if args[0] == 'rpmbuild':
                    spec = Path(args[-1])
                    text = spec.read_text()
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
