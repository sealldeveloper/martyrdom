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


if __name__ == '__main__':
    unittest.main()
