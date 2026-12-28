import unittest
from pathlib import Path

import bundle_volatility as bundle


class InventoryArguments(unittest.TestCase):
    def setUp(self):
        self.path = str(Path.cwd() / 'synthetic file')
        self.request = ['-f', self.path, '--offline', '-q', '-r', 'jsonl',
                        '--cache-path', self.path, '-o', self.path]

    def test_supported(self):
        self.assertTrue(bundle.allowed(['-h']))
        self.assertEqual(len(bundle.PLUGINS), 23)
        for name in bundle.PLUGINS:
            self.assertTrue(bundle.allowed(self.request + [name]))
            self.assertTrue(bundle.allowed(self.request + ['-s', self.path, name]))

    def test_no_extra_options(self):
        args = self.request + [bundle.PLUGINS[0]]
        for invalid in ([], ['--help'], ['-h', '-v'], args + ['--dump'],
                        self.request + ['unlisted'], args[:2] + args[3:],
                        self.request + ['-p', self.path, args[-1]]):
            self.assertFalse(bundle.allowed(invalid))

    def test_local_paths_only(self):
        for value in ('relative', '//network/share', 'https://example.org', '-'):
            for index in (1, 7, 9, 11):
                args = self.request + ['-s', self.path, bundle.PLUGINS[0]]
                args[index] = value
                self.assertFalse(bundle.allowed(args))

    def test_macos_notices_are_resources_not_nested_code(self):
        binary_dir = Path('Martyrdom.app/Contents/MacOS')
        self.assertEqual(bundle.documentation_directory('macos', binary_dir),
                         Path('Martyrdom.app/Contents/Resources/volatility'))
        self.assertEqual(bundle.documentation_directory('linux', Path('Martyrdom/bin')),
                         Path('Martyrdom/bin/volatility'))
        self.assertEqual(bundle.documentation_directory('windows', Path('Martyrdom')),
                         Path('Martyrdom/volatility'))

    def test_cross_compilation_rejected(self):
        with self.assertRaises(ValueError):
            bundle.stage('other', 'other', '.')


if __name__ == '__main__':
    unittest.main()
