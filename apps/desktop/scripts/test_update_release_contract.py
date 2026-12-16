"""Protect version consistency between update detection and native packaging."""
from pathlib import Path
import unittest


class UpdateReleaseContractTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[3]
        self.workflow = (self.root / '.github/workflows/build-artifacts.yml').read_text()

    def test_ci_resolves_and_stamps_one_validated_version(self):
        self.assertIn('build_version:', self.workflow)
        self.assertIn("version = set_version(Path('apps/desktop'),", self.workflow)
        self.assertIn("print('BUILD_VERSION=' + version", self.workflow)
        self.assertLess(self.workflow.index('Resolve native build version'),
                        self.workflow.index('Restore GUI Cargo intermediates'))

    def test_native_package_names_do_not_hardcode_the_initial_release(self):
        self.assertNotIn('Martyrdom-1.0.0-', self.workflow)
        self.assertNotIn('--version 1.0.0', self.workflow)
        self.assertIn('--version "$env:BUILD_VERSION"', self.workflow)
        self.assertIn('--version "$BUILD_VERSION"', self.workflow)
        self.assertIn('dist/Martyrdom-${BUILD_VERSION}-linux-', self.workflow)
        script = (self.root / 'apps/desktop/packaging/package_appimage.sh').read_text()
        self.assertIn('Martyrdom-${version}-linux-', script)
        self.assertIn("os.environ.get('BUILD_VERSION')", script)
        self.assertIn('tomllib.loads', script)

    def test_update_publication_requires_consolidated_release_checksums(self):
        documentation = (self.root / 'apps/desktop/README.md').read_text()
        self.assertIn('one consolidated `SHA256SUMS`', documentation)
        self.assertIn('draft', documentation)
        self.assertIn('default six-platform matrix', documentation)


if __name__ == '__main__':
    unittest.main()
