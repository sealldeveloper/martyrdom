"""Workflow contracts for source-only Cargo download caching (no YAML dependency)."""
from pathlib import Path
import unittest


class CargoDownloadWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = (Path(__file__).resolve().parents[3] /
                        '.github/workflows/build-artifacts.yml').read_text(encoding='utf-8')

    def step(self, name):
        return self.workflow.split('      - name: ' + name + '\n', 1)[1].split('\n      - ', 1)[0]

    def test_restore_and_save_use_identical_source_only_paths(self):
        restore = self.step('Restore Cargo downloads')
        save = self.step('Save Cargo downloads')
        paths = ('            ~/.cargo/registry/index\n'
                 '            ~/.cargo/registry/cache\n'
                 '            ~/.cargo/git/db\n')
        for step in (restore, save):
            self.assertIn('          path: |\n' + paths, step)
            self.assertIn('continue-on-error: true', step)
            for excluded in ('registry/src', 'git/checkouts', 'credentials', '~/.cargo/bin'):
                self.assertNotIn(excluded, step)

    def test_identity_covers_target_downloads_and_lockfiles_not_compiler(self):
        restore = self.step('Restore Cargo downloads')
        self.assertIn("key: cargo-downloads-v1-${{ runner.os }}-${{ matrix.arch }}-${{ hashFiles('**/Cargo.lock') }}", restore)
        self.assertNotIn('cache-compiler', restore)
        self.assertIn("if: matrix.platform != 'linux' || inputs.linux_bundle_run == ''", restore)

    def test_only_successful_builds_populate_immutable_download_cache(self):
        save = self.step('Save Cargo downloads')
        for guard in ('success()', "steps.windows-build.outcome == 'success'",
                      "steps.unix-build.outcome == 'success'",
                      "steps.cargo-downloads.outputs.cache-primary-key != ''",
                      "steps.cargo-downloads.outputs.cache-hit != 'true'"):
            self.assertIn(guard, save)
        self.assertIn('key: ${{ steps.cargo-downloads.outputs.cache-primary-key }}', save)
        self.assertNotIn('always()', save)


if __name__ == '__main__':
    unittest.main()
