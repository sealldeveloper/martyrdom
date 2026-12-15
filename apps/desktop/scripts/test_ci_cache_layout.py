"""Exercise the actual trim/metadata CLI sequence for every Unix GUI layout."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import ci_cache_layout
import ci_metadata
import ci_trim
from ci_package import gui_target_dir


class CacheLayoutTests(unittest.TestCase):
    def cli(self, script, *args, env):
        return subprocess.run([sys.executable, '-B', script, *args], env=env,
                              capture_output=True, text=True, timeout=20)

    def test_unix_cli_sequence_preserves_dependencies_and_siblings(self):
        for platform in ('linux', 'macos'):
            for arch in ('x86_64', 'aarch64'):
                with self.subTest(platform=platform, arch=arch), tempfile.TemporaryDirectory() as temporary:
                    base = Path(temporary).resolve()
                    cache = base / 'cache'
                    env = dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(cache), GITHUB_ACTIONS='true',
                               GITHUB_OUTPUT=str(base / 'output'))
                    with patch.dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(cache)):
                        target = gui_target_dir(base / 'build', platform, arch)
                    release = target / 'release'
                    deps = release / 'deps'
                    deps.mkdir(parents=True)
                    metadata = b'fixture metadata bytes' * 10
                    lib = deps / 'libthird-abc.rlib'
                    meta = deps / 'libthird-abc.rmeta'
                    lib.write_bytes(b'archive-prefix' + metadata + b'archive-suffix')
                    meta.write_bytes(metadata)
                    stamp = 1_700_000_000_123_456_789
                    os.utime(meta, ns=(stamp, stamp))
                    stamp = meta.stat().st_mtime_ns
                    local = deps / 'libmartyrdom_fixture-abc.rlib'
                    local.write_bytes(b'local code must be rebuilt')
                    fingerprint = release / '.fingerprint/martyrdom-fixture-abc'
                    fingerprint.mkdir(parents=True)
                    (fingerprint / 'lib-fixture').write_text('stale')
                    sibling = cache / platform / ('aarch64' if arch == 'x86_64' else 'x86_64') / 'keep'
                    sibling.parent.mkdir(parents=True)
                    sibling.write_bytes(b'sibling')
                    trim = self.cli(ci_trim.__file__, platform, arch, env=env)
                    self.assertEqual(trim.returncode, 0, trim.stderr)
                    self.assertIn('before trim', trim.stdout)
                    self.assertIn('after trim', trim.stdout)
                    self.assertTrue(deps.is_dir())
                    self.assertFalse(local.exists())
                    self.assertFalse(fingerprint.exists())
                    compact = self.cli(ci_metadata.__file__, 'compact', arch, platform, env=env)
                    self.assertEqual(compact.returncode, 0, compact.stderr)
                    self.assertFalse(meta.exists())
                    restore = self.cli(ci_metadata.__file__, 'restore', arch, platform, env=env)
                    self.assertEqual(restore.returncode, 0, restore.stderr)
                    self.assertEqual(meta.read_bytes(), metadata)
                    self.assertEqual(meta.stat().st_mtime_ns, stamp)
                    self.assertEqual(sibling.read_bytes(), b'sibling')
                    self.assertEqual((base / 'output').read_text().strip(), 'restored=1')

    def test_missing_dependencies_fail_closed_with_diagnostics(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            (base / 'linux/aarch64/gui/release').mkdir(parents=True)
            env = dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(base))
            result = self.cli(ci_metadata.__file__, 'compact', 'aarch64', 'linux', env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Expected disposable Cargo dependencies', result.stderr)
            self.assertIn('GUI cache layout:', result.stdout)
            self.assertIn('"exists": false', result.stdout)

    @unittest.skipUnless(os.name == 'posix', 'requires unprivileged symlinks')
    def test_linked_dependencies_fail_closed_without_listing_external_contents(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            release = base / 'linux/aarch64/gui/release'
            release.mkdir(parents=True)
            external = base / 'external'
            external.mkdir()
            (external / 'SENTINEL_DO_NOT_LIST').write_text('never read')
            (release / 'deps').symlink_to(external, target_is_directory=True)
            env = dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(base))
            result = self.cli(ci_metadata.__file__, 'compact', 'aarch64', 'linux', env=env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Expected disposable Cargo dependencies', result.stderr)
            self.assertIn('"symlink": true', result.stdout)
            self.assertNotIn('SENTINEL_DO_NOT_LIST', result.stdout)
            self.assertEqual((external / 'SENTINEL_DO_NOT_LIST').read_text(), 'never read')

    def test_diagnostic_listings_are_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            for index in range(40):
                (base / str(index)).touch()
            info = ci_cache_layout.describe(base, entries=True)
            self.assertEqual(len(info['entries']), 24)
            self.assertTrue(info['entries_truncated'])
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, 'platform/architecture'):
                    ci_cache_layout.report_gui_layout(base, '../outside', 'aarch64', 'fixture')


if __name__ == '__main__':
    unittest.main()
