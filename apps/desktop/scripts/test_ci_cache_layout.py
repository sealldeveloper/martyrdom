"""Exercise the actual trim/metadata CLI sequence for every Unix GUI layout."""
import contextlib
import io
import itertools
import json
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
            for arch, modern in itertools.product(('x86_64', 'aarch64'), (False, True)):
                with self.subTest(platform=platform, arch=arch, modern=modern), tempfile.TemporaryDirectory() as temporary:
                    base = Path(temporary).resolve()
                    cache = base / 'cache'
                    env = dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(cache), GITHUB_ACTIONS='true',
                               GITHUB_OUTPUT=str(base / 'output'))
                    with patch.dict(os.environ, MARTYRDOM_GUI_CARGO_CACHE=str(cache)):
                        target = gui_target_dir(base / 'build', platform, arch)
                    release = target / 'release'
                    deps = release / ('build/third/0123456789abcdef/out' if modern else 'deps')
                    deps.mkdir(parents=True)
                    metadata = b'fixture metadata bytes' * 10
                    lib = deps / 'libthird-abc.rlib'
                    meta = deps / 'libthird-abc.rmeta'
                    lib.write_bytes(b'archive-prefix' + metadata + b'archive-suffix')
                    meta.write_bytes(metadata)
                    stamp = 1_700_000_000_123_456_789
                    os.utime(meta, ns=(stamp, stamp))
                    stamp = meta.stat().st_mtime_ns
                    local = (release / 'build/martyrdom-fixture/0123456789abcdef/out/libmartyrdom_fixture.rlib'
                             if modern else deps / 'libmartyrdom_fixture-abc.rlib')
                    local.parent.mkdir(parents=True, exist_ok=True)
                    local.write_bytes(b'local code must be rebuilt')
                    rootlib = release / 'libmartyrdom_tsk_worker.rlib'
                    rootlib.write_bytes(b'local root library')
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
                    self.assertFalse(rootlib.exists())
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

    def test_modern_workers_include_host_and_explicit_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            expected = []
            for prefix in ('release', 'aarch64-unknown-linux-gnu/release'):
                out = root / prefix / 'build/third/0123456789abcdef/out'
                out.mkdir(parents=True)
                expected.append(out)
            seen = []
            self.assertEqual(ci_metadata.worker_metadata(root, lambda path: seen.append(path) or 1), 2)
            self.assertCountEqual(seen, expected)

    def test_restore_readiness_requires_every_package_index(self):
        for invalid in ('{broken json', json.dumps({'missing.rmeta': [0, 1, 'bad', 0]})):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                good, bad = root / 'good', root / 'bad'
                good.mkdir()
                bad.mkdir()
                (good / 'libthird.rmeta').write_bytes(b'metadata')
                (good / 'libthird.rlib').write_bytes(b'prefixmetadata')
                ci_metadata.compact(good)
                (bad / 'metadata-v1.json').write_text(invalid)
                output = root / 'output'
                self.assertEqual(ci_metadata.restore_many([good, bad], output=output), 1)
                self.assertFalse(output.exists())

    @unittest.skipUnless(os.name == 'posix', 'requires unprivileged symlinks')
    def test_modern_layout_rejects_linked_parents(self):
        for part in ('build', 'build/third', 'build/third/0123456789abcdef',
                     'build/third/0123456789abcdef/out'):
            with self.subTest(part=part), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                release, external = root / 'release', root / 'external'
                release.mkdir()
                external.mkdir()
                link = release / part
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(external, target_is_directory=True)
                with self.assertRaisesRegex(ValueError, 'unexpected link'):
                    ci_cache_layout.metadata_directories(release)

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
