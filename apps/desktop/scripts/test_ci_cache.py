"""Regression tests for desktop Actions dependency cache keys."""
import os
from pathlib import Path
import runpy
import shutil
import sys
from unittest.mock import patch
import tempfile
import unittest

import ci_cache
import ci_package


class CacheKeyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stamp('1.0.0')

    def stamp(self, version, units=1, dependency='2.0.0'):
        package = f'name = "martyrdom-desktop"\nversion = "{version}"\n'
        (self.root / 'Cargo.toml').write_text('[package]\n' + package + f'[profile.release]\ncodegen-units = {units}\n')
        (self.root / 'Cargo.lock').write_text('[[package]]\n' + package + f'[[package]]\nname = "dep"\nversion = "{dependency}"\n')

    def test_version_only_reuse_and_dependency_fallback(self):
        first = ci_cache.cache_ids(self.root, b'rust', {})
        self.stamp('2.0.0')
        self.assertEqual(first, ci_cache.cache_ids(self.root, b'rust', {'CARGO_BUILD_JOBS': '4'}))
        self.stamp('2.0.0', dependency='2.0.1')
        second = ci_cache.cache_ids(self.root, b'rust', {})
        self.assertEqual(first[0], second[0])
        self.assertNotEqual(first[1], second[1])

    def test_incompatible_profiles_and_compilers_change_prefix(self):
        prefix = ci_cache.cache_ids(self.root, b'rust', {})[0]
        self.assertNotEqual(prefix, ci_cache.cache_ids(self.root, b'new', {})[0])
        self.assertNotEqual(prefix, ci_cache.cache_ids(self.root, b'rust', {'CARGO_PROFILE_RELEASE_STRIP': 'true'})[0])
        self.stamp('1.0.0', units=8)
        self.assertNotEqual(prefix, ci_cache.cache_ids(self.root, b'rust', {})[0])

    def test_gui_profile_change_preserves_worker_key(self):
        script = self.root / 'scripts/ci_cache.py'
        script.parent.mkdir()
        shutil.copy2(ci_cache.__file__, script)

        def keys(units, strip):
            self.stamp('1.0.0', units=units)
            output = self.root / 'keys'
            output.write_text('')
            with patch.dict(os.environ, GITHUB_OUTPUT=str(output), GITHUB_ENV=str(self.root / 'env'),
                            RUNNER_TEMP=str(self.root), CARGO_PROFILE_RELEASE_STRIP=strip), \
                    patch.object(sys, 'platform', 'linux'), patch('subprocess.check_output', return_value=b'tool'):
                runpy.run_path(str(script), run_name='__main__')
            return dict(line.split('=', 1) for line in output.read_text().splitlines())

        first, second = keys(1, 'debuginfo'), keys(8, 'debuginfo')
        self.assertNotEqual(first['id'], second['id'])
        self.assertEqual(first['worker-id'], second['worker-id'])
        self.assertNotEqual(second['worker-id'], keys(8, 'symbols')['worker-id'])

    def test_registry_move_invalidates_compiled_dependencies(self):
        first, gui = ci_cache.cache_ids(self.root, b'rust', {'CARGO_HOME': '/home/runner/.cargo'})
        second, same = ci_cache.cache_ids(self.root, b'rust', {'CARGO_HOME': '/other/.cargo'})
        self.assertNotEqual(first, second)
        self.assertEqual(gui, same)

    def test_macos_sdk_change_only_invalidates_compiled_cache(self):
        def key(sdk):
            output = self.root / sdk
            with patch.dict(os.environ, GITHUB_OUTPUT=str(output), GITHUB_ENV=str(self.root / 'env'),
                            RUNNER_TEMP=str(self.root)), patch.object(sys, 'platform', 'darwin'), \
                    patch('subprocess.check_output', side_effect=[b'rust', b'clang', sdk.encode()]):
                runpy.run_path(ci_cache.__file__, run_name='__main__')
            return dict(line.split('=', 1) for line in output.read_text().splitlines())

        first, second = key('24A'), key('24B')
        self.assertNotEqual(first['id'], second['id'])
        self.assertEqual(first['gui'], second['gui'])

    def test_windows_runner_image_isolates_native_cache_only(self):
        def key(image, run):
            output = self.root / run
            with patch.dict(os.environ, GITHUB_OUTPUT=str(output), GITHUB_ENV=str(self.root / 'env'),
                            RUNNER_TEMP=str(self.root), ImageVersion=image, GITHUB_RUN_ID=run), \
                    patch.object(sys, 'platform', 'win32'), patch('subprocess.check_output', return_value=b'rust'):
                runpy.run_path(ci_cache.__file__, run_name='__main__')
            return dict(line.split('=', 1) for line in output.read_text().splitlines())

        first = key('2026.1', '1')
        self.assertEqual(first, key('2026.1', '2'))
        second = key('2026.2', '3')
        self.assertNotEqual(first['id'], second['id'])
        self.assertEqual(first['gui'], second['gui'])
        self.assertNotEqual(first['worker-id'], second['worker-id'])
        self.assertEqual(first['image-known'], 'true')
        unknown = key('', '4')
        self.assertEqual(unknown['image-known'], 'false')
        self.assertNotEqual(unknown['id'], key('', '5')['id'])

    def test_release_stamping_preserves_real_dependency_key(self):
        desktop = Path(__file__).resolve().parents[1]
        for name in ('Cargo.toml', 'Cargo.lock'):
            shutil.copy2(desktop / name, self.root / name)
        expected = ci_cache.cache_ids(self.root, b'rust', {})
        for version in ('1.2.3', '1.2.4', '1.2.3'):
            ci_package.set_version(self.root, version)
            self.assertEqual(ci_package.set_version(self.root, ''), version)
            self.assertEqual(ci_cache.cache_ids(self.root, b'rust', {}), expected)

    def test_stale_lockfile(self):
        lock = self.root / 'Cargo.lock'
        lock.write_text(lock.read_text().replace('1.0.0', '1.0.1'))
        with self.assertRaisesRegex(ValueError, 'mismatch'):
            ci_cache.cache_ids(self.root, b'rust', {})
