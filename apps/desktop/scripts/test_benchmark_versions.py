"""Exercise build ordering and version validation without compiling the GUI."""
import contextlib
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))
import benchmark_versions as bench


@unittest.skipUnless(sys.platform == 'linux', 'Linux desktop benchmark')
class VersionBenchmarkTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.original = self.root / 'apps/desktop'
        for name in ('src', 'assets', 'skills', 'resources'):
            (self.original / name).mkdir(parents=True)
        (self.root / 'Makefile').touch()
        package = 'name = "martyrdom-desktop"\nversion = "1.0.100"\n'
        (self.original / 'Cargo.toml').write_text('[package]\n' + package)
        (self.original / 'Cargo.lock').write_text('[[package]]\n' + package)
        self.scratch = self.root / 'scratch'

    def build(self, command, *, cwd, env, check, stdout):
        self.assertIs(stdout, sys.stderr)
        self.assertTrue(check)
        self.assertEqual(cwd, self.scratch)
        self.assertTrue(Path(env['TMPDIR']).is_dir())
        target = Path(env['CARGO_TARGET_DIR'])
        self.assertEqual(target, self.scratch / 'apps/desktop/target')
        (target / 'release').mkdir(parents=True, exist_ok=True)
        version = tomllib.loads((target.parent / 'Cargo.toml').read_text())['package']['version']
        self.assertEqual(tomllib.loads((target.parent / 'Cargo.lock').read_text())['package'][0]['version'], version)
        (target / 'release/martyrdom-desktop').write_text(version)

    def test_build_script_rejected_before_copy_or_warmup(self):
        (self.original / 'build.rs').touch()
        for cached in (False, True):
            with self.assertRaisesRegex(ValueError, 'build scripts'):
                bench.benchmark(self.root, self.scratch, 1, cached)
            self.assertFalse(self.scratch.exists())

    def test_isolated_stamps_and_warmups(self):
        data = (Path(__file__).resolve().parents[1] / 'build.rs').read_bytes()
        (self.original / 'build.rs').write_bytes(data)
        def probe(command, **kwargs):
            return json.dumps({'result': {'serverInfo': {'version': command[0].read_text()}}})
        output = io.StringIO()
        with patch.object(bench.subprocess, 'run', side_effect=self.build), \
                patch.object(bench.subprocess, 'check_output', side_effect=probe), \
                patch.object(bench.os, 'times', side_effect=[
                    SimpleNamespace(children_user=i * 2, children_system=i * 0.5) for i in range(12)
                ]), patch.object(bench.time, 'monotonic', side_effect=[0, 100, 100, 200, 200, 204, 204, 205, 205, 208, 208, 214]), \
                contextlib.redirect_stdout(output):
            bench.benchmark(self.root, self.scratch, 1)
        self.assertEqual((self.scratch / 'apps/desktop/build.rs').read_bytes(), data)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([r['version'] for r in rows[:-1]], [f'1.0.{i}' for i in range(101, 107)])
        self.assertEqual([r['cpu_seconds'] for r in rows[:-1]], [2.5] * 6)
        self.assertEqual([r['warmup'] for r in rows[:-1]], [True, True] + [False] * 4)
        self.assertEqual(rows[-1]['median_seconds'], {'build-desktop': 5, 'build-desktop-fast': 2})
        for name in ('Cargo.toml', 'Cargo.lock'):
            self.assertIn('1.0.100', (self.original / name).read_text())

    def test_cached_benchmark_probes_version_specific_outputs(self):
        (self.original / 'scripts').mkdir()
        (self.original / 'scripts/build_cached_version.py').touch()
        def build(command, **kwargs):
            self.assertNotIn('BUILD_VERSION', kwargs['env'])
            self.build(command, **kwargs)
            if command[-1] == 'build-desktop-version':
                target = Path(kwargs['env']['CARGO_TARGET_DIR'])
                exe = target / 'release/martyrdom-desktop'
                out = target / 'version-build/versions' / exe.read_text()
                out.mkdir(parents=True)
                exe.rename(out / exe.name)
        with patch.dict(bench.os.environ, BUILD_VERSION='9.9.9'), patch.object(bench.subprocess, 'run', side_effect=build), \
                patch.object(bench.subprocess, 'check_output', side_effect=lambda cmd, **kw: json.dumps(
                    {'result': {'serverInfo': {'version': cmd[0].read_text()}}})), contextlib.redirect_stdout(io.StringIO()) as output:
            bench.benchmark(self.root, self.scratch, 1, cached=True)
        self.assertEqual(set(json.loads(output.getvalue().splitlines()[-1])['median_seconds']),
                         {'build-desktop-fast', 'build-desktop-version'})

    def test_wrong_binary_rejected_before_timing_is_reported(self):
        stale = json.dumps({'result': {'serverInfo': {'version': '1.0.100'}}})
        with patch.object(bench.subprocess, 'run', side_effect=self.build), \
                patch.object(bench.subprocess, 'check_output', return_value=stale), \
                self.assertRaisesRegex(RuntimeError, 'Wrong version'):
            bench.benchmark(self.root, self.scratch, 1)
