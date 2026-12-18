"""Check cached Linux build inputs and optionally compile a disposable launcher fixture."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

if sys.platform == 'linux':
    sys.path.insert(0, str(Path(__file__).parent))
    import build_cached_version as builder


@unittest.skipUnless(sys.platform == 'linux', 'Linux-only version builder')
class CachedVersionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.desktop = self.root / 'apps/desktop'
        self.cache = self.desktop / 'target/version-build'
        for item in ('apps/api', 'crates', 'techniques', 'native', 'apps/desktop/src',
                     'apps/desktop/resources', 'apps/desktop/assets', 'apps/desktop/skills'):
            (self.root / item).mkdir(parents=True)
        self.stamp('1.2.3')

    def stamp(self, version):
        package = f'name = "martyrdom-desktop"\nversion = "{version}"\n'
        (self.desktop / 'Cargo.toml').write_text('[package]\n' + package + '[[bin]]\npath = "src/main.rs"\n')
        (self.desktop / 'Cargo.lock').write_text('[[package]]\n' + package)

    def test_version_only_change_keeps_build_inputs_stable(self):
        project, version = builder.prepare(self.desktop, self.cache)
        self.assertEqual(version, '1.2.3')
        files = [project / name for name in ('Cargo.toml', 'Cargo.lock', 'launcher.rs')]
        before = [(p.read_bytes(), p.stat().st_mtime_ns) for p in files]
        self.stamp('2.0.0')
        self.assertEqual(builder.prepare(self.desktop, self.cache), (project, '2.0.0'))
        self.assertEqual(before, [(p.read_bytes(), p.stat().st_mtime_ns) for p in files])
        for p in files[:2]:
            self.assertIn('2.0.0', (self.desktop / p.name).read_text())
        (self.desktop / 'src/main.rs').write_text('updated')
        self.assertEqual((project / 'src/main.rs').read_text(), 'updated')
        manifest = self.desktop / 'Cargo.toml'
        manifest.write_text(manifest.read_text() + '[profile.release]\ncodegen-units = 4\n')
        builder.prepare(self.desktop, self.cache)
        self.assertIn('codegen-units = 4', files[0].read_text())

    def test_staged_copy_is_independent_when_clone_unsupported(self):
        source, staged = self.root / 'source', self.root / 'staged'
        source.write_bytes(b'verified')
        source.chmod(0o755)
        with mock.patch.object(builder.fcntl, 'FICLONE', 1, create=True), \
                mock.patch.object(builder.fcntl, 'ioctl', side_effect=OSError):
            builder.stage_executable(source, staged)
        self.assertEqual(staged.read_bytes(), source.read_bytes())
        self.assertEqual(staged.stat().st_mode, source.stat().st_mode)
        staged.write_bytes(b'changed')
        self.assertEqual(source.read_bytes(), b'verified')

    def test_python_311_uses_linux_clone_request(self):
        source, staged = self.root / 'source', self.root / 'staged'
        source.write_bytes(b'verified')
        with mock.patch.object(builder, 'fcntl', spec=['ioctl']) as legacy:
            legacy.ioctl.side_effect = OSError
            builder.stage_executable(source, staged)
            legacy.ioctl.assert_called_once_with(mock.ANY, 0x40049409, mock.ANY)
        self.assertEqual(staged.read_bytes(), source.read_bytes())

    def test_only_desktop_assignments_are_rewritten(self):
        manifest = self.desktop / 'Cargo.toml'
        prefix = '# path = "src/main.rs"\n[dependencies.fixture]\nversion = "1.2.3"\n'
        manifest.write_text(prefix + manifest.read_text())
        project, _ = builder.prepare(self.desktop, self.cache)
        generated = (project / 'Cargo.toml').read_text()
        self.assertTrue(generated.startswith(prefix))
        self.assertEqual(builder.tomllib.loads(generated)['package']['version'], '1.0.0')

    def test_launcher_keeps_binary_options_after_path(self):
        manifest = self.desktop / 'Cargo.toml'
        manifest.write_text(manifest.read_text() + 'bench = false\ntest = false\n')
        project, _ = builder.prepare(self.desktop, self.cache)
        generated = builder.tomllib.loads((project / 'Cargo.toml').read_text())
        self.assertEqual(generated['bin'], [{'path': 'launcher.rs', 'bench': False, 'test': False}])
        self.assertEqual(generated['lib'], {'path': 'src/main.rs'})

    def test_generated_manifest_cannot_overwrite_source(self):
        project, _ = builder.prepare(self.desktop, self.cache)
        source = self.desktop / 'Cargo.toml'
        original = source.read_bytes()
        generated = project / 'Cargo.toml'
        generated.unlink()
        generated.symlink_to(source)
        with self.assertRaises(ValueError):
            builder.prepare(self.desktop, self.cache)
        generated.unlink()
        generated.hardlink_to(source)
        builder.prepare(self.desktop, self.cache)
        self.assertEqual(source.read_bytes(), original)
        self.assertFalse(generated.samefile(source))

    @unittest.skipUnless(os.getenv('TEST_CACHED_LAUNCHER') == '1', 'requires matching LLVM tools')
    def test_compiler_rebuilds_and_preserves_verified_versions(self):
        manifest = self.desktop / 'Cargo.toml'
        manifest.write_text(manifest.read_text().replace('[package]', '[package]\nedition = "2024"')
                            .replace('[[bin]]', '[[bin]]\nname = "martyrdom-desktop"'))
        lock = self.desktop / 'Cargo.lock'
        lock.write_text('version = 4\n' + lock.read_text())
        source = self.desktop / 'src/main.rs'
        outputs = self.cache / 'versions'

        def report(version):
            exe = outputs / version / 'martyrdom-desktop'
            return json.loads(subprocess.check_output([exe], timeout=10))['result']['serverInfo']

        asset = self.desktop / 'assets/revision.txt'
        asset.write_text('1')
        for revision in (1, 2):
            source.write_text('pub fn start_desktop(v: &str) { if std::env::args().nth(1).as_deref() == Some("--version") { '
                              'println!("martyrdom {}", v); return; } println!(r#"{{"result":{{"serverInfo":'
                              '{{"version":"{}","source":%d,"asset":{}}}}}}}"#, v, '
                              'include_str!("../assets/revision.txt")); }' % revision)
            builder.build(self.desktop, '1.2.3')
            self.assertEqual(report('1.2.3')['source'], revision)
            exe = outputs / '1.2.3/martyrdom-desktop'
            self.assertNotIn('.symtab', subprocess.check_output(['readelf', '-WS', exe], text=True))
        # A correct version alone would not catch a full recompile on every stamp.
        library, = (self.cache / 'cargo').glob('*/release/deps/libmartyrdom_desktop-*.rlib')
        before = library.stat()
        launcher = library.parent.parent / 'martyrdom-desktop'
        original = launcher.stat()
        for version in ('1.2.4', '1.2.3', '1.2.7', '1.2.3'):
            builder.build(self.desktop, version)
            self.assertEqual(report(version), {'version': version, 'source': 2, 'asset': 1})
            self.assertEqual(library.stat().st_mtime_ns, before.st_mtime_ns)
            self.assertEqual(library.stat().st_ino, before.st_ino)
            if version == '1.2.3' and not (outputs / '1.2.7').exists():
                self.assertEqual(launcher.stat().st_mtime_ns, original.st_mtime_ns)
                self.assertEqual(launcher.stat().st_ino, original.st_ino)
        for series in (('1.0.0', '1.1.0', '1.2.0', '1.3.0'), ('1.0.0', '2.0.0', '3.0.0', '4.0.0')):
            stamps = {}
            for version in series * 2:
                builder.build(self.desktop, version)
                self.assertEqual(report(version), {'version': version, 'source': 2, 'asset': 1})
                stat = launcher.stat()
                stamp = (stat.st_ino, stat.st_mtime_ns)
                self.assertEqual(stamps.setdefault(version, stamp), stamp, version)
                self.assertEqual(library.stat().st_mtime_ns, before.st_mtime_ns)
        # Prime both slots again before checking cross-slot invalidation.
        for version in ('1.2.4', '1.2.3'):
            builder.build(self.desktop, version)
        # Rebuilding one slot after an edit must also invalidate the other.
        source.write_text(source.read_text().replace('"source":2', '"source":3'))
        for version in ('1.2.4', '1.2.3'):
            builder.build(self.desktop, version)
            self.assertEqual(report(version), {'version': version, 'source': 3, 'asset': 1})
        asset.write_text('2')
        for version in ('1.2.3', '1.2.4'):
            builder.build(self.desktop, version)
            self.assertEqual(report(version), {'version': version, 'source': 3, 'asset': 2})
        source.write_text(source.read_text().replace(', v,', ', "0.0.0",'))
        with self.assertRaisesRegex(RuntimeError, 'wrong version'):
            builder.build(self.desktop, '1.2.3')
        for version in ('1.2.3', '1.2.4'):
            self.assertEqual(report(version), {'version': version, 'source': 3, 'asset': 2})

    def test_toolchain_uses_selected_rustc_and_isolates_linker_updates(self):
        project, _ = builder.prepare(self.desktop, self.cache)
        rust = 'host: x86_64-unknown-linux-gnu\nLLVM version: 20.1.8\n'
        with mock.patch.dict(os.environ, RUSTC='/tools/custom-rustc'), \
                mock.patch.object(builder.shutil, 'which', side_effect=lambda name: '/tools/' + Path(name).name), \
                mock.patch.object(subprocess, 'check_output') as probe:
            versions = {'custom-rustc': rust, 'clang': 'clang version 20.1', 'ld.lld': 'LLD 20.1'}
            probe.side_effect = lambda cmd, **kwargs: versions[Path(cmd[0]).name]
            tools, _, key = builder.toolchain(project)
            self.assertEqual(tools['rustc'], '/tools/custom-rustc')
            probe.assert_any_call([tools['rustc'], '-vV'], cwd=project, text=True)
            self.assertEqual(builder.toolchain(project)[2], key)
            versions['ld.lld'] = 'LLD 20.2'
            self.assertNotEqual(builder.toolchain(project)[2], key)
            versions['clang'] = 'clang version 19.20.0'
            with self.assertRaisesRegex(ValueError, 'clang must match'):
                builder.toolchain(project)

    def test_icon_script_is_preserved_across_versions(self):
        source = self.desktop / 'build.rs'
        data = (Path(__file__).resolve().parents[1] / 'build.rs').read_bytes()
        source.write_bytes(data)
        project, _ = builder.prepare(self.desktop, self.cache)
        script = project / 'build.rs'
        self.assertEqual(script.read_bytes(), data)
        stamp = script.stat().st_mtime_ns
        builder.prepare(self.desktop, self.cache)
        self.assertEqual(script.stat().st_mtime_ns, stamp)
        crlf = data.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
        source.write_bytes(crlf)
        builder.prepare(self.desktop, self.cache)
        self.assertEqual(script.read_bytes(), crlf)
        source.write_bytes(data + b'// modified')
        with self.assertRaisesRegex(ValueError, 'standard build'):
            builder.prepare(self.desktop, self.cache)

    def test_build_scripts_are_not_silently_omitted(self):
        project, _ = builder.prepare(self.desktop, self.cache)
        for root in (self.desktop, project):
            script = root / 'build.rs'
            script.write_text('fn main() {}')
            with self.assertRaisesRegex(ValueError, 'standard build'):
                builder.prepare(self.desktop, self.cache)
            script.unlink()
        manifest = self.desktop / 'Cargo.toml'
        manifest.write_text(manifest.read_text().replace('[package]', '[package]\nbuild = "custom.rs"'))
        with self.assertRaisesRegex(ValueError, 'standard build'):
            builder.prepare(self.desktop, self.cache)

    def test_stale_lock_is_rejected(self):
        (self.desktop / 'Cargo.lock').write_text('')
        with self.assertRaises(ValueError):
            builder.prepare(self.desktop, self.cache)

    def test_wrong_source_is_rejected(self):
        project, _ = builder.prepare(self.desktop, self.cache)
        (project / 'src').unlink()
        (project / 'src').symlink_to(self.root / 'native')
        with self.assertRaises(ValueError):
            builder.prepare(self.desktop, self.cache)
