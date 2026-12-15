"""Offline native integration tests for Cargo caches using a synthetic crate."""
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

import ci_metadata
import ci_trim
from ci_cache_layout import metadata_directories
from ci_package import report_gui_timings, set_version
from gui_cache_key import dependency_key


TAR = shutil.which('gtar' if sys.platform == 'darwin' else 'tar')


if sys.platform == 'win32':
    # Use the same GNU tar as actions/cache rather than Windows System32 bsdtar.
    git_tar = Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Git/usr/bin/tar.exe'
    TAR = str(git_tar) if git_tar.is_file() else None


@unittest.skipUnless(sys.platform in ('linux', 'darwin', 'win32') and TAR and shutil.which('cargo') and shutil.which('rustc'),
                     'requires GNU tar and a native Rust toolchain')
class CargoRestoreTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux', 'worker metadata compaction is Linux-only')
    def test_clean_registry_sources_and_changed_local_code(self):
        self.check_restore(gui=False)

    def test_gui_version_stamp_reuses_dependencies_not_binary(self):
        self.check_restore(gui=True)

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('ld.lld') and
                         os.environ.get('TEST_GUI_RELEASE') == '1', 'opt-in Linux ThinLTO integration')
    def test_linux_gui_release_cache(self):
        self.check_restore(gui=True, release_profile=True, linux_fast=True)

    @unittest.skipUnless(os.environ.get('TEST_GUI_RELEASE') == '1', 'opt-in native ThinLTO integration')
    def test_native_gui_release_cache(self):
        # Windows and macOS use cargo build with the unmodified release profile.
        self.check_restore(gui=True, release_profile=True)

    def check_restore(self, gui, *, release_profile=False, linux_fast=False):
        lock = Path(__file__).resolve().parents[1] / 'Cargo.lock'
        version = next(p['version'] for p in tomllib.loads(lock.read_text())['package'] if p['name'] == 'itoa')
        registry = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')) / 'registry'
        archive = next(registry.glob(f'cache/index.crates.io-*/itoa-{version}.crate'), None)
        if archive is None:
            self.skipTest('requires the locked itoa crate in the local Cargo cache')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            home = root / 'home'
            index = registry / 'index' / archive.parent.name
            for source in (archive, index / 'config.json', index / '.cache/it/oa/itoa'):
                dest = home / 'registry' / source.relative_to(registry)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, dest)
            env = dict(os.environ, CARGO_HOME=str(home), CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0')
            host = next(line.split()[1] for line in subprocess.check_output(['rustc', '-vV'], text=True).splitlines()
                        if line.startswith('host:'))
            arch = host.split('-')[0]
            platform = {'darwin': 'macos', 'win32': 'windows', 'linux': 'linux'}[sys.platform]
            target = root / 'desktop-cargo/linux' / arch / 'workers'
            if gui:
                target = root / platform / arch / 'gui'
            release = target / 'release' if gui else target / host / 'release'
            name = 'martyrdom-desktop' if gui else 'martyrdom-fixture'
            binary = release / (name + '.exe' if platform == 'windows' else name)

            def metadata(action):
                return (sum(action(path) for path in metadata_directories(release)) if gui
                        else ci_metadata.worker_metadata(target, action))
            (root / 'Cargo.toml').write_text(f'[package]\nname = "{name}"\nversion = "1.0.0"\n'
                                              f'edition="2021"\n[dependencies]\nitoa="={version}"\n')
            if release_profile:
                profile = tomllib.loads(lock.with_name('Cargo.toml').read_text())['profile']['release']
                with (root / 'Cargo.toml').open('a') as manifest:
                    manifest.write('[profile.release]\n')
                    for key, value in profile.items():
                        manifest.write(f'{key} = {json.dumps(value)}\n')
            source = root / 'src/main.rs'
            source.parent.mkdir()
            source.write_text('fn main(){println!("{} {}",env!("CARGO_PKG_VERSION"),itoa::Buffer::new().format(42));}')
            if gui:
                # Model the desktop's build.rs icon dependency without native resource tools.
                asset = root / 'icon.txt'
                asset.write_text('original')
                (root / 'build.rs').write_text(
                    'fn main(){println!("cargo:rerun-if-changed=icon.txt");'
                    'println!("cargo:rustc-env=ICON={}",std::fs::read_to_string("icon.txt").expect("missing icon fixture"));}')
                source.write_text(source.read_text().replace('"{} {}",', '"{} {} {}",env!("ICON"),'))
            subprocess.run(['cargo', 'generate-lockfile', '--offline', '-q'], cwd=root, env=env, check=True)

            def build(fresh, *, stderr=None):
                command = ['cargo', 'rustc' if linux_fast else 'build', '--locked', '--offline',
                           '--release', '-q', '--target-dir', target, '--message-format=json']
                if release_profile:
                    command.extend(['--bin', name, '--timings'])
                    if linux_fast:
                        command.extend(['--', '-C', 'link-arg=-fuse-ld=lld', '-C', 'codegen-units=8'])
                elif not gui:
                    command.extend(['--target', host])
                output = subprocess.check_output(command, cwd=root, env=env, stderr=stderr)
                artifacts = {msg['target']['name']: msg['fresh'] for msg in map(json.loads, output.splitlines())
                             if msg['reason'] == 'compiler-artifact'}
                self.assertEqual(artifacts['itoa'], fresh)
                self.assertFalse(artifacts[name])
                if release_profile:
                    # Catch changes to Cargo's HTML on cold and restored builds.
                    with redirect_stdout(io.StringIO()) as report:
                        report_gui_timings(target)
                    self.assertIn('GUI binary: started at ', report.getvalue())
                    self.assertEqual('GUI Cargo: itoa (' in report.getvalue(), not fresh)
                return hashlib.sha256(binary.read_bytes()).digest()

            first = build(False)
            if gui:
                # v1 included the executable. A checkout with older timestamps
                # must still rebuild local code while retaining dependencies.
                source.write_text(source.read_text().replace('42', '41'))
                os.utime(source, (1, 1))
                subprocess.run([sys.executable, ci_trim.__file__, '--local-only', platform, arch],
                               env=dict(env, MARTYRDOM_GUI_CARGO_CACHE=str(root)), check=True)
                self.assertFalse(binary.exists())
                self.assertNotEqual(build(True), first)
                self.assertEqual(subprocess.check_output([binary], text=True).strip(), 'original 1.0.0 41')
                source.write_text(source.read_text().replace('41', '42'))
            for value in (42, 43):
                if gui:
                    ci_trim.trim(root, platform, arch)
                else:
                    ci_trim.trim_workers(root, 'linux', arch)
                self.assertFalse(binary.exists())
                def snapshot():
                    return {str(p.relative_to(release)): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).digest())
                            for folder in metadata_directories(release) for p in folder.glob('*.rmeta')}

                before = snapshot()
                # Windows Actions transfers the original metadata, not an index.
                self.assertTrue(before)
                if platform != 'windows':
                    count = metadata(ci_metadata.compact)
                    self.assertGreater(count, 0)
                # Use the same POSIX archive format as actions/cache. Python's
                # tarfile rounds fractional timestamps through floating point.
                # Relative paths avoid interpreting a Windows drive letter as a remote host.
                cache = 'target.tar'
                subprocess.run([TAR, '--posix', '-cf', cache, target.name], cwd=target.parent, check=True)
                shutil.rmtree(target)
                subprocess.run([TAR, '-xf', cache], cwd=target.parent, check=True)
                shutil.rmtree(home / 'registry/src')
                if platform != 'windows':
                    self.assertEqual(metadata(ci_metadata.restore), count)
                self.assertEqual(snapshot(), before)
                if gui:
                    key = dependency_key(root)
                    stamp = '1.0.0' if value == 42 else '1.0.1'
                    # Use the production stamp, not a regenerated lockfile: the
                    # very next Cargo invocation must accept it with --locked.
                    self.assertEqual(set_version(root, stamp), stamp)
                    self.assertEqual(dependency_key(root), key)
                else:
                    source.write_text(source.read_text().replace('42', str(value)))
                rebuilt = build(True)
                # MSVC can embed a new PE timestamp on each link.
                if platform != 'windows' or value != 42:
                    self.assertEqual(rebuilt == first, value == 42)
                if gui:
                    self.assertEqual(subprocess.check_output([binary], text=True).strip(), f'original {stamp} 42')

            if gui:
                # Only the resource changed. A fresh checkout can predate the cached fingerprint.
                asset.write_text('updated')
                os.utime(asset, (1, 1))
                ci_trim.trim(root, platform, arch)
                warm_updated = build(True)
                self.assertEqual(subprocess.check_output([binary], text=True).strip(), 'updated 1.0.1 42')

            if gui and platform != 'windows':
                # A failed metadata check must force Cargo to rebuild the dependency,
                # even though the archive also restored its original fingerprint.
                ci_trim.trim(root, platform, arch)
                self.assertEqual(metadata(ci_metadata.compact), 1)
                index_path = next(path / 'metadata-v1.json' for path in metadata_directories(release)
                                  if json.loads((path / 'metadata-v1.json').read_text()))
                records = json.loads(index_path.read_text())
                next(iter(records.values()))[2] = '0' * 64
                index_path.write_text(json.dumps(records))
                self.assertEqual(metadata(ci_metadata.restore), 0)
                self.assertEqual(snapshot(), {})
                recovered = build(False)
                self.assertEqual(subprocess.check_output([binary], text=True).strip(), 'updated 1.0.1 42')
                if release_profile and platform == 'linux':
                    # Same checkout and output path, but no Cargo intermediates.
                    # The changed resource and version must survive warm rebuilds
                    # byte-for-byte, not just produce the same stdout.
                    shutil.rmtree(target)
                    self.assertEqual(build(False), recovered)
                    self.assertEqual(warm_updated, recovered)

            if gui:
                # A cache hit must not hide an absent build-time resource.
                ci_trim.trim(root, platform, arch)
                asset.unlink()
                with self.assertRaises(subprocess.CalledProcessError) as failure:
                    build(True, stderr=subprocess.PIPE)
                self.assertIn(b'missing icon fixture', failure.exception.stderr)
                self.assertFalse(binary.exists())
