from pathlib import Path
import re
import shutil
import tempfile
import tomllib
import unittest

from ci_package import set_version
from ci_trim import remove_local
from gui_cache_key import SEED_DEPENDENCIES, SEED_IMAGES, dependency_key, legacy_key


class WorkflowDependencyTests(unittest.TestCase):
    def test_gui_cache_excludes_all_local_outputs(self):
        desktop = Path(__file__).resolve().parents[1]
        lock = tomllib.loads((desktop / 'Cargo.lock').read_text(encoding='utf-8'))
        local = {item['name'] for item in lock['package'] if 'source' not in item}
        # ci_trim removes local fingerprints by package name, and compiled
        # libraries by target name. A custom [lib] can differ from its package.
        outputs = []
        found = set()
        for group in ('apps', 'crates', 'techniques'):
            for path in (desktop.parents[1] / group).glob('*/Cargo.toml'):
                manifest = tomllib.loads(path.read_text(encoding='utf-8'))
                name = manifest.get('package', {}).get('name')
                if name in local:
                    found.add(name)
                    target = manifest.get('lib', {}).get('name', name.replace('-', '_'))
                    outputs.extend([f'.fingerprint/{name}-abc/lib-{target}',
                                    f'build/{name}-abc/output', f'deps/{target}-abc.d',
                                    f'deps/lib{target}-abc.rlib', f'deps/lib{target}-abc.rmeta'])
        self.assertEqual(found, local)
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp).resolve()
            for output in outputs:
                path = release / output
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            remove_local(release)
            self.assertEqual([name for name in outputs if (release / name).exists()], [])

    def test_legacy_seed_requires_exact_image_revision(self):
        for runner, image in SEED_IMAGES.items():
            with self.subTest(runner=runner):
                arch = 'aarch64' if runner.endswith('-arm') or runner == 'macos-26' else 'x86_64'
                seed = legacy_key(runner, arch, image, 'rustc', SEED_DEPENDENCIES)
                self.assertTrue(seed.startswith(f'gui-v1-{runner}-{arch}-'))
                run = '49465804665' if runner == 'macos-15-intel' else '49460949408'
                self.assertTrue(seed.endswith(f'-{run}-1'))
                self.assertIn('-aa56995c' if runner.startswith('windows-') else '-76dd4e6e', seed)
                self.assertEqual(legacy_key(runner, arch, image, 'rustc', 'changed'), '')
                for other in (None, '', image.rsplit('.', 1)[0], image + '.1'):
                    self.assertEqual(legacy_key(runner, arch, other, 'rustc', SEED_DEPENDENCIES), '')
                self.assertEqual(legacy_key(runner, arch, image, 'rustc', ''), '')
        self.assertEqual(legacy_key('unknown', 'x86_64', '123', 'rustc', SEED_DEPENDENCIES), '')

    def test_legacy_restore_rejects_attempt_prefix_matches(self):
        # actions/cache can return attempt 10 for a restore key ending in -1.
        root = Path(__file__).resolve().parents[3]
        workflow = (root / '.github/workflows/build-artifacts.yml').read_text(encoding='utf-8')
        discard = workflow.split('id: discard-gui\n', 1)[1].split('run:', 1)[0]
        migrate = workflow.split('id: migrate-gui\n', 1)[1].split('run:', 1)[0]
        matched = 'steps.desktop-cache.outputs.cache-matched-key'
        seed = 'steps.cache-compiler.outputs.legacy'
        self.assertIn(f"(startsWith({matched}, 'gui-v1-') && {matched} != {seed})",
                      ' '.join(discard.split()))
        self.assertEqual(migrate.strip(), f"if: {seed} != '' && {matched} == {seed}")

    def test_cancelled_restore_cannot_publish_a_partial_gui_cache(self):
        root = Path(__file__).resolve().parents[3]
        workflow = (root / '.github/workflows/build-artifacts.yml').read_text(encoding='utf-8')
        # A cancelled restore can have a primary key despite both builds being skipped.
        def condition(step):
            body = workflow.split('      - name: ' + step + '\n', 1)[1].split('\n      - ', 1)[0]
            return ' '.join(body.split('if: ', 1)[1].split('continue-on-error:', 1)[0].removeprefix('>-').split())

        for kind, cache, trim, save in (
            ('GUI', 'desktop-cache', 'trim-gui', 'Save GUI Cargo intermediates'),
            ('worker', 'worker-cache', 'trim-workers', 'Save worker dependencies'),
        ):
            with self.subTest(kind=kind):
                self.assertEqual(condition(f'Prepare {kind} dependency cache'),
                                 "success() && (steps.windows-build.outcome == 'success' || steps.unix-build.outcome == 'success') "
                                 f"&& steps.{cache}.outputs.cache-primary-key != '' && steps.{cache}.outputs.cache-hit != 'true'")
                self.assertEqual(condition(save), f"success() && steps.{trim}.outcome == 'success'")

    def test_cache_keys_cover_local_dependency_manifests(self):
        root = Path(__file__).resolve().parents[3]
        workflow = (root / '.github/workflows/build-artifacts.yml').read_text(encoding='utf-8')
        # Linux builds the TSK worker sequentially into the GUI target too.
        for prefix, locks in [('gui-', [root / 'apps/desktop/Cargo.lock',
                                       root / 'crates/martyrdom-tsk-worker/Cargo.lock']),
                              ('workers-', list(root.glob('techniques/*/Cargo.lock')))]:
            with self.subTest(cache=prefix):
                self.assertTrue(locks)
                key, = re.findall(r'key: >-\n +(' + prefix + r'.*?)\n +restore-keys:', workflow, re.S)
                # A run-specific suffix forces a full upload even on an unchanged rebuild.
                self.assertNotRegex(key, r'github\.(?:run_id|run_attempt|run_number|sha)\b')
                self.assertIn('steps.cache-compiler.outputs.native', key)
                self.assertIn('matrix.runner', key)
                self.assertIn('matrix.arch', key)
                patterns = re.findall(r"'([^']+)'", key)
                files = {path for pattern in patterns for path in root.glob(pattern)}
                if prefix == 'gui-':
                    self.assertIn('steps.cache-compiler.outputs.gui', key)
                    # The desktop pair is hashed separately to exclude version stamps;
                    # the TSK lock/manifest remain explicit inputs to this shared cache.
                    files.update([root / 'apps/desktop/Cargo.toml', *locks])
                self.assertFalse(set(locks) - files)
                covered = {tomllib.loads(path.read_text(encoding='utf-8'))['package']['name']
                           for path in files if path.name == 'Cargo.toml'}
                local = {item['name'] for lock in locks
                         for item in tomllib.loads(lock.read_text(encoding='utf-8'))['package']
                         if 'source' not in item}
                self.assertFalse(local - covered)
                unrelated = {tomllib.loads(path.read_text(encoding='utf-8'))['package']['name']
                             for path in root.glob('crates/*/Cargo.toml')} - local
                self.assertFalse(covered & unrelated)


class GuiCacheTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ('Cargo.toml', 'Cargo.lock'):
            shutil.copyfile(Path(__file__).resolve().parents[1] / name, self.root / name)

    def test_real_version_stamp_reuses_key_but_changed_dependency_does_not(self):
        initial = dependency_key(self.root)
        for version in ('4.5.6', '4.5.7'):
            set_version(self.root, version)
            self.assertEqual(initial, dependency_key(self.root))
        with (self.root / 'Cargo.lock').open('a') as lock:
            lock.write('\n[[package]]\nname = "fixture"\nversion = "1.0.0"\n')
        self.assertNotEqual(initial, dependency_key(self.root))

    def test_inconsistent_stamp_is_rejected(self):
        set_version(self.root, '4.5.6')
        manifest = self.root / 'Cargo.toml'
        manifest.write_text(manifest.read_text(encoding='utf-8').replace('4.5.6', '4.5.7', 1), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'versions disagree'):
            dependency_key(self.root)
