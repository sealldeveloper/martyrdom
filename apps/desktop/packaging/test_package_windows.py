import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import package_windows as packaging


class WindowsInstallerTests(unittest.TestCase):
    def script(self, arch='x86_64', version='1.0.0'):
        return packaging.installer_script(Path('/bundle'), Path('/dist'), Path('/icon.ico'), version, arch)

    def test_installs_full_bundle_and_shortcuts_with_canonical_icon(self):
        text = self.script()
        for fragment in ('PrivilegesRequired=lowest',
                         'PrivilegesRequiredOverridesAllowed=commandline dialog',
                         'DisableDirPage=no',
                         'AlwaysShowDirOnReadyPage=yes',
                         'AppendDefaultDirName=yes',
                         'recursesubdirs createallsubdirs',
                         'UninstallDisplayIcon={app}\\martyrdom-desktop.exe',
                         'SetupIconFile=', 'IconFilename: "{app}\\martyrdom-desktop.exe"',
                         'Tasks: desktopicon', 'postinstall skipifsilent',
                         'Martyrdom-1.0.0-windows-x86_64-setup'):
            self.assertIn(fragment, text)

    def test_architectures_have_separate_native_installs(self):
        for arch, architecture in (('x86_64', 'x64compatible'), ('aarch64', 'arm64')):
            text = self.script(arch)
            self.assertIn(f'ArchitecturesAllowed={architecture}\n', text)
            self.assertIn(f'ArchitecturesInstallIn64BitMode={architecture}\n', text)
            self.assertIn(f'AppId=org.martyrdom.Martyrdom.{arch}\n', text)
            self.assertIn(f'DefaultDirName={{autopf}}\\Martyrdom-{arch}\n', text)

    def test_always_allows_choosing_install_directory(self):
        text = self.script()
        self.assertIn('DisableDirPage=no\n', text)
        self.assertIn('AlwaysShowDirOnReadyPage=yes\n', text)
        self.assertIn('AppendDefaultDirName=yes\n', text)
        self.assertIn('PrivilegesRequiredOverridesAllowed=commandline dialog\n', text)
        self.assertNotIn('DisableDirPage=yes', text)
        self.assertNotIn('DisableDirPage=auto', text)
        self.assertNotIn('{localappdata}', text)

    def test_rejects_invalid_directive_values(self):
        for arch, version in (('arm', '1.0.0'), ('x86_64', '1.0.0\nAppName=Other')):
            with self.assertRaises(ValueError):
                self.script(arch, version)
        with self.assertRaises(ValueError):
            packaging.quoted(Path('/bad"name'))

    def test_literal_braces_in_paths_are_escaped(self):
        self.assertIn('{{literal}', packaging.quoted(Path('/{literal}/icon.ico')))

    def test_explicit_compiler_path(self):
        with tempfile.TemporaryDirectory() as root:
            compiler = Path(root) / 'ISCC.exe'
            compiler.touch()
            self.assertEqual(packaging.find_compiler(compiler), str(compiler.resolve()))

    def test_finds_current_and_previous_compiler_layouts(self):
        with tempfile.TemporaryDirectory() as root:
            for version in (6, 7):
                compiler = Path(root) / f'Inno Setup {version}/ISCC.exe'
                compiler.parent.mkdir()
                compiler.touch()
                with patch.object(packaging.shutil, 'which', return_value=None), patch.dict(
                        os.environ, {'ProgramFiles': root, 'ProgramFiles(x86)': root}, clear=True):
                    self.assertEqual(packaging.find_compiler(), str(compiler))
                compiler.unlink()

    def test_phase_times_are_incremental_and_only_logged_in_actions(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}), patch('builtins.print') as log, \
                patch.object(packaging.time, 'monotonic', side_effect=[15, 17, 20]):
            installed = packaging.finish_phase('Install', 10)
            packaging.finish_phase('Verify payload', installed)
            log.assert_called_with('Windows installer: Verify payload | 2.00s', flush=True)
            os.environ.pop('GITHUB_ACTIONS')
            packaging.finish_phase('Uninstall', 17)
            self.assertEqual(log.call_count, 2)

    def test_uninstall_waits_for_relaunched_process_removal(self):
        installed = Mock()
        installed.exists.side_effect = [True, True, False]
        with patch.object(packaging.time, 'monotonic', return_value=0), patch.object(
                packaging.time, 'sleep') as sleep:
            packaging.wait_for_uninstall(installed)
        self.assertEqual(sleep.call_count, 2)

    def test_uninstall_timeout_is_a_failure(self):
        installed = Mock()
        installed.exists.return_value = True
        with patch.object(packaging.time, 'monotonic', side_effect=[0, 121]), patch.object(
                packaging.time, 'sleep') as sleep:
            with self.assertRaisesRegex(RuntimeError, 'did not remove installation'):
                packaging.wait_for_uninstall(installed)
        sleep.assert_not_called()

    def test_uninstall_already_removed_needs_no_wait(self):
        installed = Mock()
        installed.exists.return_value = False
        with patch.object(packaging.time, 'sleep') as sleep:
            packaging.wait_for_uninstall(installed)
        sleep.assert_not_called()

    def test_compiler_missing_fails(self):
        with patch.object(packaging.shutil, 'which', return_value=None), patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                packaging.find_compiler()


if __name__ == '__main__':
    unittest.main()
