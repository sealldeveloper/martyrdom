"""Keep first-party license metadata aligned without rewriting upstream notices."""
import json
from pathlib import Path
import tomllib
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[3]
LICENSE = 'GPL-3.0-only'
# These imported packages retain their original license; do not silently
# relicense them when updating the GPL desktop's distribution metadata.
APACHE_PACKAGES = frozenset('''
crates/martyrdom-app-records crates/martyrdom-recovery
techniques/ai-chat-history techniques/audio-transcription techniques/bluetooth-history
techniques/cloud-google-drive techniques/cloud-onedrive techniques/docker-artifacts
techniques/dropbox-artifacts techniques/git-history techniques/leveldb-recovery
techniques/ntfs-logfile techniques/office-autorecovery techniques/pdf-revision-recovery
techniques/perceptual-hashing techniques/remote-access-artifacts techniques/sqlite-recovery
techniques/torrent-artifacts techniques/vscode-history techniques/whatsapp-artifacts
techniques/windows-notifications techniques/windows-phone-link techniques/windows-print-history
techniques/windows-shadow-copies techniques/windows-sticky-notes techniques/wsl-artifacts
techniques/zoom-native-db
techniques/cline-task-history techniques/dropbox-profile techniques/filezilla-client
techniques/google-drive-sync-log techniques/keepass2-config techniques/keepassxc-state
techniques/megasync-logs techniques/mirc-logs techniques/onedrive-odl techniques/opencode-log
techniques/rclone-config techniques/skype-classic techniques/syncthing-config
techniques/teams-desktop-config techniques/telegram-logs techniques/zoom-qos
'''.split())


def expected_license(manifest):
    package = manifest.parent.relative_to(ROOT).as_posix()
    return 'Apache-2.0' if package in APACHE_PACKAGES else LICENSE


class ProjectLicenseMetadataTests(unittest.TestCase):
    def test_first_party_cargo_manifests(self):
        manifests = [*ROOT.glob('apps/*/Cargo.toml'), *ROOT.glob('crates/*/Cargo.toml'),
                     *ROOT.glob('techniques/*/Cargo.toml')]
        self.assertGreater(len(manifests), 100)
        for manifest in manifests:
            with self.subTest(manifest=str(manifest.relative_to(ROOT))):
                self.assertEqual(tomllib.loads(manifest.read_text())['package']['license'], expected_license(manifest))

    def test_technique_metadata_preserves_external_adapter_licenses(self):
        manifests = list(ROOT.glob('techniques/*/technique.json'))
        self.assertGreater(len(manifests), 90)
        for manifest in manifests:
            with self.subTest(manifest=str(manifest.relative_to(ROOT))):
                self.assertTrue(json.loads(manifest.read_text())['license'].startswith(expected_license(manifest)))
        for adapter in ('android-aleapp', 'ios-ileapp'):
            metadata = json.loads((ROOT / 'techniques' / adapter / 'technique.json').read_text())
            self.assertIn('MIT', metadata['license'])

    def test_root_and_distribution_metadata(self):
        text = (ROOT / 'LICENSE').read_text()
        self.assertTrue(text.lstrip().startswith('GNU GENERAL PUBLIC LICENSE\n'))
        self.assertIn('Version 3, 29 June 2007', text)
        self.assertIn('END OF TERMS AND CONDITIONS', text)
        self.assertIn('GPL-3.0-only', (ROOT / 'README.md').read_text())
        appstream = ET.parse(ROOT / 'apps/desktop/packaging/org.martyrdom.Martyrdom.metainfo.xml')
        self.assertEqual(appstream.findtext('project_license'), LICENSE)
        self.assertIn('License: GPL-3.0-only\\n',
                      (ROOT / 'apps/desktop/packaging/package_linux.py').read_text())

    def test_imported_fixture_attribution_is_preserved(self):
        fixture = (ROOT / 'techniques/browser-firefox/tests/fixtures/NSS_README.md').read_text()
        self.assertIn('Apache-2.0', fixture)
        self.assertIn('browser-forensic-decrypt', fixture)
        self.assertTrue((ROOT / 'techniques/keepass-recovery/tests/fixtures/UPSTREAM-LICENSE.txt').is_file())


if __name__ == '__main__':
    unittest.main()
