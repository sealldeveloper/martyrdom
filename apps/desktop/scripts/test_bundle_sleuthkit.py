import io
from pathlib import Path
import tempfile
import unittest
import zipfile

import bundle_sleuthkit


class BundleSleuthkitTests(unittest.TestCase):
    def _synthetic_archive(self):
        buf = io.BytesIO()
        prefix = bundle_sleuthkit.ROOT_PREFIX
        with zipfile.ZipFile(buf, 'w') as archive:
            for exe in bundle_sleuthkit.REQUIRED_EXECUTABLES:
                archive.writestr(f'{prefix}bin/{exe}', b'MZ' + exe.encode())
            archive.writestr(f'{prefix}bin/libewf.dll', b'MZewf')
            archive.writestr(f'{prefix}bin/zlib.dll', b'MZzlib')
            archive.writestr(f'{prefix}bin/libtsk_jni.dll', b'MZjni')
            archive.writestr(f'{prefix}bin/mactime.pl', b'#!/usr/bin/perl')
            for notice in bundle_sleuthkit.LICENSE_MEMBERS:
                archive.writestr(f'{prefix}{notice}', b'license text')
        return buf.getvalue()

    def test_stages_windows_cli_and_dlls_excluding_jni_and_scripts(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary_dir = Path(tmp)
            self.assertFalse(bundle_sleuthkit.stage('linux', 'x86_64', binary_dir, archive_bytes=b''))
            self.assertFalse(bundle_sleuthkit.stage('macos', 'aarch64', binary_dir, archive_bytes=b''))
            self.assertTrue(
                bundle_sleuthkit.stage(
                    'windows', 'x86_64', binary_dir, archive_bytes=self._synthetic_archive()
                )
            )
            tsk = binary_dir / 'tsk'
            for exe in bundle_sleuthkit.REQUIRED_EXECUTABLES:
                self.assertTrue((tsk / exe).is_file(), exe)
            self.assertTrue((tsk / 'libewf.dll').is_file())
            self.assertTrue((tsk / 'zlib.dll').is_file())
            self.assertFalse((tsk / 'libtsk_jni.dll').exists())
            self.assertFalse((tsk / 'mactime.pl').exists())
            self.assertTrue((tsk / 'licenses/cpl1.0.txt').is_file())
            self.assertTrue((tsk / 'NOTICE.txt').is_file())


if __name__ == '__main__':
    unittest.main()
