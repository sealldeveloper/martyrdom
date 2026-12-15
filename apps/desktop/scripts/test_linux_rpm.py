"""Exercise the binary RPM path with a disposable staged Linux bundle."""
import hashlib
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

PACKAGING = Path(__file__).resolve().parents[1] / 'packaging'
sys.path.insert(0, str(PACKAGING))
import package_linux


@unittest.skipUnless(sys.platform == 'linux' and shutil.which('rpmbuild') and shutil.which('rpm'),
                     'needs Linux RPM tools')
class LinuxRpmTests(unittest.TestCase):
    def test_binary_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / 'bundle'
            exe = bundle / 'bin/martyrdom-desktop'
            exe.parent.mkdir(parents=True)
            # Exercise real ELF dependency generation with a stripped host binary.
            shutil.copyfile('/usr/bin/true', exe)
            exe.chmod(0o755)
            (bundle / 'alias').symlink_to('bin/martyrdom-desktop')
            package = root / 'fixture.rpm'
            package_linux.make_rpm(bundle, package, '1.2.3', platform.machine(), PACKAGING)
            def query(fmt):
                return subprocess.check_output(['rpm', '-qp', '--qf', fmt, package], text=True)
            self.assertEqual(query('%{VERSION}'), '1.2.3')
            if b'libc.so.6\0' in exe.read_bytes():
                self.assertIn('libc.so.6', query('[%{REQUIRENAME}\n]'))
            paths = query('[%{FILENAMES} %{FILEMODES:perms} %{FILELINKTOS}\n]').splitlines()
            self.assertIn('/opt/martyrdom/bin/martyrdom-desktop -rwxr-xr-x ', paths)
            self.assertIn('/opt/martyrdom/alias lrwxrwxrwx bin/martyrdom-desktop', paths)
            self.assertIn('/usr/bin/martyrdom -rwxr-xr-x ', paths)
            if query('%{FILEDIGESTALGO}') == '8':
                digests = dict(line.split(':', 1) for line in query('[%{FILENAMES}:%{FILEDIGESTS}\n]').splitlines())
                self.assertEqual(digests['/opt/martyrdom/bin/martyrdom-desktop'], hashlib.sha256(exe.read_bytes()).hexdigest())
