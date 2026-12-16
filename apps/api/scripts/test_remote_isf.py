"""Synthetic, offline tests of the embedded host-side symbol helper."""
import base64
import importlib.util
import json
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'src/ingest/remote_isf.py'
spec = importlib.util.spec_from_file_location('remote_isf', SOURCE)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
URL = r.RELEASE + 'isf-Test-1.0/Test_1.0%2B.json.xz'


class RemoteIsf(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dump = Path(tmp.name) / 'sample.bin'
        self.root = Path(tmp.name) / 'cache'
        self.fetch = self.enterContext(patch.object(r, 'fetch'))

    def fixture(self, system='linux', urls=None, mismatch=False):
        prefix, symbol = r.BANNERS[system]
        banner = prefix + b'1.0 test\n\0'
        self.dump.write_bytes(b'X' * (r.MIB - 3) + banner)
        key = base64.b64encode(banner).decode()
        manifest = {'version': 1, system: {key: urls if urls is not None else [URL]}}
        table = {'metadata': {'format': '6.2.0'}, 'enums': {},
                 'base_types': {'int': {'size': 4, 'signed': True, 'kind': 'int', 'endian': 'little'}},
                 'user_types': {'test': {'size': 4, 'kind': 'struct', 'fields': {}}},
                 'symbols': {symbol: {'address': 123, 'constant_data': 'bad' if mismatch else key}}}
        self.fetch.side_effect = [json.dumps(manifest), lzma.compress(json.dumps(table).encode())]

    def test_chunk_boundary_exact_match_and_cache(self):
        for system in ('linux', 'mac'):
            self.fetch.reset_mock()
            self.fixture(system)
            self.assertEqual(r.provision(self.dump, self.root, system), 0)
            self.assertEqual([c.args[0] for c in self.fetch.call_args_list], [r.INDEX, URL])
            self.assertEqual(len(list((self.root / system).glob('*.json'))), 1)
            self.fixture(system)
            self.assertEqual(r.provision(self.dump, self.root, system), 0)
            self.assertEqual(self.fetch.call_count, 2)

    def test_multiple_linux_banners(self):
        self.fixture()
        _, blob = self.fetch.side_effect
        table = json.loads(lzma.decompress(blob))
        banners = [f'Linux version {n}.0 test\n\0'.encode() for n in range(4)]
        entries, assets = {}, {}
        for n, banner in enumerate(banners):
            key = base64.b64encode(banner).decode()
            url = URL.replace('Test_', f'Test_{n}_')
            entries[key] = [url]
            table['symbols']['linux_banner']['constant_data'] = key
            assets[url] = lzma.compress(json.dumps(table).encode())
        assets[r.INDEX] = json.dumps({'version': 1, 'linux': entries})
        self.fetch.side_effect = lambda url, *_: assets[url]
        self.dump.write_bytes(b''.join(banners))
        self.assertEqual(r.provision(self.dump, self.root, 'linux'), 2)
        self.assertEqual(self.fetch.call_count, 1)
        self.dump.write_bytes(b''.join(banners[:3] * 2))
        self.assertEqual(r.provision(self.dump, self.root, 'linux'), 0)
        self.assertEqual(len(list(self.root.rglob('*.json'))), 3)
        self.assertEqual(r.provision(self.dump, self.root, 'linux'), 0)
        self.assertEqual(self.fetch.call_count, 5)

    def test_late_banner(self):
        self.assertEqual(r.SCAN_LIMIT, 16 * 1024**3)
        self.fixture()
        with self.dump.open('wb') as stream:
            stream.seek(1024**3 + 1)
            stream.write(b'Linux version 1.0 test\n\0')
        self.assertEqual(r.provision(self.dump, self.root, 'linux'), 0)

    def test_mac_banner_without_linefeed(self):
        self.fixture('mac')
        raw = b'Darwin Kernel Version 1.0 test\0'
        self.dump.write_bytes(raw)
        self.assertEqual(r.provision(self.dump, self.root, 'mac', r.INDEX), 0)
        key = base64.b64encode(raw).decode()
        self.assertTrue(r.cached(self.root / 'mac', 'mac', key))

    def test_stage_errors(self):
        for code, failure in [(3, OSError()), (4, OSError()), (5, b'bad')]:
            self.fixture()
            first = next(self.fetch.side_effect)
            self.fetch.side_effect = [failure] if code == 3 else [first, failure]
            with self.assertRaises(r.LookupFailure) as caught:
                r.provision(self.dump, self.root, 'linux')
            self.assertEqual(caught.exception.code, code)
            self.assertFalse(self.root.exists())

    def test_cache_revalidated(self):
        self.fixture()
        self.assertEqual(r.provision(self.dump, self.root, 'linux'), 0)
        next(self.root.rglob('*.json')).write_bytes(b'broken')
        with self.assertRaises(ValueError):
            r.provision(self.dump, self.root, 'linux')

    def test_unknown_and_ambiguous(self):
        self.fixture(urls=[URL, URL])
        self.assertEqual(r.provision(self.dump, self.root, 'linux'), 2)
        self.fixture()
        self.dump.write_bytes(b'Linux version 1.0 other\n\0')
        self.assertEqual(r.provision(self.dump, self.root, 'linux'), 2)
        self.assertEqual(self.fetch.call_count, 2)
        self.assertFalse(self.root.exists())

    def test_no_partial_cache(self):
        self.fixture(mismatch=True)
        with self.assertRaises(ValueError):
            r.provision(self.dump, self.root, 'linux')
        self.assertFalse(list(self.root.rglob('*.json')))

    def test_reject_unapproved_urls(self):
        for url in [URL + '?query', URL.replace('%2B', '%2F'), URL.replace('github.com', 'example.org')]:
            self.fixture(urls=[url])
            with self.assertRaises(ValueError):
                r.provision(self.dump, self.root, 'linux')
        self.assertEqual(self.fetch.call_count, 3)

    def test_limits(self):
        self.fixture()
        with patch.object(r, 'SCAN_LIMIT', r.MIB):
            self.assertEqual(r.provision(self.dump, self.root, 'linux'), 2)
        self.fetch.assert_not_called()
        with patch.object(r, 'ISF_LIMIT', 16), self.assertRaises(ValueError):
            r.unpack(lzma.compress(b'x' * 17))
        with self.assertRaises(ValueError):
            r.unpack(lzma.compress(b'x') + b'extra')

    def test_embedded_exit_codes(self):
        self.dump.write_bytes(b'not a banner')
        for args, code in [(['windows'], 1), (['linux'], 2), (['linux', r.INDEX], 2),
                           (['linux', r.INDEX + '?other'], 1)]:
            p = subprocess.run([sys.executable, '-I', '-c', SOURCE.read_text(), self.dump, self.root, *args],
                               timeout=5, capture_output=True)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (code, b'', b''))


class Network(unittest.TestCase):
    @patch.object(r.http.client, 'HTTPSConnection')
    def test_redirect_validation_and_download_limit(self, conn):
        response = conn.return_value.getresponse.return_value.__enter__.return_value
        response.status = 302
        response.getheader.return_value = 'https://objects.githubusercontent.com@example.org/file'
        with self.assertRaises(ValueError):
            r.fetch(URL, 12, time.monotonic() + 10)
        self.assertEqual(conn.call_count, 1)
        response.getheader.return_value = 'https://release-assets.githubusercontent.com/file?query'
        with self.assertRaises(ValueError):
            r.fetch(URL, 12, time.monotonic() + 10)
        self.assertEqual(conn.call_count, 4)
        with self.assertRaises(ValueError):
            r.fetch(r.INDEX, 12, time.monotonic() + 10)
        self.assertEqual(conn.call_count, 5)
        response.status = 200
        response.length = None
        response.read1.return_value = b'x' * 13
        with self.assertRaises(ValueError):
            r.fetch(r.INDEX, 12, time.monotonic() + 10)


@unittest.skipUnless('--live' in sys.argv, 'pass --live to fetch public ISF files')
class LiveNavi(unittest.TestCase):
    def test_public_assets(self):
        index = json.loads(r.fetch(r.INDEX, 16 * r.MIB, time.monotonic() + 30))
        for system in ('linux', 'mac'):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as tmp:
                key = next(k for k, urls in index[system].items() if len(urls) == 1)
                dump = Path(tmp) / 'synthetic.bin'
                root = Path(tmp) / 'symbols'
                dump.write_bytes(bytes(1024) + base64.b64decode(key))
                subprocess.run([sys.executable, '-I', '-B', '-c', SOURCE.read_text(),
                                dump, root, system, r.INDEX], check=True, timeout=55)
                self.assertTrue(r.cached(root / system, system, key))
                with patch.object(r, 'fetch', side_effect=AssertionError('network on cache hit')):
                    self.assertEqual(r.provision(dump, root, system), 0)


if __name__ == '__main__':
    if '--live' in sys.argv:
        sys.argv.remove('--live')
    unittest.main()
