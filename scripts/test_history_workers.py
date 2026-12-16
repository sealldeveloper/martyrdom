"""Protocol checks for the three optional historical recovery workers."""
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import tempfile
import unittest


class History(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def worker(self, name, path, partial=False):
        package = Path(__file__).resolve().parents[1] / 'techniques' / name
        binary = Path(os.getenv('CARGO_TARGET_DIR', package / 'target')) / 'debug' / ('martyrdom-' + name)
        commands = [dict(type='start', run_id='sample', protocol='martyrdom.plugin/v1'),
                    dict(type='input', input_id='sample', staged_path=str(path)), dict(type='finish')]
        result = subprocess.run([binary], input=''.join(json.dumps(c)+'\n' for c in commands),
                                text=True, capture_output=True, check=True, timeout=10)
        frames = list(map(json.loads, result.stdout.splitlines()))
        self.assertEqual(frames[0]['type'], 'ready')
        self.assertEqual(frames[-1]['stats']['partial'], partial)
        return [f['artifact']['attributes'] for f in frames if f['type'] == 'artifact']

    def test_sqlite(self):
        path = self.root / 'test.db'
        db = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(db.close)
        db.executescript('pragma secure_delete=off; pragma journal_mode=wal; create table t(v);'
                         "insert into t values('first'); update t set v='second';")
        wal = self.root / 'test.db-wal'
        rows = self.worker('sqlite-recovery', wal)
        self.assertEqual([r['values'][0] for r in rows if r['page'] == 2], ['first', 'second'])
        damaged = self.root / 'broken-wal'
        damaged.write_bytes(wal.read_bytes()[:-1])
        self.assertNotIn(['second'], [r['values'] for r in self.worker('sqlite-recovery', damaged, True)])
        db.execute('begin')
        db.executemany('insert into t values(?)', [('x'*200,)]*500)
        db.executescript('delete from t; pragma wal_checkpoint(truncate);')
        self.assertIn(['x'*200], [r['values'] for r in self.worker('sqlite-recovery', path)])

    def test_leveldb(self):
        path = self.root / '000001.log'
        batch = struct.pack('<QI', 9, 3) + b'\1\1k\1a\1\1k\1b\0\1k'
        crc = 0xffffffff
        for byte in b'\1'+batch:
            crc ^= byte
            for _ in range(8):
                crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
        crc ^= 0xffffffff
        masked = (((crc >> 15) | (crc << 17)) + 0xa282ead8) & 0xffffffff
        path.write_bytes(struct.pack('<IHB', masked, len(batch), 1)+batch)
        rows = self.worker('leveldb-recovery', path)
        self.assertEqual([(r['sequence'], r['operation']) for r in rows], [(9,'put'),(10,'put'),(11,'delete')])

    def test_vss(self):
        path = self.root / 'volume.img'
        b = bytearray(65536)
        b[3:11] = b'NTFS    '
        for pos, kind in [(0x1e00,1),(16384,2),(32768,3)]:
            struct.pack_into('<16sIIQQ', b, pos, bytes.fromhex('6b87083876c1484eb7ae04046e6cc752'),1,kind,pos,pos)
        struct.pack_into('<Q', b, 0x1e00+48, 16384)
        struct.pack_into('<QQ16s', b, 16384+128, 2,len(b),b'id')
        struct.pack_into('<QQ16s', b, 16384+256, 3,32768,b'id')
        struct.pack_into('<QQQ', b, 32768+128, 0,0,49152)
        b[49152:49155] = b'old'
        path.write_bytes(b)
        rows = self.worker('windows-shadow-copies', path)
        self.assertTrue(bytes.fromhex(rows[1]['data_hex']).startswith(b'old'))
        struct.pack_into('<Q', b, 16384+40, 16384)
        path.write_bytes(b)
        self.assertFalse(self.worker('windows-shadow-copies', path, True))


if __name__ == '__main__':
    unittest.main()
