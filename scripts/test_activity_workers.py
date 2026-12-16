"""Synthetic worker protocol checks for activity, NTFS and image evidence."""
import struct
import unittest
import test_app_records as fixtures


class Activity(unittest.TestCase):
    setUp = fixtures.Records.setUp
    check_worker = fixtures.Records.check_worker

    def test_remote(self):
        name = 'Connections_incoming.txt'
        (self.root / name).write_text('partner\t02-01-2025 12:00:00\t02-01-2025 12:15:00\n')
        row, = self.check_worker('remote-access-artifacts', name)
        self.assertEqual(row['attributes']['duration_seconds'], 900)
        self.assertNotIn('timestamp', row)
        for name in ('ad.trace', 'RustDesk_rCURRENT.log'):
            (self.root / name).write_text('unrelated\n2025-01-01T12:34:56Z connection rejected\n')
            row, = self.check_worker('remote-access-artifacts', name)
            self.assertEqual(row['attributes']['event'], 'log_reference')
            self.assertEqual(row['provenance']['line'], 2)

    def test_drive(self):
        rows = self.check_worker('cloud-google-drive', 'metadata_sqlite', '''
        create table items(stable_id,title,trashed,modified_date);
        insert into items values(1,'example',1,1700000000000);
        create table parents(child_stable_id,parent_stable_id);
        insert into parents values(1,2);''')
        self.assertTrue(rows[0]['timestamp'].startswith('2023'))
        self.assertEqual(rows[1]['attributes']['parent'], 2)

    def test_ntfs(self):
        page = bytearray(4096)
        struct.pack_into('<4sHH',page,0,b'RCRD',40,9)
        struct.pack_into('<H',page,24,232)
        struct.pack_into('<H',page,40,123)
        for n in range(1,9):
            struct.pack_into('<H',page,512*n-2,123)
        struct.pack_into('<QQQIIII',page,64,5,3,0,120,0,1,77)
        struct.pack_into('<HHHH',page,112,12,13,32,88)
        struct.pack_into('<QHH',page,144,7,88,72)
        page[224] = 3
        page[226:232] = 'abc'.encode('utf-16-le')
        path = self.root / '$LogFile'
        path.write_bytes(page)
        row, = self.check_worker('ntfs-logfile', path.name)
        self.assertEqual(row['attributes']['redo']['name'],'abc')
        page[510] = 0
        path.write_bytes(page)
        self.assertFalse(self.check_worker('ntfs-logfile',path.name))

    def test_images(self):
        path = self.root / 'test.bmp'
        def hashes(n,reverse):
            header = struct.pack('<2sIII',b'BM',54+n*n*3,0,54)
            dib = struct.pack('<IIIHH',40,n,n,1,24)+bytes(24)
            row = b''.join(bytes([x*255//n])*3 for x in range(n))
            path.write_bytes(header+dib+(row[::-1] if reverse else row)*n)
            return self.check_worker('perceptual-hashing',path.name)[0]['attributes']
        a,b,c = hashes(32,False),hashes(64,False),hashes(32,True)
        for key in ('ahash','dhash','phash'):
            self.assertEqual(len(a[key]),16)
        self.assertEqual(a['dhash'],b['dhash'])
        self.assertNotEqual(a['dhash'],c['dhash'])


if __name__ == '__main__':
    unittest.main()
