"""Disposable native-worker fixtures. Run from the repository root."""
import hashlib
import unittest
import zipfile
import zlib
import test_app_records as fixtures


class Extensions(unittest.TestCase):
    setUp = fixtures.Records.setUp
    check_worker = fixtures.Records.check_worker

    def test_git(self):
        root = self.root / '.git'
        data = b'author Test <a@example.test> 1700000000 +0000\ncommitter Test <a@example.test> 1700000000 +0000\n\nExample'
        raw = b'commit %d\0' % len(data) + data
        oid = hashlib.sha1(raw).hexdigest()
        path = root / 'objects' / oid[:2] / oid[2:]
        path.parent.mkdir(parents=True)
        path.write_bytes(zlib.compress(raw))
        row, = self.check_worker('git-history',path)
        self.assertEqual(row['attributes']['message'],'Example')
        path.write_bytes(zlib.compress(raw+b'x'))
        self.assertFalse(self.check_worker('git-history',path,partial=True))
        (root/'logs').mkdir()
        log = root/'logs/HEAD'
        log.write_text('0'*40+' '+oid+' Test <a@example.test> 1700000000 +0000\tcommit: Example\n')
        row, = self.check_worker('git-history',log)
        self.assertEqual(row['attributes']['new_id'],oid)

    def test_dropbox(self):
        path = self.root/'Dropbox'
        path.mkdir()
        (path/'info.json').write_text('{"personal":{"path":"/example"}}')
        row, = self.check_worker('dropbox-artifacts',path/'info.json')
        self.assertEqual(row['attributes']['local_path'],'/example')
        row, = self.check_worker('dropbox-artifacts',path/'filecache.db',"create table file_journal(server_path,mtime);insert into file_journal values('test',1700000000);")
        self.assertEqual(row['attributes']['path'],'test')

    def test_torrent(self):
        path = self.root/'sample.torrent'
        info = b'd6:lengthi1e4:name1:x12:piece lengthi16384e6:pieces20:'+bytes(20)+b'e'
        path.write_bytes(b'd4:info'+info+b'e')
        row, = self.check_worker('torrent-artifacts',path)
        self.assertEqual(row['attributes']['info_hash_v1'], hashlib.sha1(info).hexdigest())
        path.write_bytes(b'd4:info9999:x')
        self.assertFalse(self.check_worker('torrent-artifacts',path,partial=True))
        path = self.root/'test.fastresume'
        path.write_bytes(b'd9:save_path4:/tmpe')
        row, = self.check_worker('torrent-artifacts',path)
        self.assertEqual(row['attributes']['save_path'],'/tmp')

    def test_office(self):
        path = self.root/'Backup of Example.wbk'
        with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as z:
            z.writestr('word/document.xml','<doc><t>Example &amp; content</t></doc>')
        meta,text = self.check_worker('office-autorecovery',path)
        self.assertEqual(meta['attributes']['filename_hint'],'Example.wbk')
        self.assertEqual(text['attributes']['text'],'Example & content')


if __name__ == '__main__':
    unittest.main()
