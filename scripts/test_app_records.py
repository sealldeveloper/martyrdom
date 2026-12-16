"""Disposable worker protocol fixtures, run after cargo build in each package."""
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest


class Records(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def check_worker(self, package, file, sql=None, partial=False):
        path = self.root / file
        if sql:
            db = sqlite3.connect(path)
            db.executescript(sql)
            db.close()
        original = path.read_bytes()
        folder = Path(__file__).resolve().parents[1] / 'techniques' / package
        manifest = json.loads((folder / 'technique.json').read_text())
        binary = folder / 'target/debug' / manifest['executable'][0]
        commands = [dict(type='start', protocol=manifest['protocol'], run_id='test'),
                    dict(type='input', staged_path=str(path), input_id='test'), dict(type='finish')]
        out = subprocess.run([binary], capture_output=True, check=True, timeout=10,
                             text=True, input=''.join(json.dumps(v)+'\n' for v in commands))
        frames = list(map(json.loads, out.stdout.splitlines()))
        self.assertEqual(frames[-1]['stats']['partial'], partial, frames)
        self.assertEqual(path.read_bytes(), original)
        rows = [f['artifact'] for f in frames if f['type'] == 'artifact']
        for row in rows:
            self.assertIn(row['type'], manifest['outputs'])
            self.assertEqual(row['sensitivity'], 'sensitive')
        return rows

    def test_cloud(self):
        rows = self.check_worker('cloud-onedrive','SyncEngineDatabase.db', '''
            create table od_ClientFile_Records(resourceID, fileName, lastChange);
            insert into od_ClientFile_Records values('f1','notes',1700000000);''')
        self.assertEqual(rows[0]['attributes']['name'], 'notes')
        self.assertTrue(rows[0]['timestamp'].startswith('2023'))

    def test_notices(self):
        rows = self.check_worker('windows-notifications','wpndatabase.db', '''
            create table NotificationHandler(RecordId,PrimaryId);
            insert into NotificationHandler values(42,'example');
            create table Notification(Id,HandlerId,Payload,ArrivalTime);
            insert into Notification values(1,42,'<toast><text>A &amp; B</text></toast>',133444736000000000);''')
        self.assertEqual(rows[0]['attributes']['preview'],'A & B')
        self.assertEqual(rows[0]['attributes']['application'],'example')
        self.assertTrue(rows[0]['timestamp'].startswith('2023'))

    def test_whatsapp(self):
        rows = self.check_worker('whatsapp-artifacts','msgstore.db', '''
            create table jid(_id,raw_string); insert into jid values(2,'synthetic');
            create table message(_id,sender_jid_row_id,text_data,timestamp);
            insert into message values(1,2,'example',1700000000000);''')
        self.assertEqual(rows[0]['attributes']['sender_id'],'synthetic')
        ios = self.check_worker('whatsapp-artifacts','ChatStorage.sqlite', '''
            create table ZWAMESSAGE(Z_PK,ZTEXT,ZMESSAGEDATE);
            insert into ZWAMESSAGE values(1,'example',721692800);''')
        self.assertEqual(rows[0]['timestamp'],ios[0]['timestamp'])

    def test_ai(self):
        path = self.root / 'conversations.json'
        path.write_text(json.dumps([dict(mapping={'a':dict(message=dict(author=dict(role='user'),
                        content=dict(parts=['example'])))}),dict(chat_messages=[dict(sender='human',text='test')])]))
        rows = self.check_worker('ai-chat-history',path.name)
        self.assertEqual([r['attributes']['application'] for r in rows],['ChatGPT','Claude'])
        path = self.root / 'rollout-test.jsonl'
        path.write_text(json.dumps(dict(type='response_item',payload=dict(type='message',role='assistant',content=[dict(text='test')]))))
        self.assertEqual(self.check_worker('ai-chat-history',path.name)[0]['attributes']['text'],'test')

    def test_invalid(self):
        (self.root/'msgstore.db').write_bytes(b'not sqlite')
        self.assertFalse(self.check_worker('whatsapp-artifacts','msgstore.db',partial=True))


if __name__ == '__main__':
    unittest.main()
