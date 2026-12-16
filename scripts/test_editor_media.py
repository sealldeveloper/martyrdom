"""Synthetic protocol checks for editor, PDF, print and offline transcription."""
import json
import os
import unittest
import wave
from unittest.mock import patch
import test_app_records as fixtures


class Media(unittest.TestCase):
    setUp = fixtures.Records.setUp
    check_worker = fixtures.Records.check_worker

    def test_editors(self):
        for profile in ['Code','Cursor','VSCodium','Codium','codium']:
            with self.subTest(profile=profile):
                folder = self.root / profile / 'User/History/123'
                folder.mkdir(parents=True, exist_ok=True)
                path = folder / 'entries.json'
                path.write_text(json.dumps(dict(resource='file:///example.rs',entries=[dict(id='a.rs',timestamp=1700000000000)])))
                row, = self.check_worker('vscode-history',path)
                self.assertTrue(row['timestamp'].startswith('2023'))
                if 'codium' in profile.lower():
                    self.assertEqual(row['attributes']['editor'],'VSCodium')
                version = folder / 'a.rs'
                version.write_text('old version')
                snapshot, = self.check_worker('vscode-history',version)
                self.assertEqual(snapshot['attributes']['version_path'],row['attributes']['version_path'])
                self.assertEqual(snapshot['attributes']['text'],'old version')
                backup = self.root / profile / 'Backups/123/file/abc'
                backup.parent.mkdir(parents=True,exist_ok=True)
                backup.write_text('file:///example.rs {}\nunsaved')
                item, = self.check_worker('vscode-history',backup)
                self.assertEqual(item['attributes']['text'],'unsaved')

    def test_pdf(self):
        doc = '%PDF-1.4\n'
        prev = ''
        for text in ['old','new']:
            start = len(doc)
            doc += f'1 0 obj\n<< /Title ({text}) >>\nendobj\n'
            off = len(doc)
            doc += f'xref\n1 1\n{start:010d} 00000 n \ntrailer\n<< /Size 2 {prev} >>\nstartxref\n{off}\n%%EOF\n'
            prev = f'/Prev {off}'
        (self.root/'example.pdf').write_bytes(doc.encode())
        rows = self.check_worker('pdf-revision-recovery','example.pdf')
        self.assertEqual(len(rows),4)
        self.assertEqual(rows[3]['attributes']['prior_sha256'],rows[1]['attributes']['sha256'])

    def test_print(self):
        (self.root/'00012.SPL').write_bytes(b'%PDF-1.5\nexample\n%%EOF')
        (self.root/'00012.SHD').write_bytes('Example Printer\0'.encode('utf-16-le'))
        spool, = self.check_worker('windows-print-history','00012.SPL')
        shadow, = self.check_worker('windows-print-history','00012.SHD')
        self.assertEqual(spool['attributes']['filename_job_id'],12)
        self.assertIn('Example Printer',shadow['attributes']['utf16_candidates'])

    def test_transcript_adapter(self):
        with wave.open(str(self.root/'sound.wav'),'wb') as wav:
            wav.setparams((1,2,16000,0,'NONE','none'))
            wav.writeframes(bytes(32000))
        model = self.root/'model.bin'
        model.touch()
        command = self.root/'whisper-cli'
        command.write_text('''#!/usr/bin/env python3
import sys,json
out = sys.argv[sys.argv.index('-of')+1]+'.json'
with open(out,'w') as f:
    json.dump({'result':{'language':'en'},'transcription':[{'offsets':{'from':0,'to':800},'text':'fixture'}]},f)
''')
        command.chmod(0o700)
        with patch.dict(os.environ,PATH=str(self.root)+os.pathsep+os.environ['PATH'], MARTYRDOM_WHISPER_MODEL=str(model)):
            row, = self.check_worker('audio-transcription','sound.wav')
            self.assertEqual(row['attributes']['end_ms'],800)
            model.unlink()
            self.assertFalse(self.check_worker('audio-transcription','sound.wav',partial=True))


if __name__ == '__main__':
    unittest.main()
