import unittest
import test_app_records as fixtures

class PhoneNotes(unittest.TestCase):
    setUp = fixtures.Records.setUp
    check_worker = fixtures.Records.check_worker

    def test_phone(self):
        rows = self.check_worker('windows-phone-link','phone.db', '''
            CREATE TABLE message(message_id,thread_id,body,timestamp);
            INSERT INTO message VALUES(1,3,'example',1700000000000);
            CREATE TABLE contact(contact_id,display_name);
            INSERT INTO contact VALUES(1,'Sample');''')
        self.assertEqual(rows[0]['attributes']['text'],'example')
        self.assertTrue(rows[0]['timestamp'].startswith('2023'))
        self.assertEqual(rows[1]['type'],'phone.contact')

    def test_notes(self):
        rows = self.check_worker('windows-sticky-notes','plum.sqlite', '''
            CREATE TABLE Note(Id, Text, UpdatedAt, DeletedAt);
            INSERT INTO Note VALUES(1,'fixture',638355968000000000,0);
            CREATE TABLE NoteHistory(NoteId,Text);
            INSERT INTO NoteHistory VALUES(1,'prior');''')
        self.assertEqual(rows[0]['attributes']['text'],'fixture')
        self.assertTrue(rows[0]['timestamp'].startswith('2023'))
        self.assertEqual(rows[1]['type'],'notes.history')

if __name__ == '__main__':
    unittest.main()
