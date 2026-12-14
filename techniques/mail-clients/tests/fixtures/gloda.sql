CREATE TABLE identities (id INTEGER PRIMARY KEY, kind TEXT, value TEXT, description TEXT);
CREATE TABLE folderLocations (id INTEGER PRIMARY KEY, folderURI TEXT);
CREATE TABLE messages (id INTEGER PRIMARY KEY, folderID INTEGER, messageKey INTEGER, conversationID INTEGER, date INTEGER, headerMessageID TEXT, deleted INTEGER, subject TEXT, sender INTEGER, size INTEGER);
INSERT INTO identities VALUES (1, 'email', 'sender@example.test', 'Sender');
INSERT INTO folderLocations VALUES (7, 'imap://analyst@imap.example.test/INBOX');
INSERT INTO messages VALUES (10, 7, 42, 9, 1700000000000000, 'gloda@example.test', 0, 'Indexed Thunderbird message', 1, 1234);
INSERT INTO messages VALUES (11, 7, 43, 9, 1700000000000000, 'gloda@example.test', 0, 'Duplicate index row', 1, 1234);
