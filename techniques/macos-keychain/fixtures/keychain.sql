PRAGMA journal_mode=WAL;
CREATE TABLE genp(rowid INTEGER PRIMARY KEY, cdat REAL, mdat REAL, acct BLOB, svce BLOB, data BLOB, agrp TEXT, pdmn TEXT, sync INTEGER, tomb INTEGER, UUID TEXT, pcsk BLOB);
CREATE TABLE inet(rowid INTEGER PRIMARY KEY, cdat REAL, mdat REAL, acct BLOB, srvr BLOB, data BLOB, agrp TEXT, pdmn TEXT, sync INTEGER, tomb INTEGER, UUID TEXT);
CREATE TABLE cert(rowid INTEGER PRIMARY KEY, cdat REAL, mdat REAL, ctyp INTEGER, cenc INTEGER, data BLOB, agrp TEXT, pdmn TEXT, sync INTEGER, tomb INTEGER, UUID TEXT);
CREATE TABLE keys(rowid INTEGER PRIMARY KEY, cdat REAL, mdat REAL, kcls INTEGER, bsiz INTEGER, esiz INTEGER, sign INTEGER, vrfy INTEGER, data BLOB, agrp TEXT, pdmn TEXT, sync INTEGER, tomb INTEGER, UUID TEXT, pcsk BLOB);
-- Tests populate BLOB values with parameters so secret-looking fixture bytes never require SQL quoting.
