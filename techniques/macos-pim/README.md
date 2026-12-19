# macOS personal information and app metadata technique

`org.martyrdom.macos.pim` is a bounded file-mode parser for the macOS personal information and app metadata SQLite stores.

## Recognized evidence

| Evidence | Structural gate | Output |
|---|---|---|
| `~/Library/Application Support/AddressBook/AddressBook-v*.abcddb` | `ZABCDRECORD` plus the `ABCDContact` entity hierarchy in `Z_PRIMARYKEY` | `communications.contact` |
| `~/Library/Calendars/Calendar Cache` | `ZCALENDARITEM`, `ZATTENDEE`, `ZALARM`, plus the `Event` entity hierarchy in `Z_PRIMARYKEY` | `calendar.event`, `calendar.attendee`, `calendar.alarm` |

The parser uses `Z_PRIMARYKEY` inheritance rather than hard-coding one Core Data entity number. Optional tables and columns are discovered with `sqlite_master` and `PRAGMA table_info`, so absent fields are omitted rather than guessed.

## Additional offline metadata

`attributes` contains `platform`, `evidence_kind`, `fields` (canonical source column names) and `times` (date column → `{unit, utc}`). Provenance includes the source and `table.key=value` locator. Optional scalar columns only; no joins or blob decoding.

| Type | Table | Fields | Date fields (first drives timestamp) |
|---|---|---|---|
| `macos.message` | message | ROWID, handle_id, is_from_me, is_read, is_sent, is_delivered, cache_has_attachments, item_type, associated_message_type, guid, service | date, date_read, date_delivered |
| `macos.facetime_call` | ZCALLRECORD | Z_PK, ZCALLTYPE, ZDURATION, ZORIGINATED, ZANSWERED, ZDISCONNECTEDCAUSE, ZUNIQUE_ID, ZSERVICE_PROVIDER, ZADDRESS | ZDATE |
| `macos.mail_message` | messages | ROWID, message_id, mailbox, sender, subject, conversation_id, flags, read, deleted, flagged, size | date_received, date_sent |
| `macos.note` | ZICCLOUDSYNCINGOBJECT | Z_PK, ZNOTEDATA, ZFOLDER, ZISPASSWORDPROTECTED, ZMARKEDFORDELETION, ZIDENTIFIER | ZMODIFICATIONDATE1, ZMODIFICATIONDATE, ZCREATIONDATE1, ZCREATIONDATE2, ZCREATIONDATE3, ZCREATIONDATE |
| `macos.note` | ZNOTE | Z_PK, ZBODY, ZSTORE, ZGUID | ZMODIFICATIONDATE, ZCREATIONDATE |
| `macos.reminder` | ZREMCDREMINDER | Z_PK, ZLIST, ZCOMPLETED, ZPRIORITY, ZFLAGGED, ZALLDAY, ZMARKEDFORDELETION, ZTIMEZONE | ZCREATIONDATE, ZLASTMODIFIEDDATE, ZDUEDATE, ZCOMPLETIONDATE |
| `macos.photo_asset` | ZASSET or ZGENERICASSET | Z_PK, ZKIND, ZKINDSUBTYPE, ZWIDTH, ZHEIGHT, ZDURATION, ZLATITUDE, ZLONGITUDE, ZFAVORITE, ZHIDDEN, ZTRASHEDSTATE, ZUUID, ZFILENAME, ZDIRECTORY | ZDATECREATED, ZADDEDDATE, ZMODIFICATIONDATE, ZTRASHEDDATE |
| `macos.voice_memo` | ZCLOUDRECORDING | Z_PK, ZDURATION, ZFAVORITE, ZFLAGS, ZUNIQUEID | ZDATE, ZMODIFICATIONDATE, ZEVICTIONDATE |
| `macos.maps_history` | ZHISTORYITEM | Z_PK, Z_ENT, ZMAPITEM, ZLATITUDE, ZLONGITUDE | ZCREATETIME, ZMODIFICATIONTIME |
| `macos.airdrop_quarantine` | LSQuarantineEvent | ROWID, LSQuarantineTypeNumber, LSQuarantineAgentName, LSQuarantineEventIdentifier | LSQuarantineTimeStamp |

### Scope and interpretation

- Only staged SQLite files with matching columns are recognized. One schema per input; unmatched versions and non-SQLite formats are not decoded. Tests use synthetic schema subsets, not live stores.
- Messages `chat.db`: Apple seconds (`apple_s`) or integer nanoseconds (`apple_ns`, magnitude ≥ 10¹⁶); Mail `Envelope Index`: Unix seconds (`unix_s`). Zero is raw-only for both. Other stores use Apple seconds. `times` omits unsupported magnitudes; dates and coordinates can contain application sentinels. Reminder due dates do not establish local wall time.
- `CallHistory.storedata`: FaceTime candidates based on type 8/16 or provider `com.apple.FaceTime`; call type alone can be ambiguous. `NoteStore.sqlite`: only positive note-data references, with modification date fallback to `ZMODIFICATIONDATE`. Legacy NotesV stores use `ZNOTE`.
- Reminders Data stores, Photos.sqlite, CloudRecordings.db and MapsSync history: no media, title, query, route or archived object decoding. Maps rows are not proof of travel. Mail sender/subject and message handle are numeric references only. No bodies, account records, credential columns, URLs or attachments are exported by these additions.
- QuarantineEventsV2: only events explicitly naming AirDrop as agent. Not a transfer log; no peer, direction or completion inferred. Other agents (including sharingd alone) are not evidence of AirDrop here.

## SQLite safety and companions

The supplied database is never opened directly. The parser:

1. rejects symlinks and non-regular components;
2. checks the SQLite header and configured total byte bound;
3. copies the database and supplied or adjacent `-wal`/`-shm` companions into a private temporary directory using canonical SQLite filenames;
4. opens only that copy with `SQLITE_OPEN_READ_ONLY`, `query_only=ON`, and `trusted_schema=OFF`;
5. checks cancellation during copy and record iteration.

The database, WAL, and SHM count together against `maxInputBytes`.

## Contact coverage

One contact artifact can include directly evidenced names, organization, role, source identifiers, creation/modification times, email addresses, phone numbers, postal addresses, URLs, social profiles, and readable contact notes (`ZABCDNOTE.ZTEXT` / `ZABCDRECORD.ZNOTE`). Binary contact images, thumbnails, rich-text blobs, and opaque custom-property blobs remain excluded. `includeContactAddresses=false` suppresses postal addresses.

## Calendar coverage

Event records include titles, optional notes, organizer fields, recurrence, status, source identifiers, calendar metadata, structured location metadata, and source timestamps. Attendees and event-linked alarms are emitted as separate records with `event_record_id` relationships. Calendar-wide default alarms without a defensible event relationship are not emitted. `includeEventNotes=false` suppresses event notes.

## Time semantics

Core Data `TIMESTAMP` values are retained as raw Apple absolute seconds and, when valid, normalized to RFC 3339 UTC. Event `ZTIMEZONE`, `ZENDTIMEZONE`, and `ZISALLDAY` values are preserved. The parser does not relabel UTC instants as local time, infer a missing timezone, or turn an all-day event into a guessed local-midnight instant.

## Bounds

Defaults:

- `maxInputBytes`: 512 MiB total database plus companions
- `maxArtifacts`: 100,000
- `maxRecords`: 250,000, including related contact/calendar rows
- `maxTextBytes`: 256 KiB per text value
- `maxRelatedPerRecord`: 64 related values, attendees, or alarms
- `progressInterval`: 500 records

Hard caps are enforced by `ParseConfig`.

## Protocol example

```jsonl
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"example","config":{}}
{"type":"input","input_id":"contacts","staged_path":"/staging/AddressBook-v22.abcddb","companions":["/staging/AddressBook-v22.abcddb-wal"],"metadata":{"source_path":"/Users/student/Library/Application Support/AddressBook/AddressBook-v22.abcddb"}}
{"type":"finish"}
```

## Validation

```bash
cargo build --release --offline --locked
cargo test --offline --locked
```

The release check validates synthetic fixtures and, when present, read-only parses the repository operator's `~/Documents/CTFs/26-icc/an-apple-adventure` AddressBook and Calendar samples. Live samples are not modified.
