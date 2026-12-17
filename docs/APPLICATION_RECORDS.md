# Local application records

Use Run analysis and explicitly select the desired workers. No network access or account login is required. Treat results as sensitive; these parsers read selected known schemas, not every version of the applications.

| Category | Technique | Inputs and interpretation |
|---|---|---|
| Recent Activity | OneDrive Activity | `SyncEngineDatabase.db` and `SafeDelete.db`. File and folder resource IDs, scope references, raw status values and selected delete records. A reference is not proof of a completed transfer or local content. |
| Windows | Windows Notifications | `wpndatabase.db`. Current Notification rows, NotificationHandler app identifiers, XML text previews and FILETIME timestamps. Arrival does not prove a user read the notice. |
| Communications | WhatsApp Artifacts | Readable `msgstore.db`, `wa.db`, `ChatStorage.sqlite`, `ContactsV2.sqlite` and WhatsApp `messages.db` with recognized columns. Message, chat, contact, media, location, reaction and call support varies by schema. References are not extracted files. No decryption or automatic persona merging. |
| Recent Activity | AI Application History | ChatGPT and Claude `conversations.json` exports, Claude Code projects and Codex session JSONL. Includes user and assistant text, not tool output. ChatGPT branches may contain alternate responses. |

The SQLite workers query temporary copies, including an exact matching staged `-wal` companion when provided. Historical record carving is a separate technique, not automatically interpreted by these parsers. Limits: 512 MiB per database or companion, 32 MiB per AI transcript, 50,000 records per input, 64 KiB text previews and approximately 60 MiB total artifact output. Review warnings and truncation flags. Missing records do not establish absence.

Build with `cargo build --locked --manifest-path techniques/<package>/Cargo.toml` for `cloud-onedrive`, `windows-notifications`, `whatsapp-artifacts` and `ai-chat-history`. Run `python3 scripts/test_app_records.py` against the debug binaries for synthetic protocol checks.
