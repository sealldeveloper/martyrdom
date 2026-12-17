# Signal chat and desktop app metadata (opt-in)

`org.martyrdom.chat.signal` / `martyrdom-signal-artifacts`, offline plugin v1.
Only explicitly staged files are opened. The new selectors use the source path
(`metadata.source_path`, legacy `sourcePath`, otherwise staging path) to identify
an app, not to open files. App attribution is path-based, not authenticated.
See `technique.json` for exact case-insensitive directory/name combinations:

- Zoom: `zoom.log`, `zoomus.log`, `zoom.us.log` in selected log folders;
  `zoom.db`, `zoomus.db`, `in_progress_infos.db`, `zoomus.zmdb.default.noenc.rlock.db`
  in data directories and nested `*.encks.db` under `Library/Application Support/zoom.us/data/`.
- Facebook Messenger (`Messenger`, `Facebook Messenger`, `com.facebook.archon`):
  `logs/{main,messenger}.log` and `messenger.db` or `messenger.sqlite`.
- Signal: `logs/{main,signal,log}.log` and `signal.db`. A separate
  presence-only `config.json` inventory covers **default profile paths only**:
  `/home/<user>/.config/Signal/config.json` (Linux),
  `/Users/<user>/Library/Application Support/Signal/config.json` (macOS), and
  `/Users/<user>/AppData/Roaming/Signal/config.json` or
  `C:\Users\<user>\AppData\Roaming\Signal\config.json` (Windows).
  Directory/image source-root-relative paths omit the leading slash: exactly
  `home/<user>/.config/Signal/config.json` (Linux) or
  `Users/<user>/Library/Application Support/Signal/config.json` (macOS) or
  `Users/<user>/AppData/Roaming/Signal/config.json` (Windows) also match.
  Arbitrary prefixes and custom `storagePath`/`storageProfile` or AppImage
  naming are not covered.
  Path attribution uses only coordinator `metadata.source_path`; it is not
  authenticated evidence that Signal created the file.
- Slack, Discord and Electron: `logs/{main,renderer}.log`; also Slack `logs/browser.log`
  and Discord `logs/discord.log`. App-root `slack.db`, `slack.sqlite`, `discord.db`,
  `discord.sqlite` or Electron `app.sqlite` respectively.

New private artifacts carry `schema_version: "1"` and `app` (zoom, messenger,
signal, slack, discord or electron). Locators are line numbers or `$store`;
correlate via the protocol input ID. AppleDouble `._` files are ignored.

- `app.log_event`: one-based `line_number`, `event` (launch, ready, load_started,
  load_finished, load_failed, shutdown), optional normalized `level` and optional
  top-level UTC `timestamp` from RFC3339 only. Reads UTF-8 lines up to 64 KiB,
  including JSON lines (`event`, `msg` or `message`, optional `level`, `time` or
  `timestamp`) and text with optional bracketed time and severity. Only recognized
  prefixes such as `app ready` and `did-finish-load` count. No raw lines, URLs,
  paths or payloads. Unknown, binary and overlong lines are skipped, not proof of
  inactivity. A load marker does not establish a user action or successful login.
- `app.signal_profile`: `state: field_presence_only`,
  `database_key_field_presence` (`key_field_present`,
  `encrypted_key_field_present`, or `both_fields_present`) and
  `key_material_assessed: false`. `both_fields_present` may be legitimate
  during Signal's Flatpak migration; it is not a corruption finding. Values,
  unknown fields and the raw document are discarded without being emitted;
  **no key bytes, key validity, account, chat, decryption capability, or
  authenticity are inferred.** Invalid JSON gets `MALFORMED_SIGNAL_CONFIG`,
  duplicate top-level JSON names get `AMBIGUOUS_SIGNAL_CONFIG`, and a JSON
  object without either key field gets `NO_SIGNAL_KEY_FIELD`; these are
  generic warnings, not proof of app use. Reads only a staged regular
  no-follow file (64 KiB hard cap) and rejects declared companions.
- `app.sqlite_store`: `size_bytes`, `state` (opaque = no SQLite magic, invalid_header,
  unreadable or readable). Only readable catalogs add integer `page_size`, `page_count`,
  `user_version`, `table_count`, `index_count`, `view_count`, `trigger_count`.
  Counts include SQLite internal objects. Immutable private main-file snapshot;
  no application row queries, schema names, SQL text or full integrity check.
  No encryption inference, decryption, companions, keys, credentials, sessions,
  message bodies or network operations in the new metadata parsers.

**Legacy Signal chat inputs are not metadata-only.** Existing `db.sqlite` and
`signal.sqlite` selectors retain the original shared `chat.*` parser, including
readable message content for recognized schemas. Do not supply these inputs for
metadata-only analysis. Opaque Signal stores remain unsupported inventory.
See [shared parser contract](../../crates/martyrdom-chat-forensics/README.md).
The worker compiles the shared protocol, model, input guard and Signal modules
from this checkout to reuse v1 limits and cancellation with a local dispatcher.
Readable Signal SQLite is opened path-backed through a pinned no-follow handle,
not copied into memory, and is bounded to 8 GiB per input/invocation. Buffered
logs and metadata stores remain capped at 32 MiB. The parser allows only ordinary
`messages`/`conversations` tables and a small set of current column aliases;
views cannot substitute. The 100,000-record and 30-second per-input defaults,
SQLite progress cancellation, and page/field/output limits still apply.
Immutable mode never opens undeclared WAL/SHM files, so WAL-only changes are not visible.

The config schema is anchored to Signal Desktop's upstream
[`app/main.main.ts`](https://github.com/signalapp/Signal-Desktop/blob/main/app/main.main.ts)
`getSQLKey()` behavior and upstream issue [#7944](https://github.com/signalapp/Signal-Desktop/issues/7944).
No public real-client `config.json`/database pair was verified; parser tests
use only locally constructed synthetic JSON, **not real-client validation**.
`config.json` may contain live database keys: do not include it or its raw
contents in reports or test fixtures. Nothing here decrypts a database.

Synthetic fixtures only: `cargo test --offline --locked` and `cargo build --offline --locked`.
