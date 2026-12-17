# Dropbox desktop profile and sync history (offline, opt-in)

`org.martyrdom.cloud.dropbox-profile` parses Dropbox desktop `info.json`
from these exact profile locations: Windows
`Users/<user>/AppData/{Local,Roaming}/Dropbox/info.json` (including native
Windows drive-rooted paths), macOS `Users/<user>/.dropbox/info.json`, and
Linux `home/<user>/.dropbox/info.json`. Relative image/directory source paths
and absolute paths are accepted. Attribution depends on the coordinator's
`metadata.source_path`; a matching path alone cannot prove Dropbox authored
the file. The worker does not open any sync path from the document.

Dropbox documents the JSON format and account fields in its
[folder-location guide](https://help.dropbox.com/installs/locate-dropbox-folder).
`personal` and `business` account objects each yield a private
`cloud.dropbox_sync_root` artifact with `account_type`, `local_sync_path`,
optional boolean `is_team` and bounded `subscription_type`. The `host`
account/device ID is type-checked but **never emitted**. A recorded sync-root
path does not prove that files existed there, were synced or remain available.
Unknown JSON keys, tokens, credentials, raw JSON and arbitrary metadata are
not output. Source path and JSON record pointer provide provenance.

A second input, `sync_history.db`, is parsed only from an exact
`Users/<user>/AppData/Local/Dropbox/instance<digits>/sync_history.db`
(Windows) or `Users/<user>/.dropbox/instance<digits>/sync_history.db`
(macOS) or `home/<user>/.dropbox/instance<digits>/sync_history.db`
(Linux); `instance0` is rejected. From the main SQLite database's
`sync_history` table, a bounded row becomes private `cloud.dropbox_sync_event`
with its Unix-seconds timestamp normalized to UTC, event type, optional file
event type, direction, file ID and local path. Rowid and source path provide
provenance. `sync_history_complete: false`, `snapshot_only: true` and
`wal_assessed: false` are explicit on every event. An event is **not** proof
of completed cloud sync, data exfiltration or current file existence. The
schema and locations are implemented by the
[Plaso Dropbox parser](https://github.com/log2timeline/plaso/blob/main/plaso/parsers/sqlite_plugins/dropbox.py).

## KapeFiles relationship

Pinned `EricZimmerman/KapeFiles` revision
`454c95aa23cff83f8a568589a6207b53e3b55f8b` includes
`Targets/Apps/Dropbox_Metadata.tkape` SHA-256
`a3f6b43feae77218def1d01b85a2e2dd06b6d08a86b227523c923df0aea16254`.
This technique corresponds **only** to its Local/Dropbox `info.json`
selector and `instance*/sync_history.db` subset, plus documented profile
locations above. It does **not** cover KAPE's `host.db`, `host.dbx`,
`tray-thumbnails.db`, other `instance*/` SQLite databases, DPAPI Protect
trees, synced user files, decryption, WAL-backed rows or historical/remote
cloud activity outside the bounded main-database table. The broad KAPE
target stays `acquisition-only`; do not claim full coverage from a name match.
KAPE modules, external tools and network services are never invoked.

## Boundaries and verification

- Entire staged regular-file input: at most **64 KiB** `info.json`, **8 MiB**
  `sync_history.db`. `maxInputBytes` defaults to 8 MiB and can decrease; the
  lower source-specific caps remain enforced. Manifest selectors are narrow,
  and the worker independently checks exact source locations.
- Duplicate JSON keys at **any depth**, malformed JSON, unexpected account
  types, dot/traversal segments, UNC or relative *sync* paths, controls,
  noncanonical source paths and absent accounts yield fixed warnings with
  **no artifact**. Both accounts are validated before emitting either.
  Unknown JSON fields are ignored rather than reported.
- The database is loaded entirely through a no-follow read into SQLite
  read-only **in-memory deserialization**, with `trusted_schema=OFF`,
  `query_only=ON`, a full `quick_check`, an ordinary table/schema allowlist
  and bounded row fields.
  No main-file SQLite open, sidecar/WAL access, or path follow occurs. A
  malformed schema or row gives a static warning and **no event artifacts**.
  More than 1,000 rows gives a `HISTORY_ROW_LIMIT` warning and the first
  1,000 main-db rows only. Earlier WAL content may be absent even below that
  limit: this is always a partial snapshot, never full sync history.
- Supplied companions and prefix materializations are rejected. Declared
  `metadata.size` must equal the complete physical staged length.
- Unix final-component `O_NOFOLLOW | O_NONBLOCK` open and before/after
  descriptor/path identity checks; Windows uses
  `FILE_FLAG_OPEN_REPARSE_POINT`, rejects reparse attributes and compares
  volume/file-index identities on reopened handles. Both require trusted
  coordinator-controlled ancestor staging directories; no `openat2` ancestor
  containment is claimed. Other platforms fail closed. Windows adapter is
  **not** tested on Windows in this Linux-only development environment;
  production Windows compatibility must be validated with a Windows build
  and no-follow/reparse tests before claiming support.
- Input/output JSONL frames are bounded, error and warning messages static.
  Event file IDs, sync paths and provenance are **sensitive**. No secret or
  source content appears in diagnostics. This worker is opt-in under desktop
  discovery policy; it is not an acquisition module.

Run `cargo test --offline --locked` in this directory. The synthetic tests
are offline and not forensic account captures. A historical **real public**
Plaso SQLite fixture can be downloaded independently to a temporary file:
[`log2timeline/plaso` pinned commit `91b6849`](https://raw.githubusercontent.com/log2timeline/plaso/91b6849503b125267d00ea134248e4fe59e5479c/test_data/sqlite/dropbox_sync_history.db).
Length is 8192; SHA-256 is
`70a8bb01fa84e07220cc1f422af5cbbc1d147ffd5d68c24aac1feddef91aa769`.
Set `MARTYRDOM_DROPBOX_HISTORY_FIXTURE=/path/to/downloaded/file` to run the
opt-in hash-pinned six-event assertion. The fixture is **not vendored**;
Plaso is Apache-2.0. This 2022 fixture verifies a table layout only, not
compatibility with all current Dropbox clients.
