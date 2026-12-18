# JetBrains IDE Forensic Parser (`org.martyrdom.dev.jetbrains`)

Standalone, opt-in offline Martyrdom forensic technique package for JetBrains IDEs (`IntelliJ IDEA`, `PyCharm`, `WebStorm`, `GoLand`, `DataGrip`, `CLion`, `Rider`, `PhpStorm`, `RubyMine`, `RustRover`, `Android Studio`, `DataSpell`, `AppCode`).

## Evidence Sources and Outputs

| Input File | Companion (Optional) | Output Artifact Type | Category | Sensitivity |
| --- | --- | --- | --- | --- |
| `recentProjects.xml`, `recentSolutions.xml` | None | `dev.ide_project` | `developer` | `private` |
| `dataSources.xml`, `dataSources.local.xml` | `dataSources.local.xml` | `db.saved_connection` | `developer` | `private` |
| `LocalHistory/changes.storageData` | `changes.storageRecordIndex` | `dev.local_history_event` | `developer` | `private` |

### `recentProjects.xml` / `recentSolutions.xml`

- Parses modern `<option name="additionalInfo"><map><entry ...>` (`RecentProjectMetaInfo` / `RiderRecentProjectMetaInfo`) as well as legacy `recentPaths`, `openPaths`, `groups`, `lastOpenedProject`, and `lastPath`.
- Preserves the raw `project_path` verbatim while expanding `$USER_HOME$` into `display_path` (using the user home directory inferred from the source path, or `~` otherwise) along with an explicit `path_display_note`.
- Converts epoch millisecond timestamps (`projectOpenTimestamp`, `activationTimestamp`, `buildTimestamp`) to RFC 3339 UTC while retaining raw millisecond values.

### `dataSources.xml` / `dataSources.local.xml`

- Extracts `<data-source>` records (`uuid`, `name`, `jdbc-driver`, `jdbc-url`, `user-name`, `auth-provider`, `working-dir`, `read-only`, `synchronize`, `comment`, `<ssh-properties>`, `<database-info>`).
- Parses common JDBC URL dialects (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, DuckDB, ClickHouse, MongoDB, H2, Snowflake, Redshift) into structured `host`, `port`, `database`, and `provider` attributes.
- Correlates staged `dataSources.local.xml` companions by `uuid` when available.

### `LocalHistory/changes.storageData` (+ `changes.storageRecordIndex`)

- Parses JetBrains `AbstractStorage` / `LocalHistory` binary `ChangeSet` records preserving file creation, directory creation, content edits, renames, read-only status changes, moves, deletions (including `FileEntry` / `DirectoryEntry` subtrees with `content_id` and prior timestamps), and labels.
- Uses `changes.storageRecordIndex` (`LocalHistoryRecordsTable` 32-byte stride and `AbstractRecordsTable` 16-byte stride) record offsets when staged as a companion, and falls back to bounded length-prefixed framing and slack-space scanning when standalone.

## Safety and Operational Limits

- Network access is disabled (`network: false`).
- XML parsing uses `roxmltree` with `allow_dtd: false` and a bounded node ceiling (`500,000` nodes).
- Rejects symlinks, non-regular files, and files modified concurrently during read (primary and companion inputs).
- Enforces file size limits (16 MiB for XML, 256 MiB for `changes.storageData`, 64 MiB for `changes.storageRecordIndex`), record ceilings, delete-tree recursion depth limits, cancellation checks, and the 32 MiB JSONL output ceiling.

## Protocol Contract

Communicates via `martyrdom.plugin/v1` JSONL over stdin/stdout:

- Inbound: `start`, `input`, `cancel`, `finish`
- Outbound: `ready`, `artifact`, `warning`, `progress`, `complete`, `error`

## Limitations

- Does not decrypt JetBrains KeePass / OS keychain database passwords; only metadata and connection configuration are emitted (`sensitivity: "private"`).
- Does not extract raw file snapshot blobs from `LocalHistory/contents.storageData`; emits `content_id` references for correlation.
