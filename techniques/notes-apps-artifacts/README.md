# Notes and knowledge apps (Notion/Obsidian/Joplin/Evernote)

`org.martyrdom.office.notes-apps` is an opt-in, bounded offline forensic technique for parsing desktop note-taking and knowledge management artifacts across four major applications:

## Supported Applications

- **Notion Desktop (`notion.db` SQLite)**:
  - Dynamically inspects `block`, `space`, `notion_user`, and `collection` tables (supporting both direct columns and JSON envelope schemas).
  - Reconstructs page titles and descendant text blocks (`header`, `sub_header`, `bulleted_list`, `text`, `quote`, etc.), preserves deleted (`alive = 0`) and orphan blocks, resolves workspace/collection paths and user emails/authors, and emits both `office.note_entry` and `office.workspace_config`.
- **Obsidian (`.obsidian/workspace.json`, `.obsidian/community-plugins.json`, `.obsidian/app.json`, `.obsidian/core-plugins.json`)**:
  - Infers `vault_path`, extracts `open_files`, `recent_files`, active/pinned panes, and workspace layout structure from `workspace.json`.
  - Extracts installed community plugins (`installed_plugins`) with an explicit `plugin_persistence_signal` indicator for insider-threat and persistence triage, plus core plugins and vault `app_settings`.
  - Emits `office.workspace_config`.
- **Joplin (`database.sqlite`)**:
  - Parses `notes`, `folders` (nested paths), `tags`/`note_tags`, `resources`/`note_resources` (plus inline `:/<32hex>` references), geolocation (`latitude`/`longitude`/`altitude`), `author`, `source_url`, `deleted_time`, `encryption_applied`, and historical `revisions` (`is_historical_revision: true`).
  - Emits `office.note_entry`.
- **Evernote Legacy (`*.exb` SQLite)**:
  - Parses `note_attr`, `note_content` (converting ENML/XML to readable text while detecting `<en-crypt>` encryption tags), `notebook_attr` (including stacks), `tag_attr`/`note_tags`, and `resource_attr`.
  - Extracts titles, bodies, notebooks, source URLs, geolocation, timestamps, deleted/active status, and attached resources.
  - Emits `office.note_entry`.

## Safety & Bounds

- Rejects symlinks and non-regular files for primary inputs and same-directory `-wal`/`-shm` or Obsidian companions.
- Stages SQLite databases (+ optional same-directory `-wal`/`-shm` companions) into a private `TempDir` before opening read-only (`PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;`).
- Enforces `<= 50_000` rows per SQLite table and bounds `body_text` to `<= 64 KiB` on valid UTF-8 boundaries (`body_truncated` flag).
- Normalizes all timestamps to RFC 3339 UTC.

## Ephemeral Configuration

Accepted `start.config` fields (unknown fields are rejected with `INVALID_CONFIG`):

- `maxInputBytes` (optional integer, `1..=1073741824`, default `1073741824`)
- `maxRowsPerTable` (optional integer, `1..=50000`, default `50000`)

## Verification

```bash
CARGO_TARGET_DIR=/home/n/src/m/target/techniques cargo test --manifest-path techniques/notes-apps-artifacts/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=/home/n/src/m/target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/notes-apps-artifacts/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate notes-apps-artifacts
```
