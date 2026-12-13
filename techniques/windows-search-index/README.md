# Windows Search Index technique

`org.postmortem.windows.search-index` parses the modern SQLite-backed Windows Search `Windows.db` PropertyStore. It emits one `os.search_index_item` per WorkId for which a supported safe property exists.

## Scope

The parser resolves property columns by `SystemIndex_1_PropertyStore_Metadata.Name`; it does not assume installation-specific column IDs. It conservatively decodes:

- displayed path, item URL, parsing name, filename and extension;
- item type, kind, MIME/content type and size;
- gather, created, modified, accessed and item dates.

FILETIME values retain the exact unsigned decimal source value and a UTC normalization. The item timestamp prefers gather time and otherwise uses the first decoded source time.

## Privacy boundary

Indexed document/message body content is deliberately excluded. Unknown properties and every property outside the explicit safe allowlist are never fetched, decoded, hashed, or emitted. `includePrivateContent: true` is rejected rather than silently changing this boundary. Paths and URLs are still private forensic evidence, so artifacts are marked `private`.

## Safety and limitations

- Only regular, non-symlink staged files are accepted.
- The main database and recognized `-wal`/`-shm` companions are copied into an isolated temporary directory with create-new semantics before query-only SQLite access.
- Input bytes, property rows, artifacts, text values, protocol output, runtime and memory are bounded.
- The technique targets the modern SQLite schema containing `SystemIndex_1_PropertyStore` and its metadata table. It does not parse legacy ESE `Windows.edb`, full-text DATA/OCC posting lists, or deleted SQLite pages.
- Metadata names identify property meaning, but an indexed row only proves that Windows Search stored the property; it does not prove the item still exists or that a user opened it.
- SQLite plus WAL copying is a staged-evidence snapshot, not a claim of live-system transaction atomicity.

## Development

```bash
cargo test --locked
./release-validate.sh
```

For a researcher-owned corpus, pass `WINDOWS_SEARCH_LIVE_DB=/path/to/Windows.db` to `release-validate.sh`; sibling `-wal` and `-shm` files are supplied as companions when present.
