# Safari browser technique

Isolated, read-only parser for staged Safari profile artifacts. It implements `postmortem.plugin/v1` over JSON Lines and has no Postmortem database credentials or network access.

## Dedicated artifacts

| Input | Output | Parsed fields |
|---|---|---|
| `History.db` | `web.history` | Visits/items, URLs, titles, visit flags/counts, raw and normalized Core Foundation time |
| `Bookmarks.plist` | `web.bookmark` | Recursive URL leaves, folder path, title, identifiers, added date |
| `Downloads.plist` | `web.download` | Source URL, target path, byte progress, identifiers, added date |
| `Cookies.binarycookies` | `web.cookie` | Domain, name, path, exact value, value byte length, flags, and creation/expiry |
| `TopSites.plist`, `FrequentlyVisitedSites.plist` | `web.top_site` | URL, title, pin/grid/score metadata where present |
| `LastSession.plist`, `RecentlyClosedTabs.plist` | `web.session` | URL-bearing tab/session entries, titles, identifiers, state flags, timestamps |
| `BrowserState.db`, `SafariTabs.db`, `CloudTabs.db` | `web.session` | Explicitly mapped `tabs`, `bookmarks`, and `cloud_tabs` rows respectively |
| `WebpageIcons.db` | `web.favicon` | Page/icon URLs, identifiers, timestamps/dimensions, image presence/length |
| `com.apple.Safari.plist`, `SafariPreferences.plist` | `web.preference` | Scalar preference key paths and values; sensitive-looking values are redacted |

Each safe category has a distinct manifest output so the profile UI can give it a dedicated child tab. Manifest basename matching and worker dispatch are both ASCII-case-insensitive, including all Safari plist, cookie, session database, favicon database, and preference names listed above. Automatic scheduling also requires a recognized Safari, MobileSafari, cookie, or preference location; the same exact basenames remain available when a Safari evidence directory is deliberately selected as the source root through `sourceRootOnly`. This avoids scheduling generic names such as `History.db` or `Bookmarks.plist` elsewhere in an image.

## Forensic and safety behavior

- SQLite files are opened read-only with `query_only`; staged WAL/SHM companions remain adjacent and retain their original names.
- SQLite schemas are discovered before queries. Session parsing is fail-closed to explicit mappings: `BrowserState.db/tabs`, `SafariTabs.db/bookmarks`, and `CloudTabs.db/cloud_tabs`. Unknown URL-bearing tables generate warnings and no artifacts. Favicon variants select only URL/time/identifier/dimension metadata and BLOB lengths.
- XML and binary plists are both accepted. Recursive plist traversal has depth, node, input-byte, cancellation, and artifact-count limits.
- Binary cookie parsing validates the `cook` header, big-endian page table, little-endian page/record structures, every offset/size, finite timestamps, page count, page size, and string length.
- Cookie values are emitted exactly as bounded UTF-8 strings in `value`, alongside `value_present` and the original byte `value_length`. Cookie artifacts remain marked `sensitivity: secret`; malformed, unterminated, oversized, or non-UTF-8 values are rejected with an isolated record warning.
- Favicon/image BLOB bodies, session-state payload BLOBs, plist `Data`, form state, and preference values whose key path suggests passwords/tokens/secrets/credentials are never emitted. Presence/length or an omission marker is recorded where useful. Safari cookie records are the deliberate exception: their exact bounded UTF-8 values are forensic evidence and are emitted as `secret` artifacts.
- SQLite provenance uses the actual hidden rowid when accessible. `WITHOUT ROWID` and rowid-shadowed tables use their declared primary key (including composite keys) in both attributes and provenance. Rows without a safely representable identity are skipped with a warning; scan ordinals are never presented as rowids.
- Provenance identifies the exact plist key path/binary record field or SQLite table/column and actual selected columns. Every timestamp is authoritative under `attributes.timestamps.<role>` with string `raw`, exact `sourceField`, `epoch`, `unit`, `precision`, `timezone`, and optional `normalizedUtc`, following [`../../docs/BROWSER_ARTIFACT_TIMESTAMP_CONTRACT.md`](../../docs/BROWSER_ARTIFACT_TIMESTAMP_CONTRACT.md). Legacy `raw_*` compatibility values are strings. Core Foundation time uses the 2001 epoch; explicitly identified newer database values use Unix seconds/milliseconds/microseconds/nanoseconds.
- Malformed or timezone-free timestamp text remains visible with `epoch`/`timezone` set to `unknown` and is never presented as UTC. Integer values above `2^53` remain exact decimal strings.
- Protocol artifacts consistently include `browser`, `browser_family`, `profile`, `profile_name`, and canonical `profile_path` where inferable. Windows, macOS, named Safari Profiles, and direct profile-root metadata preserve original spelling.
- Unknown/partial schemas produce warnings rather than fabricated fields. Malformed cookie pages/records are isolated when possible.

## Build and protocol use

```bash
cargo build --release
./target/release/postmortem-browser-safari
```

Example JSONL input:

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"demo","config":{"maxArtifacts":100000}}
{"type":"input","input_id":"history-1","staged_path":"/staging/Safari/History.db","companions":["/staging/Safari/History.db-wal"],"metadata":{"source_path":"Users/alice/Library/Safari/History.db","profile_name":"Default"}}
{"type":"input","input_id":"cookies-1","staged_path":"/staging/Cookies/Cookies.binarycookies","metadata":{"source_path":"Users/alice/Library/Cookies/Cookies.binarycookies"}}
{"type":"input","input_id":"session-1","staged_path":"/staging/Safari/LastSession.plist","metadata":{"source_path":"Users/alice/Library/Safari/LastSession.plist"}}
{"type":"finish"}
```

Stdout contains protocol frames only. A stdin reader thread observes `cancel` while row/tree/page loops check an atomic flag. `maxArtifacts` and `maxInputBytes` are enforced in addition to manifest limits.

## Tests and fixtures

The suite covers current/legacy/partial History schemas; XML and binary bookmarks; downloads, Top Sites and Frequently Visited Sites; session plists; redacted preferences; bounded binary cookies with exact values; explicit BrowserState/SafariTabs/CloudTabs mappings; real SQLite rowids; composite primary keys on `WITHOUT ROWID` tables; unknown-table warning-only behavior; generic favicon schemas; and legacy WebpageIcons joins. A dispatch matrix tests mixed-case forms of all 14 selected basenames, and a real JSONL worker test sends mixed-case Frequently Visited Sites and Safari preferences inputs through the protocol. Normalized expected JSON fixtures are retained for history, bookmarks, downloads, top sites, session plists, and cookies. Tests also cover malformed input, cancellation, output bounds, exact timestamps above JavaScript's safe-integer limit, malformed/timezone-free timestamp handling, Windows/macOS/named/direct-root profile attribution, and proof that cookie values are emitted while form values and BLOB bodies remain absent from serialized output.

## Evidence-only / unsupported gaps

The selector and parser intentionally do **not** claim coverage for:

- WebKit NetworkCache/cache bodies, LocalStorage, IndexedDB, service workers, and website-data databases;
- keychain passwords, autofill secrets, passkeys, client certificates, or encrypted/protected credentials;
- favicon/image rendering (metadata and byte length only);
- opaque session/form-state BLOB decoding;
- deleted/freelist/WAL carving or every historical/preview Safari schema;
- iOS backup keybag/protection-class decryption.

Those files remain browseable as evidence and require separate, explicitly reviewed techniques before they should appear as parsed child tabs.
