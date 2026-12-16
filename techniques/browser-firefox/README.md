# Firefox browser technique

Isolated, read-only parser for Firefox profile artifacts. It implements `martyrdom.plugin/v1` over JSON Lines and never receives or opens Martyrdom control or analytics databases.

## Parsed artifacts

- `web.history`: `moz_historyvisits` joined to `moz_places`; older/partial schemas fall back to marked `moz_places.last_visit_date` summaries.
- `web.bookmark`: type-1 `moz_bookmarks` rows, joined to `moz_places` when possible.
- `web.download`: modern Places download annotations and legacy `downloads.sqlite`/`moz_downloads`, including source, target, temporary path, referrer, state, byte counts, MIME type, application/action, GUID, and start/end times when present.
- `web.favicon`: modern `favicons.sqlite` page/icon associations and legacy `moz_favicons` plus `moz_places.favicon_id`. Image bytes are never emitted; only presence and length are retained.
- `web.cookie`: `cookies.sqlite` cookie metadata and plaintext value, explicitly marked `sensitive`.
- `web.login`: `logins.json`, schema-compatible `logins-backup.json`, and `signons.sqlite` metadata. Encrypted fields are never emitted. When a matching staged `key4.db` or `key3.db` is supplied, username, password, `encryptedUnknownFields`, and `potentiallyVulnerablePasswords[].encryptedPassword` values use the same bounded NSS SDR recovery path. Vulnerable-password entries remain unassociated password evidence and never invent an origin or account. Malformed/non-object JSON entries are skipped individually, while null/non-array collections are treated as empty so other valid login evidence remains recoverable.
- `web.autofill`: `formhistory.sqlite` field/value/use metadata, marked `sensitive`.
- `web.session`: one recovery-file summary for `sessionstore.js`, bounded mozLz4 `sessionstore.jsonlz4`, or supported `sessionstore-backups` files.
- `web.tab`: one selected/current entry per open tab with exact window/tab/entry indexes, selection, referrer, original URI, pinned/hidden state, container/origin attributes, identifiers, window geometry, and last-access time. Form data, cookies, POST bodies, and embedded secrets are ignored.
- `web.preference`: bounded `prefs.js` and profile-root `user.js` `user_pref` records. Secret-looking keys are redacted.
- `web.site_setting`: per-site `content-prefs.sqlite` group/setting/value rows, distinct from permission decisions.
- `web.storage`: legacy `webappsstore.sqlite` and explicitly staged modern per-origin local-storage SQLite metadata/values. Secret-looking keys are redacted; compressed/opaque values remain metadata-only.
- `web.extension`: installed-extension metadata from `extensions.json` and separately attributed, metadata-only WebExtension `manifest.json` records from installed profile `extensions/*.xpi` packages. XPI parsing extracts bounded name/version, declared Gecko ID, compatibility bounds and declared permission/match scopes. Package presence or declared permissions do **not** prove installation is active, the extension ran, or a permission was exercised. `extensions.json` remains authoritative for profile enablement and install/update times. XPI package code and signatures are not inspected.
- `web.addon`: Add-on Repository/cache metadata from `addons.json`, distinct from installed extension state.
- `web.permission`: modern `moz_perms` and legacy `moz_hosts` decisions from `permissions.sqlite`.

All worker-emitted artifacts are enriched with `browser_family`, `browser`, exact profile name, `profile_name`, normalized `profile_path`, and original `source_path` when inferable from input metadata.

Installed XPI auto-selection requires a recognized Firefox-family profile path with `/extensions/` and an `.xpi` suffix. Worker dispatch additionally requires `source_path` to identify a package directly inside that profile's `extensions` directory; a downloaded XPI or nested archive is not attributed as an installed profile extension. ZIP members are capped at 4,096, package bytes at 64 MiB, and the decompressed root `manifest.json` at 1 MiB. Unknown manifest fields, script contents, embedded secrets and locale catalogs are never copied. An XPI artifact has no event timestamp and is distinct from `extensions.json` status; the profile is inferred from its parent extensions directory.

## Timestamp fidelity

Every timestamp-bearing source field is retained independently in `attributes.timestamps`. Each entry includes an exact JSON-string `raw` value, exact SQLite column or JSON pointer, epoch, unit, precision, timezone semantics, and `normalizedUtc` only when conversion is valid. Legacy `raw_*` compatibility attributes are strings. The top-level `timestamp` remains only a normalized sorting projection. Adjacent state, count, ordering, referrer, dimensions, identifiers, and schema metadata are preserved rather than collapsed.

## Login decryption and staging contract

Decryption is disabled by default and requires `firefoxDecryptLogins:true`. Once explicitly enabled, the empty Primary Password is tried automatically. An examiner-supplied Primary Password may be sent only in the in-memory start frame:

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"demo","config":{"maxArtifacts":100000,"firefoxDecryptLogins":true,"firefoxPrimaryPassword":"optional examiner value"}}
```

The password is never accepted through argv, written to disk, echoed in protocol output, logged, or stored in artifact provenance. The complete stdin frame and the deserialized password are held in zeroizing in-memory values. Start frames are rejected before `ready` when the Primary Password exceeds 1024 UTF-8 bytes or contains a NUL byte.

The coordinator must stage the login input and matching key database in the same isolated per-input directory with exact Firefox basenames. `key4.db` is preferred over `key3.db`; its normal `-wal`/`-shm` companions should be adjacent when present. `cert9.db` and `pkcs11.txt` may be co-staged but are not required by this parser. Example:

```json
{"type":"input","input_id":"login-1","staged_path":"/controlled/run/input-7/logins.json","companions":["/controlled/run/input-7/key4.db","/controlled/run/input-7/key4.db-wal","/controlled/run/input-7/key4.db-shm"],"metadata":{"source_path":"Users/alice/.mozilla/firefox/x.default/logins.json","profile_name":"x.default","profile_path":"Users/alice/.mozilla/firefox/x.default","companion_source_paths":{"key4.db":"Users/alice/.mozilla/firefox/x.default/key4.db"}}}
```

Modern `key4.db` decryption uses bounds-checked NSS PBE/PBES2 decoding with RustCrypto and validates the password-check before unwrapping the SDR key. This includes the Firefox 141 form observed in the ICC 2026 corpus: PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC. Legacy SHA-1/3DES PBE, BSD DB 1.85 `key3.db` records, 3DES login blobs, and AES-256-CBC login blobs remain supported; a compatible installed NSS library is retained only as a staged-directory fallback. Encoded login fields, decoded DER, plaintext, key-database values, PBKDF2 iterations, and SQLite field selection are separately bounded. Username and password recovery have field-specific states, so one absent, corrupt, or oversized field does not suppress the other. The JSON-only encrypted unknown-fields and vulnerable-password values are independently bounded and classified as secret fields. Repeated field failures produce one warning per failure class. If a key database is missing, a Primary Password is required/incorrect, or a field cannot be decrypted, the artifact remains honest metadata and never claims plaintext. Ciphertext is represented only by presence/length and provenance column names.

## Protocol and selectors

```bash
cargo build --release
./target/release/martyrdom-browser-firefox
```

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"demo","config":{"maxArtifacts":100000}}
{"type":"input","input_id":"places-1","staged_path":"/staging/profile/places.sqlite","companions":["/staging/profile/places.sqlite-wal"],"metadata":{"source_path":"Users/alice/.mozilla/firefox/x.default/places.sqlite","profile_name":"x.default"}}
{"type":"finish"}
```

The case-insensitive selectors in `technique.json` cover standard Windows, Linux, and macOS Firefox profiles, Tor Browser's `Browser/TorBrowser/Data/Browser/profile.default`, and vendor-specific LibreWolf, Waterfox, Floorp, and Zen profile roots. Windows **standard-install** Mullvad Browser profiles under `AppData/Roaming/Mullvad/MullvadBrowser/Profiles/<profile>` are also selected and labeled; this exact root and direct-child installed XPI paths appear in [public Windows forensic evidence](https://www.bleepingcomputer.com/forums/t/811382/need-farbar-logs-interpreted/). Mullvad's [installation guide](https://mullvad.net/en/help/install-mullvad-browser) confirms standard and standalone layouts differ, and documents the macOS `~/Library/Application Support/MullvadBrowser` parent folder without a verified profile subdirectory. Other Mullvad layouts require a controlled profile-root import with an examiner-supplied `browser: "Mullvad Browser"` metadata label; no portable `Data/Browser/profile.default` shortcut is assumed. SeaMonkey 2.x and Pale Moon have **Places-only** automatic selection: directly contained `places.sqlite` under [SeaMonkey's documented Windows, macOS, and Linux profiles](https://www.seamonkey-project.org/doc/profiles), or Pale Moon's [documented Linux profile root](https://developer.palemoon.org/docs/linux-faq/) and [Windows profile root](https://addons.palemoon.org/addon/update-alert/). Pale Moon macOS profiles are not auto-selected because an authoritative install layout was not confirmed; use a controlled profile-root import and examiner-supplied browser label. The schema-gated Places parser emits history/bookmark records only when matching tables/columns exist; a matching filename alone does not prove usable data. These browsers have older and divergent Gecko data models: cookies, credentials, sessions, extensions, mail/news, and fork-specific artifacts are **not** automatically selected or claimed. Inference for these two browsers requires `places.sqlite` immediately inside the recognized profile beneath a plausible user home (Windows or macOS `Users/<user>`, Linux `/home/<user>` or `/root`), not a copied `Downloads` tree, nested directory, or another Firefox filename. Their `browser_family` is `mozilla-suite` (SeaMonkey) or `goanna` (Pale Moon), not `firefox`; other forks retain their existing label. Recognized fork paths are labeled by their path, rather than being silently attributed to Mozilla Firefox; a standalone profile import without trusted browser metadata is labeled `Firefox-family (unattributed)`. Profile-relative XPI packages must be direct children of the recognized profile's `extensions` directory. Parsing compatible Firefox files does not imply identical fork-specific settings, network behavior, or support for fork-only artifacts. In particular, privacy-focused Tor and Mullvad profiles can intentionally contain little or no persistent history, cookies, or sessions; absence here is not evidence of non-use. The coordinator stages NSS keys from the input's same profile directory, never a different browser's similarly named profile. The selectors also allow controlled profile-root imports, including both `logins.json` and `logins-backup.json`. Session backup names `recovery.jsonlz4`, `recovery.baklz4`, `previous.jsonlz4`, and non-empty `upgrade.jsonlz4-*` additionally require `sessionstore-backups`; dispatch independently enforces the same path guard. Generic `data.sqlite` is not auto-selected. SQLite inputs open `READ_ONLY`, `NO_MUTEX`, and `query_only`; schema is discovered through `sqlite_master` and `PRAGMA table_info`. JSON/text, SQLite, artifact-count, mozLz4 declared-output, cancellation, and protocol-output limits are enforced.

## Tests and fixtures

`cargo test --all-targets` covers current, legacy, partial, malformed, and bounded inputs; legacy Places favicons; modern favicons without blobs; Places and legacy download schemas; rich session/tab output; mixed-case/path-guarded session backups; distinct Add-on/Site-setting types; timestamp-contract assertions; secret redaction; exact profile context; schema-compatible login backups; independent username/password recovery; encoded and DER limits; bounded SQLite login fields; deduplicated warnings; Firefox 141 PBES2 parameters; synthetic key4 AES and key3 3DES credential decryption; invalid and wrong Primary Password behavior; ciphertext exclusion; tolerant malformed-entry recovery; cancellation; and output limits. Synthetic NSS fixtures contain only documented known credentials.

## Deliberate gaps

- Firefox cache2/network cache bodies, thumbnails, XPI code/signatures/locale resources (apart from a bounded root manifest), synced tabs, deleted-row/freelist/WAL carving, and IndexedDB structured-clone values remain evidence-only.
- Modern local storage `data.sqlite` remains explicit-stage only because the basename is too generic for safe global selection. Snappy-compressed values remain opaque metadata.
- Session parsing emits the selected current entry for open tabs and a recovery summary; back/forward entries, closed tab bodies, form data, cookies, and POST bodies remain unparsed.
- Favicon expiry is cache lifecycle metadata, not page-visit evidence.
- Firefox OSKeyStore card numbers (`autofill-profiles.json`), newer NSS token-key JWE stores (`autofill.db` / `logins.db`), and plaintext `signedInUser.json` account tokens are not yet parsed. They use distinct key and reconciliation models rather than the Login Manager SDR key.
