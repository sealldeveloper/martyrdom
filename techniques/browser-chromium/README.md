# Chromium browser artifacts technique

`org.martyrdom.browser.chromium` is a first-party, read-only Martyrdom parser for staged Chromium-family browser evidence. It implements `martyrdom.plugin/v1` as newline-delimited JSON on stdin/stdout and never opens a Martyrdom database.

## Supported evidence

| Staged basename | Normalized output | Current coverage |
|---|---|---|
| `History` | `web.history` | One record per visit joined to `urls`; URL-summary fallback for older/partial schemas |
| `History` | `web.search` | `keyword_search_terms`, associated URL, and most recent matching visit time when available |
| `History` | `web.download` | Core download metadata and ordered `downloads_url_chains` redirect/final URL chain |
| `Bookmarks`, `Bookmarks.bak` | `web.bookmark` | Recursive URL nodes, folder path, GUID/ID, added/used/modified times, metadata and JSON pointer; backup provenance remains distinct |
| `Favicons` | `web.favicon` | Page-to-icon mappings joined to icon URL/type and, when present, one record per bitmap size with update/request times and image-data presence/length |
| `Cookies`, `Network Cookies`, `Extension Cookies`, `Safe Browsing Cookies` | `web.cookie` | Cookie host/name/path, store, policy/partition metadata, timestamps and exact bounded plaintext values; supported encrypted values are decrypted in memory when the required offline key is available |
| `Login Data`, `Login Data For Account` | `web.login` | Origin, action, username, sign-on realm, usage, blacklist and timestamp metadata; supported password values and associated `password_notes` values are decrypted in memory when the required offline key is available |
| `Web Data`, `Account Web Data` | `web.autofill` | Form/address data, local/masked card metadata, and bounded recovery of protected card numbers, IBANs, local/server CVCs, token-service tokens and Autofill AI values; opaque payment protobufs expose only decrypted length and SHA-256 |
| `Preferences`, `Secure Preferences` | `web.preference` | Curated startup, profile, account, locale, download, autofill, credential-service and clear-browsing settings with JSON-pointer provenance |
| `Local State` | `web.preference` | `profile.info_cache` profile directory/name/account/active-time metadata with one canonical profile path per cache key |
| supported `Session`/`Tabs` files | `web.session` | SNSS v3 current-navigation replay with tab/window identifiers; unsupported versions emit warnings and no guessed records |
| `Top Sites` | `web.top_site` | Frecency-ranked URL/title records, explicitly not represented as individual visits |
| `Shortcuts` | `web.shortcut` | Exact omnibox typed text, selected URL, hit count and last-access time |
| `Media History` | `web.media_history` | Playback, playback-session and origin aggregate metadata including watch/resume durations |

The SQLite parser discovers tables and columns before generating queries. Optional fields are selected as `NULL` when absent, and material schema loss produces `PARTIAL_SCHEMA` warnings instead of silently pretending a complete parse. SNSS decoding uses the published Apache-2.0 `snss-core` crate; there is no runtime dependency on a mutable source checkout. Chromium, Google Chrome, Microsoft Edge, Brave, Vivaldi, Opera Stable, Opera GX, and Arc profiles use the same family parser for supported Chromium-format files; browser/profile values can be supplied in input metadata or inferred conservatively from the source path. Automatic fork selection covers Windows Opera GX Stable under Roaming Opera Software, macOS `com.operasoftware.OperaGX`, Windows Arc under the exact `TheBrowserCompany.Arc_ttt1ap7aakyb4` package, and macOS Arc under `Application Support/Arc/User Data`. Existing Brave and Vivaldi paths remain supported. Yandex Browser is identified only under the documented Windows `AppData/Local/Yandex/YandexBrowser/User Data/`, macOS `Library/Application Support/Yandex/YandexBrowser/`, and Linux `.cache/yandex-browser/` roots with an immediate `Default` or `Profile N` child (see [Yandex profile help](https://yandex.com/support/browser/en/personalization/profile)); `.config/yandex-browser` is not auto-selected. Only Chromium-format artifacts are decoded: Yandex-specific files, keyring names, secret decryption, and cloud sync are not claimed. Opera GX files live directly in the `Opera GX Stable`/`com.operasoftware.OperaGX` profile root, not in an assumed `Default` subfolder; its Local State cache keys retain the recognized direct root context rather than generating an unverified child profile path. This does **not** implement Arc-specific sidebar or spaces formats, Opera proprietary sync, or fork-specific secret decryption. Other paths (including portable and alternate release channels) require an explicitly staged profile or separate verified selectors. The sibling browser-cache worker covers only its supported legacy `Cache/data_0`–`data_3` format; browser-storage selectors cover only legacy SQLite/`.localstorage` files and do not stage modern Chromium LevelDB as one recoverable database. Unknown Chromium/Electron-style containers are attributed to `Chromium`, never guessed as Google Chrome.

## Build and run

```bash
cargo build --release
./target/release/martyrdom-browser-chromium
```

Install the resulting `martyrdom-browser-chromium` binary beside `technique.json`, or make it available on the packaged technique runner's executable path. Standard output is exclusively protocol JSONL. Bounded diagnostics and fatal process errors go to standard error.

Example development exchange:

```jsonl
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-1","config":{"maxArtifacts":250000,"progressInterval":1000}}
{"type":"input","input_id":"history-1","object_id":42,"staged_path":"/case/staging/Profile 1/History","companions":["/case/staging/Profile 1/History-wal","/case/staging/Profile 1/History-shm"],"metadata":{"basename":"History","source_path":"/Users/alice/Library/Application Support/Google/Chrome/Profile 1/History","size":12345,"browser":"Google Chrome","profile":"Profile 1"}}
{"type":"finish"}
```

The worker emits `ready`, `progress`, `artifact`, `warning`, `error`, and `complete` frames defined by [`../../docs/PLUGIN_PROTOCOL.md`](../../docs/PLUGIN_PROTOCOL.md).

## Evidence safety

- SQLite inputs are opened with `SQLITE_OPEN_READ_ONLY`, `PRAGMA query_only=ON`, `trusted_schema=OFF`, and a bounded busy timeout.
- The coordinator must stage the database and matching `-wal`/`-shm` companions together before starting the parser. SQLite may need the staging directory to be writable by the sandbox even though the evidence database itself is opened read-only; stage a private copy rather than granting writes to original evidence.
- Bookmarks, preferences, Local State and SNSS inputs are read only from coordinator-provided staged files.
- Favicon image BLOBs are never copied into artifacts or protocol output. Records expose only whether image data exists and its byte length, along with dimensions and timestamps.
- Plaintext and successfully decrypted cookie values are emitted exactly in the `value` attribute when they are valid UTF-8 and no larger than 1 MiB, including an explicitly stored empty string. Cookie artifacts carrying plaintext or encrypted material remain marked `secret`. Ciphertext is never emitted. Cookie databases at schema version 24 or later must pass Chromium's encrypted `SHA256(host_key)` prefix check before the value is exposed.
- Successfully decrypted login passwords are emitted as `password`; password notes are separate `web.login` records with `record_kind:password_note` and `password_note`. Both are marked with a field-specific decrypted flag and classify the artifact as `highly_sensitive`. Parent-note association is preserved when a matching login exists. Ciphertext and supplied keys are never emitted.
- Protected Web Data scalar values are emitted only after bounded envelope decryption and UTF-8 validation: `card_number`, `iban`, `cvc`, `token`, and `ai_value`. Bounded legacy plaintext `credit_cards.card_number` is also retained as a declared secret, and both legacy `ibans` and current `local_ibans` schemas are supported. `token_service.binding_key` is inventory-only and is never decrypted. Generic payment-instrument and creation-option payloads are treated as opaque binary and expose only decrypted byte length plus SHA-256, never plaintext or raw bytes.
- `Local State` parsing remains allowlisted to profile metadata and never emits `os_crypt` keys. For Windows recovery, the worker can accept examiner-supplied unwrapped 32-byte profile keys (`chromiumMasterKeyHex` for `v10`/`v11` and `chromiumV20MasterKeyHex` for `v20`), or privately unwrap the classic `DPAPI` (`os_crypt.encrypted_key`) and App-Bound Encryption `APPB` (`os_crypt.app_bound_encrypted_key`) envelopes using staged `Protect/<SID>/[User/]<GUID>` master-key companions and ephemeral recovery material (plus optional paired same-installation `SYSTEM` and `SECURITY` registry hives for `S-1-5-18` `DPAPI_SYSTEM` derivation). Verified DPAPI master keys, `DPAPI_SYSTEM` halves, and profile keys remain in zeroizing worker memory and are never artifacts or protocol fields. No live DPAPI, Elevation Service, or keychain service is accessed. Each `profile.info_cache` record receives its own profile context while provenance remains attached to `Local State`.
- The parser has no network dependency and the manifest declares `network: false`.
- Every artifact includes source table/row or JSON-pointer provenance, parser version, source path, `browser`, `browser_family`, `profile`, `profile_name`, and canonical `profile_path` context where inferable, plus an explicit sensitivity. Windows, Linux, macOS, and direct profile-root metadata preserve the original profile spelling.
- Every source timestamp is authoritative under `attributes.timestamps.<role>` with string `raw`, exact `sourceField`, `epoch`, `unit`, `precision`, `timezone`, and optional `normalizedUtc`, following [`../../docs/BROWSER_ARTIFACT_TIMESTAMP_CONTRACT.md`](../../docs/BROWSER_ARTIFACT_TIMESTAMP_CONTRACT.md). Legacy `raw_*` compatibility fields are also strings, including values above JavaScript's safe-integer limit.
- Unknown, malformed, or non-positive Chromium timestamps remain visible as raw values but do not produce invented normalized times. The top-level `timestamp` is only a normalized convenience projection.

## Resource and cancellation behavior

The manifest caps the sandbox at 512 MiB memory, 900 seconds, and 512 MiB protocol output. The parser also applies internal bounds:

- hard input ceiling: 2 GiB;
- hard Bookmarks/preferences/Local State JSON ceiling: 128 MiB;
- hard SNSS session ceiling: 256 MiB;
- hard artifact ceiling: 1,000,000, with a 250,000 default;
- iterative bookmark traversal with a 256-level depth cap;
- row-streamed SQLite queries rather than loading complete history tables;
- configurable progress intervals;
- a dedicated stdin reader that raises an atomic cancellation flag while SQLite or JSON records are being traversed.

Supported start configuration fields are `maxArtifacts`, `maxInputBytes`, `progressInterval`, `chromiumDecryptSecrets`, `chromiumPlatform`, `chromiumSafeStoragePassword`, `chromiumMasterKeyHex`, `chromiumV20MasterKeyHex`, `chromiumAbeKeyHex`, `linuxKeyringPassword`, `dpapiPassword`, `dpapiNtHashHex`, `dpapiPrekeyHex`, `dpapiSystemMachineKeyHex`, and `dpapiSystemUserKeyHex`. `chromiumPlatform` accepts `auto`, `linux`, `macos`, or `windows`; `auto` uses only unambiguous evidence metadata/path detection and fails closed for direct or unknown roots. Values are clamped to hard limits. Secret values are accepted only in the in-memory start frame and must be zeroized by the coordinator after worker launch; they are never persisted in an analysis plan. A cancellation or bound failure produces a recoverable error and a final completion frame with already-emitted counts.

## Offline secret decryption

Decryption is disabled by default and requires `chromiumDecryptSecrets:true`.

- Linux `v10`: Chromium's documented basic-store password (`peanuts`), PBKDF2-HMAC-SHA1 with `saltysalt`, one iteration, AES-128-CBC and the 16-space IV. No examiner secret is required.
- Linux `v11`: either the exact raw keyring secret supplied as `chromiumSafeStoragePassword`, or consumer-local recovery using ephemeral `linuxKeyringPassword`. The coordinator may stage one same-user legacy GNOME `*.keyring`, or one classic KWallet `*.kwl` plus its exact same-basename 56-byte `.salt` when the wallet header requires PBKDF2. Trusted `companion_source_paths` must place GNOME input directly under `/home/<user>/.local/share/keyrings/`, or KWallet input directly under a recognized same-user `kwalletd` directory. The worker selects exactly one case-sensitive browser password item such as `Chrome Safe Storage` or `Chromium Safe Storage`. Ambiguous files/items, cross-user paths, symlinks, GPG-backed wallets, modern Secret Service `.keystore` data, and unsupported browser/path combinations fail closed. The recovered raw secret stays zeroizing worker memory and is never emitted. A directly supplied `chromiumSafeStoragePassword` takes precedence, and supplying both inputs is rejected.
- macOS `v10`/`v11`: the exact raw browser Safe Storage secret supplied as `chromiumSafeStoragePassword`, PBKDF2-HMAC-SHA1 with `saltysalt`, 1,003 iterations, AES-128-CBC and the 16-space IV. Do not supply a derived key.
- Windows `v10`/`v11`: AES-256-GCM using either `chromiumMasterKeyHex` (exactly 64 hexadecimal characters representing the already-unwrapped profile key) or consumer-local classic DPAPI recovery. DPAPI recovery requires one staged `Local State` companion and a GUID-named master-key companion whose trusted `companion_source_paths` entry establishes the matching canonical `Protect/<SID>/[User/]<GUID>` identity. The Local State blob's referenced GUID, the companion filename/path, and the master-key header must agree. Accepted ephemeral candidates are a password, 16-byte NT hash, 20-byte prekey, or 20-byte `DPAPI_SYSTEM` machine/user half. Candidates authenticate the master-key HMAC before the Local State key is unwrapped; neither recovered key is emitted. A directly supplied `chromiumMasterKeyHex` takes precedence.
- Windows `v20` App-Bound Encryption (ABE): AES-256-GCM (`decryption_method: "windows_v20_abe_aes_256_gcm"`, `decryption_authenticated: true`) prepared independently of `v10`/`v11` so mixed profiles decrypt both versions in one run, including schema-24+ cookie `SHA256(host_key)` prefix verification. Accepts either `chromiumV20MasterKeyHex` (64-hex already-unwrapped 32-byte `v20` key, taking precedence over `APPB` unwrapping) or offline 3-layer unwrapping of `os_crypt.app_bound_encrypted_key` (`APPB` prefix):
  1. Layer 1 (SYSTEM DPAPI): unwraps the outer classic DPAPI blob using the exact staged `S-1-5-18` master key and `DPAPI_SYSTEM` prekeys supplied via `dpapiSystemMachineKeyHex`/`dpapiSystemUserKeyHex` or transiently derived from paired same-installation `SYSTEM` + `SECURITY` registry hives (and optional `.LOG1`/`.LOG2` logs).
  2. Layer 2 (User DPAPI): unwraps the inner classic DPAPI blob using the exact staged same-user `Protect/<SID>/<GUID>` master key and examiner User DPAPI material (`dpapiPassword`, `dpapiNtHashHex`, or `dpapiPrekeyHex`).
  3. Layer 3 (ABE payload): parses bounded `header_len`/`header` and `ciphertext_len`/`ciphertext` with exact length validation. Supports `flag == 1` (AES-256-GCM) and `flag == 2` (RFC 8439 ChaCha20-Poly1305) using `chromiumAbeKeyHex` when supplied (for Edge, Brave, or custom Chromium builds) or Chrome's documented Elevation Service keys by default. `flag == 3` (CNG/TPM-backed key wrapping) cannot be decrypted purely from `Local State` and DPAPI without the live CNG/TPM key and fails closed with `decryption_state: "abe_cng_unsupported"` and warning `CHROMIUM_ABE_CNG_UNSUPPORTED` unless `chromiumV20MasterKeyHex` is supplied directly.

CBC envelopes have padding but no authentication tag; artifacts therefore expose `decryption_authenticated:false`. Windows GCM results expose `true`. Usable `decrypted`/field flags are set only when a bounded value was actually emitted; successful envelope decryption followed by size or UTF-8 rejection is recorded as `decrypted_value_omitted`. Unsupported raw DPAPI blobs, CNG/TPM-backed `v20` (`flag == 3`) without a direct key, missing secrets, malformed envelopes, failed authentication/padding and unknown evidence platforms remain metadata with an explicit `decryption_state` and one bounded warning per failure class.

## Fixtures and validation

`fixtures/` contains redistributable synthetic evidence only:

- `History-modern.sqlite`: visits, search terms, downloads, and URL chains using a contemporary broad schema;
- `History-partial.sqlite`: older/partial URL-only history plus a reduced search-term table;
- `History-malformed.sqlite`: corrupt-input fixture;
- `Favicons-modern.sqlite`: current `icon_mapping`, `favicons`, and multi-size `favicon_bitmaps` evidence;
- `Favicons-partial.sqlite`: legacy/minimal mapping and icon tables without bitmap storage;
- `Favicons-malformed.sqlite`: corrupt-input fixture;
- `Cookies-modern.sqlite`, `Cookies-partial.sqlite`, and `LoginData-modern.sqlite`: schema adaptation plus secret-bearing canaries used to assert exact bounded plaintext output while ciphertext never reaches output; generated tests additionally cover Linux v10 cookie host binding, a synthetic 24-byte raw Linux keyring secret, password notes, and alternate account/extension stores;
- `WebData-modern.sqlite`: form, address, address-token, local-card and masked-card metadata; generated databases cover card, IBAN, CVC, token, Autofill AI and opaque payment recovery without ciphertext/binary leakage;
- `Preferences-modern.json` and `LocalState-modern.json`: curated settings/profile metadata plus excluded secret canaries;
- `Session-supported.snss` and `Session-unsupported.snss`: supported SNSS v3 navigation and explicit unsupported-version warning paths;
- `TopSites-modern.sqlite`, `Shortcuts-modern.sqlite`, and `MediaHistory-modern.sqlite`;
- modern, partial, and malformed Bookmarks JSON fixtures.

`expected/` records the important normalized values independently of protocol envelope ordering. Tests cover structured timestamp metadata, exact values above `2^53`, malformed time values without invented UTC, Windows/Linux/macOS/direct-root profile context, timestamp conversion, modern and partial schema discovery, favicon bitmap metadata without BLOB disclosure, exact/empty/oversized/invalid-text plaintext cookie handling without encrypted-cookie disclosure, login/card secret canaries, curated JSON allowlists, distinct cross-platform `Local State` profile paths, SNSS supported/unsupported versions, dedicated artifact types, joined-row provenance, browser/profile context, companion accounting, malformed evidence, cancellation, artifact limits, partial-node warnings, JSONL-only stdout, and the executable protocol exchange.

```bash
cargo test --all-targets
python3 - <<'PY'
import json
from jsonschema import Draft202012Validator
schema=json.load(open('../manifest.schema.json'))
manifest=json.load(open('technique.json'))
Draft202012Validator(schema).validate(manifest)
print('manifest valid')
PY
```

## Parsed versus evidence-only boundaries

Parsed and normalized:

- live SQLite rows from History, Favicons, all supported cookie/login/Web Data store variants, Top Sites, Shortcuts and Media History;
- allowlisted Preferences and Local State JSON metadata;
- SNSS version 3 current-navigation state when the file is supplied to the technique;
- plaintext Web Data form/address values, payment metadata, bounded protected scalar values when an offline key is supplied, and metadata-only hashes for bounded opaque payment payloads.

Evidence retained but intentionally not exposed as values:

- encrypted browser-secret BLOBs remain represented by presence/length metadata when decryption is disabled, unsupported, missing a key, fails, exceeds bounds, or does not produce bounded UTF-8; favicon image BLOBs remain metadata-only;
- unsupported or corrupt SNSS containers produce explicit warnings rather than speculative artifacts;
- unrecognized Preferences/Secure Preferences/Local State keys remain in the source evidence and are not copied into artifacts.

Not implemented (and not claimed by the manifest):

- Local Storage, Session Storage, IndexedDB, WebSQL, Service Worker, CacheStorage, GPU cache or HTTP cache parsing; these are LevelDB/cache-format projects, not SQLite fallbacks;
- passkeys, live keychain access, modern Secret Service `.keystore` collections, GPG-backed KWallet, domain DPAPI backup keys, CREDHIST, raw pre-Chrome-80 per-value DPAPI envelopes, Windows `v20` ABE `flag == 3` CNG/TPM unwrapping without an examiner-supplied `chromiumV20MasterKeyHex`, token-service binding-key interpretation, or protobuf decoding for opaque payment-instrument payloads;
- extensions, permissions/notifications, network-state databases, sync metadata, deleted SQLite rows, freelists, rollback journals, WAL-only historical rows or carving.

The manifest selects these inputs only when their source path is inside a recognized Chromium-family profile location on Windows, Linux, or macOS, or when they are at the deliberately selected source root. `sourceRootOnly` selectors preserve direct profile-directory imports without turning generic names such as `History` or `Preferences` into matches anywhere in a disk image. Modern bounded `Session_*`/`Tabs_*` inputs additionally require a `Sessions` path; a direct profile-root import permits that one nested directory through `sourceRootMaxDepth: 2`. Matching is ASCII-case-insensitive and normalizes Windows and POSIX separators. SQLite recovery/carving should remain a distinct technique so recovered records are clearly labeled and never confused with live table rows.
