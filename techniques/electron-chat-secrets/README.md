# Electron Chat Secrets

`org.martyrdom.chat.electron-secrets` is an isolated, native,
`martyrdom.plugin/v1` worker for **opt-in** offline credential recovery from
Electron profile stores used by Discord, Signal, Slack, classic Microsoft
Teams, and Zoom. It never accesses a live keychain, the live DPAPI service, an application
process, or the network. It does not emit ordinary messages, conversations,
contacts, or `chat.store` artifacts.

The catalog integration keeps this technique default-off. The worker also
defaults `electronDecryptSecrets` to `false`. Selecting the technique is the
persistence opt-in: existing plaintext cookie values and an exact plaintext
Signal config key can still be emitted, while protected envelopes are decrypted
only when `electronDecryptSecrets` is enabled. Every recovered value is persisted
as sensitive case evidence.

## Atomic input contract

Every input is one coordinator-staged, flattened group. The primary and all
companions must be regular files in the same staging directory with unique,
case-insensitive basenames. Unknown, duplicate, case-colliding, missing, or
cross-directory companions fail closed.

| Primary | Required companions | Optional companions |
|---|---|---|
| `Cookies` or `Network Cookies` | exactly one `Local State` | matching `<primary>-wal`, then optional `<primary>-shm`; one referenced DPAPI GUID master-key file for Windows recovery; one legacy GNOME `*.keyring`, or one classic KWallet `*.kwl` plus required matching `.salt`, for Linux recovery |
| `Login Data` | exactly one `Local State` | `Login Data-wal`, then optional `Login Data-shm`; one referenced DPAPI GUID master-key file for Windows recovery; one legacy GNOME `*.keyring`, or one classic KWallet `*.kwl` plus required matching `.salt`, for Linux recovery |
| LevelDB `CURRENT` | `Local State`, the exact bounded `MANIFEST-N` named by `CURRENT`, and at least one `.log`, `.ldb`, or `.sst` data member | `LOG`, `LOG.old`, `LOCK`; one referenced DPAPI GUID master-key file for Windows recovery; one legacy GNOME `*.keyring`, or one classic KWallet `*.kwl` plus required matching `.salt`, for Linux recovery |
| Signal `config.json` | exactly one `Local State` | `db.sqlite`, then its `-wal` and `-shm`; one referenced DPAPI GUID master-key file for Windows recovery; one legacy GNOME `*.keyring`, or one classic KWallet `*.kwl` plus required matching `.salt`, for Linux recovery |

The worker never discovers adjacent host files. It parses only declared,
validated companions. SQLite evidence is copied into a private temporary
directory before opening. Signal SQLCipher verification also operates only on
a private temporary copy. When recovery is explicitly enabled and the
coordinator supplies `outputDirectory`, a verified database is exported as a
plaintext SQLite derived file below that controlled directory; evidence files
are never modified.

## Examiner configuration

| Key | Type | Meaning |
|---|---|---|
| `electronDecryptSecrets` | boolean | Enables decryption; default `false` |
| `electronPlatform` | `auto`, `linux`, `macos`, `windows` | Explicit evidence platform; ambiguous `auto` fails closed |
| `electronSafeStoragePassword` | string, max 1024 bytes, no NUL | Exact raw Linux or macOS Safe Storage secret |
| `linuxKeyringPassword` | string, max 1024 bytes, no NUL | Password for one staged same-user legacy GNOME keyring or classic KWallet; mutually exclusive with `electronSafeStoragePassword` |
| `electronMasterKeyHex` | exactly 64 hexadecimal characters | Already-unwrapped 32-byte Electron/Chromium profile key; takes precedence over DPAPI recovery |
| `dpapiPassword` | string, max 1024 bytes, no NUL | Windows account password used only to derive DPAPI candidates |
| `dpapiNtHashHex` | exactly 32 hexadecimal characters | Windows account NT hash |
| `dpapiPrekeyHex` | exactly 40 hexadecimal characters | Already-derived DPAPI prekey |
| `dpapiSystemMachineKeyHex` | exactly 40 hexadecimal characters | DPAPI_SYSTEM machine key candidate |
| `dpapiSystemUserKeyHex` | exactly 40 hexadecimal characters | DPAPI_SYSTEM user key candidate |
| `outputDirectory` | absolute existing directory | Coordinator-controlled derived-file root; never an examiner-selected evidence path |

The worker can unwrap a classic Windows `Local State.os_crypt.encrypted_key`
offline. The coordinator must stage exactly one GUID-named master-key file and
trusted `companion_source_paths` metadata identifying a `Protect/<SID>/<GUID>`
source. The Local State blob GUID, filename, source-path GUID, and parsed
master-key GUID must all agree. Files are bounded, regular, non-symlink
companions in the same private staging directory. Wrong, ambiguous, malformed,
or app-bound contexts fail closed. No recovered master key or profile key is
emitted. The worker does not call live DPAPI or query Secret Service/Keychain.
For Linux keyring recovery, the coordinator must stage exactly one regular,
non-symlink wallet no larger than 32 MiB and trusted `companion_source_paths`.
This can be a legacy GNOME `*.keyring` directly under the same evidence user's
`/home/<user>/.local/share/keyrings/`, or a classic KWallet `*.kwl` directly
under a recognized same-user `kwalletd` directory. A PBKDF2 KWallet additionally
requires its exact same-basename 56-byte `.salt` companion. The worker selects
only exact, case-sensitive app-specific Safe Storage password keys and rejects
missing or ambiguous matches. GPG-backed wallets remain unsupported. A directly
supplied raw Safe Storage secret takes precedence.
Linux `v10` Chromium basic storage uses the historical `peanuts` derivation;
Linux `v11` uses the direct or locally recovered Safe Storage secret; macOS
requires the supplied Safe Storage secret; Windows `v10`/`v11` and Discord's
`dQw4w9WgXcQ:` envelope use either the explicitly supplied unwrapped profile
key or the consumer-local classic DPAPI recovery result. App-bound `v20`, raw
DPAPI blobs, and unknown envelopes are withheld with explicit states.

The native analysis labels are **Recover and persist Chromium-compatible
Electron chat secrets** and **Electron app profile platform**, with Auto, Linux,
macOS and Windows choices. It shows a Linux keyring or macOS Safe Storage input
for the applicable platform, and an **Unwrapped Windows Electron profile key**
input for Auto or Windows. The API uses the camel-case keys in the table above.
It accepts `electronSafeStoragePassword` for Auto, Linux or macOS,
`linuxKeyringPassword` for Auto or Linux, and `electronMasterKeyHex` for Auto or Windows. Auto can therefore carry the
already-unwrapped profile key needed by a supported Discord marker even when the
evidence path resolves to Linux or macOS. There is no separate Signal examiner
key field: the Signal database key must come from the staged `config.json`.
Examiner inputs are per-run and make the analysis non-retryable.

## Supported recovery

### Chromium-compatible Electron stores

For all five named applications, the worker parses bounded Chromium `Cookies`
and `Login Data` schemas:

- plaintext cookie values, including Discord cookies;
- encrypted Linux/macOS AES-128-CBC `v10`/`v11` values using examiner material;
- encrypted Windows AES-256-GCM `v10`/`v11` values using an unwrapped profile key;
- cookie schema 24+ SHA-256 host binding, which must verify before plaintext is
  emitted;
- login `password_value` using the same envelopes.

Cookie artifacts are `web.cookie`; saved logins are `web.login`. Plaintext is
present only in `attributes.value` or `attributes.password`, with an exact
`secret_fields` declaration. Ciphertext is never emitted.

### Discord LevelDB tokens

A directory-complete, checksum-aware bounded LevelDB parser handles log and
SST/LDB tables, including Snappy blocks. Current non-deleted entries are scanned
for the literal `dQw4w9WgXcQ:` marker. Its bounded base64 payload is decrypted
as authenticated AES-256-GCM with `electronMasterKeyHex`. One unique recovered
token produces one `app.credential`:

```json
{
  "type": "app.credential",
  "sensitivity": "secret",
  "attributes": {
    "app": "discord",
    "credential_kind": "auth_token",
    "state": "recovered",
    "value": "<masked by presentation layers>",
    "secret_fields": ["value"]
  }
}
```

No token, key, ciphertext, or derived digest is placed in provenance, warnings,
titles, or any chat artifact.

### Signal database key and SQLCipher

Signal `config.json` supports:

- a structurally valid 32-byte hexadecimal `key`; or
- bounded base64 `encryptedKey` recovered through the supported Electron
  safeStorage envelopes.

When `db.sqlite` is supplied, the key is used ephemerally against a private
copy and is emitted only if a bounded `sqlite_master` query succeeds under
SQLCipher compatibility 4 or 3. A failed verification produces
`state=verification_failed` without `value` or `secret_fields`. When no database
is supplied, an exactly structured config key can be inventoried as recovered
but carries `database_verification=database_not_supplied`.

With `electronDecryptSecrets=true`, a verified database, and a coordinator
`outputDirectory`, the worker exports the logical database through SQLCipher's
`sqlcipher_export` into a fresh private path. The export includes committed and
supplied WAL-visible rows, is reopened as ordinary SQLite, must pass its header,
`quick_check(1)`, and catalog query, and is then streamed through SHA-256 before
a restricted `file.decrypted` artifact and `decrypted_copy` derived-file claim
are emitted. The database key is not included in either record. Without all
three conditions the existing verification-only behavior remains.

The worker itself does not emit Signal messages. A coordinator may subsequently
route the verified plaintext derived database to the separate Signal parser.

## Secret persistence and reveal

Recovered values are stored in the case as sensitive fields. Canonical generic
artifact reads, native result tables and portable exports redact those fields.
The native inspector places an eye beside each classified hidden field. An eye
requests one exact field from the current case, source and artifact, then shows
only that field; selecting another field does not expose its siblings. The raw
record remains redacted after a reveal. Account credentials and machine-wide
system secrets follow the same one-field-at-a-time rule, and the OS Accounts
Credentials view retains only its eye-selected value in UI memory.

This presentation is not encryption at rest. Protect the case workspace and its
backups as credential-bearing evidence. Do not put recovered values in logs,
operational summaries or screenshots.

## Explicit unsupported inventory

- Slack, Teams, Signal, and Zoom LevelDB credential/session layouts are not
  guessed. A selected LevelDB group emits an `app.credential` inventory row
  with `state=unsupported` and no value.
- Zoom native `*.encks.db` databases are not Electron Chromium stores and are
  not selected or decrypted. The separate, version-scoped
  [`zoom-native-db`](../zoom-native-db/README.md) technique covers only supported
  Windows `zoomus.enc.db` / `zoommeeting.enc.db` evidence; it does not decrypt
  NativeChat `*.encks.db`.
- Modern Teams variants whose data is outside a Chromium-compatible Electron
  profile are unsupported.
- Element, Messenger, and arbitrary Electron roots are not selected in v1.
  Direct protocol callers must identify one of the five supported app roots;
  no generic attribution is guessed.
- Chromium app-bound `v20`, arbitrary raw DPAPI values, live OS keychain
  acquisition, and unknown application-specific
  protobuf/serialization formats are unsupported.
- Historical/deleted LevelDB token carving is not performed.

Unsupported or unavailable material is represented by explicit state metadata
without recovered plaintext.

## Bounds and safety

Defaults are 2 GiB per file, 4 GiB per atomic group, 500,000 records, 100,000
artifacts, 1 MiB per secret/value, and 64 MiB collected LevelDB memory. Hard
limits cap all configurable values. SQLite text/BLOB selections are bounded in
SQL before allocation. LevelDB keys, records, blocks, Snappy output, file count,
and warning count are bounded. Cancellation is checked throughout parsing.
Input command buffers and examiner secrets use zeroizing storage where possible.

## Validation

```bash
cargo test --all-targets
cargo build --release --locked
../../scripts/techniques.py validate electron-chat-secrets
```

Tests use only synthetic values and assert the exact secret-field contract,
atomic companion rejection, same-user GNOME and classic KWallet recovery, exact-name and
ambiguity failure, secret non-reflection, plaintext Discord cookie handling, authenticated
Discord token recovery, wrong-key failure, Signal SQLCipher verification,
WAL-aware plaintext export, derived-file framing and validation, and manifest
exclusion of native Zoom databases.
