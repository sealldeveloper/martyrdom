# Dropbox Encrypted Database Recovery (.dbx)

`org.martyrdom.cloud.dropbox-dbx-recovery` is a standalone, **default-off** offline `martyrdom.plugin/v1` file worker for authenticated recovery of encrypted Windows Dropbox SQLite (`.dbx`) databases (`filecache.dbx`, `config.dbx`, `aggregation.dbx`, `deleted.dbx`, `sigstore.dbx` as collected by KAPE `Targets/Apps/Dropbox.tkape`).

No live host process, live DPAPI call, host credential store, or network resource is accessed. Evidence files are never modified; decryption operates on a private temporary copy of the staged `.dbx` file (and optional `-wal` companion).

## Key recovery paths

When `dropboxDecrypt` is `false` (default), the worker accepts no examiner secret material, performs no decryption, and emits a bounded restricted `file.decrypted` inventory artifact with `decryption_state: "decryption_disabled"` and `materialized: false`.

When `dropboxDecrypt` is `true`, the examiner must supply an absolute existing non-symlink `outputDirectory` and choose one of two mutually exclusive key recovery paths:

1. **Direct raw SQLCipher key (`dropboxDbxKeyHex`)**:
   - Exactly 64 hex characters (32-byte raw SQLCipher key applied via `PRAGMA key = "x'<64hex>'"`).
   - Mutually exclusive with all DPAPI options and staged DPAPI master-key companions.
2. **Offline Windows Registry / `ks` keystore + User DPAPI**:
   - Keystore source (exactly one):
     - Staged `NTUSER.DAT` companion (with optional `NTUSER.DAT.LOG1` / `NTUSER.DAT.LOG2`), parsed read-only via `notatin` for `Software\Dropbox\ks\Client` (or `Software\Dropbox\ks1\Client`), OR
     - Staged raw `ks` companion (`ks`, `ks_Client`, `ks.bin`, `dropbox_ks.bin`, or `Client`), OR
     - Config `dropboxKsBlobHex` (hex-encoded raw `ks` binary blob).
   - Matching staged DPAPI master-key companion from `Microsoft/Protect/<SID>/<GUID>` (verified against the same Windows user profile when the primary `.dbx` path is under `Users/<profile>/`).
   - At least one ephemeral User DPAPI factor: `dpapiPassword`, `dpapiNtHashHex` (32 hex chars), or `dpapiPrekeyHex` (40 hex chars).

### Keystore envelope & key derivation

The `ks` blob parser strictly validates documented Windows Dropbox layouts and fails closed on unknown layouts:
- `ks` v10 (`0x0A`) / v11 (`0x0B`) length-prefixed: `[version:1][payload_len:4 LE][dpapi_blob]`
- `ks` v10 (`0x0A`) / v11 (`0x0B`) direct DPAPI: `[version:1][dpapi_blob]`
- Raw classic Windows DPAPI blob starting with `01 00 00 00 D0 8C 9D DF 01 15 D1 11 8C 7A 00 C0 4F C2 97 EB`

Authenticated DPAPI decryption tries the documented ordered entropy list:
1. Documented Windows Dropbox `ks` entropy (`d114a55212656868726e782f77583545`)
2. Classic `decwindbx` `dv0` entropy (`d114a55212655f74bd772e37e64aee9b`)
3. Unsalted (`None`)

From the authenticated DPAPI plaintext:
- 32-byte plaintext is applied directly as a 32-byte raw SQLCipher key.
- 16-byte user key derives deterministic 32-byte SQLCipher key candidates via 1066-iteration PBKDF2 (`PBKDF2-HMAC-SHA512` with `b"dbx"` pepper, `PBKDF2-HMAC-SHA512` with `0D638C092E8B82FC452883F95F355B8E`, and `PBKDF2-HMAC-SHA1` with `0D638C092E8B82FC452883F95F355B8E`).

## SQLCipher verification & restricted export

Each 32-byte key candidate is checked against bundled SQLCipher across compatibility 4 and 3 profiles (page sizes 4096 and 1024; `kdf_iter` 256000, 64000, and 4000). Plaintext SQLite inputs are rejected. Before exporting via `sqlcipher_export`, the worker requires:
- Keyed SQLCipher authentication (`PRAGMA cipher_status = 1`, or pinned bundled `4.10.0 community` fallback).
- `PRAGMA quick_check` returning `"ok"`.
- At least one non-empty user table in `sqlite_master` (excluding `sqlite_*` and virtual tables).

Successful export writes a new plaintext SQLite file inside `outputDirectory` with restrictive Unix permissions (`0700` dir, `0600` file), re-verifies the plaintext SQLite header, schema, and `quick_check`, and emits a restricted `file.decrypted` artifact plus a `derived_file` frame (`relationship: "decrypted_copy"`). Recovered keys, DPAPI master keys, passwords, and SQLCipher errors are never emitted.

## Build & verification

```bash
python3 scripts/techniques.py validate dropbox-dbx-recovery
CARGO_TARGET_DIR=/home/n/src/m/target/techniques cargo test --manifest-path techniques/dropbox-dbx-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=/home/n/src/m/target/techniques cargo clippy --manifest-path techniques/dropbox-dbx-recovery/Cargo.toml --offline --all-targets -- -D warnings
```
