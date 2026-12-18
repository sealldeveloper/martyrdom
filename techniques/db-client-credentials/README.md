# Database client credentials (`org.martyrdom.db.client-credentials`)

Standalone, opt-in offline forensic technique for recovering saved database connections and stored credentials from four desktop database clients:

1. **DBeaver**: `credentials-config.json` (AES-128-CBC with documented fixed key `babb4a9f774ab853c96c2d653dfe544a`, leading 16-byte IV, PKCS#7 padding, plus legacy zero-IV fallback) correlated with optional `data-sources.json` companion/adjacent metadata.
2. **Navicat**: `.ncx` XML connection exports (parsed without DTDs) and `NTUSER.DAT\Software\PremiumSoft\Navicat*` registry hives, supporting both Navicat v11 (Blowfish with `SHA-1("3DC5CA39A1")` XOR-chained 8-byte blocks) and Navicat v12+ (AES-128-CBC with key `libcckeylibcckey` and IV `libcciv libcciv `).
3. **HeidiSQL**: `portable_settings.txt` (`<key><#><type><#><value>`) and `NTUSER.DAT\Software\HeidiSQL\Servers\*` registry hives, reversing documented hex+shift obfuscation (trailing hex nibble shift subtracted from each preceding hex byte).
4. **pgAdmin 4**: `pgadmin4.db` SQLite databases (copied with optional `-wal` companion to a private temporary directory and queried read-only with `PRAGMA query_only = ON`), reading `server` and `user` tables for connection metadata and optionally decrypting saved server passwords when `pgadminMasterPassword` is supplied in `start.config`.

## Outputs

Emits `db.saved_connection` artifacts (`category: "credential-access"`):

- `sensitivity: "secret"` with `attributes.secret_fields` listing recovered secret attributes (`["password"]`, plus `"ssh_password"` when recovered) whenever any secret plaintext is recovered.
- `sensitivity: "private"` when no secret plaintext is recovered (metadata-only, `no_password`, `secret_required`, or `decryption_failed`).
- Every artifact includes `client`, `storage_format`, `decryption_state`, `decryption_method` (when applicable), connection metadata, and full `provenance` (`source`, `input_id`, `operation`, `parser`, `parser_version`, `sha256`).

## Configuration (`start.config`)

All keys are optional:

- `pgadminMasterPassword` (string, ephemeral): master password used to verify `user.masterpass_check` and decrypt saved passwords in `pgadmin4.db`. Zeroized on drop and never reflected in stdout/stderr frames.
- `maxFileBytes` (u64, <= 16 MiB): override size limit for JSON/XML/text inputs.
- `maxSqliteBytes` (u64, <= 128 MiB): override size limit for `pgadmin4.db` and its `-wal`.
- `maxHiveBytes` (u64, <= 512 MiB): override size limit for `NTUSER.DAT`.
- `maxConnections` (usize, <= 100,000): override maximum emitted connections per input.

## Limitations & Security

- Offline read-only parser (`network: false`); never modifies staged inputs or opens Martyrdom databases directly.
- Rejects symlinks for primary inputs and companions.
- `NTUSER.DAT` hives containing neither Navicat nor HeidiSQL keys complete cleanly with 0 artifacts.
- Keys, master passwords, and intermediate plaintexts are zeroized on drop and never reflected in error messages.
