# WinSCP session and credential recovery

`org.martyrdom.remote.winscp-recovery` is a standalone, opt-in offline forensic technique for recovering WinSCP saved session metadata and stored credentials from `WinSCP.ini` configuration files and Windows `NTUSER.DAT` registry hives (`Software\Martin Prikryl\WinSCP 2\Sessions` and `Configuration\Security`).

## Supported inputs

- `WinSCP.ini` (UTF-8 with or without BOM, UTF-16LE with BOM, or UTF-16BE with BOM), up to 16 MiB.
- `NTUSER.DAT` registry hives (plus optional `.LOG1`/`.LOG2` transaction log companions), up to 512 MiB. Hives without a `Software\Martin Prikryl\WinSCP 2` key complete cleanly with 0 artifacts.

## Password recovery and security boundaries

- **Classic WinSCP obfuscation** (`UseMasterPassword != 1`): decodes WinSCP's `0xFF` UTF-8 format and legacy obfuscated hex format, verifying the exact `{UserName}{HostName}` leading prefix before stripping it. Emits `decryption_method: "winscp_classic_obfuscation"` and `decryption_authenticated: false`.
- **Master-password protected storage** (`UseMasterPassword = 1`): accepts an optional ephemeral start-config parameter `winscpMasterPassword` (zeroized in memory, max 1024 bytes, no NUL). When absent, session metadata is emitted with `decryption_state: "secret_required"` and no plaintext password. When supplied, the master password is verified against `MasterPasswordVerifier` (SHA-256 key derivation + AES-256-CBC + SHA-256 MAC) before decrypting session blobs; wrong passwords or tampered payloads fail closed with `decryption_state: "decryption_failed"`.
- **Plaintext INI entries** (`PasswordPlain`): emitted with `decryption_method: "plaintext"` and `decryption_authenticated: false`.
- All recovered secrets are tagged with `sensitivity: "secret"` and listed in `attributes.secret_fields`. Metadata-only sessions are emitted with `sensitivity: "private"`.
- The worker is strictly offline (`network: false`), rejects symlinks and oversized inputs, zeroizes sensitive buffers, and never reflects secrets or configuration values in progress, error messages, stdout, or stderr.

## Verification

```bash
CARGO_TARGET_DIR=/home/n/src/m/target/techniques cargo test --manifest-path techniques/winscp-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=/home/n/src/m/target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/winscp-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate winscp-recovery
```
