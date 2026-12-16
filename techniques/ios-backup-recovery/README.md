# Encrypted iTunes/Finder backup recovery

Opt-in offline recovery for password-encrypted, `Manifest.db`-era Apple device backups. The input is a ZIP made from the **contents** of one backup directory and named `*.iosbackup.zip` or `*.itunes-backup.zip`. On success the worker creates a restricted logical TAR suitable for the iLEAPP adapter; entries are mapped as `<domain>/<relativePath>`.

## Supported cryptography

The initial bounded implementation accepts software backup keybags (`TYPE=1`) with RFC 3394 AES-256 wrapped class keys, PBKDF2-HMAC-SHA1 password derivation, and the iOS 10+ PBKDF2-HMAC-SHA256 `DPSL`/`DPIC` pre-stage. It unwraps `ManifestKey`, authenticates the decrypted database by its SQLite header, reads only the real `Files` table, unwraps each file key, and decrypts AES-256-CBC payloads with a zero IV and PKCS#7 padding.

Hardware-bound, escrow, OTA, malformed, ambiguous, legacy `Manifest.mbdb`, unknown keybag, non-AES-256, or unauthenticated wrapped-key layouts fail closed. CBC file contents do not carry an independent MAC; the output artifact records authentication as wrapped-key plus manifest validation, not as per-file authenticated encryption.

## Safety

- Passwords and unwrapped keys remain ephemeral and zeroized; no key is emitted.
- ZIP symlinks, absolute/traversal/backslash names, duplicate or case-colliding members, invalid file IDs, and logical path collisions are rejected.
- Input, output, record, keybag, manifest, PBKDF, and protocol-output limits are enforced.
- Output uses a fresh coordinator-controlled directory and partial file; failures/cancellation remove partial output.
- TAR entries are deterministic regular files with mode `0600`; no source mode, link, device, or timestamp is propagated.
- Network access is not used.

The worker intentionally does not select generic `.zip` files. Rename a deliberate backup-directory archive with the dedicated suffix before analysis.
