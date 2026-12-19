# SSH private keys (OpenSSH/PuTTY) and PGP keyrings

Standalone, opt-in Martyrdom forensic technique (`org.martyrdom.crypto.ssh-pgp-keys`) for offline inventory and optional examiner passphrase verification of SSH private keys and OpenPGP secret keyrings.

## Supported evidence formats

- **OpenSSH `openssh-key-v1`** (`-----BEGIN OPENSSH PRIVATE KEY-----`, e.g., `~/.ssh/id_ed25519`, `id_rsa`, `id_ecdsa`, `id_dsa`):
  - Parses public key blobs to compute exact `SHA256:<base64>` SSH fingerprints and key types without requiring any passphrase.
  - Parses unencrypted keys (`ciphername == "none"`) to extract comments.
  - Optionally verifies an examiner-supplied ephemeral `keyPassphrase` using OpenSSH `bcrypt_pbkdf` (bounded to `<= 256` rounds) with `aes256-ctr`, `aes192-ctr`, `aes128-ctr`, `aes256-cbc`, `aes128-cbc`, `aes256-gcm@openssh.com`, and `aes128-gcm@openssh.com`, verifying `checkint1 == checkint2` and sequential padding bytes `1, 2, 3...`.
- **PuTTY `.ppk` v2 and v3** (`PuTTY-User-Key-File-2:` / `PuTTY-User-Key-File-3:`):
  - Computes exact `SHA256:<base64>` SSH public key fingerprints and extracts header comments and KDF parameters.
  - Verifies `Private-MAC` in constant time using `HMAC-SHA1` (v2) or `HMAC-SHA256` (v3) directly for `Encryption: none`, or after decrypting `aes256-cbc` with the examiner-supplied `keyPassphrase` (v2 SHA-1 derivation or v3 Argon2id/Argon2i/Argon2d bounded to `<= 256 MiB` memory, `<= 64` passes, `<= 16` lanes).
- **PEM PKCS#1 / SEC1 / PKCS#8** (`RSA PRIVATE KEY`, `EC PRIVATE KEY`, `DSA PRIVATE KEY`, `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`):
  - Identifies format, key algorithm OID (unencrypted PKCS#8), encryption state (`Proc-Type: 4,ENCRYPTED`, `DEK-Info`, or `ENCRYPTED PRIVATE KEY`), and SHA-256 of the DER body.
- **OpenPGP secret keyrings** (`secring.gpg`, `*.gpg`, ASCII-armored `*.asc`):
  - Parses RFC 4880 old-format and new-format packets for Secret-Key (tag 5), Secret-Subkey (tag 7), and User ID (tag 13) packets.
  - Extracts PGP version, creation timestamp (RFC 3339 UTC), algorithm (`RSA`, `EdDSA`, `ECDSA`, `DSA`, `ElGamal`, `ECDH`, `Ed25519`, `X25519`), RFC 4880 v4 key fingerprint (`SHA1(0x99 || len || pub_body)`), SHA-256 fingerprint, S2K encryption status, and associated User IDs.

## Output contract

Emits `crypto.private_key` artifacts (`category: "credential-access"`, `sensitivity: "restricted"`) with:
- `key_format`, `key_type`, `fingerprint_sha256`, `comment`, `user_ids`, `encrypted`, `cipher`, `kdf`, `passphrase_status` (`unencrypted`, `secret_required`, `verified`, `verification_failed`), `created_at`, format-specific metadata (`kdf_rounds`, `kdf_memory_kib`, `kdf_parallelism`, `mac_verified`, `pgp_version`, `pgp_fingerprint`, `pgp_key_id`, `is_subkey`, `primary_fingerprint`), and full `provenance`.

## Ephemeral configuration

Optional JSON config fields in the `martyrdom.plugin/v1` `start` command:
- `keyPassphrase` (string, optional, 1..1024 bytes, no NUL bytes): ephemeral passphrase tested offline against encrypted OpenSSH and PuTTY keys.
- `maxInputBytes` (integer, optional, 1..16777216): maximum staged input size in bytes.

## Security guarantees

- Network disabled (`network: false`), read-only staged file access, symlinks rejected (`O_NOFOLLOW` + device/inode verification on Unix).
- Private key material and supplied passphrases are held in `Zeroizing` memory and are never emitted in artifacts, error messages, or logs.
- Strict DoS work-factor bounds on bcrypt rounds (`<= 256`), Argon2 memory (`<= 256 MiB`), Argon2 passes (`<= 64`), packet counts, and output volume (`<= 16 MiB`).
