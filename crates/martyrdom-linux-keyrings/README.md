# Martyrdom Linux Keyrings

Shared, bounded, offline Linux keyring parsing and recovery primitives.

## Supported formats

The crate reads the legacy GNOME Keyring binary format identified by
`GnomeKeyring\n\r\0\n`, version 0.0. It implements the upstream format's:

- big-endian bounded header, public item and encrypted-item parsing;
- iterative SHA-256 password derivation (this format does **not** use PBKDF2);
- AES-128-CBC decryption with the derived key and IV;
- encrypted MD5 verification before any item secret is returned;
- arbitrary byte secrets wrapped in `Zeroizing<Vec<u8>>`;
- exact, case-sensitive, unique display-name lookup suitable for a caller that
  already knows the expected Chromium or Electron Safe Storage item names.

The APIs accept byte slices and strings only. They perform no file I/O, D-Bus
calls, live Secret Service access, persistence, logging, or network activity.
Callers must select and group authorized evidence, supply the examiner password
ephemerally, choose exact application-specific names, and prevent recovered
secret bytes from entering logs or durable metadata.

Bounds include 32 MiB per file, 4,096 items, 256 attributes and ACLs per item,
64 KiB strings/secrets, a 1,024-byte password, and at most 1,000,000 KDF rounds.
Malformed, ambiguous, unsupported, and integrity-failing inputs fail closed.

It also reads classic KWallet `KWALLET\n\r\0\r\n` files using the upstream KDE
layout: bounded public MD5 indexes, Qt big-endian `QString`/`QByteArray` values,
legacy 2,000-round SHA-1 or 50,000-round PBKDF2-HMAC-SHA512 password derivation,
Blowfish ECB/CBC decryption, and the encrypted SHA-1 integrity value. Modern
PBKDF2 wallets require the exact 56-byte same-wallet `.salt` companion. Only
exact, unique, case-sensitive password-entry keys are returned.

## Not supported

GPG-backed KWallet files are identified but never passed to GPG and remain
unsupported. The crate also does not support live or
session-only Secret Service collections, modern `.keystore` databases, TPM
unlocking, keyring password discovery, or application-specific consumer
selection beyond exact display-name matching.

The legacy encrypted MD5 check authenticates the password/file only according
to the historical format. It is not a modern AEAD or HMAC construction.

## Independent test vector

`tests/vectors/login.keyring` and the `kdewallet-*.kwl`/`.salt` files are
synthetic and contain no production data. They are generated independently of
this Rust crate by `tests/generate_vector.py` and
`tests/generate_kwallet_vectors.py` using Python cryptographic implementations.
The KWallet vectors cover both legacy SHA-1 and current salted PBKDF2 wallets.

```bash
cargo test --all-targets
```
