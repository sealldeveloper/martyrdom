# macOS Keychain Analysis

`org.martyrdom.macos.keychain` supports two deliberately separate evidence paths:

- modern `Library/Keychains/*/keychain-2.db` databases are inventoried without decryption; and
- legacy Apple Security `login.keychain-db` / `login.keychain` files beginning with `kych` can recover bounded generic- and internet-password values when the exact unlock material is supplied.

The worker is offline, read-only, and never accesses a live Keychain service or network.

## Legacy recovery

Recovery is opt-in through one start-frame field:

| Field | Meaning |
|---|---|
| `keychainPassword` | Exact legacy keychain password, at most 1024 bytes and without NUL |
| `keychainMasterKeyHex` | Exact 24-byte PBKDF2-derived master key as 48 hexadecimal characters |

Supply at most one field. There is no empty-password fallback, dictionary attack, password mutation, or brute force.

The bounded parser validates the `kych` header, schema/table ranges, record offsets, DB/key blob magic and lengths, and SSGP relationships. Password recovery uses the legacy format's PBKDF2-HMAC-SHA1 parameters (1,000 iterations and the DB-blob salt), 3DES-CBC DB-key unwrap, symmetric-key unwrap, and SSGP payload decryption. Padding is validated at every step. Unlock succeeds only if at least one structurally valid symmetric SSGP key is recovered; a padding coincidence alone is not reported as success.

Recovered UTF-8 values are emitted as the reveal-gated `secret` field. Non-UTF-8 values use bounded `secretBase64` with `secretEncoding: base64`. Recovered artifacts are `highly_sensitive` and explicitly state that legacy CBC output is not authenticated. Ciphertext, supplied passwords, master keys, DB keys, and per-record encryption keys are never emitted. Intermediate material is zeroized.

Without unlock material, legacy records remain restricted metadata with `decryption_state: requires_secret`. Incorrect material returns `KEYCHAIN_LOCKED` without reflecting the supplied value.

## Modern keychain inventory

The modern SQLite parser recognizes `genp`, `inet`, `cert`, and `keys` tables and emits `os.keychain_item`, `os.certificate`, and `os.cryptographic_key` metadata. Its encrypted `data` column is never decrypted or emitted; only bounded length and SHA-256 identity are retained. A macOS login password alone cannot unlock Data Protection keychains: recovery requires separate AKS/class-key material and is intentionally unsupported.

SQLite evidence and recognized WAL/SHM companions are copied to a private temporary directory. SQLite is opened read-only with `query_only=ON`, `trusted_schema=OFF`, a cancellation progress handler, deterministic ordering, and record/blob limits.

## Validation

```bash
./release-validate.sh
```

The tests generate their own independent legacy binary fixtures and cover password/master-key recovery, locked and malformed inputs, non-UTF-8 secrets, cancellation, protocol redaction, modern metadata-only behavior, manifest bounds, and SQLite safety.

An optional modern corpus check remains available:

```bash
MARTYRDOM_MACOS_KEYCHAIN_CORPUS=/path/to/evidence \
  cargo test --locked --test live_corpus -- --nocapture
```

The optional test reports counts only and does not print values or hashes.
