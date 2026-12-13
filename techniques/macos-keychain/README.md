# macOS Keychain Inventory

`org.postmortem.macos.keychain` inventories modern macOS `Library/Keychains/*/keychain-2.db` databases without attempting keychain decryption.

## Evidence and output

The parser recognizes the modern `genp`, `inet`, `cert`, and `keys` tables and emits:

- `os.keychain_item` for generic- and internet-password records;
- `os.certificate` for certificate records; and
- `os.cryptographic_key` for key records.

Only non-secret inventory metadata is retained: record class/ID, UUID, access group, protection class, synchronization/tombstone flags, Apple-epoch creation/modification times, and conservative numeric certificate/key properties. The `data` column is **never emitted or decrypted**. Its byte length and SHA-256 are recorded as ciphertext/payload identity only. Wrapped-key, persistent-reference, account, service, server, label, comment, subject, issuer, serial, and other BLOB columns are not emitted.

Artifacts are marked `restricted`. A payload hash does not establish plaintext equality and must not be described as a recovered credential.

## Safety

- The primary SQLite database and recognized `-wal`/`-shm` companions are copied into a private temporary directory with a combined byte limit.
- Symlinks and non-regular SQLite components are rejected.
- SQLite is opened read-only with `query_only=ON`, `trusted_schema=OFF`, a progress cancellation handler, bounded table discovery, deterministic row ordering, and record/artifact limits.
- Payload hashing uses incremental SQLite BLOB I/O and a configurable hard-bounded maximum; bytes never enter artifact JSON.
- Cancellation is checked during copying, querying, and hashing.

## Validation

```bash
./release-validate.sh
POSTMORTEM_MACOS_KEYCHAIN_CORPUS="$HOME/Documents/CTFs/26-icc/an-apple-adventure" \
  cargo test --locked --test live_corpus -- --nocapture
```

The optional corpus test is read-only. It reports the number of matched databases, parsed records, and output types without printing keychain values or payload hashes.
