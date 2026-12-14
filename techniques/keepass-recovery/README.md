# KeePass KDBX recovery

`org.martyrdom.password.keepass-recovery` is an **opt-in**, offline
`martyrdom.plugin/v1` file worker. It authenticates and opens complete KeePass
KDBX databases using exact examiner-supplied credentials, then emits one
restricted `password.vault_entry` artifact per current entry. It does not guess,
brute-force, contact a live credential service, use the network, or create a
plaintext copy of the database.

This package is deliberately separate from
`org.martyrdom.password.vault-inventory`, whose metadata-only contract remains
unchanged.

## Supported scope

- KDBX 3.0/3.1 and KDBX 4.0/4.1.
- AES-256 and ChaCha20 outer ciphers. Twofish is intentionally rejected by the
  preflight policy even though the parsing dependency can implement it.
- AES-KDF and Argon2d/Argon2id, with work-factor limits applied before opening.
- Gzip and uncompressed databases, and supported KeePass protected-value inner
  streams through `keepass` 0.18.7.
- Password-only, staged-keyfile-only, and password-plus-keyfile credentials.
  At most one keyfile may be supplied as an input companion.

Not supported: KDB1, Password Safe, OPVault/1Password, challenge-response keys,
prefix/partial files, credential guessing, history emission, attachment bytes,
or recovered custom-field values. Attachment/custom-field counts are reported;
only current standard KeePass fields are emitted.

## Start and input frames

The password exists only in the start frame and a zeroizing configuration value.
It is never included in artifacts, diagnostics, progress, or completion frames.
An optional keyfile is supplied as a coordinator-staged companion path, never as
an arbitrary path in configuration.

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"authorized-recovery","config":{"password":"exact master password"}}
{"type":"input","input_id":"vault-1","staged_path":"/controlled/staging/vault.kdbx","companions":["/controlled/staging/vault.keyx"],"metadata":{"source_path":"/evidence/vault.kdbx"}}
{"type":"finish"}
```

An omitted password is valid only when one keyfile companion is present. An
empty password is distinct from an omitted password. Unknown configuration
properties fail closed.

## Authentication and resource boundary

The worker first parses the bounded outer header itself. It rejects unsupported
versions/ciphers/KDFs and enforces these hard ceilings before the maintained
`keepass` parser performs cryptography:

- input database: 256 MiB;
- keyfile: 1 MiB;
- AES-KDF rounds: 10,000,000;
- Argon2 iterations: 20;
- Argon2 memory: 512 MiB;
- Argon2 parallelism: 16;
- entries: configurable to at most 100,000 (default 10,000);
- each recovered standard field: 1 MiB;
- total recovered standard-field bytes: 64 MiB;
- protocol output: 64 MiB; frame: 2 MiB; group depth: 128.

On Unix, database and keyfile final components are opened read-only with
`O_NOFOLLOW`, checked as nonempty regular files, and matched to their pre-open
device/inode/length identity. Trusted, coordinator-controlled ancestor
directories are still required. Non-Unix filesystem opening currently fails
closed.

KDBX 4 header hashes/HMACs and block HMACs, KDBX 3 stream-start bytes and
cipher padding, protected inner values, decompression, and XML parsing are
verified by `keepass` 0.18.7. Any open/decrypt/integrity failure is reported as
the same generic `AUTHENTICATION_FAILED` error and produces no artifacts for
that input. Cancellation is checked before expensive work and during entry
traversal. The bounded third-party Argon2 call itself has no cancellation hook;
the manifest process timeout remains a second ceiling.

Passwords, JSON input lines, serialized artifact buffers, and protected values
held by the dependency use zeroizing/secret containers. Artifacts intentionally
persist recovered current credential fields as restricted case evidence. Their `secret_fields` array identifies every present decrypted standard field:
`title`, `username`, `password`, `url`, and `notes`. This keeps account/service
relationships and private recovery targets in titles and URLs behind the same
explicit reveal boundary as credential values.

## Tests and fixtures

Synthetic/known fixtures are copied from `sseemayer/keepass-rs` v0.18.7 test
resources under its MIT license (see `tests/fixtures/UPSTREAM-LICENSE.txt`):

- KDBX 3.1 AES-KDF/password (`demopass`);
- KDBX 4.0 Argon2id/password (`demopass`);
- KDBX 4.0 password plus XML v2 keyfile (`demopass`).

Tests cover authenticated entry recovery, exact secret metadata for every
decrypted standard field, wrong-password
failure without reflection, missing credentials, cancellation, work-factor
preflight rejection, unsupported ciphers, keyfile composition, and schema
validation.

```bash
cargo test --locked --all-targets
cargo build --locked
python3 tests/check_schemas.py target/debug/martyrdom-keepass-recovery
```

`rustfmt` and `clippy` should additionally be run in a development environment
where those Rust components are installed.
