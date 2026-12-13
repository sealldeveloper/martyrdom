# postmortem-correlation

Standalone, privacy-aware SQLite core for correlating forensic properties across
cases and data sources. It models the useful local boundary of Autopsy's Central
Repository without wiring itself into the API, ingest coordinator, or UI.

Implemented:

- file MD5/SHA-1/SHA-256 and source-relative path keys;
- IDNA domains, email addresses, phone numbers, and provider-scoped accounts;
- keyed BLAKE3 lookup identifiers with per-type plaintext/digest-only retention;
- atomic, replay-safe ingestion batches;
- occurrence, distinct data-source, distinct case, and repository-frequency counts;
- known/known-good (`Known`), notable/known-bad (`Notable`), score, comment, and
  provenance correlation with optimistic versions and audit history;
- exact lookup, other-occurrence pages, common-property queries, and authenticated
  keyset cursors;
- SQLite WAL and indexes suitable for one local coordinator process;
- a backend-neutral `CorrelationStore` trait for a future shared service.

The default policy stores hashes and domains in canonical plaintext. File paths,
email addresses, phone numbers, and accounts are digest-only. Case/source labels,
path hints, arbitrary context, and comments are disabled. The repository key and
privacy/canonicalization profile are bound to a database at creation time.

```rust
use postmortem_correlation::{Repository, RepositoryConfig, RepositoryKey};

let key = RepositoryKey::new([7_u8; 32]); // load from the application secret store
let repository = Repository::open("correlation.sqlite", RepositoryConfig::new(key))?;
# Ok::<(), postmortem_correlation::CorrelationError>(())
```

Do not derive the repository key from a password without a memory-hard KDF. Do
not put the SQLite file on a multi-writer network share. See
`docs/CENTRAL_REPOSITORY.md` for the schema, threat model, and future integration
seams.

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo doc --no-deps
cargo build --release
cargo bench --bench repository
```
