# Email headers only

`org.postmortem.email.headers` · `postmortem-email-headers` 0.1.0 · Apache-2.0.

Tiny **opt-in dispatch package**, not a duplicate parser: the executable calls the existing `postmortem-email-parser` library's isolated header-only backend. It selects EML sources up to **256 MiB** and emits only **`email.message_headers`**. Full-message email-parser selection, 128-MiB limits and outputs are unchanged.

Build/test:

```sh
cargo test --offline --locked
cargo build --release --offline --locked
python3 ../email-parser/scripts/validate_headers.py --binary target/release/postmortem-email-headers
```

The worker accepts ordinary coordinator `maxInputBytes` configuration but can never switch to full-message parsing. It reads at most **64 KiB + one sentinel byte**, stops exactly at a valid blank header separator with no body prefetch, uses mandatory Linux no-atime/non-symlink access, and separately bounds fields, text, addresses, command queues and output. Bodies, attachment analysis, authentication headers, MIME parameters and whole-message hashing are not performed. Output remains sensitive and explicitly metadata-only; stats count **zero full messages/attachments**.

The complete contract, config/output schemas, shared fixtures, read-prefix tests and counts-only original-evidence validator live under [`../email-parser/docs/header-only.md`](../email-parser/docs/header-only.md), [`../email-parser/schemas`](../email-parser/schemas/) and [`../email-parser/tests/headers.rs`](../email-parser/tests/headers.rs).

App selection after parent-controlled catalog discovery:

```json
{"techniqueIds":["org.postmortem.email.headers"]}
```

**Staging caveat:** the existing API coordinator may copy the entire EML (including its body) before calling this worker. Prefix-only reads/no-atime guarantees apply to the parser and standalone validator, **not** to that upstream staging operation. No end-to-end body-read or original-atime guarantee is claimed.

No ingestion, discovery restart, API/UI changes or original-evidence modification is performed by this package. Synthetic dispatch tests include a sparse 150-MB source, app-shaped configuration, 96 eager inputs, bounded deadline/capture, cancellation and explicit output-limit failures.
