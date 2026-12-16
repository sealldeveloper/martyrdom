# Windows Account Secrets

`org.martyrdom.windows.account-secrets` is an opt-in, read-only
`martyrdom.plugin/v1` worker for bounded offline recovery of credential
material from correlated Windows registry hives. Recovered values become
sensitive case evidence (`sensitivity: secret`) and must remain masked until an
explicit reveal action. The native account Credentials view offers a Copy
button only for the single exact field currently revealed; masked fields,
sibling values and redacted raw records remain unavailable to clipboard copy.

## Atomic evidence contract

The manifest selects **SAM primaries only**. The coordinator must stage one
complete same-directory set per input:

| Primary family | Required companion | Optional companion | Optional logs |
|---|---|---|---|
| `SAM` | `SYSTEM` | `SECURITY` | `<hive>.LOG1`, `<hive>.LOG2` |
| `sam.bak` | `system.bak` | `security.bak` | `<hive>.LOG1`, `<hive>.LOG2` |

The worker does not trust companion order or filenames alone. It validates each
hive structurally, requires exactly one SYSTEM, permits at most one SECURITY,
requires all hives to share the SAM staging directory, and rejects active/
`.bak` family mixing, duplicate hives, unknown non-log companions, or a missing
SYSTEM. Every supplied `LOG1`/`LOG2` must be a non-empty, unambiguous
same-directory companion of exactly one supplied hive in that family; orphan,
wrong-family, duplicate/case-colliding, and otherwise unconsumed logs are
rejected. Transaction logs are applied read-only through `notatin`;
deleted-cell recovery is disabled.

`SECURITY` is optional at the worker boundary so SAM recovery can still proceed
for an explicitly constructed direct protocol input. A production coordinator
may choose to require the full trio atomically.

## Supported recovery matrix

| Material | State in v1 |
|---|---|
| SYSTEM boot key (`JD`, `Skew1`, `GBG`, `Data`) | Supported; class cells are read at first-hbin-relative offsets only after file/cell bounds validation; derived key stays in zeroizing memory and is never emitted |
| SAM domain key revision 1 (RC4/MD5) | Supported with checksum verification |
| SAM domain key revision 2 (AES-128-CBC) | Supported |
| Current SAM NT hash revision 1/2 | Supported; emitted as hex in `os.account_credential` |
| Current SAM LM hash revision 1/2 | Supported only when an encrypted LM record is present and structurally valid |
| SAM password hint (`UserPasswordHint`) | Supported as a separate account credential only when the named registry value exists; no unverified SAM `V` offsets are guessed |
| SAM NT/LM password history | **Not implemented**; current hash artifacts explicitly carry `password_history_state=not_implemented` |
| Modern LSA key (`PolEKList`) | Supported |
| Legacy LSA key (`PolSecretEncryptionKey`) | Supported |
| Current LSA secrets (`CurrVal`) | Supported for modern AES and legacy DES wrapping |
| `L$_SQSA_<SID>` security questions | Supported for bounded version-1 UTF-16LE JSON; emitted as plaintext question/answer pairs linked to canonical `windows:sid:<SID>` |
| `_SC_<service>` service password | Supported; linked to a local SAM account only for an exact `.\user` or exact machine-name account mapping |
| `DPAPI_SYSTEM` | Machine/user keys recovered as a protected system secret; **no downstream DPAPI masterkey/blob/Vault unlock is claimed** |
| Reusable user-DPAPI masterkey crypto API | Library-only bounded parser/decryptor for classic AES-256/SHA-512 and 3DES/SHA-1 masterkey files using examiner-provided/recovered NT-hash prekeys; it verifies the embedded HMAC and emits no artifacts. Profile selection, CREDHIST traversal, Credential/Vault/blob decryption, and worker orchestration are not implemented. |
| `$MACHINE.ACC` | Raw password bytes emitted as explicit hex plus the derived NT hash |
| `DEFAULTPASSWORD`, `ASPNET_WP_PASSWORD` | Supported bounded UTF-16LE password fields |
| `NL$KM` | Supported as a protected system key |
| SECURITY `Cache\NL$*` DCC1/DCC2 records | Supported for encrypted, populated records; DCC2 iteration count is bounded/decoded from `NL$IterationCount`; recovery is explicitly unauthenticated |
| Unknown LSA secret names/formats | Decrypted value is **not** emitted; inventory contains name, byte length, SHA-256 digest, and state only |
| LSA `OldVal` history | Not implemented |
| DPAPI Protect directories, CREDHIST, credential blobs, Vault files | Not selected or parsed by this worker; the library-only masterkey primitive is not invoked by the protocol worker |
| Domain/AD NTDS secrets | Out of scope |

Unsupported revisions, missing material, unpopulated cache slots, and malformed
records are represented with explicit `state`/per-field state and warnings;
they are never silently treated as recovered. `state=recovered` means the
bounded decryption/decoding path completed; it does **not** imply cryptographic
authentication. LSA AES/legacy DES and DCC CBC/RC4 formats provide no integrity
tag in this workflow, so their artifacts explicitly set
`recovery_authenticated=false`. Tests assert that no authenticated-recovery
claim is made.

## Outputs

### `os.account_credential`

Account-specific artifacts include `credential_kind`, `state`, `username`,
`rid`, `sid`, and canonical `account_id=windows:sid:<SID>` whenever a canonical
local SID can be derived. Secret fields are explicitly named:

- `nt_hash`, optional `lm_hash`
- `password_hint`
- `security_questions` and `security_answers` as separate, order-correlated arrays (version-1 plaintext answers, not password verifiers)
- `service_password`
- `cached_credential` with `dcc1`/`dcc2` format

Cached domain credentials are not assigned a local `account_id` because the
cache structure handled in v1 does not establish a canonical local SAM SID.

### `os.system_secret`

Machine-wide material includes recognized fields such as
`dpapi_machine_key`, `dpapi_user_key`, `machine_account_password_hex`,
`nlkm_key`, or a bounded password. Unknown decrypted LSA formats are inventory
only and never include plaintext/raw hex.

Boot keys, hashed SAM boot keys, and LSA encryption keys are intermediate only
and never become artifacts. Whenever an artifact contains persisted secret
material, `attributes.secret_fields` lists the exact sensitive attribute paths
(e.g. `nt_hash`, `security_answers`, `service_password`, or
`dpapi_machine_key`) so future presentation/export layers can fail closed.
Canonical titles and summaries use only account/SID, credential kind, and state;
secret values are never summary text.

## Limits

| Setting | Default | Hard maximum |
|---|---:|---:|
| `maxInputBytes` | 256 MiB including all companions/logs | 512 MiB |
| `maxTotalBytes` | 1 GiB per run | 2 GiB |
| `maxRecords` | 1,000,000 keys per hive pass | 5,000,000 |
| `maxArtifacts` | 100,000 | 250,000 |
| `maxValueBytes` | 1 MiB | 4 MiB |
| `maxSecretBytes` | 256 KiB | 1 MiB |
| `maxTextBytes` | 32 KiB | 64 KiB |
| `maxQuestions` | 10 | 32 |
| `progressInterval` | 100 | 100,000 |

Additional fixed limits include two transaction logs per hive, 64 bytes of key
class data, and 4 KiB per SAM hash wrapper. Evidence is opened read-only, the
network is never used, cancellation is checked while iterating every hive key,
and secret/key plaintext uses `Zeroizing` buffers where it is not intentionally
persisted as an artifact field.

## Validation

Synthetic tests cover RID-DES key derivation, SAM revision-2 hash recovery,
modern LSA AES recovery, DCC2 recovery, authenticated AES-256/SHA-512 and
legacy 3DES/SHA-1 DPAPI masterkey vectors, wrong revisions, oversized security
questions, unknown-LSA inventory safety, malformed protocol input, and manifest
selection.

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
../../scripts/techniques.py validate windows-account-secrets
cargo build --release --all-targets
```

No private Windows hive is bundled. The ignored `tests/live_corpus.rs` test can
compare recovered SAM hashes against an external `secretsdump.py` oracle while
capturing all values in memory and never formatting them into output or
assertion failures:

```bash
MARTYRDOM_SECRETSDUMP=/path/to/secretsdump.py \
MARTYRDOM_SECRET_SAMIAM_DIR=/path/to/samiam \
MARTYRDOM_SECRET_WIFIGHT_DIR=/path/to/Windows/System32/config \
cargo test --test live_corpus --locked -- --ignored
```

Any CTF/corpus validation report should publish only artifact counts,
kinds/states, and non-secret fixture/evidence digests—not recovered values.
