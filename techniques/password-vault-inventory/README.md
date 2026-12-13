# Password Vault Inventory

`org.postmortem.password.vault-inventory` is a metadata-only, read-only
`postmortem.plugin/v1` file worker. It identifies password-store files, **not
passwords or credentials**. Its only artifact is `security.password_store`.

The existing discovery policy makes this new, non-browser package **opt-in/off
by default**. File mode is compatible with directory and disk-image sources;
the coordinator must supply a staged regular file. No new manifest source-kind,
enabled-state, coordinator API, UI or workspace integration is introduced here.

## Format matrix

| Family / input | Byte evidence and scope | Public result |
| --- | --- | --- |
| KeePass KDBX 3.0 / 3.1 | Exact 8-byte signature; LE u32 version; ID byte + LE u16 length outer fields | `SIGNATURE_IDENTIFIED`; `FRAMING_VALID` only after required fields, lengths, compression flag and end marker pass |
| KeePass KDBX 4.0 / 4.1 | Same signature; ID byte + **LE signed i32** length outer fields | Same bounded framing checks; dictionary/cipher payloads remain opaque |
| Unsupported KDBX version | Exact signature and decoded major/minor only | `UNSUPPORTED_VERSION`, encryption `UNKNOWN` |
| KeePass KDB1 | Exact `03 D9 A2 9A 65 FB 4B B5` signature | `SIGNATURE_ONLY`; version unknown; KDB1 header layout not implemented |
| Password Safe V3 | Literal `PWS3` at offset zero; at least 152 inspected bytes | `FIXED_HEADER_PLAUSIBLE`; shorter input is `TRUNCATED` or prefix-limited, never a validated database |
| `.kdbx`, `.kdb`, `.psafe3` without their signature | Filename only | `EXTENSION_OR_PATH_CANDIDATE`, signature false, version/encryption unknown |
| `.opvault`, `.1password`, `.1pux`, `.agilekeychain` regular files | Extension only; native/export internals not parsed | Same explicit candidate state, **not** a verified vault or verified export |
| Files under an `.opvault/` container | Only `profile.js`, `folders.js`, `band_*.js` locations | Path candidate only |
| Files under an `.agilekeychain/` container | Only `contents.js` location | Path candidate only |
| Unrelated JSON, SQLite, keyfiles, generic keychains, other paths | No generic content scans, archive opening or database queries | No artifact |

KDBX uses the exact signature `03 D9 A2 9A 67 FB 4B B5`. The LE version
`0x00040001` is **4.1**, not 1.4. Supported versions are explicitly enumerated;
a future minor/major version is not silently treated as supported.

The parser rejects duplicate field IDs, negative lengths, illegal/deprecated
field IDs, incorrect fixed lengths, invalid compression flags, missing required
fields and an incorrect `0D 0A 0D 0A` end marker. Unknown fields are reported as
`UNSUPPORTED_FIELDS`. Checked addition and prefix bounds prevent length-based
allocation or seeking. A header exceeding 64 KiB is `PREFIX_LIMIT_REACHED`, not
proof of a malformed source. Short staged content is reported as incomplete;
it is not proof that the original logical file is corrupt.

`FRAMING_VALID` means **outer header framing only**. KDBX cipher identifiers,
KDF dictionaries, seeds and other sensitive payloads are opaque. Dictionary
semantics, cipher support, ciphertext, inner headers, checksums, authentication
codes, entry records and full-database integrity are not validated. Even a
synthetic header without a database body can satisfy this limited framing test.

Password Safe's 152-byte fixed prefix is tag (4), salt (32), iteration count
(4), password verifier (32), encrypted key blocks (32 + 32), and IV (16).
**Only the total available prefix length is checked. None of those payload
values is interpreted or output.** A plausible length is not an authentication,
MAC, EOF, record-count or encrypted-database-integrity check.

The `FORMAT_DEFINED` encryption assessment describes the identified format's
design, not successful cryptographic validation of the input. Unsupported,
truncated, malformed and extension/path-only results use `UNKNOWN`. KDB1's
signature-only result is explicitly limited to format identification.

## Public data and privacy

The strict allowlist in
[`schemas/security.password_store.schema.json`](schemas/security.password_store.schema.json)
contains only:

- bounded file path/name locators (supplied input context, not recovered entry names);
- family, format, optional version, detection/signature/header state and fixed reason code;
- candidate basis and explicit encryption assessment;
- original logical size (`metadata.size` if supplied), physical staged size,
  bytes examined, partial-input and prefix-limit indicators (including intentional staging prefixes);
- `credentials_extracted: false`, `decryption_attempted: false`,
  `entry_count_known: false`, `database_integrity_assessed: false`.

There is **no entry count field**: an unknown count is never represented as zero.
The worker does not extract passwords, hashes, salts, seeds, KDF parameters,
secret keys, authentication/session data, keychain records or raw header/blob
content. It never decrypts, brute-forces, opens keyfiles, follows companions or
exports database entries. Arbitrary coordinator metadata and object IDs are
not copied into artifacts. Progress, warnings and errors do not render header
bytes, JSON input, paths or underlying I/O error details. The only printed
locators are the permitted artifact path/name and provenance source.

Paths are limited to 4096 UTF-8 bytes and names to 255, safely truncating on
character boundaries; `locator_truncated` records truncation. Control characters
are replaced. Parser identity and version are fixed provenance fields.

## Resource and filesystem boundary

- At most **64 KiB of prefix bytes**, in cancellable 4 KiB reads. No tail reads,
  whole-vault loads, archive extraction, SQLite/JSON enumeration or seeks.
- `maxReadBytes` defaults to 65536 and may only decrease to 152. This is the
  prefix-read ceiling, **not** the logical source-size admission cap.
- The coordinator's common `maxInputBytes` configuration is accepted as a u64
  logical source-size cap from **1 to 17179869184 (16 GiB)**, defaulting to
  16 GiB. It is independent of `maxReadBytes`: a 1-byte cap can still preserve
  a tiny candidate/incomplete header, while a 16 GiB cap never causes a 16 GiB
  read, allocation or copy. Zero, negative, fractional, string and over-hard-cap
  values fail closed. Other unknown keys are still rejected. See
  [`schemas/config.schema.json`](schemas/config.schema.json).
- Narrow extension/container-location manifest selectors have a 16 GiB
  **physical admission ceiling**. The worker enforces it and the configured
  logical source cap for actual unmarked sizes, `metadata.size`, and marked
  original logical sizes. Over-cap inputs fail fatally with `INPUT_LIMIT`,
  without an artifact or completion. Known over-cap logical sizes are rejected
  before opening the staged file. Large admitted files are read only through
  the bounded prefix.
- Unmarked inputs use the actual physical staged size and optional
  `metadata.size` (nonnegative u64 JSON integer or bounded decimal string).
  Contradictory sizes below the staged length are rejected.
- A coordinator may avoid copying a whole vault using the **explicit**
  `metadata.materialization` contract below. No other implicit staging format
  is inferred.
- On Unix, `symlink_metadata` checks before and after opening surround a
  read-only `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` final-component open. Descriptor
  and path must remain regular and have matching device/inode, length,
  modification and change timestamps before/after reading. Early EOF or
  identity/change mismatch fails without an artifact.
- **Ancestor directories must be trusted, coordinator-controlled staging
  directories.** This is not `openat2(RESOLVE_NO_SYMLINKS)`, a no-follow-ancestors
  guarantee, an evidence mount boundary, or protection against a privileged
  writer defeating metadata checks. Read-only evidence/staging is still needed.
- Non-Unix filesystem parsing currently fails closed because a strong no-follow
  handle-identity adapter is not implemented. The pure classifier is portable;
  this package does not claim a verified Windows file-reader implementation.
- No network, traversal, evidence writes, temporary files or derived files.

### Explicit coordinator prefix contract

`metadata.materialization` must contain **exactly** these four fields:

```json
{"kind":"prefix","offset":0,"length":65536,"logical_size":9000000000}
```

`kind` is the literal `prefix`; offset/length/logical_size are u64 JSON integers
(not strings), and offset is zero. Length must equal the actual staged file
length, be at most 65536 and no larger than logical_size, and fill at least
`min(logical_size, 65536)` bytes. The fixed 64 KiB fill requirement also applies
when `maxReadBytes` is reduced. If `metadata.size` is present it must agree with
logical_size. The marker's logical_size is authoritative even without size and
must not exceed the configured `maxInputBytes` cap. A valid short staged prefix
cannot bypass that original logical-size cap.
See [`schemas/materialization.schema.json`](schemas/materialization.schema.json);
cross-field and actual-file consistency are additionally checked at runtime.

Invalid markers produce fatal, nonrecoverable `PROTOCOL_ERROR` before artifacts;
staged-length disagreement is detected before opening/reading the file. No
invalid marker is silently treated as an ordinary file. Header framing beyond
the inspected prefix reports `PREFIX_LIMIT_REACHED`, not truncation of the
original file. `partial_input` means staged size < logical size, including a
valid intentional prefix; `prefix_limited` means bytes examined < logical size.
Neither claims that source evidence is damaged.

Selection is deliberately not universal. A misleading-extension file can be
identified by magic **if staged directly**, but the manifest alone will not
schedule arbitrary renamed files. Directory containers themselves are not
opened. The parent owns prefix staging and scheduling; this worker validates
that explicit boundary and performs bounded reads. Broader MIME projection is
not an implied capability of this package.

## JSONL protocol

The executable and tests call the same `protocol::run_protocol` implementation.
A valid start must precede inputs. Each successfully parsed input gets at most
one artifact and a completion; unrelated files complete with zero artifacts.
**Every protocol, parse, cancellation or output failure is fatal**: emit a
bounded error with `recoverable: false` when it fits, then exit nonzero. Failed
inputs never receive a `complete`, invented zero stats, or success summary,
even if an artifact was tentatively emitted before the failure. Only already
completed earlier inputs retain their completions. If the output budget cannot
fit even an error frame, the process still exits nonzero, without a fabricated
JSON success. **Start + finish with zero inputs returns only ready**, not an
invented inventory or empty-vault claim.

Frames are at most 64 KiB; the queue holds at most eight frames. A run accepts
at most 10,000 inputs and emits at most 16 MiB total, with a 32 KiB single-frame
ceiling. IDs are bounded to 128 ASCII alphanumeric/`._:-` characters. Each
`input_id` must be unique within the run; a run-scoped set, bounded by the
10,000-input ceiling, rejects a duplicate with fatal `PROTOCOL_ERROR` before
its second parse or emission. The first successful completion is retained
exactly once; the duplicate gets no second completion. Malformed or oversized
commands are reported generically, never echoed. Cancellation is
sticky for the run; the reader signals it independently of active parsing.
Only one start is allowed per worker process. An output ceiling terminates
instead of emitting a truncated JSON frame.

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"inventory","config":{"maxInputBytes":17179869184}}
{"type":"input","input_id":"file-1","staged_path":"/controlled-staging/1","metadata":{"source_path":"/evidence/vault.kdbx","size":123456}}
{"type":"finish"}
```

## Synthetic verification (not executed by the implementing worker)

The tests construct actual binary outer-header layouts, **not complete valid
encrypted databases**. They exercise KDBX 3/4 framing, KDB1 signature-only and
PWS3 minimum-length positives; misleading extensions; unrelated/candidate-only
formats; truncation, duplicates, invalid/overflowing lengths, unknown versions
and fields; metadata sizes, strict prefix markers and unknown counts;
public-output secret sentinels; final symlink rejection; cancellation;
output/frame bounds; and a 1 GiB sparse fixture proving the actual file parser
reads only 64 KiB.

`tests/process.rs` launches the actual built executable with the exact
coordinator start config `{"maxInputBytes":17179869184}` for unmarked/prefix
positive results, plus lowered-cap failures for actual and original logical
sizes, a valid 1-byte candidate, and strict configuration type/range/unknown-key
rejection. A duplicate-ID executable regression uses a missing second staged
path to prove the fatal duplicate guard precedes parsing, while preserving
only the first artifact/completion. Fatal-marker, parse-failure and cancellation
regressions assert nonzero exit and no failed-input completion. A generated
16 MiB output-budget regression explicitly asserts all its input IDs are unique
and reaches the final tentative artifact with at most one byte remaining:
neither its completion nor an error diagnostic fits, and the actual process
must still fail nonzero. Only earlier successful inputs may have completion
frames.

The Python check validates real executable output against Draft 2020-12 schemas
and verifies forbidden attributes/true extraction flags are rejected. It uses
only synthetic temporary inputs and an already installed `jsonschema` module.
No downloads or live-evidence fixtures are required.

Parent-run commands from this package directory (none claimed successful here).
Preserve the existing parent-generated `Cargo.lock`; these commands use it:

```bash
cargo fmt --all
cargo fmt --all -- --check
cargo test --offline --locked --all-targets
cargo clippy --offline --locked --all-targets -- -D warnings
cargo build --offline --locked --all-targets
python3 tests/check_schemas.py --binary target/debug/postmortem-password-vault-inventory
```

The parent owns `Cargo.lock`, test/build/schema execution and any repository-wide
registration. The implementing worker does not edit the parent-generated lockfile. This package changes no API, App or workspace
files.

## Public references

- KeePass official KDBX specification (signature, LE version, version-dependent
  outer fields and end marker): <https://keepass.info/help/kb/kdbx.html>
- KeePass official repair guidance (format-identification context):
  <https://keepass.info/help/base/repair.html>
- Password Safe V3 format, upstream specification (fixed layout; the tag is not
  cryptographic proof): <https://github.com/pwsafe/pwsafe/blob/master/docs/formatV3.txt>
  and <https://raw.githubusercontent.com/pwsafe/pwsafe/master/docs/formatV3.txt>.
  The parent independently confirmed the 152-byte layout from this public spec;
  the implementing worker performed no network operations.
- 1Password OPVault design (location context only; this implementation does not
  validate its internals): <https://support.1password.com/opvault-design/>
- 1Password unencrypted export format (candidate identification is **not** an
  encryption claim): <https://support.1password.com/1pux-format/>
