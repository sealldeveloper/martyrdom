# Explicit RFC 5322 header-only analysis

This is a **separate, opt-in technique**, `org.postmortem.email.headers`, implemented by shared library modules `src/headers.rs` and `src/headers_protocol.rs`. The tiny `../email-headers` Cargo package supplies only a dispatch executable/manifest. It is not a second MIME parser.

The existing `org.postmortem.email.parser` keeps its original manifest selectors, 128-MiB input ceiling, MIME/message limits, `ParseConfig`, parsing entry points and full-message/attachment output contracts. Oversized full-mode inputs still fail rather than silently becoming metadata-only. Existing normal-mode tests remain enabled. The new mode is not an undocumented `headerOnly` option: the new executable can emit **only `email.message_headers`**, and rejects unknown options such as `headerOnly:false` or `includeBodies:true`.

## App selection

Once the parent-managed application lifecycle has discovered the new package and its release executable, the existing analysis endpoint can explicitly select it without arbitrary configuration support:

```http
POST /cases/{case_id}/data-sources/{source_id}/analysis-runs
Content-Type: application/json

{"techniqueIds":["org.postmortem.email.headers"]}
```

**Parser versus coordinator:** the byte-prefix guarantee below belongs to this header parser and the standalone prefix validator. The existing application's coordinator may copy the **entire original EML, including body bytes, into controlled staging** before invoking the worker. That upstream copy can read the whole source and has its own timestamp/I/O behavior; this package does not change or attest staging. No end-to-end claim that app analysis never reads body bytes or preserves original atime is made. The worker itself neither parses nor hashes body bytes.

The manifest selects `.eml` files up to **256 MiB**, independently of normal email-parser's unchanged 128-MiB selectors. Its executable forces header-only behavior and accepts the coordinator's `maxInputBytes:268435456` as a source-size ceiling. It is opt-in through ordinary discovery policy; it is not automatically run when the full parser rejects a file. Selection/execution is not performed by this package or validation scripts. The current generic technique catalog may place a new unlisted identity in Other; result type remains distinct `email.message_headers` and does not count as `email.message`.

## Honest output contract

One successful input emits one schema-validated `email.message_headers` artifact with:

* `analysis_mode:headers_only`, `metadata_only:true`, `classification:sensitive_header_metadata_not_full_message_coverage`;
* bounded parsed From/To names and addresses, Subject, valid Date/raw Date and Message-ID when available;
* MIME 1.0 marker, a validated media type and recognized transfer-encoding label when available—**no MIME parameters/boundaries or attachment inspection**;
* source size, exact header/read-prefix byte counts, header field count, fixed allowlisted retained field names and omitted-field count;
* explicit `body_analysis` and `attachment_analysis` objects, both `status:not_performed`, `reason:header_only_mode`;
* `header_prefix_sha256`, honestly scoped to `exact_header_bytes_including_blank_separator`. There is **no whole-message hash, attachment hash or message/body size claim**.

Provenance identifies the caller's source path/object ID, shared parser implementation identity/version, byte offset **0**, exact header byte length including the blank separator, and 1-based physical line range including its separator line. The artifact contains no `message_sha256` field. Statistics report `header_records:1`, **`messages:0`, `attachments:0`** and actual read-prefix/source bytes. A header observation is not proof of full-body, MIME-part, message-integrity or attachment coverage; original body contents may be malformed, encrypted, huge or absent and are not examined.

Only From, To, Subject, Date, Message-ID, MIME-Version, Content-Type and Content-Transfer-Encoding are eligible for semantic parsing. Unknown values—including Authorization, OAuth/token headers, Received/DKIM/ARC and arbitrary custom fields—are **not copied into the semantic parser or output**. Unknown header names are not emitted either. The prefix digest includes all original header bytes, not just retained fields, but never body bytes. Output is `sensitive`: ordinary addresses, subjects, IDs and caller-supplied provenance can be identifying or contain arbitrary user content. This is an allowlist, not general-purpose secret detection or a claim that arbitrary Subject text is nonsecret.

Invalid/missing dates do not receive a guessed instant; `date_present` distinguishes an observed but invalid Date from absence. `date_raw` is the observed valid Date value with folding/whitespace normalized for display, not a byte-exact rendering; exact original bytes remain identified by the prefix span/hash. Header addresses/IDs are observations, not verified account ownership, a configured client account or authenticated sender identity. No server/account graph is inferred from a loose EML file.

## Bounds and safe access

| Dedicated config | Default / hard maximum |
|---|---:|
| `maxInputBytes` | 268,435,456 source bytes |
| `maxHeaderBytes` | 65,536 bytes including blank separator |
| `maxReadPrefixBytes` | 65,537 bytes (one header-limit sentinel) |
| `maxFieldBytes` | 4,096 raw bytes per unfolded field |
| `maxOutputBytes` | 131,072 serialized artifact bytes per input |

Positive integers only; unknown/wrong-typed/out-of-range config is rejected, not silently clamped. Public-library configuration is revalidated. Limits can only be reduced. Additionally: at most 256 fields, 998 physical bytes/line excluding LF or CRLF, 64 addresses per From/To field, 512 bytes/name, 320 bytes/address, 4,096 bytes/subject or raw valid Date, 1,024 bytes/Message-ID, 4,096-byte source/staged paths, 256-byte protocol input IDs, scalar bounded source-object IDs.

A mandatory Linux no-atime `openat` walk rejects every symlink component, `..`, nonregular files and companions. Final open is nonblocking and requires `O_NOATIME`; there is no ordinary-open fallback. Other platforms fail closed. Metadata is checked before reading and rechecked before emission for size/mtime changes; this does not establish forensic immutability or a full-source digest.

Source reading is **unbuffered, one byte at a time**. A valid EML stops exactly at its first blank header separator—no buffered prefetch of even the first body byte. On an oversized/missing separator, search reads no more than `min(maxReadPrefixBytes,maxHeaderBytes+1)` bytes; malformed inputs can therefore have a bounded uninterpreted prefix read, not body analysis. Cancellation is checked before open, each byte, after semantic parsing and before output. A generic reader test measures exact consumed bytes, including mid-read cancellation and the single sentinel boundary.

CRLF and LF headers are supported, but mixing them, bare CR/control characters, first-line folding, malformed names, duplicate retained singleton fields, empty/unknown-only headers, missing separator, overlong lines/fields and excess field counts fail closed. Folding is allowed only after a valid field. The semantic parser receives a bounded reconstructed allowlisted-header block through `mail-parser::MessageParser::parse_headers`; the full MIME/body parser is never invoked.

The dedicated protocol has a **64-KiB command-frame cap**, an **eight-command synchronous queue**, 128-KiB per-input artifact cap and **16-MiB entire-process output cap**, reserving 64 KiB from its artifact allowance for control/errors. Inputs can be pipelined only while stdout is drained concurrently. Backpressure does not discard commands. Cancellation is sticky once observed; a cancel behind unread/pipelined commands cannot overtake them and has no wall-clock observation guarantee. The supervising host may terminate a worker for immediate cancellation. Fixed error messages do not echo offending header text. Errors produce explicit partial completion; global output exhaustion can terminate nonzero and must never be interpreted as complete coverage.

## Verification

From `techniques/email-parser`:

```sh
cargo test --offline --locked
cd ../email-headers
cargo test --offline --locked
cargo build --release --offline --locked
cd ../email-parser
python3 scripts/validate_headers.py --binary ../email-headers/target/release/postmortem-email-headers
```

Local debug acceptance passed **23 shared-library/full-parser tests** (including all original full-parser tests) and **4 thin-dispatch tests**. The shared tests cover typed metadata and raw auth/token/boundary/body exclusion; sparse **150,364,310-byte** synthetic EML; source/header/read-prefix boundaries ±1 and exact 64-KiB header bounds; missing/empty/malformed/truncated/folded/duplicate headers; field/output limits; pre/mid-read cancellation; parent/leaf symlinks, FIFO and no-atime checks; and unchanged normal-mode output/selector limits. Dispatch tests cover app-shaped maxInputBytes, 96 eager inputs with concurrent stdout, explicit config/cancel/output failures and the separate manifest. Child tests use a 15-second failure deadline and 2-MiB capture cap.

The Python validator checks both manifest/config contracts, strict output schema (including negative checks), exact header span/line count/hash/source identity, separate zero full-message/attachment counts and pre/post source atime/metadata. It streams capped output with a 20-second child deadline and bounded cleanup. Optional original evidence verification is explicitly supplied and reports **counts only**:

```sh
python3 scripts/validate_headers.py --binary ../email-headers/target/release/postmortem-email-headers \
  --original /explicit/path/to/original.eml
```

In this **standalone validator**, independent verification and the worker read only the bounded original header prefix, separately; neither hashes or loads the entire source. This bypasses API staging and does not characterize the coordinator's separate whole-file copy. The file's actual body and attachments remain unanalysed. No network, authentication, decryption, credential extraction, API ingestion or database changes are performed.

### Observed original-prefix validation

A debug-build 0.1.0 validation of the explicitly supplied original `24-ISITDTUQuals/unexpected/challenge_description.eml` under the user's CTF corpus observed **150,364,310 source bytes** by metadata and **332 exact header bytes**. The independent validator and worker each consumed exactly 332 prefix bytes (664 combined userspace bytes in that verification), emitted **one header record, zero full-message records and zero analysed attachments**, retained **5 of 8 header fields** and omitted 3. Prefix-only hash, exact span/lines, source identity, strict schema and no-atime/stable-metadata checks passed. The standalone output was **1,787 framed bytes**, maximum frame **1,549 bytes**. No header values are published here. This is not a full-source hash, full-message parse or attachment/body coverage claim; release acceptance is separately performed by the parent with the commands above.
