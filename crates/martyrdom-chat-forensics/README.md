# Offline chat forensics core — source implementation, not validation claim

Shared Rust parser/protocol engine for five **opt-in**, network-disabled technique
wrappers: `org.martyrdom.chat.{slack,signal,telegram,discord,teams}`. The wrapper
executables/packages are `martyrdom-<service>-artifacts`. No selectable aggregate
technique is provided. The optional core executable accepts exactly one service
argument and otherwise uses the same stdin/stdout protocol.

This code has **not been compiled or tested by its authoring worker**. Only fake
synthetic fixtures were written; no private corpus, account, browser, source disk,
credential, session, network endpoint, or live evidence was accessed. This package
now lives at `crates/martyrdom-chat-forensics`; all wrapper path dependencies
target that final path. Parent must regenerate locks offline and run the acceptance
commands below before claiming any result. Nothing edits existing source/workspace/API/UI.

## Support matrix (Linux, macOS, Windows; staged directory or disk-image files)

| Service / exact admitted format | Implemented observations | Explicit exclusions |
| --- | --- | --- |
| Slack standard export `<channel>/YYYY-MM-DD.json` array, `type: message` | Raw original post `ts`, `thread_ts`, sender, plain text, subtype, edited timestamp, reactions (name/count/user IDs); changed/deleted envelopes yield nested current/previous observations or a bodyless deletion reference, not an envelope-as-post; file/source-link references | No Slack cache, API, workspace/account session, HTML execution, deleted-message recovery, or attachment binaries |
| Slack `users.json`; `channels.json`, `groups.json`, `dms.json`, `mpims.json` arrays | Explicit contact fields and conversation IDs/names/member IDs | No arbitrary profile fields, auth/config data or companion lookups |
| Telegram Desktop `result.json` full `chats.list` or single `{name,type,id,messages}` | Ordered string/entity-text joining; lossless IDs, `date`, `date_unixtime`, sender, reply, edited timestamp, file/photo relative references; full-export contacts if supplied | No tdata session/auth-key decoding, native cache parsing, attachment reading or downloads |
| Telegram `tdata/.../{map0,map1,maps}` beginning `TDF$` | `unsupported` inventory with `header_only_not_decoded` reason | A prefix, even followed by 24 or more bytes, does not validate an envelope or prove encryption. Integrity, payload type and encryption remain unknown; no key files selected or payload/session/message parsing |
| Discord account data package `channel.json`, `messages.json` (`ID`, `Timestamp`, `Contents`, `Attachments`) | Per-channel metadata, recipient ID/display fields if structured, owner-sent messages and sanitized attachment links | **Only account-owner-sent messages**, not other-party/full-conversation data; no Discord cache/LevelDB/token-store parsing |
| Discord historical `messages.csv` | Exact four-column header `ID,Timestamp,Contents,Attachments`, real CSV quoting/embedded newlines; raw IDs/timestamps | No arbitrary CSV column guessing; attachment strings split on whitespace, so space-containing unencoded references are not supported |
| Signal already-readable SQLite main DB (`db.sqlite` or `signal.sqlite`) | Exact ordinary `messages` and `conversations` tables; allowlisted current aliases include `conversationId`/`conversation_id`, `sent_at`/`sentAt`/`timestamp`, `received_at`/`receivedAt`/`received_at_ms`, and `type`/`messageType`; conversations require `id,json` | **No SQLCipher decryption or key/config extraction.** No WAL/SHM or implicit/declared companions. Immutable main-file view may omit uncheckpointed rows; no claims of completeness |
| Signal non-SQLite/opaque named store | `unsupported` with reason `opaque_not_decrypted`, no message count | Does not infer encryption merely from filename or opaque bytes; does not call zero messages a successful extraction |
| Teams Graph `chatMessage` `{value:[...]}` JSON | Requires Graph metadata-context proof or nonempty strong `chatMessage` shape with `chatId`/`@odata.type`; required `id,createdDateTime,from,body.content,body.contentType`; sender, conversation, edited/deleted/reply metadata and attachment URLs | No generic-JSON-as-Teams heuristic, pagination fetches, personal `conversation.messageList`, HTML renderer, native Teams cache/IndexedDB/LevelDB parsing |

Supported Telegram chat types: `personal_chat`, `private_group`,
`private_supergroup`, `public_supergroup`, `public_channel`, `private_channel`,
`saved_messages`, `bot_chat`. Unknown types fail explicitly, not a guessed parse.

Signal is deliberately a narrow documented readable-schema subset, not a claim
that every historical/current Signal schema is supported. Plain SQLite with a
different schema produces an explicit unsupported store. SQLite header plus
malformed structure is fatal. REAL/BLOB IDs/fields are not coerced into plaintext.

## Output contract and safe display

Exact strict JSON schema: [`schemas/chat-artifact.v1.json`](schemas/chat-artifact.v1.json).
The five output types are `chat.message`, `chat.conversation`, `chat.contact`,
`chat.attachment`, and `chat.store`; category `communications`, sensitivity
`private`. Every observation carries `schema_version: "1"`, `service`,
`source_file`, required `source_kind`, `record_locator`, and parser/format/locator
provenance with a matching required `sourceKind`.

IDs are strings, including JSON integers greater than 2^53. Unknown fields,
object metadata, arbitrary JSON blobs, SQL columns, auth/config/session/key/token
fields, attachment hashes and embedded content are never copied wholesale.
Raw timestamps are strings; normalized top-level UTC timestamps are added only
for interpretable RFC3339 or explicit Unix seconds/decimal-seconds/milliseconds.
Timezone-less export dates stay raw. `timestamp_text` preserves Telegram's
parallel date display; Signal `received_timestamp_raw` preserves received-at.

Display provenance is explicitly labelled in **every artifact**, including stores:
`attributes.source_kind` and `provenance.sourceKind` are the same enum value.
`coordinator_source_path` labels a string from `metadata.source_path`;
`legacy_source_path` labels a string from legacy `metadata.sourcePath` when the
preferred field is absent; `staged_input` labels the supplied staging-file path.
These are path-selection labels, not independent verification that a displayed
path is the original evidence location. Standalone use does not require metadata:
it remains supported with an honestly labelled staged path. Existing branch
precedence and slash normalization are unchanged. In particular, a present
non-string `source_path` still blocks a valid legacy alias and falls back to
`staged_input`. Alias/staging paths never create directory conversation keys or
platform IDs; only explicit `source_path` supplies directory association.

**All body/name/path strings are untrusted text.** Slack/Discord markup is plain
text. Teams HTML is an inert string marked `content_format: untrusted_html_text`;
render it using a text widget/escaped text, never `innerHTML`/active HTML. No HTML
parser, script engine, URL opener or renderer is used here.

Attachment artifacts always have `recovered: false`: **a link/reference is not a
locally recovered file**. Only HTTP(S) remote links or clean relative path strings
are retained. URL userinfo, query and fragment are stripped; relative traversal,
absolute/drive/UNC/file/javascript references, empty/dot components, controls,
percent-encoded paths and query/fragment-bearing relative references are omitted
with an explicit warning. References are never opened, fetched or joined to a
root. URL path components are descriptive and may still be sensitive; do not
turn them into active external links automatically.

Slack daily exports and Discord message files do not intrinsically provide a
conversation ID in each row. Only an explicitly supplied `metadata.source_path`
can contribute directory context. `conversation_key` equals its enclosing
`source_directory`, `conversation_key_kind` is `export_directory`, and
`conversation_name` is that directory's label. These four fields are a descriptive
export association, **not a platform conversation ID**. They are never derived
from `staged_path`, an ambient temporary directory, or a `sourcePath` alias.
`conversation_id` is separate: Slack uses explicit message `channel`/`channel_id`
or reference-file IDs; Discord uses explicit `channel.json.id` or the known
numeric `c<ID>` export-directory convention from explicit `source_path`. There is
no implicit companion/reference-file join. Directory context also accompanies
attachment references without turning a folder label into an identifier.

Slack `message_changed`/`message_deleted` outer envelopes are not ordinary posts.
Nested observations retain the nested message's original `ts` as `message_id`
and `timestamp_raw`; `event_type`, `event_timestamp_raw` and its explicit format
carry the envelope's event time (`event_ts`, otherwise outer `ts`). Deletion time
is additionally labelled `deletion_timestamp_raw`/`deletion_timestamp_format`,
never substituted for a post time. A deletion with only `deleted_ts` becomes
`message_type: deletion_reference`: a known message ID, deletion metadata and
locator, but **no body, sender, original post timestamp or normalized post time**.
Message counts count emitted observations, including deletion references and
exported versions, not unique posts or recovered/deleted-message completeness.
Teams conversation locators identify the observed `chatId` or
`channelIdentity.channelId` field exactly.

`chat.store.state` is `parsed`, `unsupported` or `unrecognized`. Only `parsed` includes `message_count`. Missing staged files and
unsupported schemas have a reason and never imply no chats existed. A run with
zero inputs emits only `ready` and exits cleanly: it does not invent an input ID,
absence artifact, or per-input completion. Generic Teams JSON gets `unrecognized`.
Malformed admitted supported input is fatal, including after partial artifacts:
nonrecoverable `error`, nonzero process exit, **no complete frame for that input**.
Any prior artifact frames are partial, not a successful complete extraction.
Input identities are unique per protocol invocation. A repeated `input_id` is
fatal before the second parse; a prior complete may appear exactly once, never a
second successful completion for the reused identity.

## Read-only boundary and hard limits

Only `input.staged_path` is opened. `metadata.source_path` is provenance, not a
filesystem authority. No directory enumeration, global glob, root traversal,
external resources, environment-based parser configuration, session/password/key
extraction, implicit sibling open, or companion open exists. Unsupported basenames
are inventoried without reading content. Input paths with parent traversal, root
paths, symlink/reparse leaves or ancestors, remote/device Windows namespaces,
and nonregular handles are rejected. Supply a real canonical staging location
(e.g. `/private/var/...`, not macOS's `/var` symlink alias).
Unix walks pinned directory handles with `openat(O_NOFOLLOW)`; Windows pins
non-reparse ancestors without write/delete sharing before opening the leaf with
`OPEN_REPARSE_POINT`. Platform behavior still requires parent CI verification.

Readable Signal input is parsed directly from a pinned, no-follow regular-file
handle. Unix gives SQLite the pinned `/proc/self/fd` or `/dev/fd` identity;
Windows retains a handle that denies write/delete sharing. SQLite opens it with
`mode=ro&immutable=1`, `query_only`, `trusted_schema=OFF`, integrity/page checks
(signed values require positive page count, a valid power-of-two page size and
checked multiplication against the byte budget), expression/column/length
limits, and a VM progress-handler cancellation/deadline. Immutable mode ignores
journals, so undeclared WAL/SHM files are never opened. Geometry/identity is
checked again after parsing. Original evidence is never opened writable.

Defaults and hard maxima (config may only **lower**, except deadline up to 120s):

- Path-backed Signal SQLite: 8 GiB per input and aggregate invocation. Buffered
  JSON, CSV, log, opaque-store and metadata inputs remain capped at 32 MiB;
  128 inputs per invocation.
- 100,000 aggregate semantic records (includes messages, conversations, contacts,
  reactions, text segments and attachment references); 300,000 artifacts/input.
- 64 levels JSON nesting (lexically checked before JSON allocation); 2,000,000
  JSON string/container nodes; 64 KiB UTF-8 per decoded string/CSV/SQLite field
  and joined message body. No lossy UTF-8 or silent truncation.
- 128 MiB output hard ceiling. Configured output-data budget excludes one bounded
  2 KiB fatal-error control reserve; default data ceiling is 128 MiB minus 2 KiB.
- NDJSON input frames at most 256 KiB; bounded 32-command queue. Overflow fails
  closed; cancellation bypasses the queue and is checked during reads, record
  loops, SQLite progress, output and completion boundaries.
- 30s parser deadline per input, configurable to 120s; requested external sandbox
  limits 512 MiB memory / 120s worker timeout / no network. These are requests,
  not measured performance assurances. Stdin waiting uses the coordinator timeout.

Config allowlist: `maxInputBytes`, `maxTotalInputBytes`, `maxRecords`,
`maxOutputBytes`, `deadlineMs`. Unknown keys or invalid limits are fatal. Runtime
limits apply per invocation; the coordinator may split a source into invocations.
Selectors are basename/prefix + bounded source-root depth (<=16), or basename +
service-specific path. These packages are not on the existing trusted-browser
auto-enable list; parent must keep all five default-off.

## Synthetic acceptance (parent runner only; not executed here)

From repository root (the package is already in its final location):

```bash
export CARGO_TARGET_DIR="$PWD/target/chat-forensics"
export MARTYRDOM_CHAT_BIN_DIR="$CARGO_TARGET_DIR/debug"
cargo generate-lockfile --offline --manifest-path crates/martyrdom-chat-forensics/Cargo.toml
for service in slack signal telegram discord teams; do
  cargo generate-lockfile --offline --manifest-path "techniques/$service-artifacts/Cargo.toml"
  cargo build --offline --locked --manifest-path "techniques/$service-artifacts/Cargo.toml"
done
cargo test --offline --locked --manifest-path crates/martyrdom-chat-forensics/Cargo.toml
# Full strict-schema process validation, when jsonschema is already installed:
python3 crates/martyrdom-chat-forensics/tests/validate_process_schema.py --bin-dir "$MARTYRDOM_CHAT_BIN_DIR"
```

Run formatting and platform CI as appropriate; no PASS claims precede execution.
`tests/wrappers.rs` starts **each actual wrapper executable**, not parser mocks,
for every listed supported JSON/reference/CSV dialect and synthetic readable
Signal SQLite. `tests/protocol.rs` starts the core process to exercise partial
fatal output, output/row/byte/depth/string limits, cancellation, queue overflow,
misleading JSON, malformed SQLite, opaque/TDF inventory, ignored companions,
symlinks and unsafe references. `tests/contract.rs` checks strict emitted field
allowlists against the shipped schema and narrow selectors.
`tests/review_regressions.rs` starts actual processes for directory-vs-platform
identity, absent source metadata, Slack edit/delete envelopes, duplicate input
IDs, TDF header-only inventory and exact Teams field provenance.
`tests/source_provenance.rs` checks all three actual-process provenance modes,
preferred-field precedence, invalid-authoritative-field fallback and the absence
of conversation associations from legacy/staged paths. The optional
`validate_process_schema.py` runs every actual wrapper on synthetic fixtures,
validates full draft-2020-12 schemas and rejects mutated unknown fields,
incomplete directory context, missing/mismatched source-kind labels and fabricated
deletion-reference post fields.
None of these is a substitute for cross-tool/private-corpus validation.
Fixtures contain fake text only; five forbidden auth/password/key/token/hash
sentinels must never appear in any emitted frame. Parent should additionally
validate manifests with existing tooling and all output with the shipped 2020-12
schema, then integrate catalog/UI independently.

No Cargo lockfiles were generated by this worker; it was explicitly forbidden
from running commands, builds, tests, or evidence operations.

## References (specifications supplied to the task; not fetched in this session)

- Slack standard export layout and attachment-link limitation:
  https://slack.com/help/articles/220556107-How-to-read-Slack-data-exports
- Telegram Desktop JSON export shape: https://core.telegram.org/import-export
- Discord owner-sent data-package scope/layout:
  https://support.discord.com/hc/en-us/articles/360004957991-Your-Discord-Data-Package
- Signal readable schema reference (a moving upstream reference, not schema certification):
  https://raw.githubusercontent.com/signalapp/Signal-Desktop/main/DATABASE_SCHEMA.md
- Microsoft Graph chatMessage fields:
  https://learn.microsoft.com/en-us/graph/api/resources/chatmessage?view=graph-rest-1.0
- Telegram Desktop source for envelope format context:
  https://github.com/telegramdesktop/tdesktop/tree/dev/Telegram/SourceFiles/storage
