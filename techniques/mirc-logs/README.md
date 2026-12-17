# mIRC historic session-start marker (opt-in)

`org.martyrdom.chat.mirc-logs` is a standalone `martyrdom.plugin/v1` offline,
read-only worker. It covers **one small fragment** of the pinned
[KapeFiles mIRC target](https://github.com/EricZimmerman/KapeFiles/blob/454c95aa23cff83f8a568589a6207b53e3b55f8b/Targets/Apps/mIRC.tkape):
`Targets/Apps/mIRC.tkape`, SHA-256
`7888665f1c0b63f043339dd46d2785a724d0bceb6dd73ab0a3e524940d5cf8e4`.
KAPE lists recursive Vista+ `Users/<user>/AppData/Roaming/mIRC/logs/` and XP
`Documents and Settings/<user>/Application Data/mIRC/logs/` collection roots;
it does not prescribe a filename, prove logs exist, or verify their authorship.
The worker is integrated with the native API and desktop as a default-off technique. Linux NativeCore end-to-end ingestion with the compiled worker passed; native Windows execution remains unverified.

The selector is a coarse `*.log` candidate filter. The worker itself demands
an **exact per-user original source path ending in one direct-child `.log`**
(no nested network folders, Downloads, UNC, device, ADS, traversal, or
lookalike paths), prior to staging I/O. It never follows an original source
path, reads a network location, or opens sibling files. This strict scope
intentionally misses valid alternate mIRC configurations and network
subfolders. The coordinator must supply the original `metadata.source_path`;
a staged filename, copied file, or metadata path alone cannot establish
application provenance.

The [first-party mIRC logging help](https://www.mirc.com/help/html/logging.html)
explains optional automatic logging, optional and configurable timestamps,
log-file trimming, date-stamped names, network subfolders, and a configurable
logs folder. [Time and date identifiers](https://www.mirc.com/help/html/time_date_identifiers.html)
document `$logstampfmt` but do **not** establish a timezone for a historical
`Session Start:` header. This narrow worker accepts only a complete, bounded,
ASCII historical format beginning with an optional single
blank line, a validated English `Session Start: Ddd Mmm dd HH:MM:SS YYYY`
header, and a `Session Ident:` line followed by only the observed historical
system/action/nick-prefixed lines. A final valid `Session Close:` may be
present but is not required. The *entire* file is checked before emitting
one private `chat.mirc_log_session` structural marker. Its `local_clock`
retains the source notation and `clock_basis` states that there is **no
known timezone**. There is no top-level `timestamp` or UTC conversion.
The session identifier, nicknames, participants, servers, messages, line
bodies, credentials, formatting and chat text are not copied to artifacts,
warnings or errors; provenance carries only a static redacted source label,
parser identity and line number (the coordinator's input ID binds the file).
The original source path can contain a private channel or username and is
not copied to the worker's JSONL artifact; the coordinator retains it in
authorized evidence metadata, while the desktop's mIRC projection hides it.
A source path and plaintext header can be spoofed; neither is proof of a
completed session, message delivery, entire conversation, or absence of
deleted/trimmed history.
Unsupported/custom timestamp formats, nonmatching first lines, non-ASCII
source and missing header/ident are **skipped with a warning**, not reported
as no activity. A malformed tail after a validated opening fails before
any artifact is emitted.

The independent [W3C working-group author's message](https://lists.w3.org/Archives/Public/public-webcgm-wg/2006Sep/0022.html)
explicitly identifies the linked [raw mIRC log](https://www.w3.org/Graphics/WebCGM/WG/Minutes/2006/08/31-webcgm-minutes.log).
It is 8,152 bytes, SHA-256
`d3b6ed1ff59882d409233ffaca36824bc87cc3ecfa65f5658d3bb80bcd67cfcf`,
140 CRLF lines; it includes one session start and ident but **no closing
marker or per-message timestamp prefixes**. Client version, configured
original Windows path and redistribution rights are unknown. It contains
identifiable real conversations: **never vendor, publish, or print its bytes**.
The optional test checks length and digest before parsing; its fabricated
`metadata.source_path` tests format only, not source-path provenance. Other
public IRC/XChat logs are not interchangeable evidence for mIRC.

## Limits and security

At most 1 MiB staged bytes, 10,000 lines, 8 KiB per line and **one event**;
`maxInputBytes` may lower the limit only. No partial materialization or
companions. Declared source size must equal staged size. The JSONL protocol
bounds input frames, pending commands and total output at 2 MiB; any failure
is static and cannot echo log content. On Unix, the final staged component is
opened `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, regular-file identity/size/times
are rechecked before and after the bounded read. On Windows, lexical absolute
DOS path, `QueryDosDeviceW` direct local-volume resolution, `GetDriveTypeW`
fixed/removable type and per-ancestor reparse checks precede metadata/open;
the file is opened reparse-point-aware and the reopened handle identity is
checked after reading. **This is not race-atomic ancestor containment**:
staging ancestors must remain coordinator-owned and trusted. Native Windows
build/runtime has not been verified; Linux-only tests do not prove it.

Run `cargo test --offline --locked --manifest-path techniques/mirc-logs/Cargo.toml`.
For the explicitly ignored real-format test, download the W3C URL
independently to a private temp file, then run
`MARTYRDOM_MIRC_LOG_FIXTURE=/absolute/private/path cargo test --offline --locked --manifest-path techniques/mirc-logs/Cargo.toml --test worker optional_w3c_author_attributed_real_log_is_hash_gated -- --ignored`.
The source code is Apache-2.0; no W3C or mIRC content is bundled.
