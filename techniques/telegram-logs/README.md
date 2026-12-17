# Telegram Desktop main-log lifecycle markers (opt-in)

`org.martyrdom.chat.telegram-logs` reads only the **plaintext main**
`Users/<user>/AppData/Roaming/Telegram Desktop/log.txt` collected from an
acquired Windows user profile. Image-relative, POSIX-absolute, and native
Windows drive-rooted source paths are accepted; arbitrary nested matches,
portable Telegram installations, `log_start*.txt`, `DebugLogs`, `tdata`,
Downloads and chats are **not** parsed. It supplements the separate
`telegram-artifacts` technique (JSON export / opaque tdata presence only).
The manifest's loose selector is an early candidate filter; the worker
**rejects non-exact user-profile source paths before opening staged bytes**.
A matching path is not proof of application authorship: acquisition provenance
must be independently verified, and plaintext logs can be spoofed.

From a file with entirely valid `[YYYY.MM.DD HH:MM:SS] message` lines and
**both** a `Launched version: ` line and an exact `Logs started` line, it emits
only three allowlisted lifecycle marker kinds: `launch`, `logs_started`, and
`logging_moved` (a bounded form of the first-party fixed message).
Each private `chat.telegram_log_lifecycle` artifact has only `event_kind`,
`local_clock` in the source's unzoned notation, the static
`device_local_without_timezone` clock basis, original source path and 1-based
line number provenance. **No `timestamp` is emitted:** Telegram writes device
local time; no timezone offset was recovered, so it is not a UTC instant.
The provenance source pathname can contain the Windows username and is
sensitive. **No log message body** (including usernames, paths found in the
body, command-line arguments, authentication material, chat content or version
strings) is emitted. Event markers are evidence of log text, not proof of a
successful message delivery, login, current session, or complete activity.
Startup-incomplete, truncated, nonconforming and other-version logs may be
excluded. The main log may be absent despite use (especially portable installs).

[First-party `tdesktop` `Telegram/SourceFiles/logs.cpp`](https://github.com/telegramdesktop/tdesktop/blob/dfb6feeb3d4fcfd7f956c89ab9b2519ae01eeea3/Telegram/SourceFiles/logs.cpp),
revision `dfb6feeb3d4fcfd7f956c89ab9b2519ae01eeea3`, SHA-256
`7ada87a5de067c12137d8e1c9e127fec0ca72992776b56f76e570c90ba856d9c`,
defines `_logsFilePath(LogDataMain)` as working-directory `log.txt`, pre-instance
`log_start0..9.txt`, and `writeMain`'s local-time line format. The source is
GPL-3.0; no upstream code has been copied. At KapeFiles pinned revision
[`454c95aa23cff83f8a568589a6207b53e3b55f8b`](https://github.com/EricZimmerman/KapeFiles/blob/454c95aa23cff83f8a568589a6207b53e3b55f8b/Targets/Apps/Telegram.tkape),
`Targets/Apps/Telegram.tkape` SHA-256
`ab37126c2dc7d20d33a9b5d64158c9b268783d41e770fd4d3254d80d5ad57c27`
collects broad Telegram Roaming and Downloads content. This is a **partial**
parser mapping of that target, not complete Telegram coverage. KAPE is never
executed by this worker.

## Limits and verification

- At most **1 MiB** staged file, **10,000** lines, **8 KiB** per line,
  **512** lifecycle records and **2 MiB** JSONL output. Entire file, dates,
  mandatory marker pair and limits validate **before any artifact emission**;
  invalid files fail without a partial timeline. An output or cancellation
  failure during emission can leave previously emitted records, never a
  successful completion frame. Errors and warnings are static, never include
  file bodies, paths or JSON request text.
- No companions/materialization, network access, string-map decoding, or
  `tdata` reads. `maxInputBytes` can only lower the hard cap. Declared metadata
  size must equal the staged file. Bounded JSONL input/output and cancellation
  checks are used. Unix final component `O_NOFOLLOW | O_NONBLOCK` and file
  identity checks. Windows **before staged metadata/open** accepts only absolute
  DOS-letter paths, rejects UNC/device namespaces, ADS and traversal, checks
  `QueryDosDeviceW` for a direct local-volume mapping and `GetDriveTypeW` for a
  fixed/removable (not mapped-network) drive. It then rejects reparse/junction
  ancestors, opens the final component no-follow, and compares volume/file
  indices. **Trusted coordinator-owned staging ancestors remain required**:
  separate checks cannot prevent a concurrent ancestor replacement or provide
  atomic Windows handle-relative containment. Native Windows build/runtime has
  **not** been verified on this Linux development host.
- Run `cargo test --offline --locked` here. For an opt-in real-format check,
  independently download the [public first-party issue #3658 attachment](https://github.com/telegramdesktop/tdesktop/files/1430745/log.txt)
  to a temporary location, verify its length **3,225 bytes** and SHA-256
  `484bbe2916c79ac57a7a58cee5c128a9b8efe935e93e7361f894a49682bfeea4`,
  then set `MARTYRDOM_TELEGRAM_LOG_FIXTURE=/path/to/log.txt` and rerun tests.
  The externally supplied log has 30 CRLF lines and validates three lifecycle
  events. It contains an uploader's personal pathname/user details; **do not
  commit, publish, or dump its contents**. Attribution/attachment license is
  uncertain; only the URL and digest are retained, not the bytes.

This original worker is Apache-2.0. `tdesktop` source is attributed, not
redistributed; KapeFiles target is referenced, not redistributed.
