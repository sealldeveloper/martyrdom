# Linux Logs and Login Accounting

`org.postmortem.linux.logs` is a bounded, cancellable, network-free file-mode technique for Linux text logs and glibc login-accounting databases. Its executable is `postmortem-linux-logs`.

## Evidence covered

| Input | Output | Interpretation |
|---|---|---|
| `/var/log/auth.log*`, `/var/log/secure*` | `os.authentication_event`, `os.system_log_event` | SSH/PAM session and authentication outcomes, sudo command observations, and unclassified authentication-log records. |
| `/var/log/syslog*`, `/var/log/messages*` | `os.system_log_event` | Syslog envelope, service/PID, host, message, and raw timestamp. |
| `/var/log/audit/audit.log*` | `os.audit_event` | Bounded Linux Audit key/value records. Quoted values remain evidence; no syscall-number interpretation is guessed. |
| `/var/log/{apt/history,pacman,dnf,dnf.rpm,apk}.log*` | `linux.package_activity` | One package per recorded action (`install`, `update`, `remove`), with manager and resulting or removed version. Supports ALPM, DNF RPM transaction rows and timestamped apk progress rows, not databases. Package command lines and free text are skipped. |
| `/var/log/dpkg.log*` | `os.package_transaction` | One artifact per recognized dpkg row. Changes carry manager, package, normalized action, original action (`action_raw`) and version. Status and startup are distinct records. |
| `/var/log/wtmp*`, `/var/log/btmp*`, `/run/utmp` | `os.login_session` | glibc 384-byte accounting records: boot, login, logout, runlevel, and failed-login observations. |

Plain and gzip-compressed numbered rotations are accepted. Gzip content is streamed and bounded by `maxDecodedBytes`; it is never expanded beside evidence. `.xz`, `.zst`, and journal files are not guessed or shell-decompressed.

Shell histories remain owned by `org.postmortem.linux.system`. This technique does not duplicate them because standalone history rows do not establish a login-session boundary.

## Timestamp honesty

- Linux Audit and utmp-family timestamps are Unix epoch values and are normalized to UTC.
- RFC 3339 syslog timestamps carrying an explicit offset are normalized to UTC.
- Traditional RFC 3164 syslog timestamps contain neither year nor timezone. They remain raw and the top-level `timestamp` is omitted unless both `syslogYear` and `timezoneOffsetMinutes` are supplied.
- Package timestamps without offsets remain raw unless `timezoneOffsetMinutes` is supplied. APT uses transaction `Start-Date` with separate timestamp and action line provenance. Logs reflect reported activity, not verification of success; apt and dpkg can independently report the same change.
- Configuration assumptions are explicitly labelled in `timestamp_basis`; they are never presented as source-native facts.

## Authentication analysis boundary

A high-confidence `analysis.repeated_authentication_failures` row is emitted only when one source address has at least `repeatedFailureThreshold` structured failures in one input (default 5). The claim is deliberately narrow: repeated failures occurred. It does **not** claim malicious intent, brute-force success, or compromise.

## Binary accounting boundary

The built-in parser supports the standard glibc 384-byte little-endian `utmp` record layout used by the supplied x86/x86-64 CTF evidence. Every record has an exact index and fixed record coordinates. `btmp` USER_PROCESS rows are labelled failed logins because that is the database's defined semantics. Login and logout rows are not paired across separate inputs or guessed into durations. Implausible record types and trailing partial records produce warnings.

## Data sensitivity

Authentication messages, audit fields, sudo commands, usernames, hosts, terminal identifiers, and remote addresses are preserved as restricted/private forensic evidence. This technique does not redact source evidence. Export and sharing controls must treat its artifacts accordingly.

## Limits and cancellation

Configuration keys are:

- `maxInputBytes` (compressed/on-disk bytes per input)
- `maxDecodedBytes` (streamed decoded bytes per text input)
- `maxTotalInputBytes`
- `maxArtifacts`
- `maxRecords`
- `maxTextBytes` (maximum decoded line length)
- `progressInterval`
- `syslogYear`
- `timezoneOffsetMinutes`
- `repeatedFailureThreshold`

All configurable limits have hard ceilings. Inputs must be regular non-symlink files. Text logs are streamed one line at a time; accounting files are streamed one fixed record at a time. Cancellation is checked between records and before emission.

Resource exhaustion (input/decoded/text/record/artifact/output limits), cancellation, and I/O failures are fatal: the protocol emits a non-recoverable error and exits unsuccessfully, without reporting a successful completed input. Partial artifacts remain non-current; a prior successful result set is preserved. Unsupported formats and malformed evidence still produce explicit recoverable warnings.

The coordinator honors the manifest's 512 MiB cumulative output budget (rather than silently reducing it to 64 MiB), under a 1 GiB coordinator ceiling. Individual frames remain capped at 4 MiB. Its two-frame protocol queue applies backpressure, and artifact buffers flush at either the configured row limit or an 8 MiB serialized-byte threshold. These are independent controls: increasing the total output allowance does not permit buffering the entire stream in memory.

## Selectors

All image selectors are path-aware and limited to Linux log locations. Explicit standalone evidence is supported only by tightly depth-bounded source-root selectors. Rotated prefixes are never globally basename-only, avoiding collisions such as application `messages.json` files.

## Validation

```bash
./scripts/release-validate.sh
```

Set `POSTMORTEM_LINUX_LOGS_CORPUS` to a directory containing extracted supported log files for optional read-only corpus validation. The repository implementation was also exercised read-only against:

- `~/Documents/CTFs/24-ASDCTF/DFIRnixmalchal/uploads/auto/var/log/auth.log`
- `~/Documents/CTFs/24-ASDCTF/DFIRnixmalchal/uploads/auto/var/log/wtmp`
- `~/Documents/CTFs/25-knight/backdoorfile/var/log/wtmp`
- `~/Documents/CTFs/25-knight/backdoorfile/var/log/btmp`

Systemd journal ingestion is intentionally excluded: journal files require a separate format-specific parser rather than string carving or an untrusted shell adapter.
