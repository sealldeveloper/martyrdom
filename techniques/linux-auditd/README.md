# Linux Auditd Log Parser (`org.martyrdom.linux.auditd`)

Standalone, opt-in Martyrdom forensic technique package for streaming, parsing, and correlating Linux `auditd` logs (`audit.log`, `audit.log.*`) into normalized `linux.audit_event` artifacts.

## Evidence Sources

- `**/audit/audit.log` and rotated `**/audit/audit.log.*` (e.g. `/var/log/audit/audit.log`, `/var/log/audit/audit.log.1`)
- Standalone `audit.log` and `audit.log.*` files within source root depth 3

## Features

- **Bounded Streaming & Correlation**: Reads line-by-line with bounded line length (`<= 128 KiB`), bounded total emitted events (`<= 100,000`), and a bounded sliding window of open `(node, epoch_sec, millis, serial)` event groups (default `4,096`), flushing deterministically on `EOE`, window eviction, or EOF.
- **Multi-line Record Correlation**: Combines `SYSCALL`, `EXECVE`, `PROCTITLE`, `CWD`, `PATH`, `SOCKADDR`, `AVC`, `BPF`, `CONFIG_CHANGE`, `USER_*`, `CRED_*`, `SERVICE_*`, `ADD_USER`, `DEL_USER`, `ANOM_*`, and `EOE`.
- **Forensic Enrichments**:
  - Reconstructs `command_line` from `EXECVE` (`a0`, `a1`, ..., including split `aN_len`/`aN[0]`/`aN[1]` hex-encoded chunks), `USER_CMD` `cmd=...`, or NUL-separated hex `PROCTITLE`.
  - Decodes `SOCKADDR` `saddr=<hex>` binary structures for `AF_INET`, `AF_INET6`, `AF_UNIX`, and `AF_NETLINK`.
  - Resolves `arch` (`x86_64`, `aarch64`, `i386`, etc.) and common Linux syscall numbers to canonical names.
  - Normalizes `audit(epoch.ms:serial)` timestamps to RFC 3339 UTC.
  - Marks `auid=4294967295` (`-1`) as unset (`auid: null`, `auid_unset: true`).

## Outputs

- `linux.audit_event` (`category: "system"`, `sensitivity: "private"`)

## Configuration (`start.config`)

Strict allowlist:
- `maxInputBytes` (default 256 MiB, max 1 GiB)
- `maxEvents` (default 100,000, max 100,000)
- `maxOpenGroups` (default 4,096, max 16,384)
- `maxLineBytes` (default 128 KiB, max 128 KiB)

## Limitations

- Operates offline on uncompressed plain-text audit logs (`auditd` rotates logs uncompressed by default).
- Rejects symlinks and non-regular files.
- Protocol stdout output is capped at 64 MiB.
