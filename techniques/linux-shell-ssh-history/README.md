# Linux shell/REPL history and SSH trust/config (`org.martyrdom.linux.shell-history`)

Opt-in, offline forensic parser for Linux and Unix shell/REPL history files and OpenSSH trust and client configuration artifacts.

## Evidence sources

### Shell and REPL histories (`linux.shell_history`)

- **Bash** (`.bash_history`): optional `#<unix_epoch>` timestamp header lines paired with following commands, line numbers, and username inferred from `/home/<user>/...`, `/root/...`, or `/Users/<user>/...`.
- **Zsh** (`.zsh_history`, `zsh_history`): extended `: <epoch>:<elapsed_sec>;<cmd>` entries, plain entries, backslash multi-line continuations, and Zsh metafied byte decoding (`0x83` followed by `byte ^ 0x20`) prior to UTF-8 conversion.
- **Fish** (`fish_history`): YAML-like `- cmd:`, `when:`, and `paths:` entries with single-pass unescaping of `\n` and `\\`.
- **Python** (`.python_history`), **PostgreSQL** (`.psql_history`), **SQLite** (`.sqlite_history`): line-oriented command histories (including libedit `_HiStOrY_V2_` octal decoding when present).
- **MySQL** (`.mysql_history`): libedit `_HiStOrY_V2_` octal escape decoding (`\040`, `\012`, `\134`, and multi-byte UTF-8 octal sequences).
- **Less** (`.lesshst`): `.search` and `.shell` sections.
- **Vim** (`.viminfo`): `:command` history, `/search` history, and `>` file marks (with timestamps when present).

Commands are bounded to at most 16 KiB on valid UTF-8 boundaries and preserved verbatim while `has_potential_secret` flags likely inline credentials or tokens for triage.

### SSH trust and configuration (`linux.ssh_trust`)

- **`known_hosts`**: standard entries, `@cert-authority` and `@revoked` markers, OpenSSH hashed host detection (`|1|<salt>|<hmac>`), `key_type`, OpenSSH-standard `SHA256:<base64_no_pad>` fingerprint, and optional comment.
- **`authorized_keys` / `authorized_keys2`**: quote-aware parsing of leading key options (`command="..."`, `from="..."`, `no-pty`, `restrict`, etc.), `forced_command` and `from_restriction` indicators, `key_type`, `SHA256:<base64_no_pad>` fingerprint, and comment.
- **`.ssh/config`**: `Host` and `Match` blocks extracting `host_patterns`, `hostname`, `ssh_user`, `port`, `identity_files`, `proxy_jump`, `proxy_command`, `local_forwards`, `remote_forwards`, `dynamic_forwards`, `forward_agent`, and unified `port_forwards`.

## Configuration (`start.config`)

Strict allowlist:

- `maxInputBytes` (default 64 MiB, max 64 MiB)
- `maxRecords` (default 50,000, max 200,000)
- `maxLineBytes` (default 64 KiB, max 1 MiB)

## Limitations

- Operates strictly offline on staged regular files (symlinks and non-regular files are rejected).
- Hashed `known_hosts` entries (`|1|...`) are flagged and preserved verbatim; offline hostname cracking is not performed.
- Does not parse private SSH keys (handled separately by `org.martyrdom.crypto.ssh-pgp-keys`).
