# AI IDE and MCP desktop artifacts (`org.martyrdom.ai.ide-artifacts`)

Standalone, opt-in offline forensic technique for parsing modern AI coding IDE state and Model Context Protocol (MCP) desktop client artifacts:

1. **Cursor & Windsurf (`state.vscdb`)**:
   - Stages the SQLite database (and any same-directory non-symlink `-wal` / `-shm` companions) into a private temporary directory and opens it read-only (`PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;`).
   - Queries `cursorDiskKV` (`composerData:*`, `bubbleId:*`) and `ItemTable` (`workbench.panel.aichat.view.aichat.chatdata`, `aiService.prompts`, `aiService.generations`, `composer.composerData`, `history.recentlyOpenedPathsList`).
   - Extracts AI Composer and Chat prompts/responses, model metadata, referenced files, edited file paths/diffs, workspace metadata, and normalized timestamps.
   - Bounds scanned rows (`<= 50,000`) and truncates oversized bodies cleanly on UTF-8 boundaries with `truncated: true`.
   - Emits `ai.message` artifacts (`category: "ai"`, `sensitivity: "private"`).

2. **MCP Server Configurations (`claude_desktop_config.json`, `mcp.json`)**:
   - Parses `mcpServers` (and fallback `servers`) entries, extracting `server_name`, `command`, `args`, `url`, `transport`, `env_keys` (key names only), `header_keys`, `secret_env_keys`, and `has_secret_env`.
   - Classifies sensitive environment keys (`*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASS*`, `*AUTH*`, `*CREDENTIAL*`, `*PRIVATE*`, `*BEARER*`, `*COOKIE*`, `*PWD*`, or secret-shaped values) and sensitive HTTP headers.
   - By default (`captureSecretEnv: false`), raw secret values are never emitted; sensitive CLI flag values and URL credentials are also redacted, and artifacts emit `sensitivity: "private"` with `has_secret_env: true` and `secret_env_redacted: true`.
   - When `start.config.captureSecretEnv: true` is explicitly enabled and sensitive values are present, captured values are emitted solely under `attributes.secret_env` with `attributes.secret_fields: ["secret_env"]` and `sensitivity: "secret"`.
   - Emits `ai.mcp_config` artifacts (`category: "ai"`).

3. **Claude Desktop MCP & Main Logs (`logs/mcp*.log`, `logs/main.log`)**:
   - Parses ISO-8601 and electron-log timestamped entries, extracting `server_name`, `level`, `event_type` (`tool_call`, `server_start`, `error`, `message`), `tool_name`, JSON-RPC `rpc_method` / `rpc_id` / `direction`, and bounded `summary`.
   - Emits `ai.mcp_event` artifacts (`category: "ai"`, `sensitivity: "private"`).

## Configuration (`start.config`)

All keys are optional:

- `captureSecretEnv` (bool, default `false`): when `true`, emit sensitive MCP env/header values inside `attributes.secret_env` declared via `attributes.secret_fields: ["secret_env"]` with `sensitivity: "secret"`. When `false`, raw secret values are never emitted.
- `maxSqliteBytes` (u64, <= 1 GiB): override bounded size limit for `state.vscdb` and its companions.
- `maxConfigBytes` (u64, <= 16 MiB): override bounded size limit for JSON MCP configuration files.
- `maxLogBytes` (u64, <= 64 MiB): override bounded size limit for Claude log files.
- `maxRows` (usize, <= 50,000): override maximum scanned SQLite rows per database.
- `maxEvents` (usize, <= 50,000): override maximum emitted log events per log file.
- `maxTextBytes` (usize, 256..=262,144, default 65,536): override UTF-8 truncation limit for message bodies.

## Limitations & Security

- Offline read-only parser (`network: false`); never modifies staged inputs or opens Martyrdom databases directly.
- Rejects symlinks and non-regular files for primary inputs and SQLite companions; enforces same-directory companion boundaries.
- Never reflects raw secret env values in logs, error messages, or default artifact attributes.
