# Windows PowerShell history and transcripts

`org.martyrdom.windows.powershell-history` is an opt-in offline forensic technique for parsing Windows PowerShell PSReadLine command history (`ConsoleHost_history.txt` and custom host `*_history.txt`) and PowerShell Transcripts (`PowerShell_transcript.*.txt`) — matching KAPE `Targets/Windows/PowerShellConsole.tkape`.

## Capabilities

- **PSReadLine command history (`ConsoleHost_history.txt` / `PSReadLine/*_history.txt`)**:
  - Safely decodes UTF-8 (with or without BOM) and UTF-16LE BOM files while rejecting symlinks, non-regular files, unsupported BOMs, and embedded NUL bytes.
  - Reconstructs PSReadLine multi-line commands (trailing odd backtick `` ` `` continuations) with exact 1-based `line_start` / `line_end` provenance.
  - Extracts `user_profile` from `Users/<profile>/` paths and `host_name` from history filenames (e.g. `ConsoleHost`, `Visual Studio Code Host`).
  - Attaches non-destructive triage indicators (`has_encoded_command`, `has_download_cradle`, `has_iex`, `has_credential_cmdlet`, `has_execution_policy_bypass`) without modifying command text.
  - Emits `os.shell_history` (`category: "execution"`, `sensitivity: "private"`, `shell: "powershell"`).
- **PowerShell Transcripts (`PowerShell_transcript.*.txt`)**:
  - Parses Windows PowerShell 5.1 and PowerShell 7+ `**********************` header/footer sections (`Start time`, `End time`, `Username`, `RunAs User`, `Configuration Name`, `Machine`, `Host Application`, `Process ID`, `PSVersion`, `PSEdition`, `OS`, `WSManStackVersion`, `SerializationVersion`, `CLRVersion`, etc.), normalizing `YYYYMMDDHHMMSS` timestamps to RFC 3339.
  - Extracts prompt command blocks (`PS C:\...> <command>`, multi-line `>>` continuations, and `Command start time: YYYYMMDDHHMMSS`).
  - Emits `os.powershell_transcript` (with bounded embedded `commands` summary and total `command_count`) plus individual `os.shell_history` artifacts for each command with exact `Command start time` timestamps when present.

## Ephemeral configuration

Accepted `start.config` fields (unknown fields are rejected):

- `maxInputBytes` (optional integer, `1..=67108864`, default `67108864`)
- `maxCommands` (optional integer, `1..=50000`, default `50000`)

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/windows-powershell-history/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/windows-powershell-history/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate windows-powershell-history
```
