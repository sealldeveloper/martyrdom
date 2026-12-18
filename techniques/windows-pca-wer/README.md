# Windows PCA execution and WER crash reports

`org.martyrdom.windows.pca-wer` is an opt-in offline forensic technique for parsing Windows 11 Program Compatibility Assistant (PCA) execution logs (`PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`, `PcaGeneralDb1.txt`) and Windows Error Reporting (`Report.wer` / `*.wer`) crash reports — matching KAPE `Targets/Windows/PCA.tkape` and `WER.tkape`.

## Capabilities

- **PCA AppLaunchDic (`PcaAppLaunchDic.txt`)**:
  - Parses UTF-8 (with or without BOM) and UTF-16LE (with or without BOM) pipe-delimited `<full_executable_path>|<YYYY-MM-DD HH:MM:SS.fff>` lines, normalizing UTC timestamps to RFC 3339.
  - Emits `os.program_execution` (`category: "execution"`, `sensitivity: "private"`, `source_artifact: "pca_app_launch_dic"`) with `executable_path`, `executable_name`, `line_number`, and full SHA-256 / line provenance.
- **PCA General DB (`PcaGeneralDb0.txt`, `PcaGeneralDb1.txt`)**:
  - Parses BOM-less UTF-16LE, UTF-16LE BOM, and UTF-8 8-field pipe-delimited records (`run_time`, `record_type`, `executable_path`, `product_name`, `vendor`, `file_version`, `program_id`, `exit_message`).
  - Emits `os.program_execution` (`category: "execution"`, `sensitivity: "private"`, `source_artifact: "pca_general_db"`) with full metadata and provenance.
- **Windows Error Reporting (`Report.wer` / `*.wer`)**:
  - Parses UTF-16LE BOM (standard on Windows), BOM-less UTF-16LE, and UTF-8 INI-style key=value reports (`Version`, `EventType`, `EventTime`, `ReportIdentifier`, `AppName`, `AppPath`, `NsAppName`, `OriginalFilename`, `TargetAppId`, `TargetAppVer`, `FriendlyEventName`, `Sig[N].Name`/`Sig[N].Value`, and `LoadedModule[N]`).
  - Converts 18-digit decimal Windows FILETIME `EventTime` values to RFC 3339 UTC.
  - Extracts `fault_module`, `exception_code`, and `exception_offset` from `Sig[N]` entries and bounds `loaded_modules` to `<= 256` while reporting the full `loaded_module_count`.
  - Emits `windows.wer_report` (`category: "execution"`, `sensitivity: "private"`).
- **Safety and bounds**:
  - Rejects symlinks, non-regular files, unsupported UTF-16BE BOMs, embedded NUL bytes, and path-traversal `source_path` values.
  - Enforces bounded reads (`maxInputBytes <= 64 MiB`), record caps (`maxRecords <= 100_000`), output budget (`32 MiB`), and cooperative cancellation.

## Ephemeral configuration

Accepted `start.config` fields (unknown fields are rejected):

- `maxInputBytes` (optional integer, `1..=67108864`, default `67108864`)
- `maxRecords` (optional integer, `1..=100000`, default `100000`)

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/windows-pca-wer/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/windows-pca-wer/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate windows-pca-wer
```
