# Outlook Autocomplete (`org.martyrdom.mail.outlook-autocomplete`)

Standalone, opt-in offline forensic parser for Microsoft Outlook Autocomplete caches:

- Modern Outlook 2010+ RoamCache files (`Stream_Autocomplete_*.dat`, version `0x0C` / v12)
- Legacy Outlook 2003/2007 Nickname Cache files (`*.nk2`, version `0x0A` / v10)

## Binary Format Coverage

- Validates the 16-byte header (`0xBAADF00D` little-endian magic, `metadata1` format version, `metadata2`, bounded `row_count <= 50_000`).
- Parses sequential MAPI property rows (`prop_count <= 1_024`) with 16-byte property headers and inline / length-prefixed / multi-valued payloads:
  - Fixed types: `PT_UNSPECIFIED`, `PT_NULL`, `PT_I2`, `PT_LONG`, `PT_R4`, `PT_DOUBLE`, `PT_CURRENCY`, `PT_APPTIME`, `PT_ERROR`, `PT_BOOLEAN`, `PT_I8`, `PT_SYSTIME` (Windows FILETIME converted to RFC 3339 UTC).
  - Variable types: `PT_STRING8` (UTF-8 / CP1252 fallback), `PT_UNICODE` (UTF-16LE), `PT_BINARY`, `PT_CLSID`.
  - Multi-valued types: `PT_MV_STRING8`, `PT_MV_UNICODE`, `PT_MV_BINARY`, `PT_MV_I2`, `PT_MV_LONG`, `PT_MV_I8`, `PT_MV_SYSTIME`, `PT_MV_CLSID`.
- Extracts key MAPI recipient properties including `PR_DISPLAY_NAME` (`0x3001`), `PR_ADDRTYPE` (`0x3002`), `PR_EMAIL_ADDRESS` (`0x3003`), `PR_SMTP_ADDRESS` (`0x39FE`), `PR_NICK_NAME_DROPDOWN_DISPLAY_NAME` (`0x6003`), `PR_NICK_NAME_WEIGHT` (`0x6004`), `PR_SEARCH_KEY` (`0x300B`), `PR_ENTRYID` (`0x0FFF`), and `PR_LAST_MODIFICATION_TIME` (`0x3008`).
- Parses the optional trailing metadata footer (`extra_info_len` and optional Windows FILETIME `last_modified`).

## Output Artifact

Emits `email.autocomplete_entry` artifacts (`category: "communications"`, `sensitivity: "private"`) with full provenance (`sha256`, `format`, `locator: "row:<index>"`, `byteOffset`, `byteLength`).

## Protocol & Limits

- Protocol: `martyrdom.plugin/v1` (JSONL over stdin/stdout)
- Network: disabled (`network: false`)
- Input size limit: 32 MiB (`33_554_432` bytes), symlinks and non-regular files rejected
- Output limit: 16 MiB (`limits.maxOutputMb: 16`)
- Supports cooperative cancellation (`{"type": "cancel"}`)

## Build & Verify (Offline)

```bash
python3 scripts/techniques.py validate outlook-autocomplete
CARGO_TARGET_DIR=/home/n/src/m/target/techniques cargo test --manifest-path techniques/outlook-autocomplete/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=/home/n/src/m/target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/outlook-autocomplete/Cargo.toml --offline --all-targets
```
