# Windows CryptnetUrlCache (`org.martyrdom.windows.cryptnet-cache`)

Standalone, offline, opt-in Martyrdom forensic technique package for parsing Windows `CryptnetUrlCache\MetaData\<MD5>` binary metadata records and correlating optional staged `Content\<MD5>` payload companions (KAPE `Targets/Windows/CertUtil.tkape`).

## Forensic Value

Windows CryptoAPI (`cryptnet.dll`) caches HTTP/HTTPS/LDAP/FTP fetches performed for CRLs, OCSP responses, Certificate Trust Lists (CTLs), code-signing verification, and LOLBin `certutil.exe -urlcache` downloads under:

- `Users\<user>\AppData\LocalLow\Microsoft\CryptnetUrlCache\{MetaData,Content}\<MD5>`
- `Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\{MetaData,Content}\<MD5>`
- `Windows\SysWOW64\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\{MetaData,Content}\<MD5>`
- `Windows\ServiceProfiles\{LocalService,NetworkService}\AppData\LocalLow\Microsoft\CryptnetUrlCache\{MetaData,Content}\<MD5>`

## Binary Layout (`MetaData/<MD5>`)

- `0x00..0x04`: `url_size` (`u32` LE, UTF-16LE byte length including NUL)
- `0x04..0x10`: flags / reserved (`u32`, `u32`, `u32`)
- `0x10..0x18`: `last_download_time` (`u64` LE Windows FILETIME)
- `0x18..0x58`: response/cache metadata (including optional `last_modification_time` FILETIME at `0x48` or `0x50`)
- `0x58..0x5C`: `etag_size` (`u32` LE, UTF-16LE byte length)
- `0x64..0x68`: `file_size` (`u32` LE, cached content size; falls back to `0x68`/`0x70` when `0x64` is zero)
- `0x74..`: UTF-16LE URL bytes followed immediately by UTF-16LE ETag bytes

## Outputs & Protocol

Speaks `martyrdom.plugin/v1` JSONL over stdin/stdout and emits `windows.cryptnet_cache` artifacts (`category: "network"`, `sensitivity: "private"`) with URL parsing, `MD5(url_utf16le_without_nul)` verification, `is_suspicious_payload_url` triage classification, optional read-only `Content/<MD5>` SHA-256 + magic sniffing (`PE`, `ZIP`, `PDF`, `CAB`, `X509 DER`, `PEM`, `script`, `text`), user profile extraction, and byte-level provenance.

### `start.config` Options

- `maxInputBytes`: maximum MetaData file size in bytes (default & hard cap: `4194304` / 4 MiB).
- `maxCompanionBytes`: maximum `Content/<MD5>` companion size in bytes (default & hard cap: `67108864` / 64 MiB).
- `maxOutputBytes`: per-input protocol output budget in bytes (default & hard cap: `16777216` / 16 MiB).

## Security Boundaries

- Offline only (`network: false`), no external processes, no `unsafe` code.
- Rejects symlink and non-regular staged inputs; rejects symlink or oversized (`> 64 MiB`) companion files without modifying evidence.
- Strictly bounds inbound frames, file reads, companion reads, and JSONL output size.
