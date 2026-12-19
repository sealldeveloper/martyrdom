# Recent Activity technique

`org.martyrdom.recent-activity` is Martyrdom's offline, bounded equivalent of
the operating-system and installed-program portions of Autopsy's **Recent
Activity** ingest module. It speaks `martyrdom.plugin/v1` JSONL on standard
input/output and never writes to evidence or uses the network.

Autopsy documents Recent Activity as extracting activity saved by web browsers,
installed programs, the operating system, and Windows Registry hives via
RegRipper. It uses that evidence to describe recent usage, visited sites,
machine activity, and network connections, and places results under Extracted
Content. See the official Autopsy 4.23 documentation:
<https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/recent_activity_page.html>.

## Deliberate composition boundary

This package **does not parse browser evidence**. Browser history, searches,
downloads, bookmarks, cookies, logins, favicons, sessions, cache, storage,
extensions, permissions, site settings, network state, and transport security
are owned by these composable techniques:

- `org.martyrdom.browser.chromium`
- `org.martyrdom.browser.firefox`
- `org.martyrdom.browser.safari`
- `org.martyrdom.browser.cache`
- `org.martyrdom.browser.storage`
- `org.martyrdom.browser.extensions`
- `org.martyrdom.browser.state`

A coordinator wishing to offer an “Autopsy Recent Activity” profile should
schedule this technique alongside the applicable browser techniques and join
results by the coordinator-supplied data-source/object provenance. It must not
relabel browser artifacts as this parser's output. The relationship contract is:

1. every result retains the source object association supplied in `object_id`;
2. every artifact contains parser/version and an evidence locator;
3. `$I` Recycle Bin metadata names its paired `$R` payload without opening it;
4. no technique consumes or mutates another technique's output;
5. timeline, communications, and geolocation views compose normalized artifact
   timestamps later, without duplicating records.

## Implemented coverage

### Windows

- Offline `NTUSER.DAT`: UserAssist program execution and RecentDocs MRU order.
- Offline `SYSTEM`: USB storage device instances below `ControlSet*\\Enum\\USBSTOR`,
  plus the active control set's computer name, processor architecture/identifier,
  and Windows product type/suite.
- Offline `SOFTWARE`: Windows product/edition/service-pack, display/release and NT
  version, current build plus `UBR`, `BuildLab`/`BuildLabEx`, installation type,
  system root/path, exact `InstallDate`, installed applications, and NetworkList
  profiles. `ProductId` and `DigitalProductId` are deliberately not emitted.
- SOFTWARE/SYSTEM selectors use a basename-constrained path suffix so standalone
  selected hives remain supported. The parser additionally rejects known
  `Windows/System32/config/RegBack` copies, preventing stale backup hives from
  being reported as the active installation.
- Registry transaction logs supplied as companions (`.LOG1`/`.LOG2`) are applied
  by the safe-Rust `notatin` parser. Deleted-key recovery is intentionally off.
- Recycle Bin `$I` metadata versions 1 and 2: original path, original size,
  deletion FILETIME, and the matching `$R` name.

UserAssist value names are ROT13 decoded. Only the documented 16-byte legacy
and 68+-byte modern structures are decoded; unknown lengths produce warnings.
RecentDocs timestamps are not fabricated: `MRUListEx` supplies order only, so
only rank zero receives the key last-write time. Other entries explicitly mark
that the key time is not entry-specific.

### macOS

- `SystemVersion.plist` operating-system metadata.
- application bundle `Contents/Info.plist` name, identifier, and version.
- `.webloc` internet locations.
- legacy recent-items plists and Shared File List `.sfl`/`.sfl2`/`.sfl3`
  property lists when they contain explicit URL/path strings.

Opaque bookmark blobs and unknown NSKeyedArchiver classes are not guessed. A
warning is emitted when a valid property list has no explicit target.

### Linux / Unix desktops

- freedesktop `recently-used.xbel` bookmarks with raw and normalized times.
- Bash, Zsh extended-history, and Fish history with line provenance.
- `/etc/os-release` system metadata.
- installed packages from `/var/lib/dpkg/status`.

Shell commands are classified `restricted`, hashed with SHA-256, and preserved
verbatim so forensic commands (such as `cat /etc/passwd` or commands containing
credential flags/assignments) are not censored. Set `includeShellCommands: false`
to emit hashes and metadata only.

## Artifact types

| Type | Meaning |
|---|---|
| `os.program_execution` | UserAssist execution evidence |
| `os.recent_document` | Windows RecentDocs entry |
| `os.usb_device` | Windows USBSTOR device instance |
| `os.network_profile` | Windows NetworkList profile |
| `os.deleted_item` | Recycle Bin `$I` deletion metadata |
| `os.shell_history` | shell command history |
| `os.recent_item` | XBEL, Shared File List, or webloc target |
| `os.system_info` | operating-system version/install metadata |
| `os.installed_application` | Windows, macOS, or dpkg application metadata |

Every timestamped artifact preserves its raw timestamp beside the normalized
UTC RFC 3339 value when the source exposes one. Windows `InstallDate` is emitted
both as the artifact timestamp and as an `install_timestamp` object containing
its exact decimal raw value, Unix epoch/unit, precision, timezone, source field,
and normalized UTC value. Windows version records also provide stable `name`
and `summary` fields (for example `Windows 7 Ultimate Service Pack 1 · Version
6.1 · Build 7601`) without inferring Windows 10 versus 11 from a product string.

## Safety and resource contract

- read-only staged regular files; no network and no case database credentials;
- default 512 MiB input, 100,000 artifact, 64 KiB text-record, one million XML
  event, and 64-level nesting limits (all have hard ceilings);
- DTD/entity-bearing XBEL is rejected;
- plist recursion, shell lines, registry traversal, and XML events check
  cancellation;
- stdout is JSONL protocol output only; diagnostics use stderr;
- output is capped at 256 MiB by both manifest and worker.

Optional start configuration:

```json
{
  "maxInputBytes": 536870912,
  "maxArtifacts": 100000,
  "maxTextBytes": 65536,
  "maxXmlEvents": 1000000,
  "maxXmlDepth": 64,
  "progressInterval": 500,
  "includeShellCommands": true
}
```

## Honest gaps

This is not a general RegRipper replacement. It does not yet parse ShellBags,
Jump Lists, Prefetch, SRUM, Amcache, Shimcache, event logs, Windows Timeline,
macOS quarantine/FSEvents/knowledgeC, Linux journal/audit logs, or opaque Apple
bookmark blobs. Browser web-category classification remains a browser/catalog
concern. Encrypted hives, deleted registry records, and protected account data
are not recovered.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release
python3 ../../scripts/techniques.py validate --root ../..
```
