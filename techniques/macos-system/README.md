# macOS System Analysis

`org.martyrdom.macos.system` is a bounded, offline `martyrdom.plugin/v1`
file worker for macOS operating-system evidence. It complements, rather than
replaces, the browser, email, picture, Plaso, and recent-activity techniques.

## Coverage

| Evidence | Output | Notes |
|---|---|---|
| VS Code workspace and local history JSON, JetBrains recent projects, Git HEAD/branch reflogs, GitHub Desktop repositories and log timestamps, Terminal/iTerm preferences, Homebrew receipts, Docker context/container metadata and VMware Fusion inventory | `os.developer_activity` | Private references, not proof of execution. Reflog target IDs and update times are not commit messages or author dates. Terminal preferences and VMX are filename only. Extracted developer paths and URLs are preserved verbatim within bounded length limits (excluding ASCII control characters). Developer JSON/XML is capped at 4 MiB, logs, inventory and receipts at 16 MiB. Strict JSON only. |
| User and nested `Library/Preferences/*.plist`, `Library/Saved Application State/*.savedState/windows.plist`, `Library/Containers/*/.com.apple.containermanagerd.metadata.plist`, `Library/Application Support/**/*.plist`, Dock applications and LaunchServices handler roles | `os.application_trace` | Reference only, not proof of installation or execution. Generic preferences and window state are filename-only; AppleDouble sidecars are skipped. Names fall back to the final identifier component. Bundle ID and version are omitted if unknown. Source path and locator are retained. |
| `Library/Preferences/com.apple.dock.plist` | `os.dock_item` | Explicit persistent/recent Dock tile labels, bundle IDs and URL strings preserved verbatim within bounded length limits (excluding ASCII control characters). Configuration only, not installation/execution/event time; bookmark blobs and date fields are ignored. |
| `SystemVersion.plist` | `os.system_info` | Product, visible/product version, build, server version. |
| `/etc/localtime` TZif | `os.system_info` | TZif version, abbreviations and v2+ POSIX footer. An IANA identifier is emitted only if supplied as evidence metadata because TZif bytes do not uniquely encode it. |
| `SystemConfiguration/preferences.plist` | `os.system_info`, `network.interface` | Computer/local host names and bounded network service/interface configuration. |
| dslocal user/group plists | `os.account`, `os.user_profile` | UID/GID, names, home, shell, UUID and group membership. Password hashes, `ShadowHashData`, secure tokens and credential blobs are never emitted. |
| Application bundle `Info.plist` | `os.installed_application` | Bundle and executable paths are derived exactly from the evidence path and `CFBundleExecutable`. |
| Installer receipt plist | `os.installed_application` | Package ID/version/date and `BundlePath` joined to the recorded install prefix. If no bundle path exists, `/` is explicitly labelled as only a receipt prefix, not a discovered payload file. |
| Homebrew `INSTALL_RECEIPT.json` | `os.installed_application` | Actual Cellar/Caskroom version directory, source tap and install flags. |
| MacPorts `registry.db` | `os.installed_application` | Read-only schema-probed records, staged WAL/SHM support and up to 64 directly recorded file paths. |
| launchd plists | `os.service`, `os.autorun_entry`, `os.scheduled_task` | Program/arguments, user/group, launch and calendar/interval evidence. |
| StartupItems/login-item plists | `os.autorun_entry` | Only explicit paths. Opaque bookmark blobs are not guessed. |
| cron, at, periodic and shell startup files | `os.scheduled_task`, `os.autorun_entry` | Exact line and byte-range provenance. Commands are preserved verbatim. |
| fstab/autofs maps | `os.volume_mount` | Device/source, mount point, type/map and options. |
| shell histories | `os.shell_history` | Optional (enabled by default), bounded and sensitivity-marked. zsh epoch timestamps are normalized while retaining the decimal raw value. |
| recent-item plists, SFL and `.webloc` | `os.recent_item` | Explicit paths/URLs preserved verbatim within bounded length limits (excluding ASCII control characters). |

Every `os.installed_application` has an `install_path`. `executable_path` is
included only when directly supported by `CFBundleExecutable` or a package
registry path. The worker never invents a conventional binary path.

Startup targets in temporary directories, `/Users/Shared`, Downloads, Trash or
cache locations receive `unusual_location`, a neutral `location_reason`, and
`assessment = "location-review-only; no maliciousness claim"`. Location alone
is not classified as malicious.

## Bounds and safety

- Offline, read-only, regular-file inputs; no network or subprocesses.
- 512 MiB default input limit, 100,000 artifact limit, 100,000 record/node limit,
  256 KiB per text record and depth-64 plist traversal.
- Cancellation checks occur between records and recursive plist nodes.
- Integer identifiers and timestamps are serialized as decimal strings.
- Binary plist data is never emitted; bounded JSON conversion records only
  binary length and a redaction marker.
- Shell commands are `restricted`; account/profile/network/recent evidence is
  `private` or `internal`.
- Shell history, cron, startup script, and launchd commands are preserved verbatim
  (classified `restricted` where applicable); set `includeShellCommands=false` to
  disable shell history parsing.

Configuration keys are `maxInputBytes`, `maxArtifacts`, `maxRecords`,
`maxTextBytes`, `maxPlistDepth`, `progressInterval`, `includeShellCommands`, and
`includeRecentTargets`.

## Honest format limits

- Apple BOM files are recognized but payload paths are not expanded. Correct
  BOM use requires coordinator grouping with the matching receipt; the worker
  warns instead of guessing.
- `backgrounditems-v*.btm`, keyed-archive bookmark blobs, modern login-item
  databases, APFS snapshots, OpenDirectory network accounts and encrypted
  keychain material are not decoded.
- A file-mode worker cannot prove directory existence or enumerate application
  bundles by itself. It reports only files selected by the coordinator. Direct-root
  plists and MacPorts databases are structurally verified before parsing.
- Receipt `/` prefixes do not prove a specific payload file. Bundle and
  Homebrew/MacPorts records provide stronger install-path evidence.
- macOS unified logs, FSEvents and Spotlight are separate substantial parsers.

## Default policy

Recommended **default-on for macOS sources only**. Manifest selectors are
path-qualified and parsers structurally verify direct-root imports. Shell
history content should remain enabled for forensic cases but can be disabled
with `includeShellCommands=false` for stricter privacy policy.

## Integration seams

The API/catalog must package `martyrdom-macos-system`, register
`org.martyrdom.macos.system`, and map every exact manifest output. The
coordinator should:

1. Preserve the original source path and object ID in input metadata.
2. Optionally supply a forensically derived `timezone_name` for `/etc/localtime`.
3. Group matching receipt/BOM files before BOM payload support is enabled.
4. Treat `install_path`, `bundle_path`, `executable_path`, `installed_paths`,
   and `receipt_path` as distinct fields in installed-application views.
5. Supersede overlapping `recent-activity` macOS rows by latest successful run,
   not by deleting provenance.

No API or UI integration is performed by this package.

## Validation

```bash
./release-validate.sh
```

The script runs formatting when available, warnings-as-errors checks, all tests,
doc tests, release build, manifest/schema validation and a release JSONL smoke
test.
