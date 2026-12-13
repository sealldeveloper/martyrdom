# Windows Shell Evidence technique

`org.postmortem.windows.shell` is a read-only, bounded `postmortem.plugin/v1`
parser for Windows Shell evidence covered by Autopsy Recent Activity: Shell Link
(`.lnk`) shortcuts and Recent documents, automatic/custom Jump Lists, and
ShellBags from `NTUSER.DAT` and `UsrClass.dat`. It never executes a shortcut,
resolves a network share, opens a target path, or uses the network.

## Inputs and selection

The manifest uses path-aware selectors for:

- `.lnk` files below Windows user, ProgramData, or Windows trees;
- `*.automaticDestinations-ms` below `Recent/AutomaticDestinations`;
- `*.customDestinations-ms` below `Recent/CustomDestinations`;
- per-profile `NTUSER.DAT` and `UsrClass.dat` hives.

Registry `.LOG1`/`.LOG2` files supplied by the coordinator in `companions` are
applied by `notatin`; deleted-cell recovery is disabled. Inputs are staged,
read-only regular files. The default maximum input is 512 MiB, with hard limits
on artifacts, compound streams, strings, output, and runtime.

## Outputs

The parser follows the shared Windows evidence taxonomy:

| Type | `evidence_kind` | Meaning |
|---|---|---|
| `os.shortcut` | `shortcut` | standalone Shell Link / Recent document |
| `os.jump_list` | `jump_list` | automatic or custom Jump List destination |
| `os.folder_access` | `shellbag` | BagMRU shell-item evidence |

Source-specific semantics remain available in attributes without duplicate rows.

### Shell Links

The native, bounds-checked parser validates the Shell Link header and CLSID and
supports LinkTargetIDList, LinkInfo, Unicode/ANSI StringData, VolumeID,
CommonNetworkRelativeLink, TrackerDataBlock, EnvironmentVariableDataBlock,
IconEnvironmentDataBlock, KnownFolderDataBlock, and Vista ID-list blocks. It
emits target paths when structurally present; header creation/access/write
FILETIMEs; volume label/serial; target size; tracker volume/file GUIDs; working
directory, arguments, icon location, and exact field byte ranges. Unknown extra
blocks are skipped using their declared sizes rather than interpreted.

The command line is evidence only and is not executed. UNC paths and environment
variables are emitted as strings and are never resolved.

### Jump Lists

Automatic destinations are parsed with the maintained pure-Rust `cfb` crate.
Each Shell Link stream is correlated with its DestList entry by hexadecimal
entry ID. DestList versions 1, 3, and 4 are supported, including AppID, stream,
entry/rank, hostname, destination path, access count, pin status, and last
modified FILETIME. A DestList-only row is retained when a link stream is
missing, and an unmatched link stream is retained with a partial warning.

Custom destinations are scanned for structurally valid concatenated Shell Link
records. Each record carries its exact container offset and length. Random
header/footer bytes are not treated as evidence.

CFB provenance names the exact compound stream and stream length. `DestList`
field provenance gives the exact stream offset/length. The `cfb` API does not
expose physical sector offsets, so the parser does not invent container byte
offsets for individual streams.

### ShellBags

Supported BagMRU roots include the `Shell` and legacy `ShellNoRoam` locations in
`NTUSER.DAT`, plus the `Local Settings` locations in `UsrClass.dat`. Numeric
values are ordered using `MRUListEx`; parent numeric subkeys are correlated to
reconstruct a logical path. The parser conservatively decodes root-folder GUID,
volume, file-entry, network-location, and URI shell items, including documented
`BEEF0004` long-name extensions through the maintained, bounds-checked
`shellitem` crate. It emits MRU rank, path component, logical target path,
shell-item type, file size, NTFS MFT entry/sequence identifiers when present,
created/accessed/modified times, registry key last-write time with an explicit
key-wide timestamp scope, and exact registry value/key offsets.

Profile name/path are derived from the source path. A coordinator-supplied
`profile_sid`, `profileSid`, `user_sid`, or `userSid` metadata value is preserved.

## Provenance and timestamps

Every artifact includes the coordinator source object association, source path,
parser/version, format/schema, an evidence locator, and the finest exact range
available (file bytes, custom-destination bytes, compound stream, DestList
stream bytes, or registry cell bytes). Raw FILETIME/DOS values are retained next
to normalized UTC RFC 3339 timestamps. A BagMRU key time is explicitly marked
as not entry-specific.

## Honest boundaries

- This is not a generic Shell Namespace parser. Unsupported shell-item classes
  generate warnings rather than guessed names.
- Shell Link PropertyStore extra blocks are not decoded yet; values are not string-carved.
- Automatic-destination stream physical CFB sector offsets are unavailable from
  the safe crate and are represented by exact stream locators instead.
- Encrypted/corrupt hives, deleted registry cells, and unrecognized DestList
  versions fail closed or produce bounded partial warnings.
- AppID values come from Jump List filenames. This package does not ship an
  AppID-to-application-name catalog and does not guess an application name.

## Fixtures and validation

`tests/fixtures` contains redistributable synthetic Shell Links, a concatenated
custom destination, and malformed input. Integration tests also construct a
minimal CFB automatic destination and verify DestList-to-stream correlation.
`expected/sample-shortcut.json` records important normalized fixture fields.

Release checks:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release
python3 ../../scripts/techniques.py validate --root ../..
```
