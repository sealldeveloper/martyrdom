# Linux System Analysis

`org.martyrdom.linux.system` is a bounded, read-only `martyrdom.plugin/v1` worker for Linux host identity, local accounts, installed software, startup configuration, mounts, interfaces, and recent shell activity. It does not execute evidence, contact a network, expand environment variables, or make malware determinations.

## Output types

| Type | Evidence and meaning |
|---|---|
| `os.system_info` | Aggregated `/etc/os-release` or `/usr/lib/os-release`, hostname, timezone, and the best available kernel release from `/proc`, `dmesg`, or a `/boot/config-*` filename. Field provenance identifies the exact source and line. |
| `os.host_identity` | `/etc/hostname` and optionally `/etc/machine-id`. Machine IDs are classified `internal` and can be suppressed with `includeMachineId=false`. |
| `os.account` | Users from `passwd` and groups from `group`, with UID/GID, profile, shell, account class, and safe shadow state. |
| `os.user_profile` | `passwd` home-directory and shell relationship to the account. The directory is not claimed to exist unless another layer proves it. |
| `os.account_membership` / `os.account_realm` | Primary and explicit group membership plus the local Linux account realm. |
| `os.installed_application` | Installed package/application records from dpkg/APT, SQLite rpmdb used by RPM/DNF/YUM, pacman, APK, deployed Snap metadata, and deployed Flatpak metadata. |
| `os.service` | systemd service/socket units and SysV init scripts. A unit file alone does not prove that an enable symlink exists, so unknown enable state is explicit. |
| `os.scheduled_task` | systemd timer/path units, cron/anacron records, cron-directory scripts, and staged `at` jobs. |
| `os.autorun_entry` | XDG autostart desktop entries, shell startup/profile files, `rc.local`, and Docker/OCI container startup commands. |
| `analysis.unusual_startup_location` | A neutral review signal when a configured startup target is under a temporary, memory-backed, downloaded, removable, per-user runtime, or hidden user location. `maliciousness_asserted=false` is mandatory. |
| `os.volume_mount` | Configured `fstab`/systemd mounts and observed `/proc/mounts` or `mtab` records. |
| `network.interface` | ifupdown, Netplan, systemd-networkd, NetworkManager, and `/proc/net/dev` evidence. Network credentials are never emitted. |
| `os.shell_history` | Bash, zsh, and fish history with raw string epochs, normalized UTC timestamps where available, username context, and exact verbatim command lines (controlled by `includeShellCommands`). |

## Desktop metadata (private)

- `linux.trash_info`: decoded `original_path`, optional `deletion_date_local` (timezone unknown, never assumed UTC).
- `linux.recent_document`: local `path`, optional UTC `added`, `modified`, `visited`; only `visited` sets the timeline timestamp.
- `linux.desktop_launcher`: `entry_type`, filtered `name`, `hidden`, `terminal`, `nodisplay`, `mime_types` for Desktop and share/applications entries. Existing autostart processing stays separate.
- `linux.gtk_bookmark`: local `path`, without the label.
- `linux.mime_association`: `association` (default/added/removed), `mime_type`, ordered `desktop_ids`. These are declarations, not effective defaults.
- `linux.thumbnail`: PNG tEXt `original_path`, optional `original_mtime_epoch`, `original_size` and `mime_type`. No image or compressed metadata decoding.

These parsers ignore command fields, remote URIs, queries, fragments, arbitrary comments and XBEL application data. They never follow references. Paths and names are filtered but remain private. Caps: 256 KiB per launcher/trash file, 1 MiB per bookmark/MIME list, 4 MiB and 4096 chunks per thumbnail, 8 MiB and depth 32 per XBEL. Lists retain at most 64 valid entries. Malformed files can yield a warning after complete preceding records.

## Installed application path contract

Every `os.installed_application` artifact contains:

- `evidence_path`: the exact selected package database or metadata file;
- `installation_paths`: actual paths present in package/deployment evidence;
- `executable_paths`: the subset of evidence-backed paths under standard executable directories, or Snap commands resolved beneath the evidenced deployment root;
- `path_evidence_sources`: the exact package file-list/deployment evidence that supports those paths (which may differ from the primary package record);
- optional singular `installation_path` and `executable_path` conveniences;
- `path_resolution`, which is either `evidence-backed-file-list` or `not-present-in-selected-package-evidence`.

An empty path list is explicit and honest. The parser never guesses `/opt/<name>`, `/usr/bin/<name>`, Flatpak `/app/bin` paths, package-manager prefixes, or enable-state symlinks.

Supported path sources are:

- dpkg `status` correlated with `/var/lib/dpkg/info/*.list`;
- RPM header tags `DIRNAMES`, `BASENAMES`, and `DIRINDEXES` in `rpmdb.sqlite` (the database used underneath RPM/DNF/YUM);
- pacman `desc` correlated with `files`;
- APK `installed` `F:`/`R:` records;
- the source deployment root containing Snap `meta/snap.yaml`;
- the source Flatpak deployment directory containing `metadata`.

Legacy Berkeley DB/NDB RPM `Packages` files are preserved and produce an honest warning, not fabricated records. The SQLite RPM parser reads both full RPM headers and rpmdb's immutable header blobs (which omit the 8-byte magic/version prefix) directly, and never invokes `rpm`, `dnf`, or `yum` from the examined system.

## Accounts and secrets

`shadow` is used only for account state and aging metadata:

- password set / locked / login disabled / empty password field;
- last-change, minimum, maximum, warning, inactive, and expiry day values;
- normalized dates when representable.

Password hashes, hash schemes, salts, hash lengths, and raw shadow fields are never emitted. NetworkManager PSKs/passwords and container environment arrays are also excluded. Shell history lines and startup commands are preserved verbatim as `private` or `restricted` evidence so forensic commands (such as `cat /etc/passwd`, `passwd`, or credential-like flags/arguments) are not censored; set `includeShellCommands=false` to omit shell command bodies.

## Bounds and cancellation

Default configuration:

- 1 GiB per input and 8 GiB aggregate staged input;
- 250,000 artifacts and 5,000,000 records;
- 256 KiB per text line/value;
- 4,096 paths per package artifact;
- 512 MiB protocol output limit from the manifest;
- SQLite progress interruption and cooperative cancellation throughout text parsing.

Hard ceilings are enforced independently of requested configuration. Inputs must be regular, non-symlink staged files. SQLite is opened read-only with `query_only` and `trusted_schema=OFF`.

Configuration keys are `maxInputBytes`, `maxTotalInputBytes`, `maxArtifacts`, `maxRecords`, `maxTextBytes`, `maxPathsPerArtifact`, `progressInterval`, `includeShellCommands`, and `includeMachineId`.

## Selector and direct-import behavior

The manifest uses case-sensitive Linux paths, exact suffixes, guarded directory prefixes, and bounded sizes. Common singleton evidence (`os-release`, `passwd`, `group`, `shadow`, dpkg `status`) and systemd units support shallow direct-root imports. Ambiguous generic files such as `metadata`, `files`, and `desc` are accepted only under their package-manager paths; a direct import that cannot be identified is warned and produces no artifact.

Because dpkg and pacman file lists are separate evidence objects, their installation paths are correlated at `finish`. The coordinator must deliver all matching inputs for the same source in one technique run to obtain the richest path result.

## Known limitations

- This is static evidence analysis. It does not claim that a service, cron entry, shell profile, container, mount, or interface was active at acquisition time unless the source is an observed table such as `/proc/mounts` or `/proc/net/dev`.
- systemd enable symlinks may be represented as filesystem links rather than regular staged files. Unit enable state therefore remains unknown unless a future coordinator relationship supplies those links.
- Legacy RPM Berkeley DB/NDB is not decoded.
- Netplan is parsed conservatively for declared interface nodes; complex YAML merges/templates are not expanded.
- No journal, auditd, login database, package transaction-log, container-layer, deleted-row/file recovery, or live namespace inspection is performed.
- Shell history may be incomplete by design of the shell and is not proof that a command executed successfully.
- File modes are not part of the current plugin input contract, so paths under executable directories are labelled evidence-backed executable paths based on package placement, not an asserted executable mode bit.
- Existing `org.martyrdom.recent-activity` Linux selectors overlap `os-release`, dpkg status, and shell history. Coordinator current-run supersession or disabling those legacy Linux selectors is required before both are enabled together.

## Default policy recommendation

Keep this technique **opt-in while the legacy Recent Activity Linux selectors can run in the same analysis**, to prevent duplicate `os.system_info`, `os.installed_application`, and `os.shell_history` rows. After the coordinator assigns one identity-bound producer/current-run supersession policy for Linux system evidence, make Linux System Analysis default-on for Linux-looking sources. Large package file lists should remain governed by normal candidate and byte quotas.

## Integration seams

The coordinator/API should:

1. register the manifest and executable;
2. batch one Linux source's selected evidence into the same run so account and package path correlation works;
3. supersede legacy Linux Recent Activity output by semantic identity/current successful run;
4. project `os.account`/realm/profile/membership into the existing accounts API;
5. expose `installation_path(s)`, `executable_path(s)`, and `evidence_path` in installed-application views;
6. group the exact output types under Linux/System, Accounts, Installed Applications, Startup, Scheduled Tasks, Services, Mounts, Network, Shell History, and Analysis Review;
7. retain raw string timestamps and exact provenance without coercing 64-bit counters through JavaScript numbers.

## Validation

Run:

```bash
./scripts/release-validate.sh
```

The suite covers cross-file account correlation, shadow/NetworkManager/container secret exclusion, verbatim shell command preservation, all supported package ecosystems, evidence-backed install paths, RPM SQLite header parsing, system identity aggregation, services/timers/cron/container startup, neutral unusual-location output, mounts, interfaces, shell history, protocol cancellation, manifest validation, schema parsing, warnings-as-errors checking, documentation, and release construction.
