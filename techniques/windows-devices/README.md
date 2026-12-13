# Windows Devices and Networks

`org.postmortem.windows.devices` is a read-only, bounded
`postmortem.plugin/v1` worker for Windows device, volume, interface, Wi-Fi, and
network-share evidence. The executable is `postmortem-windows-devices`.

## Evidence and output contract

| Source | Structured output | Interpretation boundary |
|---|---|---|
| `SYSTEM\MountedDevices` | `os.volume_mount` | Drive/volume mapping evidence. The key last-write is not asserted as the time of one mount. Twelve-byte MBR signature/offset values are decoded before any UTF-16 attempt; opaque values are described by length, not guessed. |
| Active `ControlSetNNN\Enum\USBSTOR` | `os.usb_device` | One record per exact device-instance key. Compatibility fields `device_class`, `device_instance_id`, `friendly_name`, `device_description`, `manufacturer`, `parent_id_prefix`, `class_guid`, and `container_id` remain available. Richer fields add stable `id`/`device_id`, vendor/product/revision, hardware IDs, service, and exact field provenance. The instance component is retained as `serial_number_raw`; it is not overstated as a manufacturer serial. |
| Active `...\Control\DeviceClasses` USBSTOR interface keys | `os.device_connection` | Device-interface registration evidence. Key last-write is not called a physical connection time. Exact normalized instance matching adds `related_device_id` only when a USBSTOR instance is present in the same run. |
| Active `...\Services\BTHPORT\Parameters\Devices` | `os.device`; `os.device_connection` only when an explicit valid `LastConnected` FILETIME exists | Paired Bluetooth-device metadata. Names/addresses are private evidence. |
| Active `...\Control\Network` and `...\Services\Tcpip\Parameters\Interfaces` | `network.interface` | Adapter configuration and DHCP metadata. Interface records with the same stable GUID are merged across hives; secondary provenance is retained in `corroborating_provenance`. |
| `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards` | `network.interface` | Adapter inventory corroboration. It merges by exact ServiceName/GUID and is not treated as traffic evidence. |
| `NTUSER.DAT\Network\<drive>` and Explorer `MountPoints2\##server#share` | `network.share` | Per-profile mapped-share evidence with SID/profile context when supplied by the coordinator. No passwords are read. |
| WLAN profile XML under `ProgramData\Microsoft\Wlansvc\Profiles\Interfaces` | `network.wifi` | Profile name, SSID/name or hex, connection mode/type, authentication, encryption, 802.1X/FIPS flags, and MAC-randomization metadata. Credential-bearing XML subtrees are never copied. |
| `Windows\INF\setupapi.dev.log` | `os.device_connection` | Bounded USB/Bluetooth installation sections with exact byte range. Section-start time is preserved as local wall-clock time with unknown timezone; UTC is never invented. |

The manifest declares exactly these output types:

```text
os.usb_device
os.device
os.device_connection
os.volume_mount
network.wifi
network.interface
network.share
```

## Multi-input correlation and deduplication

The worker retains bounded facts until `finish`, so input order is irrelevant.
It accepts one active `SYSTEM` and one active `SOFTWARE` hive, multiple user
`NTUSER.DAT` hives, multiple WLAN XML files, and SetupAPI logs. A second active
machine hive is skipped instead of mixing separate Windows installations.
RegBack, Repair, Windows.old, VSS, and snapshot hives are excluded by default.

USB correlation uses only an exact normalized USBSTOR device-class/instance
substring. It enriches DeviceClasses, MountedDevices, and SetupAPI observations
with `related_device_id`; it does not manufacture a device relationship from a
friendly name. Network adapters with the same stable GUID are emitted once,
with unique fields and field provenance merged and secondary artifact
provenance retained.

The older `org.postmortem.recent-activity` technique also emits a basic
`os.usb_device` from the same USBSTOR key and an `os.network_profile` from
NetworkList. This worker intentionally preserves the legacy USB field names,
then enriches that fact with stable identity and corroboration. A coordinator
should suppress the legacy USB row when this dedicated technique is selected,
or deduplicate on the same source object plus normalized
`device_class`/`device_instance_id`, retaining both provenance observations.
It must not display two identical devices merely because two parsers examined
the same Registry key. This worker does **not** re-emit NetworkList as
`os.network_profile`, and does not call a generic NetworkList profile Wi-Fi;
`network.wifi` requires WLAN profile XML. The legacy network-profile record may
therefore compose with, rather than duplicate, a WLAN profile by exact profile
name/SSID when the application has a cross-artifact relationship layer.

## Timestamp and integer contract

Every structured timestamp is under `attributes.timestamps.<role>` and
contains:

- `raw` as an exact string;
- `sourceField`;
- `epoch` and `unit`;
- `precision`;
- `timezone`;
- `normalizedUtc` only when conversion is valid and the source timezone is UTC.

Windows FILETIME uses decimal raw strings, epoch `windows-filetime`, unit and
precision `100ns`, and timezone `UTC`. DHCP lease seconds use decimal raw
strings and Unix epoch seconds. SetupAPI local calendar values never receive a
`normalizedUtc`. The top-level artifact `timestamp` is only a valid normalized
UTC projection. Registry offsets/lengths inside artifact attributes and all
potentially 64-bit values are decimal strings; protocol provenance offsets use
the existing plugin schema's numeric fields.

## DHCP adapter configuration fields

Existing `network.interface` records additionally project these values from the
active SYSTEM control set's `Services\\Tcpip\\Parameters\\Interfaces` key:

- `EnableDHCP`: only a four-byte `REG_DWORD` decoded as unsigned DWORD is accepted.
  `dhcp_enabled` is `false` for observed zero and `true` for observed one. Missing,
  malformed, or other registry types do not become `false`. Valid DWORDs also
  retain exact decimal `dhcp_enabled_raw`; unexpected numeric states have this
  raw field only, never an inferred boolean.
- `DhcpSubnetMask`: observed `REG_SZ`/`REG_MULTI_SZ` values use the existing bounded
  string/list projection as `dhcp_subnet_mask`. Numeric/binary coercions are not
  accepted. Empty/oversized strings are omitted according to that helper's bounds.

Both fields carry SYSTEM key/value offsets and encoded registry byte lengths in
`field_provenance`. Interface records still merge by stable GUID across SYSTEM
and SOFTWARE; this adds no artifact type, selector, or duplicate interface record.
The interface timestamp remains configuration/key-write metadata, not evidence
of traffic, association, or a connection at that time.

Read-only field-presence/type inspection of the supplied WiFight original SYSTEM
hive (20,447,232 bytes, current control set 001) found ten interface keys, eight
`EnableDHCP` DWORDs, and one `DhcpSubnetMask` string. No actual IP addresses,
subnet-mask values, or credential material were logged. The original's inode,
size, mtime, atime and ctime were unchanged around mandatory-no-atime inspection.
This is field-availability proof, not an API ingestion/retest claim.

## Secret handling

- WLAN `sharedKey`, key material, passphrases, PSKs, EAP identities, and other
  credential subtrees are never selected, serialized, logged, or included in
  provenance strings. Only non-secret authentication/encryption mode names are
  emitted.
- Registry values whose names indicate password, passphrase, PSK, or key
  material are blocked by the field helpers.
- The worker does not decrypt DPAPI material, expose Wi-Fi keys, execute
  evidence, mutate evidence, or use the network.
- Synthetic tests contain `NEVER-EMIT-WLAN-SECRET` and assert that neither the
  value nor its XML element name reaches artifact/protocol output.

## Selector safety and transaction logs

Primary selectors are path-aware:

- exact `SYSTEM`/`SOFTWARE` under `/Windows/System32/config/`;
- exact `NTUSER.DAT` under a Windows user-profile path;
- `.xml` only under the WLAN profile interface directory;
- exact `setupapi.dev.log` under `/Windows/INF/`.

Narrow `sourceRootOnly` fallbacks exist for explicitly selected exported hives
and the exact SetupAPI basename. There is deliberately no generic XML root
fallback. Registry transaction logs are companions, never independent inputs:

```text
SYSTEM     + SYSTEM.LOG1     + SYSTEM.LOG2
SOFTWARE   + SOFTWARE.LOG1   + SOFTWARE.LOG2
NTUSER.DAT + NTUSER.DAT.LOG1 + NTUSER.DAT.LOG2
```

At most one non-empty LOG1 and LOG2 are applied read-only. Input bytes,
total-run bytes, registry records, text, artifacts, output, memory, runtime,
and parsing loops are bounded; cancellation is checked throughout.

## Configuration

| Key | Default | Hard maximum / behavior |
|---|---:|---|
| `maxInputBytes` | 512 MiB | 1 GiB including transaction logs |
| `maxTotalBytes` | 2 GiB | 4 GiB across the run |
| `maxRecords` | 1,000,000 | 5,000,000 Registry keys/log lines per input |
| `maxArtifacts` | 100,000 | 500,000 across the run |
| `maxTextBytes` | 256 KiB | 1 MiB per selected text field |
| `progressInterval` | 500 | 1-100,000 artifacts |
| `includeBackupHives` | `false` | explicit opt-in |

## Validation

Synthetic fixtures cover a WLAN profile containing a sentinel secret and a
bounded SetupAPI section. Unit/protocol tests cover path classification,
canonical timestamps, separator-insensitive USB correlation, secret-name
blocking, malformed/non-WLAN XML rejection, and local-time handling. The
optional live-corpus test reads (never writes) `POSTMORTEM_WINDOWS_REGISTRY_CORPUS`
or `/tmp/jimmy-registry-readonly` when present.

```bash
cargo test --all-targets
../../scripts/techniques.py validate windows-devices
cargo build --release --all-targets
```

`cargo fmt` and `cargo clippy` require the optional rustfmt/clippy components;
the project should run them in CI where those components are installed.
