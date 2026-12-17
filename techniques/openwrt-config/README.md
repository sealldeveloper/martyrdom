# OpenWrt firmware, configuration and opkg forensics

`org.martyrdom.linux.openwrt` is an opt-in file-mode JSONL worker. It uses the
independent `crates/martyrdom-uci` grammar, not OpenWrt/libuci code. First-party
UCI parser source was consulted for syntax only; no upstream source was copied.
It executes no commands and makes no network requests or companion-file reads.

## Inputs and observations

`etc/openwrt_release` (64 KiB) produces `os.firmware_release` when both the distribution ID and release are present. Revision, target and architecture are optional. Only literal identifiers are accepted; the worker never sources the file. These fields describe the selected layer, not necessarily the running system. The record includes the file hash and byte span.

Other selectors accept `etc/config/{network,wireless,firewall,dhcp,dropbear,
system,uhttpd,rpcd,fstab,openvpn}` (1 MiB each), and `usr/lib/opkg/status` or
`var/lib/opkg/status` (16 MiB). Inputs require canonical `source_path` metadata;
the worker verifies the supported path suffix, not only the staged filename.
No extension-based guessing or recursive evidence traversal occurs.

Snapshots of `tmp/dhcp.leases`, `var/lib/misc/dnsmasq.leases`, `proc/net/arp`,
`proc/net/dev`, `etc/resolv.conf` and `tmp/resolv.conf.d/resolv.conf.auto` (1 MiB each)
produce `network.router_observation` records. These files are often absent in flash.
Match normalized MAC and IP addresses across complete ARP entries and DHCP leases;
they are not proof of device identity. `expiryRaw` is the first dnsmasq field, not
necessarily an absolute timestamp. Opaque client IDs are omitted. Interface byte and
packet counters are cumulative, not rates. Resolver addresses do not imply queries.
Lines over 4096 bytes or unrecognized records are skipped; more than 4096 observations
reject the input. OpenVPN UCI options describe configuration only, not peer activity.

UCI sections become interface/device, route, Wi-Fi, firewall, or generic router
configuration artifacts. `options` contains only package-specific allowlisted
values. Unknown and secret option **names** are retained in
`redacted_option_names`; all option occurrences retain byte/line spans in
`option_sources`. Passwords, Wi-Fi keys and rpcd password bodies are not emitted.
Credential-bearing URL patterns and obvious embedded secret markers are also
suppressed. This is field classification, not an arbitrary-content DLP scanner:
otherwise non-secret allowed values (such as SSIDs, hostnames, paths and IPs)
remain private evidence. Path-valued TLS/SSH key options identify locations only;
those referenced files are never opened. Raw grammar sections/settings cannot
be accidentally serialized or formatted with Debug.

opkg records preserve Package, Version, Architecture, Status, Depends,
Auto-Installed and Installed-Time. Description and unsupported fields are not
emitted. A recognized three-token opkg status tuple with final state `installed`
(including the `user` and `hold` flags) becomes `os.installed_application`;
other/missing/unknown statuses become `os.package_state` with their raw status
retained. `installed:false` means installation is **not established by this
status parser**, not proof no files exist. Installation/executable paths are
always empty: status evidence alone does not establish them. All nine output
types have self-contained, versioned JSON Schemas in `schemas/`.

All observations include source SHA-256 and exact record/section byte and line
ranges. Configuration observations explicitly say `configuration_only:true` and
`runtime_effectiveness:not_assessed`. They do not prove active interfaces,
authentication success, effective policy, package execution or installation paths.

## Boundaries

* Regular files only; symlinks rejected. Linux opens use O_NOFOLLOW, O_NONBLOCK,
  O_NOATIME and read-only access. No permission-changing or no-atime fallback.
* Identity/length and post-read mtime/length checks detect ordinary input races;
  they do not defeat a privileged adversary able to restore timestamps.
* UTF-8 only; NUL rejected. UCI rejects unknown commands, malformed/mismatched
  package grammar, duplicate named sections and exceeded bounds. See the grammar
  README for limits. Unsupported UCI files are not selected.
* opkg: 10,000 records, 128 fields/record, 4096 bytes/emitted field; duplicates or
  malformed lines fail the entire input. Unknown fields are skipped, not emitted.
* Worker: 64 KiB command frame, 16-frame control queue, 32 MiB total output.
  Manifest requests 256 MiB memory and 240 seconds. Output budget rejection
  happens before the affected input emits any artifact.
* Cancellation is checked per input, UCI section and opkg line. The independent
  bounded UCI grammar parse is not internally interruptible. Errors never quote
  raw input. Stdout is JSONL only.
* This package targets the Linux forensic host (O_NOATIME); no macOS/Windows
  runtime portability or rootfs completeness claim is made.

## Validation

```sh
cargo test --manifest-path techniques/openwrt-config/Cargo.toml
cargo test --manifest-path crates/martyrdom-uci/Cargo.toml
cargo build --manifest-path techniques/openwrt-config/Cargo.toml
python3 techniques/openwrt-config/scripts/generate_schemas.py
# Python jsonschema is required; never prints or saves evidence contents.
python3 techniques/openwrt-config/scripts/validate.py
python3 techniques/openwrt-config/scripts/validate.py --corpus-root /path/to/read-only/ext-root
```

Synthetic fixtures cover all seven output schemas, secret/unknown exclusion,
Unicode spans, malformed syntax, structural/resource limits, cancellation,
path/symlink rejection, installed/noninstalled states and JSONL protocol errors.
The validator checks the manifest, all seven artifact schemas, every artifact,
completion counts, and explicit per-file corpus counts. Real corpus files and
the config directory are opened with no-atime; artifacts remain in memory.
No API restarts or ingestion are performed by these commands.
