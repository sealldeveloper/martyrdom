# Windows Wi-Fi profile metadata

`org.postmortem.windows.wifi` is a local, file-mode Windows WLAN XML profile
parser. It emits one `network.wifi_profile` per supported profile, with exact
source-file offset/length and SHA-256 provenance.

## Implemented slice

Selectors target `.xml` files beneath
`Microsoft/Wlansvc/Profiles/Interfaces/`. The parser requires the Microsoft WLAN
profile-v1 namespace and uses direct, namespace-qualified fields rather than
searching arbitrary XML descendants.

Output includes profile/SSID names and raw SSID hex, connection mode/type,
authentication/encryption/useOneX, key type, raw protection flag, and whether a
`keyMaterial` element exists. Those strings describe exported configuration;
they do not establish that a host connected, a policy was applied, or a protected
key can be decrypted. It does not infer interface identity from a filename.

**Key material is never returned, logged, decrypted or hashed separately.** No
network, authentication, dictionary search or credential validation occurs. SSID
and profile names are private investigation metadata. The whole-file digest
includes all source bytes, as ordinary forensic integrity provenance.

Not yet implemented: WLAN EVTX connection history, NetworkList registry metadata,
SRUM joins, EAP/802.1X extension parsing, or DPAPI/key recovery. Missing fields are
null, not inferred. UTF-8 and BOM-marked UTF-16 are supported.

## Bounds and protocol

- At most 1 MiB/input; 8,192 XML nodes; 32 levels; 1,024 UTF-8 bytes/scalar.
- DTD/entity declarations, ambiguous duplicate fields and nested scalar elements
  are rejected; roxmltree never fetches external resources.
- Regular files only; final-component symlinks rejected. Unix opens also use
  `O_NOFOLLOW`/`O_NONBLOCK` and verify file identity before reading. Use private
  immutable coordinator staging; ancestor/same-inode mutation races require
  stronger handle-relative filesystem isolation.
- Bounded 64 KiB control frames, 16 queued commands, 8 MiB total stdout budget,
  120-second manifest timeout, 128 MiB worker memory ceiling.
- Cancellation checks surround bounded reads/XML parsing. A single XML parse
  cannot be interrupted internally. Errors never echo XML contents or paths.
- Empty/null start configuration or coordinator `maxInputBytes` (1–1,048,576)
  is accepted. A smaller supplied limit is enforced before/read-bounded during
  input loading; unknown keys and invalid bounds fail closed. Canonical
  `source_path` or `sourcePath` metadata is required, avoiding host staging-path leakage.
- Budget exhaustion fails explicitly; no silent partial-success result.

## Verification

```bash
cargo test --locked --all-targets
cargo build --locked
python3 ../../scripts/techniques.py validate windows-wifi
```

Synthetic tests cover secret exclusion, provenance, UTF-16, malformed XML, DTD,
namespace/duplicate handling, depth/node/size limits, cancellation, file types,
symlinks and the JSONL roundtrip. Tests are not a claim of live-corpus success;
record that separately after running against original WLAN profile evidence.
