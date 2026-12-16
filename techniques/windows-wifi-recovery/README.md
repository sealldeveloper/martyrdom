# Windows Wi-Fi secret recovery

`org.martyrdom.windows.wifi-recovery` is a separate, explicit credential-recovery technique. It does not change the safe metadata-only `org.martyrdom.windows.wifi` parser.

The worker accepts Microsoft WLAN profile-v1 XML beneath `Microsoft/Wlansvc/Profiles/Interfaces/`. It requires `sharedKey/protected=true`, decodes the hexadecimal `keyMaterial` as a classic DPAPI blob, reads its referenced master-key GUID, and uses exactly one matching staged `Microsoft/Protect/<SID>/<GUID>` or `Microsoft/Protect/S-1-5-18/User/<GUID>` companion. The companion source paths must be supplied in `metadata.companion_source_paths` in the same order as `companions`.

Accepted ephemeral start fields are `dpapiPassword`, `dpapiNtHashHex`, `dpapiPrekeyHex`, `dpapiSystemMachineKeyHex`, and `dpapiSystemUserKeyHex`. At least one is required. The authenticated 64-byte master key exists only inside the worker and is never emitted. The recovered PSK is emitted only as the restricted `network.wifi_secret.attributes.password` field, explicitly listed in `secret_fields`. Runs must be treated as non-replayable by their coordinator.

The implementation is offline and performs no password guessing, network access, live DPAPI calls, or profile modification. Plaintext/unprotected profiles, unsupported/tampered blobs, absent or ambiguous master-key companions, wrong recovery values, duplicate XML scalars, excessive XML, and invalid secret encodings fail closed. Progress, warnings, stderr, and error messages never include supplied values, master-key bytes, blob bytes, or recovered passwords.

## Verification

```bash
cargo test --manifest-path techniques/windows-wifi-recovery/Cargo.toml --locked --all-targets
cargo build --manifest-path techniques/windows-wifi-recovery/Cargo.toml --locked
python3 scripts/techniques.py validate windows-wifi-recovery
```

Tests include an external impacket-oracle WLAN DPAPI vector, wrong-key/tamper behavior, strict configuration/context handling, and JSONL non-reflection. Original-corpus validation must remain environment-gated and must never print recovered credentials.
