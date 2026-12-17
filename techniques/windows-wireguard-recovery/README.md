# Windows WireGuard VPN config recovery

`org.martyrdom.windows.wireguard-recovery` is a standalone, opt-in credential-recovery technique for offline authenticated decryption of Windows WireGuard `*.conf.dpapi` tunnel configurations (matching KAPE `Targets/Apps/WireGuard.tkape`).

The worker accepts DPAPI-protected WireGuard configuration blobs under `/WireGuard/Data/Configurations/` (or shallow single-file triage directories up to depth 2 ending in `.conf.dpapi`). It parses the classic `DPAPI_BLOB`, reads its referenced master-key GUID, and requires exactly one matching staged `Microsoft/Protect/<SID>/<GUID>` or `Microsoft/Protect/S-1-5-18/User/<GUID>` companion identified through `metadata.companion_source_paths`.

Accepted ephemeral start fields are `dpapiPassword`, `dpapiNtHashHex`, `dpapiPrekeyHex`, `dpapiSystemMachineKeyHex`, `dpapiSystemUserKeyHex`, and `maxInputBytes` (capped at 1 MiB). All secret fields are optional: when a coordinator stages a unique same-installation `Windows/System32/config/SYSTEM` and `SECURITY` hive pair (plus any matching `.LOG1`/`.LOG2` transaction logs) alongside a LocalSystem (`S-1-5-18`) master key, the worker derives `DPAPI_SYSTEM` prekeys transiently through `martyrdom-windows-account-secrets`. Absent key material yields `DPAPI_LOCKED`; malformed, partial, symlinked, or ambiguous staged companions fail closed.

Decrypted plaintext is held in zeroizing buffers and strictly parsed as a UTF-8 WireGuard INI configuration containing one `[Interface]` section and one or more `[Peer]` sections. Recovered tunnel configurations are emitted as `network.vpn_config` (`category: "network"`, `sensitivity: "secret"`) with `attributes.secret_fields` enumerating the exact secret attribute keys present (`["private_key"]` or `["private_key", "preshared_keys"]`). Master keys, prekeys, passwords, raw DPAPI bytes, and decrypted tunnel secrets are never logged or reflected in errors, progress frames, or stderr.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/windows-wireguard-recovery/Cargo.toml --offline --locked --all-targets
CARGO_TARGET_DIR=target/techniques cargo clippy --manifest-path techniques/windows-wireguard-recovery/Cargo.toml --offline --locked --all-targets -- -D warnings
python3 scripts/techniques.py validate windows-wireguard-recovery
```
