# RDCMan (.rdg) connection and credential recovery

`org.martyrdom.remote.rdcman-recovery` is a standalone, opt-in offline forensic technique for recovering saved remote desktop server hierarchies, credential profiles, and DPAPI-protected or cleartext passwords from Microsoft Remote Desktop Connection Manager (`.rdg`) XML files (KAPE `Targets/Apps/RemoteDesktopManager.tkape`).

## Supported formats

- **RDCMan XML (`.rdg`)**:
  - Validates `<RDCMan>` root element (`programVersion` / `schemaVersion`) and `<file>` container.
  - Walks `<credentialsProfiles>`, nested `<group>`, and `<server>` elements, preserving full group hierarchy (`folder_path`), inherited `<connectionSettings><port>`, and inherited `<logonCredentials>` (`inherit="FromParent"` or named `<profileName>` lookup from `<credentialsProfiles>`).
  - Unreferenced `<credentialsProfile>` entries are also emitted (`entry_kind: "credential_profile"`) so stored credentials are not dropped.
- **Credential recovery**:
  - `<password storeAsClearText="False">` (default): base64-encoded classic Windows User DPAPI blob containing UTF-16LE plaintext (optional trailing NUL stripped). Matched by master-key GUID against staged same-user `Microsoft/Protect/<SID>/<GUID>` companions via `companion_source_paths` and authenticated via `martyrdom-windows-dpapi`.
  - `<password storeAsClearText="True">`: cleartext password emitted with `decryption_state: "stored_plaintext"`, `sensitivity: "secret"`, and `secret_fields: ["password"]`.
  - When DPAPI unlock material or the matching same-user masterkey companion is absent, full server/group metadata is still emitted with `decryption_state: "secret_required"` and `masterkey_guid` (and no password). When unlock material is supplied and fails authentication, `decryption_state: "decryption_failed"` is emitted.

## Ephemeral configuration and security boundaries

Accepted optional start configuration fields:

- `dpapiPassword`: optional Windows user password (`1..=1024` bytes, no NUL; zeroized on drop).
- `dpapiNtHashHex`: optional 32-hex-character NT hash (zeroized on drop).
- `dpapiPrekeyHex`: optional 40-hex-character DPAPI prekey (zeroized on drop).
- `dpapiSystemMachineKeyHex`: optional 40-hex-character `DPAPI_SYSTEM` machine key (zeroized on drop).
- `dpapiSystemUserKeyHex`: optional 40-hex-character `DPAPI_SYSTEM` user key (zeroized on drop).
- `maxInputBytes`: optional unsigned integer (`1..=16777216`).

The worker operates strictly offline with no network access, password guessing, or brute force. XML parsing forbids DTDs, caps total XML nodes at 20,000, caps nesting depth at 64, supports UTF-8 and UTF-16, rejects symlinks and path traversal, enforces same-user Protect companion validation, and never reflects supplied secrets, masterkeys, or recovered passwords in errors, progress frames, or stderr.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/rdcman-recovery/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/rdcman-recovery/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate rdcman-recovery
```
