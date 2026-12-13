# Windows Security Configuration

`org.postmortem.windows.security` is a read-only, bounded Postmortem technique for Windows security configuration. The release executable is `postmortem-windows-security` and speaks `postmortem.plugin/v1` JSONL.

## Evidence and outputs

The parser accepts active `SYSTEM`, `SOFTWARE`, `SECURITY`, and per-user `NTUSER.DAT` registry hives; Group Policy `Audit.csv`; and metadata-only files beneath Microsoft `Protect`, `Credentials`, and `Vault` profile directories.

It emits neutral data artifacts:

- `os.security_product` — Microsoft Defender settings/exclusions, Defender service configuration, and Security Center provider registrations.
- `os.firewall_rule` — structured firewall rules and profile policy.
- `os.audit_policy` — UAC/audit configuration, Advanced Audit Policy CSV rows, and opaque legacy LSA audit-policy record metadata.
- `os.volume_encryption` — BitLocker/EFS policy or configuration metadata. These records explicitly do **not** claim that a volume or file was encrypted at acquisition time.
- `os.credential_protection` — LSA, Credential Guard, DPAPI, Vault, Credential Manager, and EFS metadata identifiers.
- `analysis.security_finding` — only when `emitSecurityFindings: true` is explicitly configured, and only for an explicit registry value disabling Defender, Firewall, or UAC. The default is `false`.

## Safety and evidentiary rules

- Evidence is never changed.
- Deleted registry recovery is disabled. Backup, RegBack, repair, VSS, and `Windows.old` hives are excluded by default.
- Registry transaction logs supplied as companions are replayed read-only.
- Passwords, password hashes, DPAPI master-key bytes, Vault/Credential Manager records, BitLocker recovery material, EFS private keys, LSA secret values, and opaque encrypted blobs are never emitted.
- Credential-related files are not opened. Only the catalog path, filename identifier, source object ID, and file size are emitted.
- Registry binary values used by LSA are represented only by record presence and decimal byte length; their contents are neither decoded speculatively nor serialized.
- Registry numeric fields and byte lengths are decimal strings where exposed as attributes.
- Every registry artifact carries exact hive/key/value offsets in provenance/field provenance.
- Registry key last-write times use `attributes.timestamps.registry_key_last_write` with exact decimal FILETIME `raw`, `sourceField`, `epoch`, `unit`, `precision`, `timezone`, and `normalizedUtc` only when valid. The top-level timestamp is only that valid normalized projection.
- Firewall and encryption policies are configuration evidence, not proof that a control was enforced.

## Configuration

Defaults are deliberately bounded: 512 MiB per registry input (Audit CSV is hard-capped at 16 MiB), 100,000 artifacts, 1,000,000 registry/CSV records, 64 KiB per text field, findings disabled, and backup hives excluded.

Supported keys:

- `maxInputBytes`
- `maxArtifacts`
- `maxRecords`
- `maxTextBytes`
- `progressInterval`
- `includeBackupHives` (default `false`)
- `emitSecurityFindings` (default `false`)

## Build and test

```bash
cargo test --manifest-path techniques/windows-security/Cargo.toml
cargo build --release --manifest-path techniques/windows-security/Cargo.toml
python3 - <<'PY'
import json, jsonschema
schema = json.load(open('techniques/manifest.schema.json'))
manifest = json.load(open('techniques/windows-security/technique.json'))
jsonschema.validate(manifest, schema)
PY
```
