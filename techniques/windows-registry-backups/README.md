# Windows Registry Backup Inventory

`org.postmortem.windows.registry-backups` is a bounded, read-only
`postmortem.plugin/v1` file worker for exported and backup Windows registry
hives whose filenames cannot be trusted to describe their role. It was
validated against DownUnderCTF 2024 **SAM I Am** `sam.bak` and `system.bak`.

## Detection and role characterization

The worker first requires the binary `regf` base-block signature. An extension
or basename is only a scheduling hint: it never determines the hive role.
After checking the 4 KiB base block, the worker parses allocated registry keys
with deleted-cell recovery disabled and assigns a role from structural keys:

- **SAM**: `SAM\Domains\Account`, account users, and builtin aliases.
- **SYSTEM**: `Select`, ControlSet LSA, and MountedDevices structures.
- **SECURITY**: Policy, Secrets, and Cache structures.
- **SOFTWARE**: Windows CurrentVersion, Cryptography, and uninstall inventory.
- **NTUSER**: per-user Environment, Volatile Environment, and User Shell
  Folders structures.

An ambiguous or insufficient signature is reported as `UNKNOWN`; the worker
never falls back to the filename. The hive artifact includes base-block
sequence numbers, dirty state, FILETIME, version, checksum comparison, bounded
structural markers, record count, and byte size.

## Outputs

| Artifact | Meaning |
|---|---|
| `os.registry_hive_backup` | Registry base-block metadata and structurally characterized role |
| `os.offline_account` | SAM username/RID, optional full name and disabled state, plus booleans describing bounded encrypted-material records |
| `security.boot_key_material` | Availability of SYSTEM LSA class metadata required for boot-key reconstruction |
| `security.password_hash_material` | Aggregate availability and prerequisites for offline SAM credential derivation |

All integer values that can grow into 64-bit schemas are decimal strings.
Registry and base-block byte offsets are preserved in provenance. Account
artifacts reference the SAM `F,V` record but do not copy its credential bytes.

## Pairing boundary

A SAM and SYSTEM hive are correlated only when all of the following hold:

1. they arrived in the same plugin run;
2. they have the same coordinator `sourceId`/`source_id` when supplied; and
3. their evidence `sourcePath`/`source_path` values have the same normalized
   parent directory; and
4. exactly one structurally characterized SAM and one SYSTEM exist in that
   context.

If multiple SAM or SYSTEM hives occupy one context, pairing is refused with
`AMBIGUOUS_HIVE_PAIRING`. Hives from separate directories or data sources are
never combined. The staged host path is not used as forensic pairing evidence.

## Secret-handling boundary

This worker **does not derive or emit**:

- SYSTEM boot keys;
- SAM domain keys;
- LM or NT password hashes;
- password history hashes;
- cached-domain credentials, LSA secrets, DPAPI material, or plaintext;
- raw credential-bearing registry values or class-name contents.

For SYSTEM, it records only whether the required `JD`, `Skew1`, `GBG`, and
`Data` keys have non-empty class metadata. For SAM, it validates documented
bounded `V` record descriptors and records only presence booleans/counts. It
never serializes the bytes in those ranges.

Configuration keys such as `deriveHashes`, `emitHashes`, `bootKey`,
`dictionary`, or `password` are rejected. Opt-in hash derivation cannot be
implemented safely as a hidden worker switch: it requires an explicit
coordinator configuration and authorization contract, protected secret-output
storage, audit events, UI disclosure, export policy, and tests proving secrets
never enter logs or ordinary previews. Until that contract exists, derivation
fails closed.

## Selection

The manifest schedules common backup/export forms (`.bak`, `.hiv`, `.hive`)
and directly selected root-level `SAM`, `SYSTEM`, `SECURITY`, `SOFTWARE`, and
`NTUSER.DAT` files. Every selected input still must pass `regf` validation and
structural role characterization. A broad `.bak` selector is safe because
non-hive files are rejected before parser construction.

Transaction logs are intentionally not accepted in v1. Backups are
characterized as captured; the worker does not mutate them or silently replay
untrusted logs. Active-hive transaction-log recovery remains the responsibility
of the existing Windows accounts technique.

## Bounds and safety

- Symbolic links and non-regular files are rejected with `symlink_metadata`.
- Evidence is opened read-only and never executed or sent over a network.
- Per-input bytes default to 512 MiB (hard maximum 1 GiB).
- Per-run bytes default to 2 GiB (hard maximum 5 GiB).
- Registry keys default to 1,000,000 (hard maximum 5,000,000 per hive).
- Artifacts default to 100,000 (hard maximum 500,000 per run).
- Decoded text defaults to 64 KiB (hard maximum 128 KiB per field).
- Credential descriptor lengths are accepted only when their complete range is
  inside the already bounded SAM `V` value and no larger than 1 MiB.
- Cancellation is checked for every registry key and before output.
- JSONL output is capped at 128 MiB by the protocol executable.

## Validation

```bash
cargo test --all-targets --locked
cargo check --all-targets --locked
../../scripts/techniques.py validate windows-registry-backups
cargo build --release --all-targets --locked
```

`tests/live_corpus.rs` performs a read-only validation against:

```text
/home/n/Documents/CTFs/24-DownUnderCTF/samiam/samiam/sam.bak
/home/n/Documents/CTFs/24-DownUnderCTF/samiam/samiam/system.bak
```

Set `POSTMORTEM_WINDOWS_REGISTRY_BACKUP_CORPUS` to use another directory. The
test skips when both files are unavailable. It expects two accounts,
structural SAM/SYSTEM roles, complete boot-key metadata availability, safe
same-context correlation, and zero secret derivation or emission.

## Known boundaries

- This package inventories backup hives. Full active-host accounts and profiles
  belong to `org.postmortem.windows.accounts`.
- SECURITY, SOFTWARE, and NTUSER are characterized and inventoried but their
  detailed contents are left to dedicated parsers.
- Hive-role evidence is conservative and version-tolerant, not a filename
  alias table. Unusual or damaged hives may remain `UNKNOWN`.
- A dirty hive is reported as dirty; transaction-log replay and repair are not
  attempted.
