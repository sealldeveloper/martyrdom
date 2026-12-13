# Windows Accounts and Profiles

`org.postmortem.windows.accounts` is a read-only, bounded `postmortem.plugin/v1`
parser for Windows local-account evidence. It targets the account capability of
Autopsy 4.23 without invoking RegRipper and without extracting credential
material.

## Evidence and correlation model

The worker accepts one separately staged active `SAM`, `SOFTWARE`, and `SYSTEM`
hive in one plugin run. It retains bounded parsed context until `finish`, then
correlates the hives before emitting artifacts. Input order is irrelevant.
This is required because each hive arrives in its own protocol `input` frame.
A second hive of the same type is skipped with a warning rather than mixing
account identities from two Windows installations.
Artifacts remain associated with the hive and object that supplied their
primary evidence.

- **SAM**
  - `SAM\\Domains\\Account\\Users\\<RID>\\V`: username, full name,
    comment, user comment, home directory/drive, logon script, profile path,
    workstations, and conservative account-type hint.
  - `...\\F`: embedded RID, account-control flags, login and bad-password
    counts, last logon, password-set, account-expiry, and last bad-password
    times. These are emitted only for a complete recognized fixed record;
    missing/truncated/wrong-type records have unknown control/status metadata,
    not invented active status or zero counters.
  - `...\\Users\\Names\\<username>` key last-write time: account creation
    evidence.
  - `SAM\\Domains\\Account\\V/F`: local machine SID components and domain
    password-age policy. A password-expiry timestamp is emitted only when it
    can be calculated from a non-zero password-set FILETIME, a finite maximum
    password age, and an account that is not marked password-never-expires.
  - `SAM\\Domains\\Builtin\\Aliases\\<RID>\\C`: local group names,
    comments, member SIDs, and group last-write times.
  - `ResetData`: bounded recognized question text/count only, with explicit
    processing and known-count state. Question-only typed serde structures
    skip unknown fields; no `answer` field exists in the model or output.
    Absence/unparsed/unsupported/limited data never becomes a claimed count0.
- **SOFTWARE**
  - `Microsoft\\Cryptography\\MachineGuid`: stable host identity.
  - `Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\<SID>`: raw and
    normalized profile path, flags/state/refcount, recorded load/unload time
    pairs, account/profile relationship, and registry provenance. Time halves
    require actual REG_DWORD values with encoded/decoded length4; both exact
    High/Low value-cell offsets are retained in `source_fields`. Missing,
    incomplete or unsupported pairs are unknown, not zero or "never used".
    These stored configuration values do not prove interactive logon/logoff.
- **SYSTEM**
  - `Select\\Current` and
    `ControlSetNNN\\Control\\ComputerName\\(Active)ComputerName`: current
    host name and host relationship.

Stable identifiers use canonical Windows SIDs where possible:

- user account: `windows:sid:S-1-5-21-...-RID`
- built-in group instance: `windows:local-group:<realm-or-host-token>:RID`
- local realm: `windows:local-realm:S-1-5-21-...`
- host: `windows:machine-guid:<guid>` with machine-SID fallback
- profile: `windows:profile:<host-token>:<sid>:<normalized-path-token>`

## Outputs

| Type | Meaning |
|---|---|
| `os.account` | A user (`account_type=user`) or local group (`account_type=group`) |
| `os.user_profile` | ProfileList record, linked to account/realm/host when known |
| `os.account_membership` | SID membership in a local group |
| `os.account_realm` | Stable Windows-local account realm |
| `os.host_identity` | Machine GUID/SID/computer-name identity |

Every artifact includes a registry locator, source object, parser version,
registry key/value-cell byte offset, and `source_fields` roles. The canonical
`attributes.timestamps` object stores the timestamp role, original 64-bit
value as a **decimal string**, encoding, normalized UTC RFC 3339 value when
valid, and field provenance. Counts, RIDs, flags, and other values that may be
promoted to 64-bit schemas are also serialized as decimal strings to avoid
JSON precision loss.

## Selection and transaction logs

Primary selectors require an exact, case-insensitive hive basename and the
active path `/Windows/System32/config/<HIVE>`. `sourceRootOnly` selectors are a
narrow fallback for a user directly selecting an exported hive root. The
worker does not globally claim arbitrary files named `SAM`.

The coordinator should stage transaction logs as `companions` of their hive:

```text
SAM       + SAM.LOG1       + SAM.LOG2
SOFTWARE  + SOFTWARE.LOG1  + SOFTWARE.LOG2
SYSTEM    + SYSTEM.LOG1    + SYSTEM.LOG2
```

At most two `.LOG1`/`.LOG2` companions are accepted. Their sizes count against
the per-input and total-run limits. `notatin` applies them read-only before
iteration. Log files must not be submitted as independent evidence inputs.

RegBack, Repair, VSS/System Volume Information, Windows.old, and obvious
snapshot paths are excluded from *current* host identity by default. An
explicit analyst configuration `includeBackupHives: true` is required to parse
such hives. The API coordinator still needs to stage `SAM` (and, for other
techniques, `SECURITY`) companions; older hard-coded companion lists that only
include SOFTWARE/SYSTEM/NTUSER are insufficient.

## Safety and privacy

- Evidence and companions are opened read-only; the worker never modifies a
  hive, executes evidence, or uses the network.
- Deleted-cell recovery is disabled. Parsing, input bytes, records, artifacts,
  text, runtime, memory, and output are bounded; cancellation is checked for
  every registry key.
- The worker does **not** decrypt or emit LM/NT password hashes, password
  hints, supplemental credentials, DPAPI material, security-question answers,
  or raw `ResetData` JSON. `security_answers_emitted` is always `false`.
- User records always state `credential_processing_state = "NOT_EXTRACTED"`
  and `password_hashes_emitted = false`. These and `security_answers_emitted`
  are processing-policy facts, **not** claims that hashes/answers do not exist.
- Security-question text can itself be private and is classified with the
  account artifact as `private`.
- A malformed field is omitted rather than guessed. Account existence is not
  inferred from ProfileList alone, and a profile relationship is made only by
  exact canonical SID equality.

## Configuration

All settings are optional:

| Key | Default | Hard maximum / behavior |
|---|---:|---|
| `maxInputBytes` | 512 MiB | 1 GiB, including transaction logs |
| `maxTotalBytes` | 1.5 GiB | 3 GiB across the run |
| `maxRecords` | 1,000,000 | 5,000,000 registry keys per hive |
| `maxArtifacts` | 100,000 | 500,000 per run |
| `maxTextBytes` | 64 KiB | 128 KiB per decoded field |
| `progressInterval` | 500 | 1-100,000 artifacts |
| `includeBackupHives` | `false` | opt-in only |

## Fixtures and validation

`fixtures/` contains synthetic, non-secret SAM `V`/`F` structures and a
`ResetData` sample whose sentinel answers are asserted absent from output.
They are structural unit fixtures, not a complete registry hive. The protocol
tests use a malformed-hive fixture to verify fail-closed behavior.

```bash
cargo fmt --check
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
../../scripts/techniques.py validate windows-accounts
cargo build --release --all-targets
```

`tests/live_corpus.rs` is now strictly opt-in via an explicitly supplied
`POSTMORTEM_WINDOWS_REGISTRY_CORPUS`; it does not automatically inspect a
`/tmp` corpus. Private-hive validation requires separate authorization.
Leave that variable unset for synthetic-only tests. No private hive was read
or scheduled for the additive metadata-state change.

See [METADATA_STATES.md](METADATA_STATES.md) for exact state/count semantics,
synthetic-only acceptance commands and the additive user-attribute schema.

## Known boundaries

- Domain/Active Directory accounts require NTDS/SECURITY-oriented techniques;
  this package reports local SAM accounts and SID-valued group members.
- The machine SID is decoded from the documented final three sub-authorities
  in `SAM\\Domains\\Account\\V` and prefixed with `S-1-5-21`; malformed or
  zero components are not promoted to a realm.
- Profile environment variables are preserved in `path_raw`; `path` only
  normalizes separators and does not invent environment expansion.
- Registry value provenance points to the on-disk value cell. Variable-field
  offsets inside SAM `V`/`C` blobs are represented by the registry locator and
  `source_fields`; they are not mislabeled as physical file offsets.
