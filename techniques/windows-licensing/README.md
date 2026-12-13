# Windows product and licensing evidence

`org.postmortem.windows.licensing` is an opt-in offline SOFTWARE-hive parser,
inspired by the **capability** of NirSoft ProduKey, not its implementation.
No NirSoft binary/code is included and no remote/live-machine collection occurs.

## Current implemented slice

- Product name, edition, installation type, display/current version, build,
  ProductId, registered owner and organization from the exact allowlisted
  `Microsoft\Windows NT\CurrentVersion` values.
- Stored `SoftwareProtectionPlatform\BackupProductKeyDefault`, when it has a
  supported five-by-five key shape. Whitespace is trimmed and case normalized;
  malformed values are reported without echoing their contents.
- Legacy `DigitalProductId` base-24 decoding **only** when CurrentVersion is
  explicitly 5.0/5.1/5.2/6.0/6.1. Newer/unknown encodings remain unrecovered, with
  a reason, byte count and digest; they are not blindly decoded into plausible
  looking keys. Synthetic vectors verify the legacy arithmetic. No real legacy
  OS-corpus validation is claimed until separately recorded.

Outputs are `os.licensing_installation` and `os.software_license`. Recovered
product keys are secret-sensitive evidence fields with explicit UI reveal/copy
confirmation; API table summaries never inline the full key. Raw API responses
and case storage still contain that field and must be protected appropriately.
Presentation masking is not encryption at rest or authorization.

**A stored/decoded key is not proof of activation, ownership, transferability,
uniqueness, or that it is the correct retail/OEM key.** Windows can store generic
setup/KMS keys; digital entitlement may not be recoverable from these values.
Every artifact states `activationValidity=not_assessed`. Firmware MSDM/OA3 keys,
Microsoft Office/SQL/Exchange product formats and modern DigitalProductId4
interpretation are not implemented. The module does not activate products or
contact activation services.

## Provenance and transaction logs

Artifacts retain the original evidence path, exact registry key and value name,
value-cell start offset in the effective parsed view (not a false raw-primary-
hive decoded-data span, especially after log replay), raw last-written
FILETIME as a decimal string, original dirty-hive state and names of non-empty
transaction logs supplied to the parser. Coordinator registry companion source
paths are also preserved by the API's existing normalization layer.

Only adjacent same-basename LOG1/LOG2 files are accepted; unknown, duplicate,
symlink or out-of-root companions are rejected. Empty logs are not counted as
replayed input. Dirty hives without non-empty logs receive a warning that the
configuration may be stale. Applying a transaction log does not establish that
this is the latest possible host snapshot.

## Safety and bounds

- Regular no-follow read-only files, Linux no-atime opens, identity/size checks.
- Aggregate primary hive plus logs at most 512 MiB; at most two log companions.
- Direct queries of two allowlisted registry keys, at most 256 values/key.
- 4096 UTF-8 bytes/scalar, 64 KiB DigitalProductId ceiling, fixed small outputs.
- 64 KiB control frames, 16 queued commands, 8 MiB total protocol output.
- Cancellation around parser operations; notatin's individual build/query calls
  are not internally interruptible. Worker manifest requests a 240-second
  timeout and 1024 MiB memory allowance; OS-level resource enforcement remains
  a coordinator/deployment responsibility.
- Error messages never echo recovered keys, arbitrary registry contents, or
  host staging paths. Private immutable staging remains necessary against
  same-inode mutation races.

## Verification

```bash
python3 fixtures/generate.py
cargo test --locked --all-targets
cargo build --locked
python3 ../../scripts/techniques.py validate windows-licensing
```

Preserve `Cargo.lock`: Notatin 1.0.1's broad parser dependency can otherwise
resolve to incompatible nom 8. This package aligns Notatin and the direct nom
constraint on nom 7.1.3 in its committed lockfile, matching the working registry
packages. Do not regenerate/update that resolution without rerunning all tests.

Fixtures contain only synthetic names and invented non-activation product keys.
An explicit real-corpus run can be enabled without printing key values:

```bash
POSTMORTEM_LICENSING_SOFTWARE=/path/to/original/SOFTWARE \
  cargo test --locked --test live_corpus -- --nocapture
```

Record real-corpus, schema and API outcomes separately. A passing stub/skipped
corpus test or standalone build does not establish real-corpus or UI integration.
