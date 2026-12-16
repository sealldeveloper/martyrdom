# Repository scripts

## Independent Rust package verification

`scripts/verify_packages.py` discovers the launcher, every `crates/*` package, and every Rust technique without requiring a root Cargo workspace. It rejects missing lockfiles and duplicate Cargo package names.

```bash
./scripts/verify_packages.py list --group all
./scripts/verify_packages.py list --group crates --format json
./scripts/verify_packages.py run --group launcher --action check --action test

# See exactly what would run without invoking Cargo
./scripts/verify_packages.py run --group techniques --action fmt --action check --action test --dry-run

# Reproduce a deterministic CI shard (zero-based index)
./scripts/verify_packages.py list --group techniques --shard-index 0 --shard-count 6
./scripts/verify_packages.py run --group techniques --shard-index 0 --shard-count 6 --action check --action test

# Compact JSON suitable for a GitHub Actions matrix
./scripts/verify_packages.py matrix --group crates --shards 3
```

Check and test commands use `--all-targets --locked`. See `docs/TESTING.md` for the CI platform policy and full local commands.

## Technique matrix

`scripts/techniques.py` discovers every `techniques/*/technique.json` package instead of relying on a hand-maintained list. Validation checks the Draft 2020-12 schema, duplicate IDs, malformed JSON, and technique directories missing manifests in deterministic order.

```bash
./scripts/techniques.py list
./scripts/techniques.py list --format json
./scripts/techniques.py validate
./scripts/techniques.py check
./scripts/techniques.py test
./scripts/techniques.py build

# Print package commands without compiling
./scripts/techniques.py test --dry-run

# Restrict by manifest id or directory name
./scripts/techniques.py test org.postmortem.browser.firefox browser-chromium
```

Manifest validation requires the Python `jsonschema` package. Cargo commands run separately in each technique directory so one package cannot silently change another package's dependency resolution.

## Counts-only module-run acceptance

`verify_module_run.py` verifies one explicitly chosen local run and artifact type.
It is read-only unless `--submit` is supplied, requires literal loopback HTTP(S),
follows opaque cursors, and checks source/type/run provenance and stable counts.
Reports contain aggregates only and cannot overwrite an existing file.

```bash
python3 scripts/verify_module_run.py --base-url http://127.0.0.1:8080 \
  --case-id CASE --source-id SOURCE --technique-id org.postmortem.android.core \
  --run-id RUN --artifact-type software.package --expected-count 247 \
  --report /new/explicit/acceptance.json
```

A selected type is only a subset of a multi-output run. Duplicate-submission
preflight is not a transactional lock. Use `--help` for deadlines/page bounds;
zero results require an explicit `--expected-count 0`. Parent mocked tests passed
27/27 after enforcing cursor-bound page numbers and the API's root-job →
technique-child → module-run submission relationship. Parent read-only live acceptance
`b4f0cf88d` verified all 494 selected Android package rows across 50 cursor pages,
with run/input-file provenance and no submitted job. Report:
`docs/android-package-run-acceptance.json`. This covers that selected artifact
type, not every output of the 501-artifact module run.

## One-file streaming evidence staging

`stage_original_file.py` copies one explicitly named original with a 256-MiB
hard ceiling and 1-MiB streaming buffers. Linux no-atime/no-follow access,
source stability, independent destination hash, private permissions and
no-overwrite publication are required. It performs no API calls or sibling
inventory. Parent verification passed 17 new tests plus 5 old-stager regressions;
independent read-only review found no issue within its documented assumptions.

```bash
python3 scripts/stage_original_file.py --source /original/file.eml \
  --destination /private/staged/file.eml --manifest /private/manifests/new.json
```

This reads/copies/hashes **the entire file**, including email body bytes. It is
not the header-only parser. Publication is atomic per file, manifest last—not a
two-file transaction or crash-recovery guarantee. Hostile concurrent same-user
mutation of private staging directories is unsupported. See `--help`.

## Browser timestamp fidelity

`audit_browser_timestamps.py` checks live browser artifacts for the lossless timestamp contract in `docs/BROWSER_ARTIFACT_TIMESTAMP_CONTRACT.md`.

```bash
./scripts/audit_browser_timestamps.py \
  --case 01M9... \
  --source 01M9...
```

It fails when raw source timestamps are JSON numbers, when normalized timestamps lack source conversion metadata, or when required epoch, unit, precision, timezone, and source-field details are absent.
