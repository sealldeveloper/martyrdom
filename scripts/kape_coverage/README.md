# KapeFiles coverage inventory (offline, non-executing)

The upstream [EricZimmerman/KapeFiles](https://github.com/EricZimmerman/KapeFiles)
repository provides **acquisition targets** (`.tkape`) and **recipes to run
external executables** (`.mkape`), not 897 Martyrdom analysis parsers. This
folder catalogs **all** definitions in a locally available upstream checkout;
it never registers them as techniques, executes KAPE or module processors,
downloads tools, stages evidence, or reads files from an evidence source.
Every target defaults to `acquisition-only`, every module to
`external-execution-not-supported`. They cannot be treated as supported
Martyrdom parsing techniques on the basis of similar names. Implementation of
each family needs separate evidence, security review, validation and tests.

## Pinned upstream snapshot

`snapshot-454c95aa.json` inventories the local upstream checkout at git HEAD
`454c95aa23cff83f8a568589a6207b53e3b55f8b` (source definition tree SHA-256
`9293c579623212f5dc4fde7a32431ec8c6fe3b150d7f3e5b05f899f514621c5a`).
It includes 432 targets (421 enabled, 11 under `!Disabled`) and 465 modules
(452 enabled, 13 under `!Disabled`). It records 1 upstream module self-cycle
(`Modules/Compound/bstrings_CryptoWallets.mkape`) and 12 enabled-to-disabled
module reference edges; there are no missing references. **Those diagnostics
are upstream facts, not license to run the affected modules.** A file whose
name begins `!` outside the `!Disabled` directory is not automatically
classified as disabled. The snapshot is 330,311 bytes with SHA-256
`18eaa7a4832501a064583f1270cb7e46835efddd5e014a9349b340e159894a38`.

The snapshot contains only source-relative definition paths, IDs, versions,
content hashes, enabled/disabled flags, entry counts, resolved compound edges,
status and diagnostics. It deliberately omits external binary URLs, command
lines, executable names, raw acquisition patterns, raw YAML, forensic data,
credentials and configurations. The aggregate tree digest covers all 897
sorted definition paths and their byte-level SHA-256 values. Git HEAD is
recorded independently and does **not** establish that a checkout is clean;
the content digest pins the actual bytes inventoried. No parser mappings are included in this snapshot. The separate
`reviewed-mappings.json` contains narrowly scoped overlaps for Signal, Slack,
Dropbox, OneDrive, Syncthing, KeePass 2, KeePassXC, classic Teams, Telegram Desktop lifecycle logs, historic Skype, FileZilla Client settings, legacy Google Drive logs, MEGAsync logs, mIRC session headers, Cline task-history structure, experimental Zoom QoS lines, OpenCode log headers and rclone saved backend declarations; no mapping claims full target coverage.
Signal configuration inventory reports presence of selected fields, not their
values or decryption of stock encrypted databases.

## Run

Dependency: Python 3.10+ and `PyYAML>=6,<7` (install from a trusted package
source; no other runtime packages). Use an already cloned, direct local
KapeFiles git checkout with a real `.git` directory; the script performs no
network operations and never invokes `git`, KAPE or a module binary.

```sh
python3 scripts/kape_coverage/audit.py \
  --kape-root "$KAPEFILES_CHECKOUT" \
  --expected-revision 454c95aa23cff83f8a568589a6207b53e3b55f8b \
  > /tmp/kape-coverage.json
python3 -m unittest discover -s scripts/kape_coverage -p 'test_*.py' -v
```

Normal mode prints a complete deterministic JSON report to stdout and a
summary warning to stderr for graph diagnostics; `--strict` still prints the
complete report, then exits 2 when **any** cycle, missing reference or
enabled-to-disabled edge exists. Hence the pinned upstream currently yields
exit 2 under `--strict`. Invalid YAML, duplicate YAML keys/basenames/IDs,
symlinked source files or directories, oversized definitions and unsupported
source layouts are fatal. Missing references and other graph issues appear
in JSON and are fatal with `--strict`.

The loader derives from `yaml.SafeLoader`, rejects all aliases/anchors and
duplicate mapping keys, and limits each definition to 1 MiB, each input
manifest to 1 MiB, mapping file to 128 KiB, each definition group to 2,000
files, combined definition bytes to 64 MiB and combined entries to 20,000.
It does not follow symlinks in the source tree. References are resolved
by case-insensitive basename within **their own** group; the graph records
cycles and missing/disabled edges without executing or expanding them.

## Optional reviewed *partial* mappings

There is no name-based guess. A researcher may provide a separately authored
mapping JSON plus a local Martyrdom checkout root. For each target the JSON
requires its byte-level hash, an existing technique ID, explicit `partial`
scope, reviewer and evidence; stale hashes, absent manifests, module mappings
and `full` coverage claims are refused. Reviewer and evidence strings are
never copied into the report. `reviewed-mappings.json` contains explicitly partial, source-reviewed
Signal profile/log, Slack workspace/log, Dropbox-profile/history, OneDrive ODL
structural logs, Syncthing folder declarations, KeePass 2 and KeePassXC recent-vault state, classic Teams settings, Telegram Desktop lifecycle markers, historic Skype messages, FileZilla Client saved-server settings, legacy Google Drive logs, MEGAsync log structure, mIRC session-start markers, Cline task-history message/block counts, experimental Zoom QoS observations, OpenCode log headers and rclone config backend types;
it does not change the
pinned unreviewed snapshot or claim Signal decryption, Slack or Teams chat-store
extraction, KeePassXC vault recovery, complete Dropbox history, or Windows
runtime verification. The CLI
checks explicit declarations and checksums but **cannot establish forensic
coverage by itself**: manually
inspect selectors, actual parser behavior and sample artifacts before writing
such a mapping. A mapping is evidence of a reviewed partial overlap, not
implementation of the complete KAPE target. The optional reviewed mapping
file is bundled separately from the immutable upstream inventory.

```json
{"mappings": [{
  "definition": "Targets/Apps/Signal.tkape",
  "definition_sha256": "<64 lowercase hex digits from the inventoried upstream file>",
  "technique_id": "org.martyrdom.chat.signal",
  "scope": "partial",
  "reviewed_by": "<reviewer>",
  "evidence": "<concrete, independently verified parser/selector scope>"
}]}
```

Pass `--mapping-file scripts/kape_coverage/reviewed-mappings.json --manifest-root .`
from the Martyrdom checkout root (or supply separately reviewed files).
`manifest-root` must contain a `techniques/` directory with ordinary local
`technique.json` manifests. **Do not pass sensitive evidence into reviews**;
this catalog is not an evidence store.

## License and provenance

The inventoried KapeFiles repository states **MIT License, Copyright (c) 2023
Eric Zimmerman**; see its
[`LICENSE`](https://github.com/EricZimmerman/KapeFiles/blob/454c95aa23cff83f8a568589a6207b53e3b55f8b/LICENSE).
Retain its copyright and license notice when redistributing substantial
copies. This inventory is derived from upstream definitions, but contains
neither the original YAML nor any external executables. KAPE itself and
third-party module binaries have **separate** licensing, provenance and
execution risk; this MIT notice grants no rights to them.
