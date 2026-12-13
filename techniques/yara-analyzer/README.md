# YARA Analyzer

`org.postmortem.yara.analyzer` is an offline, bounded `postmortem.plugin/v1`
file technique backed by the pure-Rust **YARA-X 1.25.0** compiler and scanner.
It compiles configured rule files once at `start`, scans staged read-only file
copies, and emits one `analysis.yara_match` artifact per matching public rule.

## Autopsy parity

Autopsy 4.23 describes YARA Analyzer as a file-ingest module that:

- searches textual and binary patterns with user-managed YARA rule sets;
- lets an examiner select one or more rule sets;
- can scan all files or executable files only; and
- publishes matches below Results / Extracted Content.

Autopsy's implementation skips directories, zero-length/unallocated inputs,
uses a per-scan timeout, and changes its strategy at a 100 MiB file threshold.
This technique retains the 100 MiB default and the `all` / `executables`
choice, but is cross-platform and uses YARA-X rather than Autopsy's Windows
native wrapper.

Primary references (retrieved 2026-12-10):

- <https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/yara_page.html>
- <https://www.sleuthkit.org/autopsy/docs/api-docs/4.23.0/_yara_ingest_module_8java_source.html>
- <https://virustotal.github.io/yara-x/>

## Configuration

Rule sources are **never downloaded**. The host must explicitly supply local
rule files or directories in the `start.config` object:

```json
{
  "ruleSets": [
    {
      "name": "incident-rules",
      "files": ["/opt/case-rules/priority.yar"],
      "directories": ["/opt/case-rules/baseline"]
    }
  ],
  "scanMode": "all",
  "maxFileBytes": 104857600,
  "scanTimeoutSeconds": 30,
  "maxMatchesPerPattern": 64,
  "maxMatchedRules": 1024,
  "maxRuleBytes": 16777216,
  "maxRuleFiles": 512,
  "maxRuleDepth": 12
}
```

Top-level `ruleFiles` and `ruleDirectories` are shorthand for a rule set named
`default`. Directory discovery accepts `.yar` and `.yara` files, is stable and
sorted, has a depth bound, and does not follow symlinks. Explicit files may use
another extension. The host's `maxInputBytes` is an alias for `maxFileBytes`.
Supply only one of these keys. Unknown configuration fields are rejected.

Each source file receives a unique engine namespace derived from the rule-set
name, safe file name, and source SHA-256. This isolates duplicate rule names
and makes the matched rule's provenance unambiguous. Cross-file rule references
and YARA `include` statements are intentionally unsupported; consolidate such
rules into one source file. A syntax or safety error rejects only that source,
while other sources still compile. A run cannot start unless at least one rule
source compiled.

`scanMode: "executables"` recognizes PE, ELF, Mach-O/fat Mach-O magic and a
small executable-extension allowlist. Magic takes precedence over extension.

## Output

The artifact contains:

- rule identifier and YARA-X namespace;
- rule tags and typed metadata;
- each matched string identifier, text/hex/regexp kind, privacy flag, offset,
  length, and XOR key when applicable;
- captured match count and an explicit possible-truncation flag;
- rule-set name, safe source file name, source SHA-256, and source byte size;
- transparent `score`, `disposition`, and scoring reasons;
- evidence source path/object ID and parser/engine versions.

Matched bytes, rule source text, and compiler source snippets are never
emitted. Compiler diagnostics are reduced to a bounded one-line summary.
Rule metadata `score`, `notable`, and `severity` and well-known severity tags
influence the score; this is triage prioritization, not a malware verdict.

## Safety and limits

- no network access or rule download;
- no evidence writes;
- rule compilation once per run;
- YARA includes disabled to prevent implicit local-file reads;
- YARA `console` module disabled to keep output deterministic;
- potentially slow one-byte patterns and unbounded loops rejected at compile;
- per-file byte limit (100 MiB default, 512 MiB hard ceiling);
- rule file/count/aggregate byte/depth limits;
- native YARA-X scan timeout (30 seconds default, 300 seconds hard ceiling);
- bounded matches per pattern and matching rules per input;
- cancellation checked before/after compilation, reads, scans, and artifact
  emission. An active YARA-X scan stops at its timeout; cancellation observed
  during that scan is applied before any artifacts are emitted.

Supported built-in YARA-X modules are `pe`, `dotnet`, `elf`, `macho`, `math`,
`hash`, `string`, and `time`. Unsupported modules produce isolated compile
errors. This package does not run external commands, use VirusTotal services,
or claim that a YARA match proves maliciousness.

## Protocol example

```jsonl
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{"ruleDirectories":["/case/rules"]}}
{"type":"input","input_id":"file-1","staged_path":"/staging/file","metadata":{"source_path":"Users/alice/file.bin"}}
{"type":"finish"}
```

The `ready` frame includes engine versions and a rule compilation summary,
including isolated rejected-source diagnostics.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release
python3 ../../scripts/validate_technique_manifests.py
```

The bundled rule and sample are synthetic test fixtures only and are not loaded
unless explicitly configured.
