# Interesting Files Identifier

`postmortem-interesting-files` is an isolated, read-only `postmortem.plugin/v1` worker for declarative file and directory classification. It follows the documented Autopsy 4.23 Interesting Files Identifier behavior: every condition in a rule must match, any inclusive rule can include an item, and a matching exclusion suppresses the entire rule set.

Official behavior reference: <https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/interesting_files_identifier_page.html>

## Rule-set semantics

A rule set uses the versioned `postmortem.interesting-files/v1` document format. The JSON Schema is in [`schemas/interesting-file-rules.v1.schema.json`](schemas/interesting-file-rules.v1.schema.json).

- No rules: nothing matches.
- Include rules only: at least one include rule must match.
- Include and exclude rules: at least one include must match and no exclusion may match.
- Exclude rules only: every item that does not match an exclusion is implicitly included.
- Conditions within a rule are ANDed.
- Matching include rules are combined into one `analysis.interesting_file` result per rule set.
- `ignoreKnownFiles` suppresses `known` and `no_change` files, matching Autopsy's NSRL-ignore option. A `notable`/known-bad file is never suppressed.

The worker extends the Autopsy UI's file/path/MIME/size/time predicates with explicit conditions over coordinator-supplied hashes, generic metadata, and earlier typed artifacts. It does not calculate hashes or identify MIME types itself; schedule Hash Lookup and File Type Identification first when those fields are required.

## Supported conditions

| Field | Operators | Notes |
|---|---|---|
| `path`, `name`, `extension`, `kind`, `mime` | `equals`, `contains`, `starts_with`, `ends_with`, `regex`, `in`, `exists`; `path` also supports `component_equals` | Text comparisons default to case-insensitive. Source paths normalize `\\` to `/`. |
| `size` | `equals`, `greater_than`, `greater_or_equal`, `less_than`, `less_or_equal`, `between`, `exists` | Bytes; `between` is inclusive. |
| `modifiedAt` | `before`, `after`, `within_seconds`, `exists` | RFC 3339 or epoch seconds. `within_seconds` uses the run's deterministic `evaluationTime`. |
| `hash` | `equals`, `in`, `exists` | Requires `algorithm`: `md5`, `sha1`, or `sha256`. Values must have the exact hexadecimal length. |
| `metadata` | scalar equality/list/text/numeric operators and `exists` | Requires a bounded dotted `key`, such as `owner.department`. |
| `artifact` | scalar equality/list/text/numeric operators and `exists` | Requires `artifactType`; an optional dotted `attribute` is read below `attributes`. Without an attribute, only `exists` is valid. |

Example:

```json
{
  "schema": "postmortem.interesting-files/v1",
  "id": "org.example.downloaded-archives",
  "name": "Downloaded archives",
  "version": "1.0.0",
  "ignoreKnownFiles": true,
  "rules": [
    {
      "id": "archive-in-downloads",
      "name": "Archive in a user Downloads directory",
      "effect": "include",
      "score": 75,
      "conditions": [
        {"field": "path", "operator": "regex", "value": "(?:^|/)Users/[^/]+/Downloads(?:/|$)"},
        {"field": "extension", "operator": "in", "values": ["zip", "rar", "7z"]},
        {"field": "mime", "operator": "equals", "value": "application/zip"}
      ]
    },
    {
      "id": "exclude-cache",
      "effect": "exclude",
      "conditions": [
        {"field": "path", "operator": "component_equals", "value": "Cache"}
      ]
    }
  ]
}
```

A complete fixture is in [`fixtures/official-like-rules.v1.json`](fixtures/official-like-rules.v1.json).

## Scoring

Each include rule can assign a score from 0–100. A matched set receives the maximum matched include score, or `defaultScore` (50 by default). Score classes are:

- below 40: `informational`
- 40 through the set's `likelyNotableThreshold` minus one: `interesting`
- `likelyNotableThreshold` through `notableThreshold` minus one: `likely_notable`
- `notableThreshold` and above: `notable`

Defaults are 70 and 90. Thresholds are stored with the versioned rules and the result records both booleans and the exact numeric score.

## Start configuration

```json
{
  "type": "start",
  "protocol": "postmortem.plugin/v1",
  "run_id": "run-1",
  "config": {
    "evaluationTime": "2026-01-10T00:00:00Z",
    "ruleSetPaths": ["/coordinator/config/rules.json"],
    "ruleSets": [],
    "maxArtifactsPerInput": 128,
    "maxArtifactRecords": 1000,
    "ruleBatchSize": 16
  }
}
```

`ruleSetPaths` are coordinator-controlled local JSON files. A file can contain one rule set, an array, or a `{ "ruleSets": [...] }` bundle. Rule file paths and staged paths are never emitted. Inline rule sets use `ruleSets`. At least one source is required.

`input.metadata` commonly supplies:

- `source_path`, `name`, `kind`, `size`, `modifiedAt`, `mime_type`
- `hashes: {md5, sha1, sha256}` and `known_status`
- `artifacts: [{type, attributes, ...}]`
- arbitrary scalar/nested metadata addressed by explicit dotted keys

The worker never emits matched metadata values or rule condition values. Results include rule IDs, condition kinds, score, the rule-set version and SHA-256 content digest, and canonical evidence provenance.

## Safety and resource boundaries

- Rust's `regex` engine provides linear-time matching and rejects backreferences/look-around. Each pattern is capped at 2 KiB, total regex text at 1 MiB, and compiled regex/DFA sizes at 2 MiB per condition.
- Protocol lines are capped at 8 MiB without first allocating an unbounded line.
- Rule files are capped at 4 MiB each and 16 MiB total.
- Hard limits: 256 sets, 4,096 rules, 16,384 conditions, 1,024 `in` values, 10,000 prior artifact records, and 4,096 results per input.
- Evaluation checks cancellation for every set, rule, and condition. `ruleBatchSize` bounds progress batches.
- Evaluated strings are capped at 64 KiB. Output is capped at 64 MiB.
- Network access is disabled; evidence is never modified.

## Output

The worker emits `analysis.interesting_file` with:

- source object/path, file name/kind, optional size/time/MIME, known status
- rule-set identity/version and matched rule IDs
- score, class, `notable`, and `likely_notable`
- rule-set content digest and deterministic evaluation time in provenance

The artifact schema is [`schemas/analysis.interesting_file.v1.json`](schemas/analysis.interesting_file.v1.json).

## Build and test

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
```

Manifest validation from this directory:

```bash
python3 - <<'PY'
import json
from jsonschema import Draft202012Validator
Draft202012Validator(json.load(open('../manifest.schema.json'))).validate(json.load(open('technique.json')))
print('manifest ok')
PY
```

## Integration requirements

This package intentionally does not edit shared coordinator or web code. To bundle it, the coordinator must:

1. add `org.postmortem.interesting.files` to the technique catalog and resolve `postmortem-interesting-files`;
2. provide an examiner-controlled rule-set configuration UI/import-export path;
3. schedule the technique after file-type/hash-producing techniques when rules depend on those artifacts;
4. pass prior artifacts and canonical source metadata to each input;
5. show `analysis.interesting_file` under analysis results / interesting items, with rule-set and score columns;
6. decide whether a generic all-files technique is default-on. It should normally be opt-in because rule evaluation may target the entire data source.
