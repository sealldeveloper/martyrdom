# Account metadata availability and processing states

The existing non-secret Windows user metadata allowlist remains: SID/RID,
username/profile/group relationships, account-control/status, logon counters
and observed password/logon timestamps. No hash, answer, password hint or opaque
credential payload is extracted/decrypted. The API's generic OS-account
attribute table can expose these additive fields without API/UI changes.

## Credential policy is not an absence claim

Every emitted **user** `os.account` record has:

- `credential_processing_state: "NOT_EXTRACTED"`
- `password_hashes_emitted: false`
- `security_answers_emitted: false`

These state what this parser intentionally did **not** extract/emit. They do
not say that NT/LM hashes, answers, or other credential material are absent.
Group records remain unaffected.

## ResetData / question metadata

`reset_data_present` reports only whether the selected parsed SAM user record
contained a value with that name. Its provenance is the key/value locator and
offset, never the value's raw payload.

| `security_question_processing_state` | `reset_data_present` | Count known? |
|---|---:|---:|
| `NOT_PRESENT_IN_SELECTED_RECORD` | false | false |
| `PARSED` | true | true |
| `UNSUPPORTED_VALUE_TYPE` | true | false |
| `UNPARSED_FORMAT` | true | false |
| `INVALID_QUESTION_SCHEMA` | true | false |
| `LIMIT_EXCEEDED` | true | false |

`security_question_count_known` is explicit. A decimal-string
`security_question_count` is emitted **only** for a completely recognized,
bounded array of valid question-text objects. A genuinely parsed empty array
has known count `"0"`. The user-attribute schema accepts only canonical string
counts `"0"` through `"64"`, requires exactly that many question strings for
positive known counts, and requires the text list to be omitted for known zero.
All unknown/limited/error cases omit both count and
question-text list, not a fabricated zero or a partial total. Absence of a
value in this selected record does not prove there are no recovery questions
elsewhere. An opaque/unparsed value is not diagnosed as encrypted.

Question-only serde types require actual JSON objects (not positional-array
stand-ins) and a `questions` array of objects with nonblank string `question`
fields. Unknown fields are skipped using serde's ignored-value path; there is
no answer field and no generic JSON value tree for ResetData. No parse error
or source payload is stringified/logged. A single trailing NUL is accepted.
Bounds are the existing total `maxTextBytes`, at most 32 structural JSON levels
and at most `min(maxRecords, 64)` questions. Exceeding any budget produces an
unknown `LIMIT_EXCEEDED` state. Strings containing literal braces/brackets do
not count as structural nesting. Question text is meaningful private evidence
and remains on a `private` artifact.

## Fixed SAM F record

`fixed_record_processing_state` is `MISSING`, `TRUNCATED`,
`UNSUPPORTED_VALUE_TYPE` or `PARSED`. Only a binary record at least 68 bytes
long is recognized as complete by this existing parser contract.

For complete records, `fixed_record_known` and `account_control_known` are
true; existing raw control bits, flags, status, counters and timestamp values
are preserved. An observed counter value0 remains `"0"`; observed raw FILETIME
sentinels remain raw values with existing normalization semantics.

Missing, truncated or wrong-type records instead have both known flags false
and `status: "unknown"`. Unobserved control bits/flags, embedded RID, counters,
country/code-page defaults are omitted. No F-derived timestamp is invented.
Independently observed SAM name-key creation evidence can still be present.
Password-expiry correlation is not performed when account-control availability
is unknown. V-supplied username, RID/key identity and other allowed metadata
remain visible.

## ProfileList stored load/unload metadata

The existing `os.user_profile` is extended only for these four observed values:
`ProfileLoadTimeHigh`, `ProfileLoadTimeLow`, `ProfileUnloadTimeHigh`, and
`ProfileUnloadTimeLow`. The small snapshot retains native registry type,
encoded length, actual decoded-byte length, decoded DWORD and cell offset for
at most four allowlisted names. It does not retain unrelated/opaque payloads.
Case-insensitive duplicate names are unsupported rather than arbitrarily chosen.

A supported half requires **raw REG_DWORD type4**, encoded length4 (the normal
resident-storage flag is excluded from the length), actual payload length4,
and decoded `CellValue::U32`. REG_DWORD_BIG_ENDIAN, QWORD, string/coerced/signed
or composite values, wrong/truncated lengths and decode failures are rejected.
The library's masked type or a decoded U32 alone is insufficient. There is no
wide-value masking/truncation to manufacture a timestamp.

Each role has `profile_load_time_state` / `profile_unload_time_state` plus the
corresponding `_time_raw_known` boolean:

| State | Raw known? | Combined timestamp |
|---|---:|---|
| `COMPLETE_RAW` | true | observed decimal-string FILETIME retained |
| `NOT_PRESENT_IN_SELECTED_RECORD` | false | omitted |
| `INCOMPLETE_PAIR` | false | omitted |
| `UNSUPPORTED_COMPONENT` | false | omitted |

An unsupported observed half takes precedence over incompleteness. Complete
raw0 and maximum-u64 sentinels remain known **raw bytes**, with no invented
normalized UTC. Other out-of-range values retain raw form without normalization.
Unknown is not a fabricated raw0 or a claim that a profile was never loaded.

The existing timestamp object shape is preserved. The key-scoped `source`
remains context; **both** exact contributing registry value names and value-cell
offsets are separately recorded in `source_fields` under `profile_load_high`,
`profile_load_low`, `profile_unload_high`, `profile_unload_low`. No global shared
timestamp model/source-components expansion was required. State provenance is
key-scoped; partial/unsupported components are not promoted to a complete pair.

`profile_time_semantics` explicitly describes recorded ProfileList configuration
metadata, not proof of interactive logon, logoff or session duration. The primary
artifact timestamp remains **profile-key last-write**, and SID/account links,
path fields and existing flags/state/refcount remain unchanged. No load/unload
value is substituted for SAM logon evidence. No user is invented from ProfileList
alone. `schemas/os.user_profile.metadata.v1.json` covers the additive profile
attribute contract, including both component references for complete pairs.

## Synthetic-only verification

The new tests call the real `parse_sam_user` + `AccountRun::finish` path using
in-memory synthetic V/F/reset values and assert actual serialized `os.account`
attributes. They do not open hive files or run API jobs. Cases include parsed
empty/valid question metadata, absent values, unsupported types, opaque bytes,
malformed JSON, wrong/duplicate/positional schemas, byte/depth/count limits,
missing/truncated/valid F records, and non-emission of synthetic opaque/answer
sentinels. Follow-up regressions exercise domain password-age policy with
missing/truncated control evidence, preserve an independently supplied synthetic
password-set timestamp without inventing expiry when control is unknown, and
verify the known-control positive correlation case. Schema tests cover all
0..64 cardinalities and reject out-of-range, noncanonical, unknown/mismatched
count/list combinations and reintroduced fixed-record zero defaults. The old question-selection-only test was replaced by serialization
coverage. Profile tests call the actual profile helper and `AccountRun::finish`
using only synthetic value maps: load/unload split pairs, both exact offsets,
primary timestamp/links, absent/incomplete pairs, native-type/length/decode
refusal (including BIG_ENDIAN decoded-U32), and raw sentinel/out-of-range handling.
Profile schema tests reject missing component provenance, contradictory known
flags, unknown pairs with fabricated raw0, and normalized sentinel UTC.
The optional corpus test no longer auto-selects a `/tmp` hive and
requires separate explicit authorization/environment configuration.

Parent acceptance, from this package (no private corpus):

```sh
env -u POSTMORTEM_WINDOWS_REGISTRY_CORPUS cargo test --all-targets
RUSTFLAGS='-D warnings' cargo check --all-targets
cargo build --release --all-targets
python3 ../../scripts/techniques.py validate windows-accounts
python3 tests/test_metadata_schema.py -v
python3 - <<'PY'
import json
from pathlib import Path
from jsonschema import Draft202012Validator
schema = json.loads(Path('schemas/os.account.metadata.v1.json').read_text())
Draft202012Validator.check_schema(schema)
v = Draft202012Validator(schema)
example = json.loads(Path('expected/synthetic-account.json').read_text())
v.validate(example)
unknown = dict(example, security_question_processing_state='UNPARSED_FORMAT', security_question_count_known=False)
assert list(v.iter_errors(unknown)), 'unknown data must not retain a numeric count'
unknown.pop('security_question_count')
unknown.pop('security_questions')
v.validate(unknown)
missing = dict(unknown, fixed_record_processing_state='MISSING', fixed_record_known=False, account_control_known=False, status='unknown')
for key in ('account_control_raw', 'flags', 'login_count', 'bad_password_count'):
    missing.pop(key)
v.validate(missing)
print('Synthetic account state schema checks passed')
PY
```

The schema describes **user attribute objects**, not group records or a new
API envelope. No raw credential/ResetData content belongs in output fixtures,
artifacts or diagnostic text. Parent compilation/test results are required
before claiming acceptance; no private-corpus reproduction was performed.
