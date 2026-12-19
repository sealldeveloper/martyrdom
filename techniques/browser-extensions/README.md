# Browser extension metadata

Yandex Browser Chromium-format extension manifests and `Preferences`/`Secure Preferences` state are selected under its documented Windows `AppData/Local/Yandex/YandexBrowser/User Data/`, macOS `Library/Application Support/Yandex/YandexBrowser/`, and Linux `.cache/yandex-browser/` roots. Attribution requires an immediate `Default` or numeric `Profile N` directory. Other locations and Yandex-specific extension formats are not inferred. technique

`martyrdom-browser-extensions` is a read-only `martyrdom.plugin/v1` JSONL worker that emits normalized `web.extension` artifacts from coordinator-staged browser extension metadata.

## Supported evidence

### Chromium-family browsers

The worker accepts only the canonical installed-extension shape:

```text
<profile>/Extensions/<32-character a-p extension ID>/<version>/manifest.json
```

It extracts:

- extension ID, display-name key/name, version and manifest version;
- description, default locale and minimum browser version;
- required/optional API and host permissions;
- content-script match scopes;
- action title and background service-worker metadata;
- update/homepage URLs preserved verbatim (validated as HTTP/HTTPS and bounded);
- inferred Chromium-family browser, profile name and profile path;
- enabled state only when the coordinator supplies an explicit boolean.

Chromium `Preferences` and `Secure Preferences` are also selected only under recognized browser profile paths and emit **separate** `web.extension` state records, with exact `/extensions/settings/<id>` JSON-pointer provenance. Only canonical 32-character extension IDs are accepted. State `0` (disabled) and `1` (enabled) yield an enabled boolean; other/unknown states retain their raw integer without guessing whether the extension ran. Numeric install location and explicit Web Store/default/OEM flags are retained without guessing policy or install channel. Recognized Chromium-epoch `install_time` and `last_update_time` are preserved as raw and normalized typed attributes, **not activity timestamps**. Active, granted and withheld API/host permissions are bounded and filtered for unsafe tokens. Arbitrary `manifest`, `pref`, account data, OAuth values, and other profile branches are never serialized. Each input is capped at 32 MiB, 10,000 state records and the configured artifact limit; truncated record sets warn.

Localized `__MSG_*__` names are preserved as localization keys. `_locales` is not staged by this file-mode worker, so it does not invent a resolved display name.

### Safari

The worker parses XML and binary property lists for:

- legacy `*.safariextension/Info.plist` bundles; and
- modern `*.appex/Contents/Info.plist` bundles whose exact `NSExtensionPointIdentifier` is one of the supported Safari extension points.

It extracts bundle identity/version metadata, the Safari extension point, website/update URLs, and the documented legacy `Permissions -> Website Access` domain scope. Modern Safari WebExtension permissions normally live in a separate web-extension manifest and are therefore not claimed from `Info.plist`.

## Deliberate exclusions and limitations

- **No Firefox duplication:** Firefox `extensions.json` and `addons.json` remain owned by `browser-firefox`.
- Extension code, icons, locale message catalogs, signed package validation and extension stores are not parsed.
- Manifest artifacts emit `enabled: null` unless trusted coordinator metadata supplies it. Separate Preferences/Secure Preferences state records can be correlated by `extension_id` and `profile_path`; this worker does not merge records across staged files, establish which of two conflicting preference files is newer, or assert that an enabled extension executed.
- Safari app-extension selection can stage other `.appex` Info.plists; the worker rejects them unless they declare a supported Safari extension point.
- Installation/update timestamps are not present in these manifests. A normalized artifact timestamp is emitted only when the coordinator supplies an RFC 3339 source-modified timestamp; its raw metadata value is retained.
- Extension update and homepage URLs (including userinfo, query strings and fragments) are preserved verbatim when valid HTTP/HTTPS URLs. Evidence paths, URLs, permission scopes and private domains make emitted artifacts `private` sensitivity.
- Deleted-file recovery, package signature verification, macOS code-signing state and browser policy resolution are outside this worker.

## Safety and bounds

- No network access.
- Staged regular files only; maximum input size 8 MiB for manifests/plists and 32 MiB for profile preference files.
- One artifact per supported manifest/plist input; profile preference inputs may emit one bounded artifact per canonical extension ID.
- Bounded strings and permission arrays.
- Cancellation checks before and after I/O/parsing.
- JSONL output is capped at 64 MiB by the executable.
- Staging paths are never emitted; provenance uses the evidence-relative `source_path` supplied by the coordinator.

## Protocol example

```jsonl
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"input-1","staged_path":"/controlled/staging/input","metadata":{"source_path":"Users/alice/AppData/Local/Google/Chrome/User Data/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json"}}
{"type":"finish"}
```

## Development

```bash
cargo fmt --check
cargo test --all-targets
cargo build --release
python3 - <<'PY'
import json, jsonschema
schema = json.load(open('../manifest.schema.json'))
manifest = json.load(open('technique.json'))
jsonschema.Draft202012Validator(schema).validate(manifest)
print('manifest valid')
PY
```
