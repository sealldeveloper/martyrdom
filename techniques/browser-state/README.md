# Chromium browser profile state technique

`martyrdom-browser-state` is a read-only `martyrdom.plugin/v1` worker for a deliberately narrow set of high-confidence Chromium-family profile-state records. It does not open evidence paths directly: the Martyrdom coordinator stages selected files and supplies their original path as metadata.

## Parsed coverage

### `Preferences` and `Secure Preferences`

The parser emits only allowlisted structures; it never serializes the complete preference tree.

- `web.permission`
  - per-origin exceptions and profile defaults for notifications, geolocation, camera, microphone, MIDI, clipboard, sensors, background sync, automatic downloads, USB/serial/Bluetooth/HID guards, storage access, local fonts, file-system guards, idle detection, VR/AR and related permission types;
- `web.site_setting`
  - per-origin exceptions and profile defaults for cookies, JavaScript, images, pop-ups, sound, insecure/mixed content, ads, protocol handling, protected media and other curated site-setting types;
  - registered custom protocol handlers, preserving handler URLs verbatim (bounded to 4,096 characters).

Numeric Chromium content-setting values are retained and labelled using the stable core mapping: `0=default`, `1=allow`, `2=block`, `3=ask`, `4=session_only`, and `5=detect_important_content`. Unknown future values remain numeric instead of being guessed.

Each record keeps its exact JSON pointer. `last_modified` and `expiration` retain their raw Chromium microsecond values and are normalized when valid.

### `Network Persistent State`

The parser emits `web.network_state` records for entries under `net.http_server_properties.servers`, supporting both current array and older object representations. It retains only understood fields:

- server origin and inferred host;
- HTTP-server-properties version;
- HTTP/2/SPDY and QUIC support flags when explicitly present;
- smoothed RTT;
- bounded alternative-service protocol, host, port, ALPN and expiration metadata.

Opaque QUIC server data, network identifiers, raw addresses and unrelated dictionaries are intentionally excluded.

### `TransportSecurity`

The parser emits `web.transport_security` for HSTS (`sts`) policies. Chromium stores the host as a hash in this file; the worker calls it `host_hash`, sets `host_is_hashed=true`, and does not misrepresent it as a plaintext hostname. Policy mode, include-subdomains, format version and raw/normalized expiry are retained. Expiry remains an attribute rather than an event timestamp.

## Intentional gaps

These formats are evidence-only until a format-specific parser can make defensible claims:

- Platform Notifications LevelDB and protobuf payloads (`web.notification` is **not** emitted);
- Service Worker registration LevelDB/protobuf and script-cache index data (`web.service_worker` is **not** emitted);
- opaque QUIC server info and network-quality identifiers;
- Expect-CT and public-key-pinning records beyond the supported HSTS structure;
- encrypted, signed or integrity-MAC material in `Secure Preferences`;
- arbitrary unknown preference branches and unknown content-setting types.

The worker does not inspect LevelDB logs by string searching and does not label cache entries as Service Worker registrations.

## Overlap with `browser-chromium`

The existing `browser-chromium` technique also reads `Preferences` and `Secure Preferences`, but emits general `web.preference` records. This worker emits specialized `web.permission` and `web.site_setting` records from curated branches. Running both is intentional and can produce two semantically different records sourced from the same file; consumers should deduplicate only records with the same parser, type and provenance pointer, not across these distinct taxonomies.

## Detection and attribution

Yandex Browser selection uses documented Windows `AppData/Local/Yandex/YandexBrowser/User Data/`, macOS `Library/Application Support/Yandex/YandexBrowser/`, and Linux `.cache/yandex-browser/` roots; attribution additionally requires an immediate `Default` or numeric `Profile N` child. Only supported Chromium-format state files are parsed, not Yandex-specific data. The manifest always combines an exact basename with a Chromium-family profile-path marker. It never globally schedules generic `Preferences` files. Matching is case-insensitive to support mixed-case and Windows evidence paths. The parser infers Google Chrome, Microsoft Edge, Brave, Vivaldi, Opera, Yandex Browser or generic Chromium conservatively from the original source path and records the profile directory when recognizable.

## Secret handling

- Only explicitly allowlisted fields are copied.
- `protection`, `super_mac`, opaque signed dictionaries, arbitrary account state and QUIC blobs are ignored.
- Custom-handler URLs and network origins are preserved verbatim (including userinfo, query strings and fragments), bounded to 4,096 characters.
- Output is bounded to 256 MiB, individual inputs to 128 MiB and artifacts to a configurable hard maximum.

## Protocol

Input and output are newline-delimited JSON. A minimal run is:

```json
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"preferences-1","staged_path":"/controlled/stage/Preferences","metadata":{"basename":"Preferences","source_path":"Users/alice/AppData/Local/Google/Chrome/User Data/Default/Preferences"}}
{"type":"finish"}
```

The worker emits `ready`, `artifact`, `warning`, `progress`, `error` and per-input `complete` frames. Cancellation is cooperative and checked between records.

## Build and test

```bash
cargo fmt --check --manifest-path techniques/browser-state/Cargo.toml
cargo test --all-targets --manifest-path techniques/browser-state/Cargo.toml
cargo build --release --manifest-path techniques/browser-state/Cargo.toml
```

Fixtures contain sentinel secret strings; tests assert those strings never reach artifact or protocol output.
