# Android AppOps and application idle state

`org.postmortem.android.appops` is a bounded, read-only Postmortem worker for Android framework operation-accounting evidence.

## Inputs

- `data/system/appops_accesses.xml` in Android's `ABX\0` binary-XML format.
- Numeric XML files beneath `data/system/appops/history/`, also in ABX format.
- `data/system/users/<user>/app_idle_stats.xml` in ordinary XML.

The selectors deliberately do not claim arbitrary Android XML. Discrete AppOps timeline files are not parsed in v1 because their representation and version semantics require a separate validated boundary.

## Outputs

- `mobile.permission_access`: one access or rejection timestamp recorded by AppOps, retaining package, UID, operation code, packed UID-state/flag key, duration, attribution and proxy metadata when present.
- `mobile.permission_usage_summary`: AppOps historical access/rejection counts and durations. History `beg`/`end` values are labelled **relative interval offsets**; the worker does not invent wall-clock timestamps.
- `mobile.application_idle_state`: package standby/idle state, raw elapsed-time counters, bucket/reason values, estimated next-launch epoch values, and expiry entries.

The artifact name uses the product's mobile permission grouping, but an AppOps row is operation-accounting evidence—not proof that permission was granted, protected data was successfully obtained, or a user intentionally performed an action. Numeric operation names are added only for a conservative AOSP subset that remained stable across common releases; the raw code is authoritative. Unknown codes remain unknown.

## Safety and bounds

The worker rejects symlinks and non-regular inputs, enforces input-byte, ABX-node, depth, artifact, and protocol-output limits, checks cancellation while parsing, and never writes to evidence. The ABX decoder validates tag balance, interned string indices, string/byte-array lengths, event tokens, and modified UTF-8. Non-opaque attributes are preserved in `raw_state_attributes`. Opaque byte
bodies are never rendered: their display value is the string
`[opaque bytes omitted: N bytes]`, retaining only the byte count. This applies to
unknown state attributes as well as any byte-typed value used in a text field.
Raw decoder nodes/values deliberately do not implement Debug.

## Validation

```bash
cd techniques/android-appops
cargo test --locked --all-targets
scripts/release-validate.sh
cargo test --locked --test live_corpus -- --ignored --nocapture
```

The ignored test reads the local Kashi corpus and is not part of default
acceptance. Its current file reader does not request no-atime, so do not run it
directly against an original when preserving access timestamps is required.
Fixtures and the new opaque-value regressions are synthetic and contain no
personal data.

## Opaque ABX format correction

ABX `TYPE_BYTES_HEX` and `TYPE_BYTES_BASE64` use an **unsigned big-endian
16-bit length**, not a 32-bit integer. The decoder now consumes this wire length
and exactly that many bytes, preserving the following token boundary. The
wire limit is 65535 bytes; the existing hard byte-value, input, node and depth
limits remain enforced. The AOSP parser/serializer was consulted for syntax
only (`readUnsignedShort` / `writeShort`); no implementation code was copied:
`https://android.googlesource.com/platform/frameworks/base/+/4ccea8796991d678ead4399130ec31edf63ff4fa%5E%21/`.

Decoder regressions cover both opaque types at lengths 0, 3 and 65535, a known
integer and end tag immediately following the body, truncated length prefixes,
missing/partial/max-length bodies, and unchanged node/depth rejection. An
end-to-end synthetic AppOps test covers both types at lengths 0, 24 and 65535,
checks subsequent access time/duration fields, and verifies unknown bodies are
absent in both raw and hexadecimal form. Attribute names and byte counts remain
visible through the omission marker; raw body bytes are not emitted. No output
type or selector changed. Non-byte-valued records retain their previous shape.

This corrects a **latent format bug**, not a new live-corpus coverage claim.
Read-only, no-atime complete wire scans found zero opaque attributes in all
three supplied AppOps ABX files: appops_accesses.xml (26360 bytes, 1298
attributes), history/900000.xml (37301 bytes, 2449 attributes), and
history/9900000.xml (19228 bytes, 1241 attributes). Both synthetic baseline ABX
fixtures likewise contain zero opaque attributes. Those scans preserved atime;
only the new synthetic regressions exercise this corrected branch.
