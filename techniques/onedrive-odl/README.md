# OneDrive ODL/ODLGZ structural log timestamps (opt-in)

`org.martyrdom.cloud.onedrive-odl` accepts **only** `.odl` and `.odlgz`
from `Users/<user>/AppData/Local/Microsoft/OneDrive/logs/{Personal,Business1,Common}/<filename>`;
image-relative, POSIX-absolute, and native drive-rooted Windows paths are
supported. [Windows Forensics' OneDrive artifact guide](https://www.windowsforensics.app/en/artifacts/onedrive)
and [OneDrive ODL research](https://www.swiftforensics.com/2022/02/reading-onedrive-logs.html)
describe this Windows log location. A source-path match does not prove OneDrive
authorship; validate acquisition provenance separately. Other accounts/scopes,
macOS, cloud-side events, and future OneDrive formats are **not covered**.

Every validated record emits a sensitive `cloud.onedrive_odl_record` containing
only its UTC millisecond timestamp, bounded ASCII C++ code filename/function,
original source path, and record byte offset. For `.odl`, `file-byte-offset` is the physical file position (starting
at 256); for `.odlgz`, `inflated-byte-offset` is **within the decompressed data
block** (starting at zero), not a seekable location in the compressed file.
A log entry is not evidence that sync completed or a remote copy exists. No
parameter bytes, strings, object/account IDs, decrypted content, sync status,
keystore, string map or neighboring files are interpreted or emitted. The
source path itself may be sensitive and should receive appropriate handling.

The parser implements a limited subset of [Plaso `onedrive.py`](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/onedrive.py)
and [Plaso `onedrive.yaml`](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/onedrive.yaml):
`EBFGONED` header, observed version 2, block data at offset 256, gzip variant
or plain record signature `cc dd ee ff 00 00 00 00`, 56-byte record header,
record-local LE data size, UTF-8 code location strings, and epoch milliseconds.
It does not port Plaso or its decrypt/deobfuscation logic. Only the observed
version 2 layout is accepted; rejecting another valid historical format is
possible. Synthetic tests use this documented schema, not a fabricated sync
completion state.

## Acquisition mapping and security limits

Pinned [`EricZimmerman/KapeFiles` `Targets/Apps/OneDrive_Metadata.tkape`](https://github.com/EricZimmerman/KapeFiles/blob/454c95aa23cff83f8a568589a6207b53e3b55f8b/Targets/Apps/OneDrive_Metadata.tkape)
at the catalog's pinned revision `454c95aa23cff83f8a568589a6207b53e3b55f8b` has SHA-256
`59b7d8742235875fbbc57d633339f46c8a82447015200e43f5f17777e406bc35`.
Its recursive `C:\\Users\\%user%\\AppData\\Local\\Microsoft\\OneDrive\\` target is a
**broad acquisition recipe**, not parser coverage. This manifest only
selects the three exact log scopes and two suffixes above. It does not parse
OneDrive databases, configuration/metadata, keystores, user synced files, or
other KAPE-collected material. Neither KAPE nor external tools are invoked.
This technique is opt-in under the desktop technique discovery policy.

- Entire staged regular file at most **5 MiB**; gzip decoded stream at most
  **16 MiB**, including CRC/trailer verification and rejection of trailing
  data/concatenated members. At most **10,000 records** and **8 MiB** JSONL
  output. Before emission, the entire input must pass header, record bounds,
  timestamp (years 2000–2100), code symbol allowlist, and gzip integrity
  checks. Malformed or excess records produce a static, non-recoverable error,
  with **no partial artifacts**; an output-write failure can still interrupt
  delivery and must not be treated as a complete timeline.
- `maxInputBytes` can lower, never raise, the input cap. Declared metadata size
  must match the entire staged file; companions/materialization are rejected.
  Error messages do not contain paths, input bytes or protocol JSON. Worker
  input frames and output frames are bounded. Cancel is checked during reads,
  decompression, record validation, and output; cancellation during output may
  leave previously emitted records, but never a successful completion frame.
- Unix opens the final component `O_NOFOLLOW | O_NONBLOCK`, comparing file
  identity before/after. Windows opens with `FILE_FLAG_OPEN_REPARSE_POINT`,
  rejects reparse attributes and compares reopened handle volume/file index;
  staged UNC/device paths and mapped network drives are rejected before open.
  Both require coordinator-owned trusted staging ancestors: no claim of
  `openat2` ancestor containment. Other platforms fail closed. Windows
  behavior requires a native Windows build/tests; development verification
  here was Linux-only. No network access or stage-by-original-path reads.

## Reproduce tests and licensing

In this directory run `cargo test --offline --locked`. For an opt-in public
**real-format** Plaso fixture test, download
[`SyncEngine-2022-11-24.2341.10688.1.odlgz`](https://raw.githubusercontent.com/log2timeline/plaso/34d63daad1beee52006f93de75ff17934700e3af/test_data/SyncEngine-2022-11-24.2341.10688.1.odlgz)
to a temporary location and set `MARTYRDOM_ONEDRIVE_ODL_FIXTURE=/path/to/file`.
Its expected length is **85,120** and SHA-256 is
`c15a4597a12074fcf352cd8abc7873ba4a7b6a773cfa32f6a80349226170f417`.
The test checks 3,038 records and offsets. The fixture is **not committed**;
this 2022 sample verifies one real layout, not current-client universality.
This original worker is Apache-2.0. Plaso reference schema/parser/test data
are attributed to log2timeline/plaso under Apache-2.0; no Plaso code or
fixture bytes are vendored. KapeFiles target is referenced, not redistributed.
