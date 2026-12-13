# Windows Recycle Bin Metadata

`org.postmortem.windows.recycle-bin` is a bounded, cancellable, file-mode parser for Windows Recycle Bin `$I` metadata. Its executable is `postmortem-windows-recycle-bin`.

## Evidence and claims

The technique supports the two `$I` layouts used by Windows Vista through current Windows releases:

- **version 1**: 544-byte fixed record with a 260-code-unit UTF-16LE path;
- **version 2**: variable record with an explicit UTF-16 code-unit count.

It emits one neutral `os.deleted_item` artifact containing the original path, original byte size, raw deletion FILETIME, normalized UTC time when representable, record version, Recycle Bin SID inferred from the source path, and the `$I` token. Each field has byte offsets and lengths, and artifact provenance identifies the exact validated record span.

A matching `$R` file may be supplied in the same protocol input's `companions`. Correlation is exact and case-insensitive on the `$I...`/`$R...` filename pair. The parser only verifies that the companion is a regular non-symlink file and records its size. It never opens the payload, never correlates across inputs, and always emits `content_recovered: false`. A supplied `$R` file therefore means only `supplied_not_parsed`, not successful recovery or content integrity.

## Selectors

The manifest requires both a `$I` basename prefix and a path under `$Recycle.Bin`, legacy `RECYCLER`, or `RECYCLED`. It deliberately has no broad basename-only or source-root selector. Explicit standalone files can still be sent through the protocol by an examiner.

## Safety boundaries

- Input is restricted to a regular, non-symlink file and defaults to a hard 1 MiB ceiling.
- Version 1 must be exactly 544 bytes.
- Version 2 length arithmetic is checked; path length is bounded to 32,768 UTF-16 units; truncation, invalid UTF-16, embedded/control characters, and non-zero trailing data fail closed.
- Zero trailing padding is reported, not silently interpreted.
- Cancellation is checked before and during reads and companion inspection.
- At most 1,024 companions are examined.
- 64-bit size and FILETIME values are decimal strings to avoid JSON precision loss.
- Invalid or zero FILETIME values remain available as raw evidence but do not produce a top-level timestamp.
- Windows XP `INFO2` databases, carving, NTFS deleted-file recovery, payload hashing, and cross-file/global pairing are out of scope.

## CTF-derived validation

The implementation was validated read-only against:

`~/Documents/CTFs/24-ISITDTUQuals/CorruptedHardDrive/Deleted.vhd`

The first recovered `$I` record was a version 2 record with a 52-byte declared span, a 12-code-unit path, and original path `G:\MustRead`. A second 82-byte record resolved to `G:\secrets\mypasswords.txt`. The disk image was never modified: Sleuth Kit `fls` located metadata inodes and `icat` streamed selected records to temporary files.

Run the same opt-in validation with:

```bash
POSTMORTEM_WINDOWS_RECYCLE_VHD="$HOME/Documents/CTFs/24-ISITDTUQuals/CorruptedHardDrive/Deleted.vhd" \
POSTMORTEM_WINDOWS_RECYCLE_OFFSET=128 \
./scripts/validate.sh
```

Without the environment variable, the live-corpus test reports a skip honestly.

## Validation

```bash
./scripts/validate.sh
```
