# Windows RDP Bitmap Cache Decoder (`org.martyrdom.windows.rdp-bitmap-cache`)

Standalone, offline, opt-in Martyrdom forensic technique package for decoding Windows Remote Desktop Protocol (RDP) persistent bitmap cache files (`bcache22.bmc`, `bcache24.bmc`, and RDP8 `Cache0000.bin`..`Cache*.bin`) into verified PNG tiles and `windows.rdp_bitmap_tile` artifacts.

## Supported Formats

- **Modern RDP8 persistent bitmap cache (`Cache0000.bin`..`Cache*.bin`)**:
  - 12-byte header: `RDP8bmp\0` magic + `u32 LE` version (`1` or `0x00010000`).
  - Sequence of `key: u64 LE`, `width: u16 LE`, `height: u16 LE`, followed by `width * height * 4` top-down BGRA32/BGRX32 pixel bytes.
  - When all alpha bytes in a tile are `0x00` (Windows `BGRX`), alpha is promoted to opaque `0xFF` (`pixel_format: "bgrx32"`).
- **Classic `.bmc` persistent bitmap cache (`bcache22.bmc`, `bcache24.bmc`)**:
  - Optional 12-byte `BMC\0` / `BMC1` / `BMC2` file header or direct cell sequence.
  - Sequence of 16-byte cell headers (`key: u64 LE`, `width: u16 LE`, `height: u16 LE`, `size: u32 LE` with optional high-bit flags/bpp or size inference) followed by `size` payload bytes.
  - Supports raw 16-bit RGB565, 24-bit BGR24, and 32-bit BGRA32/BGRX32 bottom-up bitmaps (flipped to standard top-down RGBA8888).
  - Supports Microsoft MS-RDPBCGR Interleaved RLE decompression (16-bit, 24-bit, and 32-bit Regular, Lite, Mega-Mega, and Special opcodes) when `size < width * height * bpp`.

## Protocol & Outputs

Speaks `martyrdom.plugin/v1` JSONL over stdin/stdout:

- `start.config` options:
  - `outputDirectory` (optional absolute non-symlink directory path): when supplied, encodes each non-empty tile to PNG (`tile-<index>-<key_hex>.png`) inside a per-input private `0700` directory using `create_new` (`0600` on Unix), computes SHA-256, and emits both a `derived_file` frame (`relationship: "rdp_cache_tile"`, `mime_type: "image/png"`) and a `windows.rdp_bitmap_tile` artifact (`materialized: true`).
  - When `outputDirectory` is omitted, emits metadata-only `windows.rdp_bitmap_tile` artifacts (`materialized: false`) without writing PNG files.
  - `maxTiles` (default `2000`, hard cap `10000`).
  - `maxInputBytes` (default & hard cap `134217728` / 128 MiB).
  - `maxDerivedBytes` (default `268435456` / 256 MiB, hard cap `536870912` / 512 MiB).
  - `progressInterval` (default `100`, range `1..=10000`).

## Security Boundaries

- Offline only (`network: false`), no external processes, no unsafe code.
- Rejects symlink staged inputs and symlink or relative `outputDirectory` paths.
- Strictly bounds tile dimensions to `1..=256` pixels, input reads to `maxInputBytes`, tile count to `maxTiles`, and protocol output to 64 MiB.
- Fails closed without panicking on invalid magic, unsupported versions, oversized tiles, truncated streams, or malformed RLE opcodes.
