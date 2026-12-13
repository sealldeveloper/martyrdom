# Steganography indicators

`org.postmortem.steganography` runs `postmortem-steganography` offline in file mode. It reads staged regular files up to 64 MiB and passes the same bytes to pixel, container, audio and marker checks. Selectors cover PNG, JPEG, GIF, TIFF, BMP, WebP, WAV, FLAC, AIFF, MP3, text, HTML, PDF and ZIP. Selection does not imply codec support: FLAC and MP3 samples are not decoded.

The `postmortem.plugin/v1` JSONL worker accepts `start`, successive `input` commands, then `finish`. It handles cancellation between files. Commands are limited to 1 MiB each and stdout to 32 MiB per process. Unreadable or oversized inputs receive a warning and completion without findings.

Each `stego.indicator` records method, confidence, diagnostic reason, byte offset (null when unavailable), and `unresolved` status. Provenance includes the original source path when supplied, otherwise the input ID, plus object ID, size and parser version. No payloads are exported. See [artifact schema](schemas/stego.indicator.v1.json).

In the desktop, select **Steganography** under **File Analysis**. Review hits under **Analysis results → Steganography**. Select a row to inspect the carrier file; **Parsed** shows the diagnostic and any recorded offset.

- Image checks include pixel channel and bit-order scans, OpenStego markers, structured low planes and encoded-text patterns like the [RED writeup](https://seall.dev/writeups/picoctf-red/).
- Container checks look for anomalous structure and appended data. Audio sample checks target PCM WAV, including DeepSound DSC2 headers.
- Text checks include invisible Unicode sequences and SNOW-like whitespace. A literal tool name in binary data is only a low-confidence reference, not a format identification.

These are review leads, not proof of concealment. Legitimate trailers, unusual encoders and ordinary noise can cause false positives. A negative result does not exclude hidden data.

Run `cargo test --locked --offline` from this directory with dependencies cached. The protocol tests generate temporary synthetic inputs only.
