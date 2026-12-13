#!/usr/bin/env python3
"""Generate deterministic synthetic Windows thumbnail-cache fixtures."""

from __future__ import annotations

import binascii
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def png(width: int, height: int) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", binascii.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    rows = b"".join(b"\x00" + b"\x33\x66\x99\xff" * width for _ in range(height))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def bmp(width: int, height: int) -> bytes:
    row_size = ((width * 32 + 31) // 32) * 4
    pixels = bytes([0x22, 0x66, 0xAA, 0xFF]) * width * height
    assert len(pixels) == row_size * height
    file_size = 14 + 40 + len(pixels)
    return (
        b"BM"
        + struct.pack("<IHHI", file_size, 0, 0, 54)
        + struct.pack("<IiiHHIIiiII", 40, width, height, 1, 32, 0, len(pixels), 0, 0, 0, 0)
        + pixels
    )


def jpeg(width: int, height: int) -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof = b"\xff\xc0" + struct.pack(">H", 17) + bytes([8]) + struct.pack(">HH", height, width) + bytes([3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0])
    sos = b"\xff\xda" + struct.pack(">H", 12) + bytes([3, 1, 0, 2, 0, 3, 0, 0, 63, 0])
    return b"\xff\xd8" + app0 + sof + sos + b"\x00\xff\xd9"


def entry(version: int, entry_hash: int, identifier: str, data: bytes, width: int = 0, height: int = 0, padding: int = 2) -> bytes:
    encoded = identifier.encode("utf-16le")
    pad = b"\x00" * padding
    if version == 20:
        header_size = 56
        extension = "png".encode("utf-16le") + b"\x00\x00"
        header = struct.pack("<4sIQ8sIIIIQQ", b"CMMM", header_size + len(encoded) + len(pad) + len(data), entry_hash, extension, len(encoded), len(pad), len(data), 0, 0x1111, 0x2222)
    elif version == 21:
        header_size = 48
        header = struct.pack("<4sIQIIIIQQ", b"CMMM", header_size + len(encoded) + len(pad) + len(data), entry_hash, len(encoded), len(pad), len(data), 0, 0x1111, 0x2222)
    else:
        header_size = 56
        header = struct.pack("<4sIQIIIIIIQQ", b"CMMM", header_size + len(encoded) + len(pad) + len(data), entry_hash, len(encoded), len(pad), len(data), width, height, 0, 0x1111, 0x2222)
    assert len(header) == header_size
    return header + encoded + pad + data


def database(version: int, cache_type: int, entries: list[bytes]) -> bytes:
    first = 28 if version == 28 else 24
    body = b"".join(entries)
    available = first + len(body)
    if version == 28:
        header = struct.pack("<4sIIIIII", b"CMMM", version, cache_type, 0, first, available, len(entries))
    elif version >= 30:
        header = struct.pack("<4sIIIII", b"CMMM", version, cache_type, 0, first, available)
    else:
        header = struct.pack("<4sIIIII", b"CMMM", version, cache_type, first, available, len(entries))
    assert len(header) == first
    return header + body


v21 = database(
    21,
    2,
    [
        entry(21, 0x0123456789ABCDEF, "0123456789abcdef", bmp(2, 2)),
        entry(21, 0x1111222233334444, "::{645FF040-5081-101B-9F08-00AA002F954E}", png(3, 2)),
        entry(21, 0x9999AAAABBBBCCCC, "empty", b"", padding=0),
    ],
)
v32 = database(
    32,
    4,
    [
        entry(32, 0x0F0E0D0C0B0A0908, "modern-jpeg", jpeg(7, 5), width=7, height=5),
        entry(32, 0x1020304050607080, "opaque", b"not-a-raster", width=0, height=0),
    ],
)
(ROOT / "synthetic-v21.db").write_bytes(v21)
(ROOT / "synthetic-v32.db").write_bytes(v32)
for version in (20, 26, 28, 30, 31):
    payload = png(1, 1)
    sample = database(
        version,
        1,
        [entry(version, 0xA000000000000000 + version, f"version-{version}", payload, width=1, height=1)],
    )
    (ROOT / f"synthetic-v{version}.db").write_bytes(sample)
print("wrote synthetic fixtures")
