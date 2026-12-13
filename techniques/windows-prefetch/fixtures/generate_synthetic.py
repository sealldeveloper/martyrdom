#!/usr/bin/env python3
"""Generate small, structurally valid SCCA Prefetch fixtures for parser tests.

The fixtures contain invented paths and timestamps only. They are not captures
from a real system.
"""
from pathlib import Path
import struct

OUT = Path(__file__).resolve().parent
FILETIME_2021 = 132_539_328_000_000_000
FILETIME_2020 = 132_223_104_000_000_000


def utf16(text: str) -> bytes:
    return text.encode("utf-16le")


def put_u32(buf: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", buf, offset, value)


def put_u64(buf: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<Q", buf, offset, value)


def make(version: int, modern_metrics_304: bool = False) -> bytes:
    info_size = {17: 68, 23: 156, 26: 212, 30: 212, 31: 212}[version]
    if modern_metrics_304:
        assert version in (30, 31)
        info_size = 220
    metrics_offset = 84 + info_size
    referenced = [
        r"\DEVICE\HARDDISKVOLUME1\WINDOWS\SYSTEM32\DEMO.EXE",
        r"\DEVICE\HARDDISKVOLUME1\WINDOWS\SYSTEM32\KERNEL32.DLL",
    ]
    strings = b"".join(utf16(value) + b"\0\0" for value in referenced)
    strings_offset = metrics_offset
    volume_offset = (strings_offset + len(strings) + 7) & ~7
    record_size = {17: 40, 23: 104, 26: 104, 30: 96, 31: 96}[version]
    device = r"\DEVICE\HARDDISKVOLUME1"
    device_bytes = utf16(device)
    directories = [r"\WINDOWS", r"\WINDOWS\SYSTEM32"]
    directory_blob = b"".join(
        struct.pack("<H", len(value)) + utf16(value) + b"\0\0"
        for value in directories
    )
    device_offset = record_size
    directory_offset = device_offset + len(device_bytes)
    volume_size = directory_offset + len(directory_blob)
    total_size = volume_offset + volume_size
    buf = bytearray(total_size)

    put_u32(buf, 0, version)
    buf[4:8] = b"SCCA"
    put_u32(buf, 8, 0x11)
    put_u32(buf, 12, total_size)
    name = utf16("DEMO.EXE")
    buf[16:16 + len(name)] = name
    put_u32(buf, 76, 0x1234ABCD)

    info = 84
    put_u32(buf, info, metrics_offset)
    put_u32(buf, info + 4, 0)
    put_u32(buf, info + 8, metrics_offset)
    put_u32(buf, info + 12, 0)
    put_u32(buf, info + 16, strings_offset)
    put_u32(buf, info + 20, len(strings))
    put_u32(buf, info + 24, volume_offset)
    put_u32(buf, info + 28, 1)
    put_u32(buf, info + 32, volume_size)
    if version == 17:
        put_u64(buf, info + 36, FILETIME_2021)
        put_u32(buf, info + 60, 7)
    elif version == 23:
        put_u64(buf, info + 44, FILETIME_2021)
        put_u32(buf, info + 68, 7)
    else:
        put_u64(buf, info + 44, FILETIME_2021)
        put_u64(buf, info + 52, FILETIME_2020)
        run_count_offset = 124 if version == 26 or modern_metrics_304 else 116
        put_u32(buf, info + run_count_offset, 7)

    buf[strings_offset:strings_offset + len(strings)] = strings
    record = volume_offset
    put_u32(buf, record, device_offset)
    put_u32(buf, record + 4, len(device))
    put_u64(buf, record + 8, FILETIME_2020)
    put_u32(buf, record + 16, 0xA1B2C3D4)
    put_u32(buf, record + 20, 0)
    put_u32(buf, record + 24, 0)
    put_u32(buf, record + 28, directory_offset)
    put_u32(buf, record + 32, len(directories))
    buf[volume_offset + device_offset:volume_offset + device_offset + len(device_bytes)] = device_bytes
    start = volume_offset + directory_offset
    buf[start:start + len(directory_blob)] = directory_blob
    return bytes(buf)


def main() -> None:
    for version in (17, 23, 26, 30, 31):
        (OUT / f"synthetic-v{version}.pf").write_bytes(make(version))
    (OUT / "synthetic-v30-metrics304.pf").write_bytes(make(30, modern_metrics_304=True))


if __name__ == "__main__":
    main()
