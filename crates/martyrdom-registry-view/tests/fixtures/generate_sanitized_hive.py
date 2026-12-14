#!/usr/bin/env python3
"""Generate a tiny synthetic REGF hive containing no real user or system data."""
from __future__ import annotations
import datetime
import struct
from pathlib import Path

OUT = Path(__file__).with_name("sanitized.regf")
HBIN_OFFSET = 4096
HBIN_SIZE = 4096
FILETIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
STAMP = datetime.datetime(2024, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
FILETIME = int((STAMP - FILETIME_EPOCH).total_seconds() * 10_000_000)

def align8(value: int) -> int:
    return (value + 7) & ~7

def key_size(name: str) -> int:
    return align8(80 + len(name.encode("ascii")))

def li_size(count: int) -> int:
    return align8(8 + count * 4)

def value_list_size(count: int) -> int:
    return align8(4 + count * 4)

def vk_size(name: str) -> int:
    return align8(24 + len(name.encode("ascii")))

def data_cell_size(data: bytes) -> int:
    return align8(4 + len(data))

def make_key(offset: int, name: str, parent: int, children: list[int], child_list: int | None,
             value_offsets: list[int], value_list: int | None, root: bool = False) -> bytes:
    flags = 0x20 | (0x04 if root else 0)
    encoded = name.encode("ascii")
    size = key_size(name)
    body = struct.pack(
        "<i2sHQIiIIIiIiIiIIIIIHH",
        -size, b"nk", flags, FILETIME, 0, parent,
        len(children), 0, child_list if child_list is not None else 0xFFFFFFFF, -1,
        len(value_offsets), value_list if value_list is not None else -1,
        0xFFFFFFFF, -1,
        0, 0, 0, 0, 0,
        len(encoded), 0,
    ) + encoded
    assert len(body) <= size, (len(body), size)
    return body + bytes(size - len(body))

def make_li(offsets: list[int]) -> bytes:
    size = li_size(len(offsets))
    body = struct.pack("<i2sH", -size, b"li", len(offsets)) + b"".join(struct.pack("<I", o) for o in offsets)
    return body + bytes(size - len(body))

def make_value_list(offsets: list[int]) -> bytes:
    size = value_list_size(len(offsets))
    body = struct.pack("<i", -size) + b"".join(struct.pack("<I", o) for o in offsets)
    return body + bytes(size - len(body))

def make_vk(name: str, reg_type: int, data: bytes, data_offset: int | None, resident: int | None = None) -> bytes:
    encoded = name.encode("ascii")
    size = vk_size(name)
    if resident is not None:
        data_size = 0x80000004
        data_pointer = resident
    else:
        data_size = len(data)
        assert data_offset is not None
        data_pointer = data_offset
    body = struct.pack("<i2sHIIIHH", -size, b"vk", len(encoded), data_size, data_pointer, reg_type, 1, 0) + encoded
    return body + bytes(size - len(body))

def make_data(data: bytes) -> bytes:
    size = data_cell_size(data)
    return struct.pack("<i", -size) + data + bytes(size - 4 - len(data))

root_off = 32
root_sz = key_size("ROOT")
root_li_off = root_off + root_sz
software_off = root_li_off + li_size(1)
software_sz = key_size("Software")
software_li_off = software_off + software_sz
fixture_off = software_li_off + li_size(1)
fixture_sz = key_size("Fixture")
value_list_off = fixture_off + fixture_sz

values = [
    ("Greeting", 1, "Hello fixture".encode("utf-16le") + b"\x00\x00", None),
    ("ExpandPath", 2, "%SystemRoot%\\Fixture".encode("utf-16le") + b"\x00\x00", None),
    ("Names", 7, "Alpha\x00Beta\x00\x00".encode("utf-16le"), None),
    ("Count", 4, b"", 0xF0000001),
    ("BigCount", 11, struct.pack("<Q", 0xFFFFFFFFFFFFFFFE), None),
    ("Blob", 3, bytes(range(64)), None),
]

cursor = value_list_off + value_list_size(len(values))
value_offsets: list[int] = []
value_cells: list[tuple[int, bytes]] = []
for name, reg_type, data, resident in values:
    value_offset = cursor
    value_offsets.append(value_offset)
    cursor += vk_size(name)
    if resident is None:
        data_offset = cursor
        vk = make_vk(name, reg_type, data, data_offset)
        data_cell = make_data(data)
        value_cells.append((value_offset, vk))
        value_cells.append((data_offset, data_cell))
        cursor += len(data_cell)
    else:
        value_cells.append((value_offset, make_vk(name, reg_type, data, None, resident)))

hbin = bytearray(HBIN_SIZE)
struct.pack_into("<4sIIIIQI", hbin, 0, b"hbin", 0, HBIN_SIZE, 0, 0, FILETIME, 0)
placements = [
    (root_off, make_key(root_off, "ROOT", -1, [software_off], root_li_off, [], None, True)),
    (root_li_off, make_li([software_off])),
    (software_off, make_key(software_off, "Software", root_off, [fixture_off], software_li_off, [], None)),
    (software_li_off, make_li([fixture_off])),
    (fixture_off, make_key(fixture_off, "Fixture", software_off, [], None, value_offsets, value_list_off)),
    (value_list_off, make_value_list(value_offsets)),
] + value_cells
for offset, cell in placements:
    hbin[offset:offset + len(cell)] = cell
if cursor < HBIN_SIZE:
    remaining = HBIN_SIZE - cursor
    assert remaining >= 4
    struct.pack_into("<i", hbin, cursor, remaining)

base = bytearray(4096)
base[0:4] = b"regf"
struct.pack_into("<IIQIIIIiII", base, 4, 1, 1, FILETIME, 1, 5, 0, 1, root_off, HBIN_SIZE, 1)
filename = "SANITIZED\\fixture".encode("utf-16le") + b"\x00\x00"
base[48:48 + len(filename)] = filename
checksum = 0
for offset in range(0, 508, 4):
    checksum ^= struct.unpack_from("<I", base, offset)[0]
if checksum == 0:
    checksum = 1
elif checksum == 0xFFFFFFFF:
    checksum = 0xFFFFFFFE
struct.pack_into("<I", base, 508, checksum)
OUT.write_bytes(base + hbin)
print(f"wrote {OUT} ({OUT.stat().st_size} bytes, {len(values)} values)")
