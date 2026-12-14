#!/usr/bin/env python3
"""Generate tiny synthetic SOFTWARE hives; no real product/activation data."""
import struct
from pathlib import Path

STAMP = 133486382450000000
SIZE = 8192
ROOT = Path(__file__).parent


def aligned(n):
    return (n + 7) & ~7


def generate(path, legacy=False):
    digital = bytearray(164)
    digital[52:67] = bytes(range(1, 16))
    current = {
        "ProductName": (1, "Windows 7 Synthetic" if legacy else "Windows 10 Synthetic"),
        "EditionID": (1, "SyntheticEdition"),
        "CurrentVersion": (1, "6.1" if legacy else "6.3"),
        "CurrentBuildNumber": (1, "7601" if legacy else "22631"),
        "ProductId": (1, "SYNTHETIC-PRODUCT-ID"),
        "RegisteredOwner": (1, "Fixture Owner"),
        "DigitalProductId": (3, bytes(digital)),
    }
    spp = {} if legacy else {"BackupProductKeyDefault": (1, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE")}
    tree = ("SOFTWARE", {}, [("Microsoft", {}, [("Windows NT", {}, [
        ("CurrentVersion", current, [("SoftwareProtectionPlatform", spp, [])])
    ])])])
    hbin = bytearray(SIZE)
    struct.pack_into("<4sIIIIQI", hbin, 0, b"hbin", 0, SIZE, 0, 0, STAMP, 0)
    cursor = 32

    def allocate(size):
        nonlocal cursor
        offset = cursor
        cursor += aligned(size)
        if cursor > SIZE - 8:
            raise ValueError("synthetic hive exceeded fixed bin")
        return offset

    def put(offset, data, size):
        hbin[offset:offset + len(data)] = data
        assert len(data) <= size

    def node(spec, parent, root=False):
        name, values, children = spec
        encoded = name.encode("ascii")
        key_size = aligned(80 + len(encoded))
        offset = allocate(key_size)
        child_list = allocate(8 + len(children) * 4) if children else None
        value_list = allocate(4 + len(values) * 4) if values else None
        value_offsets = []
        for value_name, (reg_type, value) in values.items():
            name_bytes = value_name.encode("ascii")
            data = value.encode("utf-16le") + b"\0\0" if reg_type == 1 else value
            value_size = aligned(24 + len(name_bytes))
            value_offset = allocate(value_size)
            data_size = aligned(4 + len(data))
            data_offset = allocate(data_size)
            put(value_offset, struct.pack("<i2sHIIIHH", -value_size, b"vk", len(name_bytes), len(data), data_offset, reg_type, 1, 0) + name_bytes, value_size)
            put(data_offset, struct.pack("<i", -data_size) + data, data_size)
            value_offsets.append(value_offset)
        child_offsets = [node(child, offset) for child in children]
        if children:
            size = aligned(8 + len(children) * 4)
            put(child_list, struct.pack("<i2sH", -size, b"li", len(children)) + b"".join(struct.pack("<I", o) for o in child_offsets), size)
        if values:
            size = aligned(4 + len(values) * 4)
            put(value_list, struct.pack("<i", -size) + b"".join(struct.pack("<I", o) for o in value_offsets), size)
        header = struct.pack("<i2sHQIiIIIiIiIiIIIIIHH", -key_size, b"nk", 0x20 | (0x04 if root else 0), STAMP, 0, parent,
                             len(children), 0, child_list if child_list is not None else 0xffffffff, -1,
                             len(values), value_list if value_list is not None else -1,
                             0xffffffff, -1, 0, 0, 0, 0, 0, len(encoded), 0)
        put(offset, header + encoded, key_size)
        return offset

    root_offset = node(tree, -1, True)
    struct.pack_into("<i", hbin, cursor, SIZE - cursor)
    base = bytearray(4096)
    base[:4] = b"regf"
    struct.pack_into("<IIQIIIIiII", base, 4, 1, 1, STAMP, 1, 5, 0, 1, root_offset, SIZE, 1)
    checksum = 0
    for offset in range(0, 508, 4):
        checksum ^= struct.unpack_from("<I", base, offset)[0]
    checksum = 1 if checksum == 0 else 0xfffffffe if checksum == 0xffffffff else checksum
    struct.pack_into("<I", base, 508, checksum)
    path.write_bytes(base + hbin)
    print("Generated synthetic fixture", path.name, "bytes", path.stat().st_size)


if __name__ == "__main__":
    generate(ROOT / "SOFTWARE.synthetic")
    generate(ROOT / "SOFTWARE.legacy", legacy=True)
