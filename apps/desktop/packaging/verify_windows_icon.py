#!/usr/bin/env python3
"""Check that the Windows executable embeds the complete canonical ICO images."""
import argparse
from pathlib import Path
import struct


def verify_icon(executable, icon):
    data = Path(executable).read_bytes()
    ico = Path(icon).read_bytes()
    if ico[:4] != b'\0\0\1\0':
        raise ValueError('Not a Windows ICO')
    count = struct.unpack_from('<H', ico, 4)[0]
    expected = set()
    for index in range(count):
        size, offset = struct.unpack_from('<II', ico, 6 + index * 16 + 8)
        image = ico[offset:offset + size]
        if len(image) != size or not size:
            raise ValueError('Truncated ICO image')
        expected.add(image)
    if data[:2] != b'MZ':
        raise ValueError('Not a PE executable')
    pe = struct.unpack_from('<I', data, 60)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('Missing PE signature')
    sections = struct.unpack_from('<H', data, pe + 6)[0]
    optional_size = struct.unpack_from('<H', data, pe + 20)[0]
    optional = pe + 24
    magic = struct.unpack_from('<H', data, optional)[0]
    directories = optional + {0x10b: 96, 0x20b: 112}[magic]
    rva, size = struct.unpack_from('<II', data, directories + 16)
    if not rva or not size:
        raise ValueError('Executable has no icon resources')
    section_table = optional + optional_size

    def file_offset(address):
        for index in range(sections):
            section = section_table + index * 40
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from('<IIII', data, section + 8)
            if virtual_address <= address < virtual_address + max(virtual_size, raw_size):
                return raw_offset + address - virtual_address
        raise ValueError('Invalid resource RVA')

    base = file_offset(rva)
    images = set()
    groups = []

    def walk(relative, kind=None, depth=0):
        if depth > 3 or relative + 16 > size:
            raise ValueError('Invalid resource directory')
        offset = base + relative
        named, ids = struct.unpack_from('<HH', data, offset + 12)
        for index in range(named + ids):
            name, child = struct.unpack_from('<II', data, offset + 16 + index * 8)
            resource_type = name if kind is None else kind
            if child & 0x80000000:
                walk(child & 0x7fffffff, resource_type, depth + 1)
            elif resource_type in (3, 14):
                address, length = struct.unpack_from('<II', data, base + child)
                start = file_offset(address)
                value = data[start:start + length]
                if len(value) != length:
                    raise ValueError('Truncated icon resource')
                if resource_type == 3:
                    images.add(value)
                else:
                    groups.append(value)
    walk(0)
    if not expected or not expected.issubset(images) or not groups:
        raise ValueError('Executable icon does not match the Martyrdom ICO')
    print(f'Windows executable embeds all {len(expected)} canonical Martyrdom icon sizes')
    return len(expected)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable', type=Path)
    parser.add_argument('icon', type=Path)
    args = parser.parse_args()
    verify_icon(args.executable, args.icon)
