#!/usr/bin/env python3
"""TEST ONLY: encode a bounded newly generated QEMU fixture with a stream footer.

Not a production converter/repair path. Source and destination must be separate
legacy/supported fixture subdirectories beside a tiny independently known RAW.
The original generated source is never modified; no CTF paths are selected.
Actual bridge tests MUST still prove every logical output byte against known RAW.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct

MAX_FIXTURE_BYTES = 4 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_owned(path):
    path = Path(path).absolute()
    require(".." not in path.parts, "fixture path traversal refused")
    for part in (path, *path.parents):
        require(not part.is_symlink(), "fixture symlink refused")
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_nlink == 1 and 0 < before.st_size <= MAX_FIXTURE_BYTES, "fixture size/type/ownership invalid")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_CLOEXEC)
    try:
        require(os.fstat(fd) == before, "fixture changed while opening")
        data = bytearray()
        while True:
            part = os.read(fd, min(65536, MAX_FIXTURE_BYTES - len(data) + 1))
            if not part:
                break
            data.extend(part)
            require(len(data) <= MAX_FIXTURE_BYTES, "fixture read bound exceeded")
        require(os.fstat(fd) == before and path.stat() == before, "fixture changed during read")
        return bytes(data), before
    finally:
        os.close(fd)


def build_supported_stream(source, destination, known_raw):
    source, destination, known_raw = map(lambda p: Path(p).absolute(), (source, destination, known_raw))
    # Deliberately finite test-fixture interface, NOT a way to repair/admit an
    # arbitrary original. Both API and Python tests create exactly this layout.
    require(source.name == destination.name == "synthetic.vmdk" and source.parent.name == "legacy" and destination.parent.name == "supported" and known_raw.name == "known.raw" and source.parent.parent == destination.parent.parent == known_raw.parent, "explicit synthetic fixture layout required")
    require(not destination.exists() and not destination.is_symlink() and destination.parent.is_dir() and not destination.parent.is_symlink(), "new supported fixture destination required")
    raw, _ = read_owned(known_raw)
    image, source_before = read_owned(source)
    require(len(raw) % 512 == 0 and len(image) >= 512 and len(image) % 512 == 0, "unaligned synthetic fixture")
    head = image[:512]
    require(head[:4] == b"KDMV", "legacy fixture magic mismatch")
    version, flags = struct.unpack_from("<II", head, 4)
    capacity, grain, descriptor_at, descriptor_sectors = struct.unpack_from("<QQQQ", head, 12)
    gtes = struct.unpack_from("<I", head, 44)[0]
    rgd, gd, overhead = struct.unpack_from("<QQQ", head, 48)
    compression = struct.unpack_from("<H", head, 77)[0]
    require(version == 3 and flags == 0x30003 and compression == 1 and grain == 128 and gtes == 512, "unexpected installed-QEMU fixture shape")
    require(capacity * 512 == len(raw) and descriptor_at == 1 and 0 < descriptor_sectors <= 128 and head[72:77] == b"\x00\x0a\x20\x0d\x0a" and not any(head[79:]), "legacy fixture header mismatch")
    descriptor_end = (descriptor_at + descriptor_sectors) * 512
    require(descriptor_end <= overhead * 512 <= len(image), "legacy descriptor/overhead bounds")
    tables = (capacity + grain * gtes - 1) // (grain * gtes)
    directory_sectors = (tables * 4 + 511) // 512
    directory_bytes = directory_sectors * 512
    require(0 < directory_bytes <= 65536 and descriptor_at + descriptor_sectors <= rgd < 0xffffffffffffffff and descriptor_at + descriptor_sectors <= gd < 0xffffffffffffffff and rgd != gd, "legacy directory identity invalid")
    require(rgd * 512 + directory_bytes <= len(image) and gd * 512 + directory_bytes <= len(image), "legacy directory window outside fixture")
    descriptor = image[descriptor_at * 512:descriptor_end]
    text, _, padding = descriptor.partition(b"\0")
    require(not any(padding), "legacy descriptor padding invalid")
    text = text.decode("ascii", "strict")
    require('createType="streamOptimized"' in text and 'parentCID=ffffffff' in text and "parentfilenamehint" not in text.lower(), "legacy fixture is not standalone streamOptimized")
    extents = re.findall(r'^RW ([0-9]+) SPARSE "synthetic\.vmdk"[ \t]*$', text, re.MULTILINE)
    require(extents == [str(capacity)], "legacy fixture extent mismatch")
    directory = image[gd * 512:gd * 512 + directory_bytes]
    # Copy pointers only. Every nonzero GT pointer must still address a complete
    # existing table; no grain/GT content, compressed data or old offsets change.
    for index in range(tables):
        table_sector = struct.unpack_from("<I", directory, index * 4)[0]
        require(table_sector == 0 or (descriptor_at + descriptor_sectors <= table_sector and table_sector * 512 + gtes * 4 <= len(image)), "legacy GT pointer outside fixture")
    supported_header = bytearray(head)
    struct.pack_into("<I", supported_header, 8, 0x30001)
    struct.pack_into("<Q", supported_header, 48, 0)
    struct.pack_into("<Q", supported_header, 56, 0xffffffffffffffff)
    # New directory marker then a COPY of the existing GD. Its GT references
    # remain original absolute sectors, preserving the complete allocated graph.
    gd_marker = struct.pack("<QII", directory_sectors, 0, 2) + bytes(496)
    new_gd_sector = len(image) // 512 + 1
    footer = bytearray(supported_header)
    struct.pack_into("<Q", footer, 56, new_gd_sector)
    footer_marker = struct.pack("<QII", 1, 0, 3) + bytes(496)
    result = bytes(supported_header) + image[512:] + gd_marker + directory + footer_marker + bytes(footer) + bytes(512)
    require(result[512:len(image)] == image[512:] and len(result) <= MAX_FIXTURE_BYTES, "existing synthetic payload changed or fixture bound exceeded")
    require(result[-1536:-1024] == footer_marker and result[-512:] == bytes(512), "new footer marker construction failed")
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(result)
        while view:
            written = os.write(fd, view)
            require(written > 0, "short supported fixture write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    require(source.stat() == source_before, "generated legacy source changed")
    return {"operation": "test-only-legacy-qemu-to-footer-fixture", "sourceBytes": len(image), "fixtureBytes": len(result), "knownRawBytes": len(raw), "knownRawSha256": hashlib.sha256(raw).hexdigest(), "copiedDirectoryBytes": len(directory), "originalPayloadUnchanged": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--known-raw", required=True)
    args = parser.parse_args()
    print(json.dumps(build_supported_stream(args.source, args.destination, args.known_raw), sort_keys=True))


if __name__ == "__main__":
    main()
