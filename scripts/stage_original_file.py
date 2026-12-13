#!/usr/bin/env python3
"""Stage exactly one explicit original file, without contacting any API.

This copies and hashes WHOLE-FILE bytes, including any message body; it is not a
header parser or a claim that body bytes were left unread. Originals are opened
with mandatory Linux O_NOATIME. Every path component rejects symlinks. No source
permissions/timestamps are changed, and no hardlinks are created.

Publication is atomic/no-overwrite per file, not a two-file transaction. The NEW
manifest is published last as the completion marker. On failure only artifacts
still identified as this invocation's own inodes are removed. Private directories
created during preparation may remain. Private staging directories must not be
concurrently modified by another process running as the same user.
"""
import argparse
from contextlib import ExitStack
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import sys

MAX_BYTES = 256 * 1024 * 1024
CHUNK_BYTES = 1024 * 1024


class StagingError(ValueError):
    pass


def _require_linux():
    if sys.platform != "linux" or any(not hasattr(os, flag) for flag in (
            "O_NOATIME", "O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC")):
        raise StagingError("Linux O_NOATIME/O_NOFOLLOW support is mandatory")


def _path(value):
    path = Path(value).expanduser()
    if ".." in path.parts:
        raise StagingError("parent traversal is not permitted")
    path = path.absolute()
    if not path.name:
        raise StagingError("an explicit filename is required")
    return path


def _identity(info):
    return info.st_dev, info.st_ino


def _snapshot(info):
    return (_identity(info), info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_atime_ns, info.st_ctime_ns)


def _walk(path, stack, checks, create=False):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    stack.callback(os.close, fd)
    for component in path.parts[1:]:
        if create:
            try:
                os.mkdir(component, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
        next_fd = os.open(component, flags, dir_fd=fd)
        stack.callback(os.close, next_fd)
        checks.append((fd, component, _identity(os.fstat(next_fd))))
        fd = next_fd
    return fd


def _check_walks(checks):
    for parent, name, identity in checks:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISDIR(current.st_mode) or _identity(current) != identity:
            raise StagingError("a path component changed during staging")


def _private_parent(fd):
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise StagingError("destination and manifest parents must be owned and 0700")


def _regular(info, maximum, private=False):
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise StagingError("file must be regular and owned by the current user")
    if info.st_size > maximum:
        raise StagingError("file exceeds the configured byte bound")
    if private and (stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise StagingError("existing copy must be private 0600 and not hardlinked")


def _open_regular(parent, name, stack, maximum, private=False):
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    _regular(before, maximum, private)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME |
                 os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    stack.callback(os.close, fd)
    current = os.fstat(fd)
    _regular(current, maximum, private)
    if _snapshot(before) != _snapshot(current):
        raise StagingError("file changed while opening")
    return fd, current


def _stable(fd, parent, name, before):
    if (_snapshot(os.fstat(fd)) != _snapshot(before) or
            _snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _snapshot(before)):
        raise StagingError("file metadata or identity changed during staging")


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise StagingError("short staging write")
        view = view[written:]


def _stream(fd, maximum, output=None):
    digest = hashlib.sha256()
    total = 0
    while True:
        data = os.read(fd, min(CHUNK_BYTES, maximum - total + 1))
        if not data:
            return digest.hexdigest(), total
        total += len(data)
        if total > maximum:
            raise StagingError("file grew beyond the byte bound")
        digest.update(data)
        if output is not None:
            _write_all(output, data)


def _temporary(parent, stack, owned):
    for _ in range(10):
        name = ".stage-original-" + secrets.token_hex(16)
        try:
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_NOATIME | os.O_CLOEXEC, 0o600, dir_fd=parent)
        except FileExistsError:
            continue
        stack.callback(os.close, fd)
        owned.append((parent, name, _identity(os.fstat(fd)), True))
        os.fchmod(fd, 0o600)  # Only our newly-created copy, never the original.
        return fd, name
    raise StagingError("could not reserve a private temporary file")


def _publish(parent, temporary, destination):
    # renameat2(RENAME_NOREPLACE) is mandatory: rename() overwrites, and a
    # link/unlink fallback would create hardlinks. Fail closed if unavailable.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise StagingError("Linux renameat2(RENAME_NOREPLACE) is required")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(temporary), parent, os.fsencode(destination), 1):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _absent(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def _remove_owned(parent, name, identity):
    try:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    if _identity(current) == identity and stat.S_ISREG(current.st_mode):
        os.unlink(name, dir_fd=parent)


def stage_file(source, destination, manifest, *, verify_existing=False, max_bytes=MAX_BYTES):
    """Read the complete original/copy streams; never enumerate their siblings."""
    _require_linux()
    if not 0 < max_bytes <= MAX_BYTES:
        raise StagingError("max_bytes must be between 1 and 256 MiB")
    source, destination, manifest = map(_path, (source, destination, manifest))
    if len({source, destination, manifest}) != 3:
        raise StagingError("source, destination and new manifest must be distinct")
    owned = []
    success = False
    with ExitStack() as stack:
        try:
            checks = []
            source_parent = _walk(source.parent, stack, checks)
            source_fd, original = _open_regular(source_parent, source.name, stack, max_bytes)
            destination_parent = _walk(destination.parent, stack, checks, create=True)
            manifest_parent = _walk(manifest.parent, stack, checks, create=True)
            _private_parent(destination_parent)
            _private_parent(manifest_parent)
            if not _absent(manifest_parent, manifest.name):
                raise FileExistsError(errno.EEXIST, "manifest must be new")
            exists = not _absent(destination_parent, destination.name)
            if exists and not verify_existing:
                raise FileExistsError(errno.EEXIST, "destination already exists")
            output, temporary = _temporary(destination_parent, stack, owned)
            source_digest, length = _stream(source_fd, max_bytes, output)
            if length != original.st_size:
                raise StagingError("original length changed during copy")
            os.fsync(output)
            copied = os.fstat(output)
            os.lseek(output, 0, os.SEEK_SET)
            copy_digest, copy_length = _stream(output, max_bytes)
            if copy_length != length or copy_digest != source_digest:
                raise StagingError("copy SHA256 verification failed")
            _stable(output, destination_parent, temporary, copied)
            _stable(source_fd, source_parent, source.name, original)
            selected = copied
            existing_fd = None
            if exists:
                existing_fd, selected = _open_regular(destination_parent, destination.name, stack, max_bytes, private=True)
                if _identity(selected) == _identity(original):
                    raise StagingError("destination must not share the original inode")
                existing_digest, existing_length = _stream(existing_fd, max_bytes)
                _stable(existing_fd, destination_parent, destination.name, selected)
                if existing_length != length or existing_digest != source_digest:
                    raise StagingError("existing destination differs; refusing overwrite")
            result = {
                "schemaVersion": 1, "source": str(source), "destination": str(destination),
                "bytes": length, "sha256": source_digest, "sourceSha256": source_digest,
                "copySha256": copy_digest, "verifiedExisting": exists,
                "readScope": "Whole-file staged copy and SHA256 verification read all body bytes; not a header parser.",
            }
            report_fd, report_temporary = _temporary(manifest_parent, stack, owned)
            _write_all(report_fd, (json.dumps(result, sort_keys=True, indent=2) + "\n").encode("utf-8"))
            os.fsync(report_fd)
            _check_walks(checks)
            _stable(source_fd, source_parent, source.name, original)
            if not exists:
                _publish(destination_parent, temporary, destination.name)
                owned.append((destination_parent, destination.name, _identity(copied), False))
                selected = os.fstat(output)
                # Rename may legitimately update the copy's ctime, but cannot
                # change its content/ownership/permissions or identity.
                if _snapshot(selected)[:-1] != _snapshot(copied)[:-1]:
                    raise StagingError("copy changed during publication")
            _stable(output if not exists else existing_fd, destination_parent, destination.name, selected)
            _publish(manifest_parent, report_temporary, manifest.name)
            owned.append((manifest_parent, manifest.name, _identity(os.fstat(report_fd)), False))
            _check_walks(checks)
            _stable(source_fd, source_parent, source.name, original)
            os.fsync(destination_parent)
            os.fsync(manifest_parent)
            success = True
            return result
        finally:
            # Always remove unused temporary copies. On failure roll back only
            # published inodes still belonging to us, never a raced replacement.
            for parent, name, identity, temporary in reversed(owned):
                if not success or temporary:
                    _remove_owned(parent, name, identity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--manifest", required=True, help="new manifest path (never overwritten)")
    parser.add_argument("--verify-existing", action="store_true")
    parser.add_argument("--max-bytes", type=int, default=MAX_BYTES)
    args = parser.parse_args()
    try:
        result = stage_file(args.source, args.destination, args.manifest,
                            verify_existing=args.verify_existing, max_bytes=args.max_bytes)
    except (OSError, StagingError) as error:
        parser.exit(1, f"staging failed: {error}\n")
    print(json.dumps({key: result[key] for key in ("bytes", "sha256", "verifiedExisting")}))


if __name__ == "__main__":
    main()
