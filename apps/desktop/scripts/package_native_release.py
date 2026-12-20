#!/usr/bin/env python3
"""Stage an already-built native GUI and explicit technique resources; never build.

Usage: python3 package_native_release.py --platform linux --app-binary /build/martyrdom-desktop \
    --catalog-root /resources/techniques --worker-root /build/workers --output /dist/martyrdom

Linux: output/bin/{martyrdom-desktop,workers}, output/share/martyrdom/techniques.
Windows: output/{martyrdom-desktop.exe,workers}, output/techniques.
macOS: output must end in .app; Contents/MacOS/{martyrdom-desktop,workers},
Contents/Resources/techniques and a minimal Contents/Info.plist.

Only manifests and their named worker binaries are copied; no API/web server,
source code, optional external backends, installer, signatures or dependencies.
The staged resources are audited, not executed. The production catalog currently
contains 206 technique manifests, but the metadata-only example is deliberately
excluded: build all 205 examiner-facing worker binaries for *the selected OS and
architecture* beforehand. No cross-OS runtime claim is made.
Source identities/content are checked across copying, but this command assumes
trusted inputs and an output parent not concurrently writable by adversaries;
filesystem mutation/parent swaps cannot be fully excluded without pinned paths.
Non-production counts are allowed only with --fixture-catalog and are marked as fixtures.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path
import plistlib
import shutil
import stat
import sys
import tempfile

import audit_release_resources as auditor

EXPECTED_WORKERS = 205
GUI_NAME = "martyrdom-desktop"
# These are never workers, even if a malformed catalog names one.
FORBIDDEN_PROGRAMS = {"martyrdom-desktop", "martyrdom-api", "martyrdom-web"}


class PackagingError(ValueError):
    """A resource or destination failed the staging contract."""


def absolute_path(value: Path | str, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise PackagingError(f"{label}: absolute path without '..' required: {path}")
    if os.name == "nt" and not all(map(auditor.windows_component, path.parts[1:])):
        raise PackagingError(f"{label}: invalid Windows path component: {path}")
    return path


@lru_cache(maxsize=2048)
def _path_chain(spelling: str) -> tuple[Path, ...]:
    # Cache only lexical decomposition, never filesystem state. String keys
    # preserve exact spelling even where WindowsPath equality folds case.
    path = Path(spelling)
    return (*reversed(path.parents), path)


def safe_existing(value: Path | str, label: str, *, directory: bool = False) -> Path:
    path = absolute_path(value, label)
    final_mode = 0
    for ancestor in _path_chain(str(path)):
        try:
            metadata = ancestor.lstat()
        except OSError as error:
            raise PackagingError(f"{label}: missing/inaccessible path {ancestor}: {error}") from error
        if auditor.is_link(metadata):
            raise PackagingError(f"{label}: symlink forbidden (including reparse points): {ancestor}")
        if ancestor != path and not stat.S_ISDIR(metadata.st_mode):
            raise PackagingError(f"{label}: non-directory ancestor: {ancestor}")
        if ancestor == path:
            final_mode = metadata.st_mode
    if not (stat.S_ISDIR(final_mode) if directory else stat.S_ISREG(final_mode)):
        raise PackagingError(f"{label}: expected {'directory' if directory else 'regular file'}: {path}")
    return path


def fingerprint(path: Path) -> tuple[int, int, int, int, str]:
    """Check type and path, then hash the opened regular file without following its final symlink."""
    safe_existing(path, "copy source")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise PackagingError(f"copy source changed type: {path}")
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mode & 0o777, digest.hexdigest()


def copy_pinned(source: Path, destination: Path, original: tuple[int, int, int, int, str]) -> None:
    if fingerprint(source) != original:
        raise PackagingError(f"copy source changed before copying: {source}")
    shutil.copy2(source, destination, follow_symlinks=False)
    if fingerprint(source) != original or fingerprint(destination)[-1] != original[-1]:
        raise PackagingError(f"copy source changed during copying: {source}")


def native_arch(path: Path, platform: str) -> str:
    """Check a staged binary's 64-bit container and machine, not runtime behavior.

    Only required for production catalogs: fixture tests deliberately stage
    placeholder bytes. This is not a signature or an ABI/linkage verification.
    """
    size = path.stat().st_size
    if size < 64:
        raise PackagingError(f"native binary is too small: {path}")
    with path.open("rb") as stream:
        head = stream.read(64)
        if platform == "linux" and head[:6] == b"\x7fELF\x02\x01":
            machine = int.from_bytes(head[18:20], "little")
            machines = {62: "x86_64", 183: "aarch64"}
        elif platform == "windows" and head[:2] == b"MZ":
            offset = int.from_bytes(head[0x3c:0x40], "little")
            if offset < 64 or offset > size - 6:
                raise PackagingError(f"invalid PE header offset: {path}")
            stream.seek(offset)
            pe = stream.read(6)
            machine = int.from_bytes(pe[4:6], "little") if pe[:4] == b"PE\0\0" else None
            machines = {0x8664: "x86_64", 0xaa64: "aarch64"}
        elif platform == "macos" and head[:4] == b"\xcf\xfa\xed\xfe":
            machine = int.from_bytes(head[4:8], "little")
            machines = {0x01000007: "x86_64", 0x0100000c: "aarch64"}
        else:
            raise PackagingError(f"staged binary is not native {platform}: {path}")
    try:
        return machines[machine]
    except KeyError:
        raise PackagingError(f"unsupported native {platform} machine in {path}") from None


def worker_filename(program: str, platform: str) -> str:
    try:
        return auditor.worker_filename(program, platform)
    except auditor.UnsafeResource as error:
        raise PackagingError(str(error)) from error


def collect(catalog: Path, workers: Path, platform: str, expected_workers: int) -> list[tuple[Path, Path, str, str]]:
    """Preflight the entire manifest set before writing anything."""
    safe_existing(catalog, "catalog root", directory=True)
    safe_existing(workers, "worker root", directory=True)
    seen_ids: set[str] = set()
    seen_files: set[str] = set()
    seen_packages: set[str] = set()
    entries: list[tuple[Path, Path, str, str]] = []
    for package in sorted(catalog.iterdir(), key=lambda p: p.name):
        # The checkout's catalog has these two non-runtime metadata files.
        # Validate them but never copy them into the distribution.
        if package.name in {"README.md", "manifest.schema.json"}:
            safe_existing(package, "catalog metadata")
            continue
        safe_existing(package, "catalog package", directory=True)
        if platform == "windows" and not auditor.windows_component(package.name):
            raise PackagingError(f"invalid Windows package directory: {package}")
        folded = package.name.casefold()
        if folded in seen_packages:
            raise PackagingError(f"duplicate package path (portable case-insensitive collision): {package}")
        seen_packages.add(folded)
        manifest = safe_existing(package / "technique.json", "technique manifest")
        try:
            data, manifest_hash = auditor._manifest(manifest)
        except (auditor.UnsafeResource, OSError) as error:
            raise PackagingError(str(error)) from error
        identifier = data["id"].casefold()
        if identifier in seen_ids:
            raise PackagingError(f"duplicate technique ID: {data['id']}")
        seen_ids.add(identifier)
        if data["id"] == auditor.EXAMPLE_ID:
            continue  # Explicit example manifest is never examiner-facing.
        program = data["executable"][0]
        if not program.startswith("martyrdom-") or program.casefold().removesuffix(".exe") in FORBIDDEN_PROGRAMS:
            raise PackagingError(f"not a technique worker executable: {program}")
        filename = worker_filename(program, platform)
        if filename.casefold() in seen_files or filename.casefold() == (GUI_NAME + (".exe" if platform == "windows" else "")).casefold():
            raise PackagingError(f"duplicate/colliding worker path: {filename}")
        seen_files.add(filename.casefold())
        worker = safe_existing(workers / filename, f"worker for {data['id']}")
        if platform != "windows" and not os.access(worker, os.X_OK):
            raise PackagingError(f"worker lacks executable permission: {worker}")
        entries.append((manifest, worker, filename, manifest_hash))
    if len(entries) != expected_workers:
        raise PackagingError(f"expected {expected_workers} examiner-facing manifests/workers, found {len(entries)}")
    return entries


def publish_no_replace(source: Path, destination: Path) -> None:
    """Atomically rename without replacing another release job's destination."""
    if os.name == "nt":
        # Python's Windows os.rename refuses an existing destination.
        os.rename(source, destination)
    elif sys.platform.startswith("linux"):
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = getattr(libc, "renameat2", None)
        if renameat2 is None:
            raise PackagingError("atomic no-replace renameat2 unavailable on this Linux host")
        renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        renameat2.restype = ctypes.c_int
        if renameat2(-100, os.fsencode(source), -100, os.fsencode(destination), 1) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), str(destination))
    elif sys.platform == "darwin":
        libc = ctypes.CDLL(None, use_errno=True)
        renamex_np = getattr(libc, "renamex_np", None)
        if renamex_np is None:
            raise PackagingError("atomic no-replace renamex_np unavailable on this macOS host")
        renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        renamex_np.restype = ctypes.c_int
        # macOS RENAME_EXCL: fail when the destination already exists.
        if renamex_np(os.fsencode(source), os.fsencode(destination), 0x00000004) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), str(destination))
    else:
        raise PackagingError("atomic no-clobber publishing unsupported on this host")


def stage(app_binary: Path | str, catalog_root: Path | str, worker_root: Path | str,
          output: Path | str, platform: str, expected_workers: int = EXPECTED_WORKERS,
          fixture_catalog: bool = False) -> dict:
    if platform not in {"linux", "windows", "macos"}:
        raise PackagingError("unsupported platform (choose linux, windows or macos)")
    if expected_workers < 1:
        raise PackagingError("expected-workers must be positive")
    if expected_workers != EXPECTED_WORKERS and not fixture_catalog:
        raise PackagingError("non-production worker count requires explicit fixture_catalog=True / --fixture-catalog")
    app = safe_existing(app_binary, "native desktop binary")
    expected_name = GUI_NAME + (".exe" if platform == "windows" else "")
    if (app.name.casefold() if platform == "windows" else app.name) != expected_name:
        raise PackagingError(f"native desktop binary must be named {expected_name}")
    if platform != "windows" and not os.access(app, os.X_OK):
        raise PackagingError(f"native desktop binary lacks executable permission: {app}")
    catalog = safe_existing(catalog_root, "catalog root", directory=True)
    workers = safe_existing(worker_root, "worker root", directory=True)
    dest = absolute_path(output, "output")
    if dest.name in {"", ".", ".."}:
        raise PackagingError("output must name a new distribution directory")
    if platform == "macos" and (dest.suffix != ".app" or dest.name == ".app"):
        raise PackagingError("macOS output must name a new .app directory")
    if dest.exists() or dest.is_symlink():
        raise PackagingError(f"refusing to clobber existing output: {dest}")
    safe_existing(dest.parent, "output parent", directory=True)
    for source in (app, catalog, workers):
        if source.is_relative_to(dest) or dest.is_relative_to(source):
            raise PackagingError(f"output overlaps a source resource: {source}")
    entries = collect(catalog, workers, platform, expected_workers)
    sources = [app, *(path for manifest, worker, _, _ in entries for path in (manifest, worker))]
    original = {source: fingerprint(source) for source in sources}
    for manifest, _, _, manifest_hash in entries:
        if original[manifest][-1] != manifest_hash:
            raise PackagingError(f"manifest changed since validation: {manifest}")

    # A private sibling keeps failed preflight/copies/audits out of the final path.
    scratch = Path(tempfile.mkdtemp(prefix=f".{dest.name}.stage-", dir=dest.parent))
    published = False
    try:
        if platform == "linux":
            binary_dir = scratch / "bin"
            catalog_dir = scratch / "share" / "martyrdom" / "techniques"
        elif platform == "windows":
            binary_dir = scratch
            catalog_dir = scratch / "techniques"
        else:
            binary_dir = scratch / "Contents" / "MacOS"
            catalog_dir = scratch / "Contents" / "Resources" / "techniques"
            (scratch / "Contents").mkdir()
            info = {
                "CFBundleExecutable": GUI_NAME,
                "CFBundleIdentifier": "org.martyrdom.martyrdom-desktop",
                "CFBundleName": "Martyrdom",
                "CFBundleDisplayName": "Martyrdom",
                "CFBundlePackageType": "APPL",
                "CFBundleInfoDictionaryVersion": "6.0",
                "CFBundleVersion": "1",
                "CFBundleShortVersionString": "0.1.0",
                "NSHighResolutionCapable": True,
            }
            (scratch / "Contents" / "Info.plist").write_bytes(plistlib.dumps(info, sort_keys=True))
        binary_dir.mkdir(parents=True, exist_ok=True)
        catalog_dir.mkdir(parents=True, exist_ok=True)
        copy_pinned(app, binary_dir / expected_name, original[app])
        for manifest, worker, filename, _ in entries:
            target_package = catalog_dir / manifest.parent.name
            target_package.mkdir()
            copy_pinned(manifest, target_package / "technique.json", original[manifest])
            copy_pinned(worker, binary_dir / filename, original[worker])
        if not fixture_catalog:
            gui_arch = native_arch(binary_dir / expected_name, platform)
            for _, _, filename, _ in entries:
                worker_arch = native_arch(binary_dir / filename, platform)
                if worker_arch != gui_arch:
                    raise PackagingError(f"native GUI/worker architecture mismatch: {filename}")
        report = auditor.audit(binary_dir / expected_name, catalog_dir, binary_dir, platform, scratch)
        if not report["resource_audit_passed"] or report["counts"].get("catalogued") != expected_workers:
            raise PackagingError("staged resource audit failed: " + "; ".join(report["blockers"]))
        for source in sources:
            if fingerprint(source) != original[source]:
                raise PackagingError(f"copy source changed before publication: {source}")
        safe_existing(dest.parent, "output parent", directory=True)
        # Recheck for a useful error; publish_no_replace also prevents a
        # concurrent creator from being replaced after this check.
        if dest.exists() or dest.is_symlink():
            raise PackagingError(f"refusing to clobber existing output: {dest}")
        publish_no_replace(scratch, dest)
        published = True
        return {"output": str(dest), "platform": platform, "worker_count": len(entries),
                "resource_audit_passed": True, "fixture_catalog": fixture_catalog,
                "production_worker_count_verified": not fixture_catalog and expected_workers == EXPECTED_WORKERS,
                "releasable": False,
                "note": "Resources and production binary headers audited only; no installer, signature, dependencies or OS runtime test."}
    finally:
        if not published:
            shutil.rmtree(scratch)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-binary", required=True, type=Path)
    parser.add_argument("--catalog-root", required=True, type=Path, help="directory containing technique package directories")
    parser.add_argument("--worker-root", required=True, type=Path, help="directory containing already-built native worker executables")
    parser.add_argument("--output", required=True, type=Path, help="new distribution directory (new .app on macOS)")
    parser.add_argument("--platform", required=True, choices=("linux", "windows", "macos"))
    parser.add_argument("--expected-workers", type=int, default=EXPECTED_WORKERS,
                        help=f"required count; default {EXPECTED_WORKERS}, override only with --fixture-catalog")
    parser.add_argument("--fixture-catalog", action="store_true", help="mark non-production synthetic catalog staging")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(stage(args.app_binary, args.catalog_root, args.worker_root,
                               args.output, args.platform, args.expected_workers,
                               args.fixture_catalog), sort_keys=True))
    except (PackagingError, auditor.UnsafeResource, OSError) as error:
        print(f"packaging failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
