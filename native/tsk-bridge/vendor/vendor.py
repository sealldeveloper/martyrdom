#!/usr/bin/env python3
"""Fetch and prepare the pinned native TSK/BitLocker dependency sources."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parent
LOCK = ROOT / "sources.lock"
CACHE = ROOT / "cache"
WORK = ROOT / "work"


def entries() -> list[dict[str, str]]:
    result = []
    for line_number, raw in enumerate(LOCK.read_text(encoding="utf-8").splitlines(), 1):
        if not raw or raw.startswith("#"):
            continue
        parts = raw.split("|")
        if len(parts) != 5:
            raise SystemExit(f"{LOCK}:{line_number}: expected five pipe-delimited fields")
        name, version, url, digest, license_id = parts
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise SystemExit(f"{LOCK}:{line_number}: invalid SHA-256")
        result.append(dict(name=name, version=version, url=url, sha256=digest, license=license_id))
    return result


def cache_path(entry: dict[str, str]) -> Path:
    suffix = ".hpp" if entry["name"] == "nlohmann-json" else ".tar.gz"
    return CACHE / f'{entry["name"]}-{entry["version"]}{suffix}'


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_one(entry: dict[str, str], offline: bool) -> Path:
    target = cache_path(entry)
    if target.exists() and sha256(target) == entry["sha256"]:
        print(f'verified {target.name}')
        return target
    target.unlink(missing_ok=True)
    if offline:
        raise SystemExit(f"missing verified cache entry: {target}")
    CACHE.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(target.suffix + ".part")
    temporary.unlink(missing_ok=True)
    request = urllib.request.Request(entry["url"], headers={"User-Agent": "martyrdom-vendor-fetch/1"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response, temporary.open("wb") as output:
            shutil.copyfileobj(response, output)
        observed = sha256(temporary)
        if observed != entry["sha256"]:
            raise SystemExit(
                f'{entry["name"]}: SHA-256 mismatch: expected {entry["sha256"]}, got {observed}'
            )
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    print(f'fetched and verified {target.name}')
    return target


def safe_extract(archive: Path, destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    with tarfile.open(archive, "r:*") as bundle:
        members = bundle.getmembers()
        for member in members:
            path = Path(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise SystemExit(f"unsafe archive path in {archive.name}: {member.name}")
            resolved = (destination / path).resolve()
            if root != resolved and root not in resolved.parents:
                raise SystemExit(f"archive path escapes destination: {member.name}")
            if member.issym() or member.islnk():
                target = Path(member.linkname)
                if target.is_absolute() or ".." in target.parts:
                    raise SystemExit(f"unsafe archive link in {archive.name}: {member.name}")
        bundle.extractall(destination, members=members, filter="data")
    children = [child for child in destination.iterdir() if child.name != ".DS_Store"]
    if len(children) != 1 or not children[0].is_dir():
        raise SystemExit(f"{archive.name}: expected one top-level source directory")
    return children[0]


def replace_tree(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".new")
    shutil.rmtree(temporary, ignore_errors=True)
    shutil.copytree(source, temporary, symlinks=True)
    shutil.rmtree(target, ignore_errors=True)
    os.replace(temporary, target)


def prepare_pinned_synclibs(libbde: Path, deps: Path) -> None:
    original = (libbde / "synclibs.sh").read_text(encoding="utf-8")
    start = original.find('GIT_URL_PREFIX="https://github.com/libyal"')
    if start < 0:
        raise SystemExit("libbde synclibs.sh no longer matches the reviewed source")
    original = original[:start] + original[original.find('LOCAL_LIBS=', start):]
    marker_start = '    GIT_URL="${GIT_URL_PREFIX}/${LOCAL_LIB}.git"\n'
    marker_end = '    rm -rf "${LOCAL_LIB}"\n'
    begin = original.find(marker_start)
    end = original.find(marker_end, begin)
    if begin < 0 or end < 0:
        raise SystemExit("could not remove the moving git/tag logic from synclibs.sh")
    pinned = '''    if [ -z "${PINNED_DEP_ROOT:-}" ] || [ ! -d "${PINNED_DEP_ROOT}/${LOCAL_LIB}" ]\n    then\n        echo "Missing pinned source: ${PINNED_DEP_ROOT:-unset}/${LOCAL_LIB}"\n        IFS=$OLDIFS\n        exit ${EXIT_FAILURE}\n    fi\n\n    rm -rf "${LOCAL_LIB}-$$"\n    cp -a "${PINNED_DEP_ROOT}/${LOCAL_LIB}" "${LOCAL_LIB}-$$"\n\n'''
    generated = original[:begin] + pinned + original[end:]
    forbidden = ("git clone", "git fetch", "LATEST_TAG", "GIT_URL_PREFIX")
    if any(token in generated for token in forbidden):
        raise SystemExit("generated pinned sync script still contains moving acquisition logic")
    script = libbde / "sync-pinned-local-dependencies.sh"
    script.write_text(generated, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    environment = os.environ.copy()
    environment["PINNED_DEP_ROOT"] = str(deps.resolve())
    subprocess.run(["/bin/sh", str(script)], cwd=libbde, env=environment, check=True)
    script.unlink()


def prepare(offline: bool) -> None:
    locked = entries()
    archives = {entry["name"]: fetch_one(entry, offline) for entry in locked}
    staging = Path(tempfile.mkdtemp(prefix="prepare-", dir=ROOT))
    try:
        sources = staging / "sources"
        deps = staging / "deps"
        sources.mkdir()
        deps.mkdir()
        for entry in locked:
            name = entry["name"]
            if name == "nlohmann-json":
                continue
            unpack = staging / "unpack" / name
            extracted = safe_extract(archives[name], unpack)
            target = sources / name if name in ("sleuthkit", "libbde") else deps / name
            shutil.move(str(extracted), target)
        licenses = sources / "licenses"
        for project_root in [sources / "sleuthkit", sources / "libbde", *deps.iterdir()]:
            destination = licenses / project_root.name
            destination.mkdir(parents=True, exist_ok=True)
            for candidate in project_root.iterdir():
                if candidate.is_file() and candidate.name.lower().startswith(("copying", "license")):
                    shutil.copy2(candidate, destination / candidate.name)
            upstream_licenses = project_root / "licenses"
            if upstream_licenses.is_dir():
                shutil.copytree(upstream_licenses, destination / "licenses", dirs_exist_ok=True)
        prepare_pinned_synclibs(sources / "libbde", deps)
        include = sources / "include" / "nlohmann"
        include.mkdir(parents=True)
        shutil.copy2(archives["nlohmann-json"], include / "json.hpp")
        (sources / "SOURCE_INVENTORY.tsv").write_text(
            "name\tversion\tsha256\turl\tlicense\n"
            + "".join(
                f'{e["name"]}\t{e["version"]}\t{e["sha256"]}\t{e["url"]}\t{e["license"]}\n'
                for e in locked
            ),
            encoding="utf-8",
        )
        replace_tree(sources, WORK / "sources")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    print(f"prepared pinned sources in {WORK / 'sources'}")


def verify() -> None:
    for entry in entries():
        path = cache_path(entry)
        if not path.exists():
            raise SystemExit(f"missing {path}")
        observed = sha256(path)
        if observed != entry["sha256"]:
            raise SystemExit(f"{path}: expected {entry['sha256']}, got {observed}")
        print(f"verified {path.name}")


def main() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    fetch_parser = subparsers.add_parser("fetch", help="download and verify the locked archives")
    fetch_parser.add_argument("--offline", action="store_true")
    prepare_parser = subparsers.add_parser("prepare", help="produce the deterministic post-sync tree")
    prepare_parser.add_argument("--offline", action="store_true")
    subparsers.add_parser("verify", help="verify every cached archive")
    arguments = parser.parse_args()
    if arguments.command == "fetch":
        for entry in entries():
            fetch_one(entry, arguments.offline)
    elif arguments.command == "prepare":
        prepare(arguments.offline)
    else:
        verify()


if __name__ == "__main__":
    main()
