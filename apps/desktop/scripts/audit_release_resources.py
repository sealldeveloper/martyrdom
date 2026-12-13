#!/usr/bin/env python3
"""Read-only, deliberately incomplete release-resource audit for an installed GUI.

The result is NEVER a release approval: worker presence does not establish that a
technique can run, that optional backends exist, or that any OS has been tested.

Use --install-root for nonstandard layouts. By default a binary in ``bin/``
selects its parent directory, a macOS ``*.app/Contents/MacOS/`` binary selects
its .app directory, and other binaries select their containing directory.
All inspected paths must be inside that selected root and must not be symlinks.
The caller must separately configure runtime POSTMORTEM_TECHNIQUE_ROOT and
POSTMORTEM_TECHNIQUE_BIN_DIR to match the audited paths where necessary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import plistlib
import re
import stat
import sys
from typing import Any
from xml.parsers.expat import ExpatError

EXAMPLE_ID = "org.postmortem.example.metadata"
MAX_MANIFEST_BYTES = 1024 * 1024
CHUNK_BYTES = 1024 * 1024
IDENTIFIER = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)+$")
PROGRAM = re.compile(r"^[a-zA-Z0-9._-]+$")
WINDOWS_DEVICE_NAMES = {"con", "prn", "aux", "nul", "conin$", "conout$",
                        *(prefix + digit for prefix in ("com", "lpt") for digit in "123456789¹²³")}
OPTIONAL_BACKENDS = {
    "org.postmortem.plaso": "external Plaso CLI, not bundled by the adapter",
    "org.postmortem.volatility": "external Volatility 3 and symbols, not bundled by the adapter",
    "org.postmortem.android.aleapp": "separately installed ALEAPP backend",
    "org.postmortem.ios.ileapp": "separately installed iLEAPP backend",
    "org.postmortem.photorec.carver": "separately available PhotoRec backend",
    "org.postmortem.object.detection": "analyst-configured local inference provider and verified model",
    "org.postmortem.malware.scanner": "optional offline external malware-analysis provider",
}


class UnsafeResource(ValueError):
    """Resource is outside the selected installation or not safe to audit."""


def windows_component(name: str) -> bool:
    """Test a single Win32 path component, never the drive or UNC anchor."""
    return (bool(name) and not name.endswith((".", " "))
            and not re.search(r'[<>:"/\\|?*\x00-\x1f]', name)
            and name.partition(".")[0].rstrip().casefold() not in WINDOWS_DEVICE_NAMES
            and len(name.encode("utf-16-le", errors="surrogatepass")) <= 510)


def is_link(metadata: os.stat_result) -> bool:
    # Windows junctions are directory reparse points, not S_IFLNK on Python 3.11.
    return stat.S_ISLNK(metadata.st_mode) or bool(
        getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _path(value: Path | str, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise UnsafeResource(f"{label}: require an absolute path without '..'")
    if os.name == "nt" and not all(map(windows_component, path.parts[1:])):
        raise UnsafeResource(f"{label}: invalid Windows path component: {path}")
    return path


def _no_symlink_ancestors(path: Path, label: str) -> None:
    # Do not call resolve() before lstat: that would hide a symlink traversal.
    for ancestor in reversed((path, *path.parents)):
        try:
            metadata = ancestor.lstat()
        except FileNotFoundError:
            raise UnsafeResource(f"{label}: path does not exist: {ancestor}") from None
        if is_link(metadata):
            raise UnsafeResource(f"{label}: symlink or reparse point is forbidden: {ancestor}")


def _inside(root: Path, candidate: Path | str, label: str) -> Path:
    path = _path(candidate, label)
    if not path.is_relative_to(root):
        raise UnsafeResource(f"{label}: outside selected install root: {path}")
    _no_symlink_ancestors(path, label)
    return path


def _regular(root: Path, candidate: Path | str, label: str) -> Path:
    path = _inside(root, candidate, label)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise UnsafeResource(f"{label}: expected regular file: {path}")
    return path


def _directory(root: Path, candidate: Path | str, label: str) -> Path:
    path = _inside(root, candidate, label)
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise UnsafeResource(f"{label}: expected directory: {path}")
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as data:
        while chunk := data.read(CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _program(name: Any) -> bool:
    # A portable basename (stricter than Rust Path::components on POSIX), not
    # a shell command or a path. Windows reserved names are never portable.
    return (
        isinstance(name, str)
        and 0 < len(name) <= 255
        and name not in {".", ".."}
        and not name.endswith(".")
        and PROGRAM.fullmatch(name) is not None
        and name.split(".", 1)[0].lower() not in WINDOWS_DEVICE_NAMES
    )


def _manifest(path: Path) -> tuple[dict[str, Any], str]:
    with path.open("rb") as handle:
        raw = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise UnsafeResource(f"manifest exceeds {MAX_MANIFEST_BYTES} bytes: {path}")
    try:
        data = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise UnsafeResource(f"invalid JSON manifest {path}: {error}") from error
    if not isinstance(data, dict):
        raise UnsafeResource(f"manifest must be a JSON object: {path}")
    allowed = {"protocol", "id", "name", "version", "license", "executable", "mode", "selectors", "outputs", "network", "limits"}
    if set(data) != allowed:
        raise UnsafeResource(f"manifest has missing or unknown fields: {path}")
    if data.get("protocol") != "postmortem.plugin/v1":
        raise UnsafeResource(f"unsupported manifest protocol: {path}")
    if not isinstance(data.get("id"), str) or len(data["id"]) > 255 or not IDENTIFIER.fullmatch(data["id"]):
        raise UnsafeResource(f"invalid manifest ID: {path}")
    if data.get("network") is not False:
        raise UnsafeResource(f"network access is not permitted: {path}")
    if data.get("mode") not in {"file", "data-source", "artifact"}:
        raise UnsafeResource(f"unsupported manifest mode: {path}")
    for key, maximum in (("name", 160), ("version", 64), ("license", 4096)):
        if not isinstance(data.get(key), str) or not data[key] or len(data[key]) > maximum:
            raise UnsafeResource(f"missing or invalid manifest {key}: {path}")
    outputs = data.get("outputs")
    if not isinstance(outputs, list) or not outputs or any(
        not isinstance(output, str) or len(output) > 255 or not IDENTIFIER.fullmatch(output) for output in outputs
    ) or len(outputs) != len(set(outputs)):
        raise UnsafeResource(f"missing, unsafe or duplicate manifest outputs: {path}")
    selectors = data.get("selectors")
    selector_fields = {"basename", "basenamePrefix", "extension", "mimeType", "pathContains", "pathContainsAny", "pathSuffix", "sourceRootOnly", "sourceRootMaxDepth", "caseSensitive", "maximumBytes"}
    if not isinstance(selectors, list) or not selectors or any(
        not isinstance(selector, dict) or bool(set(selector) - selector_fields) for selector in selectors
    ):
        raise UnsafeResource(f"missing or unknown manifest selector: {path}")
    limits = data.get("limits")
    if not isinstance(limits, dict) or set(limits) != {"memoryMb", "timeoutSeconds", "maxOutputMb"} or any(
        type(limits[key]) is not int or limits[key] < minimum
        for key, minimum in (("memoryMb", 16), ("timeoutSeconds", 1), ("maxOutputMb", 1))
    ):
        raise UnsafeResource(f"invalid manifest resource limits: {path}")
    argv = data.get("executable")
    if not isinstance(argv, list) or not argv or not _program(argv[0]):
        raise UnsafeResource(f"unsafe executable basename/list: {path}")
    # This installation audit is intentionally stricter than runtime's argv
    # handling: no manifest argument may smuggle a host or relative path.
    if any(not _program(arg) for arg in argv):
        raise UnsafeResource(f"unsafe executable argument or path: {path}")
    return data, hashlib.sha256(raw).hexdigest()


def worker_filename(program: str, platform: str) -> str:
    # Rust PathBuf::set_extension replaces rather than appends a suffix.
    if platform != "windows":
        return program
    filename = str(PureWindowsPath(program).with_suffix(".exe"))
    if not windows_component(filename):
        raise UnsafeResource(f"invalid Windows worker filename: {filename}")
    return filename


def _check_bundle(root: Path, app: Path) -> None:
    contents = app.parent.parent
    info = _regular(root, contents / "Info.plist", "macOS Info.plist")
    with info.open("rb") as stream:
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise UnsafeResource(f"oversized macOS Info.plist: {info}")
    try:
        data = plistlib.loads(raw)
    except (ValueError, ExpatError, plistlib.InvalidFileException) as error:
        raise UnsafeResource(f"invalid macOS Info.plist: {info}") from error
    if (not isinstance(data, dict) or data.get("CFBundleExecutable") != app.name
            or data.get("CFBundlePackageType") != "APPL"
            or not all(isinstance(data.get(key), str) and data[key].strip() for key in (
                "CFBundleName", "CFBundleIdentifier", "CFBundleVersion", "CFBundleShortVersionString"))):
        raise UnsafeResource(f"missing or inconsistent macOS Info.plist metadata for {app.name}")


def _default_root(app_binary: Path, platform: str) -> Path:
    binary_dir = app_binary.parent
    if (
        platform == "macos"
        and binary_dir.name == "MacOS"
        and binary_dir.parent.name == "Contents"
        and binary_dir.parent.parent.suffix == ".app"
    ):
        return binary_dir.parent.parent
    if binary_dir.name == "bin":
        return binary_dir.parent
    return binary_dir


def _desktop_catalog_candidates(app: Path) -> list[Path]:
    """Match desktop packaged_technique_root candidate order, not cwd/PATH."""
    directory = app.parent
    return [
        directory / "techniques",
        directory.parent / "Resources" / "techniques",
        directory.parent / "share" / "martyrdom" / "techniques",
    ]


def audit(
    app_binary: Path | str,
    technique_root: Path | str,
    bin_dir: Path | str | None,
    platform: str,
    install_root: Path | str | None = None,
) -> dict[str, Any]:
    """Inspect only explicit local paths; return all detected failures as JSON data."""
    if platform not in {"linux", "windows", "macos"}:
        raise ValueError("platform must be linux, windows or macos")
    app = _path(app_binary, "app binary")
    root = _path(install_root, "install root") if install_root is not None else _default_root(app, platform)
    catalog = _path(technique_root, "technique root")
    workers = _path(bin_dir, "bin dir") if bin_dir is not None else app.parent
    result: dict[str, Any] = {
        "schema": "martyrdom.release-resource-audit/v1",
        "platform_requested": platform,
        "install_root": str(root),
        "app_binary": {"path": str(app), "sha256": None},
        "technique_root": str(catalog),
        "bin_dir": str(workers),
        "runtime_catalog_discovery": {"status": "not_verified", "selected": None, "candidates": []},
        "runtime_worker_lookup": "default_binary_directory" if workers == app.parent else "requires_explicit_POSTMORTEM_TECHNIQUE_BIN_DIR",
        "packages": [],
        "excluded_example_packages": [],
        "blockers": [],
        "counts": {},
        "resource_audit_passed": False,
        "releasable": False,
        "release_gates_not_verified": [
            "This read-only audit does not execute the GUI or workers, verify runtime protocol, optional backends, technique selection, source adapters, sandboxing, packaging, codesigning, or OS compatibility.",
            "Manifest shape checking here is not a substitute for the coordinator's complete selector validation and startup discovery; a filesystem may also change after hashing.",
            "Feature parity and Linux, Windows, and macOS release tests remain separate requirements.",
        ],
    }

    def blocker(message: str) -> None:
        result["blockers"].append(message)

    try:
        _directory(root, root, "install root")
    except (UnsafeResource, OSError) as error:
        blocker(str(error))
        result["counts"] = {"catalogued": 0, "workers_missing": 0, "workers_present": 0, "excluded_examples": 0}
        return result
    try:
        _regular(root, app, "app binary")
        result["app_binary"]["sha256"] = _sha256(app)
        if platform == "macos" and app.parent.parts[-2:] == ("Contents", "MacOS"):
            _check_bundle(root, app)
        if platform in {"linux", "macos"} and not os.access(app, os.X_OK):
            blocker(f"app binary lacks executable permission: {app}")
        elif platform == "windows" and app.suffix.lower() != ".exe":
            blocker(f"Windows app binary must have .exe extension: {app}")
    except (UnsafeResource, OSError) as error:
        blocker(str(error))
    try:
        _directory(root, catalog, "technique root")
    except (UnsafeResource, OSError) as error:
        blocker(str(error))
        result["counts"] = {"catalogued": 0, "workers_missing": 0, "workers_present": 0, "excluded_examples": 0}
        return result
    try:
        _directory(root, workers, "bin dir")
    except (UnsafeResource, OSError) as error:
        # Still enumerate every manifest and report every worker as missing.
        blocker(str(error))
    selected = None
    for candidate in _desktop_catalog_candidates(app):
        result["runtime_catalog_discovery"]["candidates"].append(str(candidate))
        if not candidate.is_relative_to(root):
            continue
        try:
            # Desktop ignores symlink candidates, but release audit flags them.
            if candidate.is_symlink():
                blocker(f"unsafe auto-discovery candidate symlink: {candidate}")
            elif candidate.is_dir():
                _directory(root, candidate, "runtime technique root")
                if selected is None:
                    selected = candidate
        except (UnsafeResource, OSError) as error:
            blocker(str(error))
    result["runtime_catalog_discovery"]["selected"] = str(selected) if selected is not None else None
    if selected != catalog:
        result["runtime_catalog_discovery"]["status"] = "explicit_configuration_required_or_shadowed"
        blocker("audited technique root is not the desktop's first packaged auto-discovery root; set and verify POSTMORTEM_TECHNIQUE_ROOT or correct the installed layout")
    else:
        result["runtime_catalog_discovery"]["status"] = "first_packaged_root"
    if workers != app.parent:
        blocker("workers are not in the app binary directory; set and verify POSTMORTEM_TECHNIQUE_BIN_DIR for this installed layout")

    seen: dict[str, str] = {}
    try:
        children = sorted(catalog.iterdir(), key=lambda path: path.name)
    except OSError as error:
        blocker(f"cannot enumerate technique root: {error}")
        children = []
    for package in children:
        try:
            _inside(root, package, "technique package entry")
            if not package.is_dir():
                continue
            _directory(root, package, "technique package")
            if platform == "windows" and not windows_component(package.name):
                raise UnsafeResource(f"invalid Windows package directory: {package}")
            manifest = _regular(root, package / "technique.json", "technique manifest")
            data, manifest_hash = _manifest(manifest)
            name = data["executable"][0]
            worker = workers / worker_filename(name, platform)
        except (UnsafeResource, OSError) as error:
            blocker(str(error))
            result["packages"].append({"directory": str(package), "id": None, "status": "unsafe_or_invalid_manifest", "error": str(error)})
            continue
        identifier = data["id"]
        if identifier == EXAMPLE_ID:
            result["excluded_example_packages"].append(str(package))
            continue
        if identifier in seen:
            blocker(f"duplicate technique id '{identifier}': {seen[identifier]} and {manifest}")
        else:
            seen[identifier] = str(manifest)
        entry: dict[str, Any] = {
            "directory": str(package),
            "id": identifier,
            "mode": data["mode"],
            "manifest": str(manifest),
            "manifest_sha256": manifest_hash,
            "worker": {"program": name, "path": str(worker), "sha256": None, "status": "missing"},
            "coordinator_runner": "unsupported_data_source_runner" if data["mode"] == "data-source" else (
                "unsupported_artifact_runner" if data["mode"] == "artifact" else "file_runner_not_exercised"
            ),
            "optional_backend": {
                "requirement": OPTIONAL_BACKENDS.get(identifier),
                "status": "not_probed" if identifier in OPTIONAL_BACKENDS else "not_identified_by_this_audit",
            },
            "status": "worker_missing",
        }
        result["packages"].append(entry)
        try:
            _regular(root, worker, "technique worker")
            if platform in {"linux", "macos"} and not os.access(worker, os.X_OK):
                raise UnsafeResource(f"technique worker lacks executable permission: {worker}")
            entry["worker"].update({"sha256": _sha256(worker), "status": "present_unexecuted", "bytes": worker.stat().st_size})
            entry["status"] = "resources_present_unverified"
        except (UnsafeResource, OSError) as error:
            entry["worker"]["status"] = "missing_or_unsafe"
            entry["worker"]["error"] = str(error)
            blocker(f"{identifier}: {error}")
    listed = result["packages"]
    result["counts"] = {
        "catalogued": sum(entry.get("id") is not None for entry in listed),
        "workers_missing": sum(entry.get("id") is not None and entry["worker"]["status"] != "present_unexecuted" for entry in listed),
        "workers_present": sum(entry.get("id") is not None and entry["worker"]["status"] == "present_unexecuted" for entry in listed),
        "unsafe_or_invalid_manifests": sum(entry["status"] == "unsafe_or_invalid_manifest" for entry in listed),
        "excluded_examples": len(result["excluded_example_packages"]),
    }
    if not result["counts"]["catalogued"]:
        blocker("no examiner-facing technique manifests were found")
    result["resource_audit_passed"] = not result["blockers"]
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-binary", type=Path, required=True)
    parser.add_argument("--technique-root", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, help="release worker directory; defaults to app binary directory")
    parser.add_argument("--platform", choices=("linux", "windows", "macos"), required=True)
    parser.add_argument("--install-root", type=Path, help="explicit installation containment root for nonstandard layouts")
    args = parser.parse_args(argv)
    try:
        report = audit(args.app_binary, args.technique_root, args.bin_dir, args.platform, args.install_root)
    except (UnsafeResource, ValueError) as error:
        report = {"schema": "martyrdom.release-resource-audit/v1", "resource_audit_passed": False, "releasable": False, "blockers": [str(error)]}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["resource_audit_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
