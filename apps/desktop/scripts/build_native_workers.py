#!/usr/bin/env python3
"""Build the complete technique-worker catalog on its *native* target OS.

Run on each Linux, Windows and macOS build host separately. This tool deliberately
refuses cross compilation, an implicit target, an unlocked/networked Cargo build,
preexisting output, and a partial production catalog. It creates a new directory
containing the workers and a SHA-256 build inventory suitable for the
``--worker-root`` input of package_native_release.py. It does not build the GUI,
package external backends, sign binaries, run workers, or prove OS/runtime parity.

Example: python3 build_native_workers.py --platform linux \\
    --target x86_64-unknown-linux-gnu --cargo /usr/bin/cargo \\
    --rustc /usr/bin/rustc --catalog-root /checkout/techniques \\
    --output /dist/linux-workers

The input checkout, Cargo configuration, toolchain, and output parent are trusted;
this is a build orchestrator, not a sandbox or an attestation of compiler identity.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

import audit_release_resources as auditor
import package_native_release as packaging

EXPECTED_WORKERS = packaging.EXPECTED_WORKERS
HOST_PLATFORMS = {"linux": "linux", "darwin": "macos", "win32": "windows"}


class BuildError(ValueError):
    """Refuse to emit a build whose catalog, toolchain, or output is ambiguous."""


def host_platform() -> str:
    platform = "linux" if sys.platform.startswith("linux") else sys.platform
    try:
        return HOST_PLATFORMS[platform]
    except KeyError as error:
        raise BuildError(f"unsupported build host: {sys.platform}") from error


def toolchain_host(rustc: Path) -> str:
    try:
        result = subprocess.run([str(rustc), "-vV"], capture_output=True, text=True,
                                check=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as error:
        raise BuildError(f"cannot inspect explicit rustc: {error}") from error
    hosts = [line.removeprefix("host: ").strip() for line in result.stdout.splitlines()
             if line.startswith("host: ")]
    if len(hosts) != 1 or not hosts[0]:
        raise BuildError("explicit rustc did not report exactly one host target")
    return hosts[0]


def target_arch(target: str, platform: str) -> str:
    if platform == "linux":
        allowed = {f"{arch}-unknown-linux-{abi}": arch for arch in ("x86_64", "aarch64")
                   for abi in ("gnu", "musl")}
    elif platform == "windows":
        allowed = {f"{arch}-pc-windows-{abi}": arch for arch in ("x86_64", "aarch64")
                   for abi in ("msvc", "gnu")}
    elif platform == "macos":
        allowed = {f"{arch}-apple-darwin": arch for arch in ("x86_64", "aarch64")}
    else:
        raise BuildError(f"unsupported target platform: {platform}")
    if target not in allowed:
        raise BuildError(f"target {target!r} is not a supported {platform} 64-bit target")
    return allowed[target]


def _toml(path: Path) -> dict[str, Any]:
    packaging.safe_existing(path, "worker Cargo manifest")
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise BuildError(f"invalid worker Cargo manifest {path}: {error}") from error
    if not isinstance(data, dict):
        raise BuildError(f"invalid worker Cargo manifest: {path}")
    return data


def package_sources(package: Path, binary_source: Path) -> list[Path]:
    """Pin this package's build inputs, not transitive path-dependency sources.

    Cargo may read non-source assets or local dependency crates outside this package;
    those inputs require a separate reproducible-build attestation. Reject unsafe
    source-tree entries instead of silently omitting them from our mutation fence.
    """
    source_dir = packaging.safe_existing(package / "src", "worker source root", directory=True)
    sources = {packaging.safe_existing(binary_source, "worker binary source")}
    entries = sorted(source_dir.rglob("*"))
    if len(entries) > 512:
        raise BuildError(f"worker source tree exceeds 512 entries: {source_dir}")
    for entry in entries:
        if entry.is_dir() and not entry.is_symlink():
            packaging.safe_existing(entry, "worker source directory", directory=True)
        else:
            sources.add(packaging.safe_existing(entry, "worker source file"))
    build_script = package / "build.rs"
    if build_script.exists() or build_script.is_symlink():
        sources.add(packaging.safe_existing(build_script, "worker build script"))
    return sorted(sources)


def inventory(catalog_root: Path | str, expected_workers: int = EXPECTED_WORKERS,
              fixture_catalog: bool = False) -> list[dict[str, Any]]:
    if expected_workers < 1 or (expected_workers != EXPECTED_WORKERS and not fixture_catalog):
        raise BuildError("non-production worker count requires explicit --fixture-catalog and positive --expected-workers")
    catalog = packaging.safe_existing(catalog_root, "catalog root", directory=True)
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_packages: set[str] = set()
    seen_workers: set[str] = set()
    for package in sorted(catalog.iterdir(), key=lambda entry: entry.name):
        if package.name in {"README.md", "manifest.schema.json"}:
            packaging.safe_existing(package, "catalog metadata")
            continue
        packaging.safe_existing(package, "catalog package", directory=True)
        folded = package.name.casefold()
        if folded in seen_packages:
            raise BuildError(f"portable case-insensitive package collision: {package}")
        seen_packages.add(folded)
        manifest = packaging.safe_existing(package / "technique.json", "technique manifest")
        try:
            data, digest = auditor._manifest(manifest)
        except auditor.UnsafeResource as error:
            raise BuildError(str(error)) from error
        identifier = data["id"].casefold()
        if identifier in seen_ids:
            raise BuildError(f"duplicate technique identifier: {data['id']}")
        seen_ids.add(identifier)
        if data["id"] == auditor.EXAMPLE_ID:
            # Example metadata is intentionally not an examiner-facing worker.
            continue
        if len(data["executable"]) != 1:
            raise BuildError(f"worker manifest must name exactly one executable: {manifest}")
        program = data["executable"][0]
        if (re.fullmatch(r"martyrdom-[a-z0-9]+(?:-[a-z0-9]+)*", program) is None or
            program.casefold() in packaging.FORBIDDEN_PROGRAMS):
            raise BuildError(f"not a technique-worker executable: {program}")
        # Manifest names are portable basenames, and Windows set_extension may
        # collide even when POSIX basename spelling differs.
        if program.casefold() in seen_workers or program.casefold() == packaging.GUI_NAME:
            raise BuildError(f"duplicate/colliding worker name: {program}")
        seen_workers.add(program.casefold())
        cargo_manifest = packaging.safe_existing(package / "Cargo.toml", "worker Cargo manifest")
        lock = packaging.safe_existing(package / "Cargo.lock", "locked worker dependencies")
        crate = _toml(cargo_manifest)
        metadata = crate.get("package", {})
        if not isinstance(metadata, dict) or metadata.get("name") != program:
            raise BuildError(f"Cargo package name does not match executable {program}: {cargo_manifest}")
        bins = crate.get("bin", [])
        if not isinstance(bins, list) or any(not isinstance(entry, dict) for entry in bins):
            raise BuildError(f"invalid explicit binary targets: {cargo_manifest}")
        if bins:
            names = [entry.get("name") for entry in bins]
            if len(names) != len(set(names)) or names != [program]:
                raise BuildError(f"Cargo must declare the manifest's sole binary target: {cargo_manifest}")
            bin_path = bins[0].get("path", f"src/bin/{program}.rs")
        else:
            if metadata.get("autobins") is False:
                raise BuildError(f"Cargo auto binary discovery is disabled: {cargo_manifest}")
            bin_path = "src/main.rs"
        if (not isinstance(bin_path, str) or not bin_path or
            "\\" in bin_path or bin_path.startswith("/") or
            not all(map(auditor.windows_component, Path(bin_path).parts))):
            raise BuildError(f"unsafe Cargo binary path: {cargo_manifest}")
        binary_source = packaging.safe_existing(package / bin_path, "worker Rust binary source")
        sources = package_sources(package, binary_source)
        items.append({"id": data["id"], "program": program, "package": package,
                      "manifest": manifest, "manifest_sha256": digest,
                      "cargo_manifest": cargo_manifest, "lock": lock,
                      "sources": sources})
    if len(items) != expected_workers:
        raise BuildError(f"expected {expected_workers} examiner-facing workers, found {len(items)}")
    return items


def verify_binary(path: Path, platform: str, arch: str) -> None:
    packaging.safe_existing(path, "built target worker")
    if path.stat().st_size < 64:
        raise BuildError(f"built worker is too small for a {platform} executable: {path}")
    with path.open("rb") as stream:
        header = stream.read(512)
    if platform == "linux":
        expected = {"x86_64": 62, "aarch64": 183}[arch]
        valid = (header.startswith(b"\x7fELF") and header[4:6] == b"\x02\x01" and
                 int.from_bytes(header[18:20], "little") == expected)
    elif platform == "windows":
        pe_offset = int.from_bytes(header[0x3c:0x40], "little")
        with path.open("rb") as stream:
            stream.seek(pe_offset)
            pe = stream.read(6)
        valid = (header.startswith(b"MZ") and 64 <= pe_offset <= path.stat().st_size - 6 and
                 pe[:4] == b"PE\0\0" and
                 int.from_bytes(pe[4:6], "little") == {"x86_64": 0x8664, "aarch64": 0xaa64}[arch])
    else:
        # A thin 64-bit Mach-O for this explicitly requested host architecture.
        valid = (header[:4] == b"\xcf\xfa\xed\xfe" and
                 int.from_bytes(header[4:8], "little") ==
                 {"x86_64": 0x01000007, "aarch64": 0x0100000c}[arch])
    if not valid:
        raise BuildError(f"built worker is not a {platform}/{arch} native executable: {path}")
    if platform != "windows" and not os.access(path, os.X_OK):
        raise BuildError(f"built worker is not executable: {path}")


def build(catalog_root: Path | str, output: Path | str, platform: str, target: str,
          cargo: Path | str, rustc: Path | str, expected_workers: int = EXPECTED_WORKERS,
          fixture_catalog: bool = False, timeout_seconds: int = 3600, *,
          ci_target: Path | None = None, cargo_times: list[float] | None = None) -> dict[str, Any]:
    if platform != host_platform():
        raise BuildError(f"native worker builds for {platform} must run on a {platform} host")
    arch = target_arch(target, platform)
    cargo_path = packaging.safe_existing(cargo, "explicit Cargo executable")
    rustc_path = packaging.safe_existing(rustc, "explicit rustc executable")
    if platform == "windows" and any(tool.suffix.lower() != ".exe" for tool in (cargo_path, rustc_path)):
        raise BuildError("explicit Windows Cargo and rustc paths must name .exe files")
    if not os.access(cargo_path, os.X_OK) or not os.access(rustc_path, os.X_OK):
        raise BuildError("explicit Cargo and rustc must be executable")
    if target != toolchain_host(rustc_path):
        raise BuildError("explicit --target must equal the explicit rustc host triple; cross-builds are not native")
    if timeout_seconds < 1:
        raise BuildError("--timeout-seconds must be positive")
    catalog = packaging.safe_existing(catalog_root, "catalog root", directory=True)
    dest = packaging.absolute_path(output, "output")
    if dest.name in {"", ".", ".."} or dest.exists() or dest.is_symlink():
        raise BuildError(f"output must be a new no-clobber directory: {dest}")
    packaging.safe_existing(dest.parent, "output parent", directory=True)
    if dest.is_relative_to(catalog) or catalog.is_relative_to(dest):
        raise BuildError("worker output cannot overlap source catalog")
    if ci_target is not None:
        ci_target = packaging.safe_existing(ci_target, "CI Cargo target", directory=True)
        for tree in (dest, catalog):
            if tree.is_relative_to(ci_target) or ci_target.is_relative_to(tree):
                raise BuildError("CI Cargo target must be separate from sources and output")
    entries = inventory(catalog, expected_workers, fixture_catalog)
    source_paths = sorted({path for entry in entries for path in
                           (entry["manifest"], entry["cargo_manifest"], entry["lock"],
                            *entry["sources"])})
    original = {path: packaging.fingerprint(path) for path in source_paths}
    for entry in entries:
        if original[entry["manifest"]][-1] != entry["manifest_sha256"]:
            raise BuildError(f"manifest changed since catalog validation: {entry['manifest']}")
    scratch = Path(tempfile.mkdtemp(prefix=f".{dest.name}.build-", dir=dest.parent))
    published = False
    try:
        target_dir = ci_target if ci_target is not None else scratch / ".target"
        logs = scratch / ".logs"
        logs.mkdir()
        records = []
        environment = os.environ.copy()
        environment.update({"RUSTC": str(rustc_path), "CARGO_INCREMENTAL": "0",
                            "CARGO_TARGET_DIR": str(target_dir), "CARGO_NET_OFFLINE": "true",
                            "CARGO_PROFILE_RELEASE_STRIP": "symbols"})
        for index, entry in enumerate(entries, start=1):
            program = entry["program"]
            filename = packaging.worker_filename(program, platform)
            cmd = [str(cargo_path), "build", "--release", "--locked", "--offline",
                   "--target", target, "--manifest-path", str(entry["cargo_manifest"]),
                   "--bin", program, "--target-dir", str(target_dir)]
            print(f"building native worker {index}/{len(entries)}: {program}", file=sys.stderr, flush=True)
            log = logs / f"{index:03d}.log"
            try:
                started = time.monotonic()
                with log.open("wb") as output_log:
                    result = subprocess.run(cmd, cwd=entry["package"], env=environment,
                                            stdout=output_log, stderr=subprocess.STDOUT,
                                            timeout=timeout_seconds, check=False)
            except (OSError, subprocess.SubprocessError) as error:
                raise BuildError(f"worker build failed to launch/complete for {program}: {error}") from error
            if result.returncode != 0:
                # The runner deletes its scratch tree. Emit bounded diagnostics in CI
                # rather than pointing users at a temporary file they cannot access.
                if os.environ.get('GITHUB_ACTIONS') == 'true':
                    with log.open('rb') as stream:
                        stream.seek(max(0, log.stat().st_size - 16384))
                        for line in stream.read().decode('utf-8', errors='replace').splitlines():
                            print('cargo | ' + line, file=sys.stderr)
                raise BuildError(f"worker build failed for {program} (exit {result.returncode})")
            if cargo_times is not None:
                cargo_times.append(time.monotonic() - started)
            built = target_dir / target / "release" / filename
            verify_binary(built, platform, arch)
            worker_paths = (entry["manifest"], entry["cargo_manifest"], entry["lock"], *entry["sources"])
            for path in worker_paths:
                if packaging.fingerprint(path) != original[path]:
                    raise BuildError(f"source changed during worker build: {path}")
            source_hash = packaging.fingerprint(built)
            staged = scratch / filename
            packaging.copy_pinned(built, staged, source_hash)
            verify_binary(staged, platform, arch)
            records.append({"id": entry["id"], "program": program, "filename": filename,
                            "manifest_sha256": entry["manifest_sha256"],
                            "cargo_manifest_sha256": original[entry["cargo_manifest"]][-1],
                            "cargo_lock_sha256": original[entry["lock"]][-1],
                            "worker_sha256": source_hash[-1]})
        for path in source_paths:
            if packaging.fingerprint(path) != original[path]:
                raise BuildError(f"source changed before publication: {path}")
        report: dict[str, Any] = {
            "schema": "martyrdom.native-worker-build/v1", "platform": platform,
            "target": target, "profile": "release", "worker_count": len(records),
            "fixture_catalog": fixture_catalog, "locked_offline": True,
            "workers": records, "runnable_verified": False, "releasable": False,
            "runtime_configuration_required": [
                "Stage this worker directory with package_native_release.py, beside the desktop executable.",
                "Verify the native GUI selects workers beside its executable and MARTYRDOM_TECHNIQUE_BIN_DIR does not redirect lookup elsewhere.",
                "The native GUI auto-discovers its packaged catalog; verify its installed first-choice catalog path and prevent conflicting development-root overrides.",
            ],
            "note": "Build and binary header verified only; transitive path-dependency sources and non-source assets are not fully inventoried. Technique runtime, optional backends, GUI integration, dependency bundling and OS parity are unverified.",
        }
        if ci_target is None:
            shutil.rmtree(target_dir)
        shutil.rmtree(logs)
        (scratch / "build-manifest.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        # Do not publish if the output appeared during the long-running build.
        packaging.safe_existing(dest.parent, "output parent", directory=True)
        if dest.exists() or dest.is_symlink():
            raise BuildError(f"refusing to clobber existing worker output: {dest}")
        packaging.publish_no_replace(scratch, dest)
        published = True
        return report
    finally:
        if not published:
            if (scratch / ".logs").is_dir():
                shutil.copytree(scratch / ".logs", dest.parent / "failure-logs", dirs_exist_ok=True)
            shutil.rmtree(scratch)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="new worker directory; no existing path is replaced")
    parser.add_argument("--platform", required=True, choices=("linux", "windows", "macos"))
    parser.add_argument("--target", required=True, help="explicit target triple, equal to native rustc host")
    parser.add_argument("--cargo", required=True, type=Path, help="absolute explicit Cargo executable")
    parser.add_argument("--rustc", required=True, type=Path, help="absolute explicit rustc executable")
    parser.add_argument("--expected-workers", type=int, default=EXPECTED_WORKERS)
    parser.add_argument("--fixture-catalog", action="store_true", help="allow non-production synthetic worker counts")
    parser.add_argument("--timeout-seconds", type=int, default=3600, help="per-worker build deadline")
    args = parser.parse_args(argv)
    try:
        report = build(args.catalog_root, args.output, args.platform, args.target,
                       args.cargo, args.rustc, args.expected_workers,
                       args.fixture_catalog, args.timeout_seconds)
        print(json.dumps({"output": str(args.output), "platform": report["platform"],
                          "worker_count": report["worker_count"], "releasable": False}, sort_keys=True))
    except (BuildError, packaging.PackagingError, auditor.UnsafeResource, OSError) as error:
        print(f"native worker build failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
