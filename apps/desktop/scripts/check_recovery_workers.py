#!/usr/bin/env python3
"""Compile and stage the portable credential-recovery workers on a native host.

This is a focused pull-request gate, not a release builder. The full native
catalog is still built by ``ci_package.py``. This script deliberately excludes
workers whose capability depends on separately packaged, OS-specific engines
(such as the TSK/libbde bridge, Volatility, or MemProcFS). It compiles all
targets for each selected Rust package, verifies the release executable's
native file header, and emits a hash-indexed mini catalog for CI inspection.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import build_native_workers as native
import package_native_release as packaging


RECOVERY_PACKAGES = (
    "aes-recovery",
    "ai-ide-artifacts",
    "android-adb-backup-recovery",
    "api-client-artifacts",
    "apple-dmg-recovery",
    "apple-notes-recovery",
    "archive-password-recovery",
    "authenticator-backup-recovery",
    "backup-container-recovery",
    "bitwarden-recovery",
    "browser-chromium",
    "cli-credentials-recovery",
    "cloud-vault-recovery",
    "db-client-credentials",
    "desktop-crypto-wallet-recovery",
    "devops-secrets-recovery",
    "document-password-recovery",
    "dropbox-dbx-recovery",
    "electron-chat-secrets",
    "encrypted-notes-chat-recovery",
    "enterprise-vpn-rmm-recovery",
    "filezilla-recovery",
    "ios-backup-recovery",
    "keepass-recovery",
    "macos-keychain",
    "mail-client-credentials-recovery",
    "mremoteng-recovery",
    "onedrive-odl-recovery",
    "onepassword-recovery",
    "password-managers-tier2-recovery",
    "pdf-password-recovery",
    "pwsafe-recovery",
    "rclone-recovery",
    "rdcman-recovery",
    "rmm-vnc-artifacts",
    "sevenzip-password-recovery",
    "ssh-pgp-key-audit",
    "telegram-tdata-recovery",
    "terminal-sftp-credentials-recovery",
    "volume-encryption-headers",
    "wallet-vault-recovery",
    "whatsapp-crypt-recovery",
    "windows-account-secrets",
    "windows-credential-recovery",
    "windows-defender-quarantine",
    "windows-dpapi-masterkeys",
    "windows-efs-recovery",
    "windows-powershell-credential-recovery",
    "windows-wifi-recovery",
    "windows-wireguard-recovery",
    "winscp-recovery",
)


class GateError(ValueError):
    pass


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load_worker(package: Path) -> tuple[str, str]:
    manifest = packaging.safe_existing(package / "technique.json", "technique manifest")
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise GateError(f"invalid technique manifest {manifest}: {error}") from error
    executables = data.get("executable")
    identifier = data.get("id")
    if not isinstance(identifier, str) or not identifier:
        raise GateError(f"technique manifest has no id: {manifest}")
    if (not isinstance(executables, list) or len(executables) != 1 or
            not isinstance(executables[0], str) or not executables[0]):
        raise GateError(f"technique manifest must name one executable: {manifest}")
    return identifier, executables[0]


def run_gate(root: Path, output: Path, platform: str, cargo: Path, rustc: Path,
             timeout_seconds: int = 1800) -> dict[str, object]:
    if platform not in {"windows", "macos"}:
        raise GateError("focused recovery-worker gate is for Windows or macOS")
    if native.host_platform() != platform:
        raise GateError(f"{platform} recovery workers must be checked on a {platform} host")
    target = native.toolchain_host(rustc)
    arch = native.target_arch(target, platform)
    output = packaging.absolute_path(output, "output")
    if output.exists() or output.is_symlink():
        raise GateError(f"output must be a new no-clobber directory: {output}")
    packaging.safe_existing(output.parent, "output parent", directory=True)

    catalog = packaging.safe_existing(root / "techniques", "technique catalog", directory=True)
    scratch = Path(tempfile.mkdtemp(prefix=f".{output.name}.recovery-", dir=output.parent))
    published = False
    records: list[dict[str, object]] = []
    try:
        target_dir = scratch / ".target"
        staged = scratch / "catalog"
        staged.mkdir()
        environment = os.environ.copy()
        environment.update({
            "CARGO_INCREMENTAL": "0",
            "CARGO_PROFILE_RELEASE_STRIP": "symbols",
            "CARGO_TARGET_DIR": str(target_dir),
            "RUSTC": str(rustc),
        })
        seen_ids: set[str] = set()
        seen_programs: set[str] = set()
        for directory in RECOVERY_PACKAGES:
            package = packaging.safe_existing(catalog / directory, "recovery package", directory=True)
            cargo_manifest = packaging.safe_existing(package / "Cargo.toml", "Cargo manifest")
            lock = packaging.safe_existing(package / "Cargo.lock", "Cargo lockfile")
            identifier, program = load_worker(package)
            if identifier.casefold() in seen_ids or program.casefold() in seen_programs:
                raise GateError(f"duplicate recovery worker identity: {identifier} / {program}")
            seen_ids.add(identifier.casefold())
            seen_programs.add(program.casefold())
            check_command = [str(cargo), "check", "--locked", "--all-targets",
                             "--target", target, "--manifest-path", str(cargo_manifest)]
            build_command = [str(cargo), "build", "--release", "--locked", "--bin", program,
                             "--target", target, "--manifest-path", str(cargo_manifest)]
            print(f"checking native recovery worker: {directory}", flush=True)
            try:
                subprocess.run(check_command, cwd=package, env=environment, check=True,
                               timeout=timeout_seconds)
                subprocess.run(build_command, cwd=package, env=environment, check=True,
                               timeout=timeout_seconds)
            except (OSError, subprocess.SubprocessError) as error:
                raise GateError(f"native recovery-worker build failed for {directory}: {error}") from error
            filename = packaging.worker_filename(program, platform)
            binary = target_dir / target / "release" / filename
            native.verify_binary(binary, platform, arch)
            destination = staged / directory
            destination.mkdir()
            shutil.copy2(package / "technique.json", destination / "technique.json")
            shutil.copy2(binary, destination / filename)
            native.verify_binary(destination / filename, platform, arch)
            records.append({
                "id": identifier,
                "package": directory,
                "program": program,
                "filename": filename,
                "manifest_sha256": digest(destination / "technique.json"),
                "worker_sha256": digest(destination / filename),
                "worker_size": (destination / filename).stat().st_size,
            })
        report: dict[str, object] = {
            "schema": "martyrdom.recovery-worker-gate/v1",
            "platform": platform,
            "target": target,
            "arch": arch,
            "worker_count": len(records),
            "scope": "portable Rust recovery workers; external native backends excluded",
            "release_approval": False,
            "workers": records,
        }
        (scratch / "recovery-workers.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        # Omit Cargo's intermediate target tree; retain only the staged native
        # mini catalog and its evidence report.
        shutil.rmtree(target_dir)
        scratch.replace(output)
        published = True
        return report
    finally:
        if not published:
            shutil.rmtree(scratch, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=("windows", "macos"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--cargo", type=Path)
    parser.add_argument("--rustc", type=Path)
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    args = parser.parse_args()
    cargo = args.cargo or Path(subprocess.check_output(["rustup", "which", "cargo"], text=True).strip())
    rustc = args.rustc or Path(subprocess.check_output(["rustup", "which", "rustc"], text=True).strip())
    report = run_gate(args.root.resolve(), args.output.resolve(), args.platform,
                      cargo.resolve(strict=True), rustc.resolve(strict=True), args.timeout_seconds)
    print(json.dumps({"platform": report["platform"], "target": report["target"],
                      "worker_count": report["worker_count"]}, sort_keys=True))


if __name__ == "__main__":
    main()
