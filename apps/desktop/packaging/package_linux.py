#!/usr/bin/env python3
"""Create native DEB, RPM, and Flatpak packages from the audited Linux bundle."""

from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

APP_ID = "org.martyrdom.Martyrdom"


def run(*args: object, **kwargs: object) -> None:
    subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def copy_payload(bundle: Path, root: Path, packaging: Path, version: str) -> None:
    install = root / "opt/martyrdom"
    shutil.copytree(bundle, install, symlinks=True)
    (root / "usr/bin").mkdir(parents=True)
    launcher = root / "usr/bin/martyrdom"
    launcher.write_text('#!/bin/sh\nexec /opt/martyrdom/bin/martyrdom-desktop "$@"\n', encoding="utf-8")
    launcher.chmod(0o755)
    applications = root / "usr/share/applications"
    applications.mkdir(parents=True)
    shutil.copy2(packaging / f"{APP_ID}.desktop", applications)
    metainfo = root / "usr/share/metainfo"
    metainfo.mkdir(parents=True)
    metadata = (packaging / f"{APP_ID}.metainfo.xml").read_text(encoding="utf-8")
    metadata = metadata.replace('version="1.0.0"', f'version="{version}"', 1)
    metadata = metadata.replace('date="2026-12-15"', f'date="{dt.date.today().isoformat()}"', 1)
    (metainfo / f"{APP_ID}.metainfo.xml").write_text(metadata, encoding="utf-8")
    icons = root / "usr/share/icons/hicolor/256x256/apps"
    icons.mkdir(parents=True)
    shutil.copy2(packaging.parent / "assets/martyrdom-icon.png", icons / f"{APP_ID}.png")


def make_deb(bundle: Path, output: Path, version: str, arch: str, packaging: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="martyrdom-deb-") as temporary:
        root = Path(temporary) / "root"
        copy_payload(bundle, root, packaging, version)
        control = root / "DEBIAN"
        control.mkdir()
        control.joinpath("control").write_text(
            "Package: martyrdom\n"
            f"Version: {version}\n"
            f"Architecture: {arch}\n"
            "Maintainer: Martyrdom contributors\n"
            "Section: utils\nPriority: optional\n"
            "Depends: libasound2, libdbus-1-3, libgcc-s1, libgl1, libgtk-3-0, libstdc++6, libwayland-client0, libx11-6, libxkbcommon0\n"
            "Description: Native forensic analysis workbench\n"
            " Martyrdom indexes and analyses forensic evidence using isolated workers.\n",
            encoding="utf-8",
        )
        run("dpkg-deb", "--root-owner-group", "--build", root, output)
        run("dpkg-deb", "--info", output)


def make_rpm(bundle: Path, output: Path, version: str, arch: str, packaging: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="martyrdom-rpm-") as temporary:
        top = Path(temporary)
        for directory in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (top / directory).mkdir()
        payload = top / "payload"
        copy_payload(bundle, payload, packaging, version)
        source = top / "SOURCES/martyrdom-payload.tar.gz"
        with tarfile.open(source, "w:gz") as archive:
            for child in sorted(payload.iterdir()):
                archive.add(child, arcname=child.name, recursive=True)
        spec = top / "SPECS/martyrdom.spec"
        spec.write_text(
            "%global debug_package %{nil}\n"
            "Name: martyrdom\n"
            f"Version: {version}\nRelease: 1%{{?dist}}\n"
            "Summary: Native forensic analysis workbench\nLicense: Apache-2.0\n"
            "Source0: martyrdom-payload.tar.gz\n"
            "AutoReqProv: no\n"
            "%description\nMartyrdom indexes and analyses forensic evidence using isolated workers.\n"
            "%prep\n%setup -q -c -T\ntar -xzf %{SOURCE0}\n"
            "%build\n"
            "%install\nrm -rf %{buildroot}\nmkdir -p %{buildroot}\ncp -a opt usr %{buildroot}/\n"
            "%files\n/opt/martyrdom\n/usr/bin/martyrdom\n"
            f"/usr/share/applications/{APP_ID}.desktop\n"
            f"/usr/share/metainfo/{APP_ID}.metainfo.xml\n"
            f"/usr/share/icons/hicolor/256x256/apps/{APP_ID}.png\n",
            encoding="utf-8",
        )
        run("rpmbuild", "--define", f"_topdir {top}", "--target", arch, "-bb", spec)
        built = list((top / "RPMS").rglob("*.rpm"))
        if len(built) != 1:
            raise RuntimeError(f"expected one RPM, found {len(built)}")
        shutil.copy2(built[0], output)
        run("rpm", "-qip", output)


def make_flatpak(bundle: Path, output: Path, version: str, arch: str, packaging: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="martyrdom-flatpak-") as temporary:
        work = Path(temporary)
        metadata = work / f"{APP_ID}.metainfo.xml"
        text = (packaging / metadata.name).read_text(encoding="utf-8")
        text = text.replace('version="1.0.0"', f'version="{version}"', 1)
        text = text.replace('date="2026-12-15"', f'date="{dt.date.today().isoformat()}"', 1)
        metadata.write_text(text, encoding="utf-8")
        manifest = {
            "app-id": APP_ID,
            "branch": "stable",
            "runtime": "org.freedesktop.Platform",
            "runtime-version": "25.08",
            "sdk": "org.freedesktop.Sdk",
            "command": "martyrdom",
            "finish-args": [
                "--share=ipc", "--socket=wayland", "--socket=fallback-x11",
                "--socket=pulseaudio", "--device=dri", "--filesystem=host:ro",
            ],
            "modules": [{
                "name": "martyrdom",
                "buildsystem": "simple",
                "build-commands": [
                    "install -d /app/lib/martyrdom /app/bin /app/share/applications /app/share/metainfo /app/share/icons/hicolor/256x256/apps",
                    "cp -a Martyrdom/. /app/lib/martyrdom/",
                    "install -Dm755 martyrdom /app/bin/martyrdom",
                    f"install -Dm644 {APP_ID}.desktop /app/share/applications/{APP_ID}.desktop",
                    f"install -Dm644 {APP_ID}.metainfo.xml /app/share/metainfo/{APP_ID}.metainfo.xml",
                    f"install -Dm644 {APP_ID}.png /app/share/icons/hicolor/256x256/apps/{APP_ID}.png",
                ],
                "sources": [
                    {"type": "dir", "path": str(bundle), "dest": "Martyrdom"},
                    {"type": "file", "path": str(packaging / f"{APP_ID}.desktop")},
                    {"type": "file", "path": str(metadata)},
                    {"type": "file", "path": str(packaging.parent / "assets/martyrdom-icon.png"), "dest-filename": f"{APP_ID}.png"},
                    {"type": "inline", "dest-filename": "martyrdom", "contents": '#!/bin/sh\nexec /app/lib/martyrdom/bin/martyrdom-desktop "$@"\n'},
                ],
            }],
        }
        manifest_path = work / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        repository = work / "repo"
        run("flatpak-builder", "--user", "--force-clean", f"--state-dir={work / 'state'}",
            f"--arch={arch}", f"--repo={repository}", work / "build", manifest_path, cwd=work)
        run("flatpak", "build-bundle", f"--arch={arch}", repository, output, APP_ID, "stable")
        verify_repository = work / "verify-repo"
        run("ostree", f"--repo={verify_repository}", "init", "--mode=archive-z2")
        run("flatpak", "build-import-bundle", verify_repository, output)
        run("ostree", f"--repo={verify_repository}", "rev-parse", f"app/{APP_ID}/{arch}/stable")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    args = parser.parse_args()
    bundle = args.bundle.resolve(strict=True)
    dist = args.dist.resolve(strict=True)
    packaging = Path(__file__).resolve().parent
    deb_arch = {"x86_64": "amd64", "aarch64": "arm64"}[args.arch]
    rpm_arch = {"x86_64": "x86_64", "aarch64": "aarch64"}[args.arch]
    flatpak_arch = {"x86_64": "x86_64", "aarch64": "aarch64"}[args.arch]
    make_deb(bundle, dist / f"{args.name}.deb", args.version, deb_arch, packaging)
    make_rpm(bundle, dist / f"{args.name}.rpm", args.version, rpm_arch, packaging)
    make_flatpak(bundle, dist / f"{args.name}.flatpak", args.version, flatpak_arch, packaging)


if __name__ == "__main__":
    main()
