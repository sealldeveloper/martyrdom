#!/usr/bin/env python3
"""Create native DEB, RPM, and Flatpak packages from the audited Linux bundle."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time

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
        dependencies = [
            "libasound2", "libdbus-1-3", "libgcc-s1", "libgl1", "libgtk-3-0",
            "libstdc++6", "libwayland-client0", "libx11-6", "libxkbcommon0",
        ]
        if (bundle / "bin/memory/snapshot.py").is_file():
            dependencies.append("python3")
        control.joinpath("control").write_text(
            "Package: martyrdom\n"
            f"Version: {version}\n"
            f"Architecture: {arch}\n"
            "Maintainer: Martyrdom contributors\n"
            "Section: utils\nPriority: optional\n"
            f"Depends: {', '.join(dependencies)}\n"
            "Description: Native forensic analysis workbench\n"
            " Martyrdom indexes and analyses forensic evidence using isolated workers.\n",
            encoding="utf-8",
        )
        run("dpkg-deb", "--root-owner-group", "--build", root, output)
        run("dpkg-deb", "--info", output)


def bundled_sonames(bundle: Path) -> set[str]:
    """Identify only private ELF libraries; retain system ABI requirements."""
    sonames = set()
    for path in sorted(bundle.rglob("*")):
        if path.is_symlink() or not path.is_file() or not re.search(r"\.so(?:\.[0-9]+)*$", path.name):
            continue
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
        # Some wheel libraries omit DT_SONAME but sibling extensions still
        # reference their filename through DT_NEEDED (vmm.so/leechcore.so).
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+", path.name):
            raise ValueError(f"Unsupported bundled library filename: {path.name!r}")
        sonames.add(path.name)
        dynamic = subprocess.check_output(["readelf", "--dynamic", "--wide", str(path)], text=True)
        for name in re.findall(r"\(SONAME\)[^\n]*\[([^\]\n]+)\]", dynamic):
            if not re.fullmatch(r"[A-Za-z0-9_.+-]+", name):
                raise ValueError(f"Unsupported bundled library SONAME: {name!r}")
            sonames.add(name)
    return sonames


def make_rpm(bundle: Path, output: Path, version: str, arch: str, packaging: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="martyrdom-rpm-") as temporary:
        top = Path(temporary)
        for directory in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (top / directory).mkdir()
        payload = top / "payload"
        copy_payload(bundle, payload, packaging, version)
        # This tar is extracted immediately on the same runner. Leave compression
        # to rpmbuild for the distributed RPM, not the temporary source archive.
        source = top / "SOURCES/martyrdom-payload.tar"
        with tarfile.open(source, "w", copybufsize=512 * 1024) as archive:
            for child in sorted(payload.iterdir()):
                archive.add(child, arcname=child.name, recursive=True)
        # Release the staging copy before rpmbuild expands the tar and builds
        # its install tree. Neither the spec nor the checks use this copy.
        shutil.rmtree(payload)
        private_libraries = bundled_sonames(bundle)
        # Keep prebuilt ELF bytes identical to the portable bundle.
        preamble = (
            "%global debug_package %{nil}\n"
            "%global __brp_strip %{nil}\n"
            "%global __brp_strip_comment_note %{nil}\n"
            "%global __brp_strip_lto %{nil}\n"
        )
        if private_libraries:
            # RPM expands backslash escapes in %global values. POSIX character
            # classes survive macro expansion without corrupting the regex.
            escaped = [name.replace(".", "[.]").replace("+", "[+]") for name in sorted(private_libraries)]
            expression = "^(" + "|".join(escaped) + ")([(].*)?$"
            preamble += f"%global __requires_exclude {expression}\n"
        # These windowing/audio libraries can be loaded dynamically rather than
        # appearing in DT_NEEDED. Automatic ELF dependency generation below
        # additionally captures exact glibc/libstdc++/OpenSSL symbol versions.
        runtime_requires = [
            "/bin/sh", "libasound.so.2()(64bit)", "libdbus-1.so.3()(64bit)",
            "libEGL.so.1()(64bit)", "libGL.so.1()(64bit)", "libgtk-3.so.0()(64bit)",
            "libwayland-client.so.0()(64bit)", "libwayland-cursor.so.0()(64bit)",
            "libwayland-egl.so.1()(64bit)", "libX11.so.6()(64bit)", "libxkbcommon.so.0()(64bit)",
        ]
        if (bundle / "bin/memory/snapshot.py").is_file():
            runtime_requires.append("python3")
        spec = top / "SPECS/martyrdom.spec"
        spec.write_text(
            preamble + "Name: martyrdom\n"
            f"Version: {version}\nRelease: 1%{{?dist}}\n"
            "Summary: Native forensic analysis workbench\nLicense: GPL-3.0-only\n"
            "Source0: martyrdom-payload.tar\n"
            "AutoProv: no\n"
            f"Requires: {', '.join(runtime_requires)}\n"
            "%description\nMartyrdom indexes and analyses forensic evidence using isolated workers.\n"
            # No compilation occurs here. Extract once, directly into the install tree.
            "%prep\n%setup -q -c -T\n"
            "%build\n"
            "%install\nrm -rf %{buildroot}\nmkdir -p %{buildroot}\n"
            "tar -xf %{SOURCE0} -C %{buildroot} opt usr\n"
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
        requirements = subprocess.check_output(["rpm", "-qp", "--requires", str(output)], text=True).splitlines()
        if not any(requirement.startswith("libc.so.6(") for requirement in requirements):
            raise RuntimeError("RPM ELF runtime dependency generation did not produce glibc ABI requirements")
        provides = subprocess.check_output(["rpm", "-qp", "--provides", str(output)], text=True).splitlines()
        for name in private_libraries:
            if any(value == name or value.startswith(name + "(") for value in requirements + provides):
                raise RuntimeError(f"Private library leaked into global RPM dependencies/provides: {name}")
        print("RPM runtime dependencies:\n" + "\n".join(requirements))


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
        started = time.monotonic()
        run("flatpak-builder", "--user", "--force-clean", f"--state-dir={work / 'state'}",
            f"--arch={arch}", f"--repo={repository}", work / "build", manifest_path, cwd=work)
        exported = time.monotonic()
        run("flatpak", "build-bundle", f"--arch={arch}", repository, output, APP_ID, "stable")
        bundled = time.monotonic()
        verify_repository = work / "verify-repo"
        run("ostree", f"--repo={verify_repository}", "init", "--mode=archive-z2")
        run("flatpak", "build-import-bundle", verify_repository, output)
        run("ostree", f"--repo={verify_repository}", "rev-parse", f"app/{APP_ID}/{arch}/stable")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"Flatpak phases: builder {exported - started:.1f}s | bundle {bundled - exported:.1f}s | "
                  f"verification {time.monotonic() - bundled:.1f}s", flush=True)


def can_overlap_packages(bundle: Path, dist: Path) -> bool:
    if os.environ.get('GITHUB_ACTIONS') != 'true' or dist == bundle or bundle in dist.parents:
        return False
    try:
        if len(os.sched_getaffinity(0)) < 2 or dist.stat().st_dev != dist.parent.stat().st_dev:
            return False
        # Budget for both staging trees, builder state, repositories, tar and
        # final packages. Keep the original serial path on constrained runners.
        size = sum(path.lstat().st_size + 4096 for path in bundle.rglob('*'))
        free = min(shutil.disk_usage(path).free for path in (tempfile.gettempdir(), dist))
        required = 10 * size + 2 * 1024**3
        mode = "parallel" if free >= required else "serial"
        # Round the budget up so a shortfall is visible even below one MiB.
        mib = 1024**2
        print(f"RPM and Flatpak: {mode} | free {free // mib} MiB | "
              f"parallel budget {(required + mib - 1) // mib} MiB", flush=True)
        return free >= required
    except (AttributeError, OSError):
        return False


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

    def package(build, suffix, arch, directory=dist):
        started = time.monotonic()
        output = directory / f"{args.name}.{suffix}"
        build(bundle, output, args.version, arch, packaging)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"Linux package and verification: {suffix} | {time.monotonic() - started:.1f}s", flush=True)
        return output

    if Path(args.name).name != args.name or not can_overlap_packages(bundle, dist):
        package(make_deb, "deb", deb_arch)
        package(make_rpm, "rpm", rpm_arch)
        package(make_flatpak, "flatpak", flatpak_arch)
        return

    # Actions uploads dist/* even on failure. Publish the Flatpak only after
    # DEB, RPM, and Flatpak builds and their verification commands all succeed.
    with tempfile.TemporaryDirectory(dir=dist.parent, prefix=".flatpak-") as stage:
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(package, make_flatpak, "flatpak", flatpak_arch, Path(stage))
            package(make_deb, "deb", deb_arch)
            package(make_rpm, "rpm", rpm_arch)
            verified = pending.result()
        verified.replace(dist / verified.name)


if __name__ == "__main__":
    main()
