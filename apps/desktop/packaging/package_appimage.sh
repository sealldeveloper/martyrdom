#!/usr/bin/env bash
set -euo pipefail
arch=${1:?x86_64 or aarch64 required}
case "$arch" in x86_64|aarch64) ;; *) exit 2;; esac
root=$(pwd)
version=$(python3 - <<'PY'
import os, re, tomllib
from pathlib import Path
version = os.environ.get('BUILD_VERSION') or tomllib.loads(Path('apps/desktop/Cargo.toml').read_text())['package']['version']
if not re.fullmatch(r'(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){2}', version):
    raise SystemExit('Invalid stable release version')
print(version)
PY
)
appdir="$root/build/AppDir"
mkdir -p "$appdir/usr/bin" "$appdir/usr/share"
cp -a build/Martyrdom/bin/. "$appdir/usr/bin/"
cp -a build/Martyrdom/share/. "$appdir/usr/share/"
# AppRun is a symlink to this desktop entry's executable. A relative symlink
# keeps that chain rooted in usr/bin; a shell script using dirname($0) instead
# sees AppRun at the AppDir root and tries to launch a nonexistent sibling.
ln -sfn martyrdom-desktop "$appdir/usr/bin/martyrdom"
packaging="$root/apps/desktop/packaging"
curl --fail --location --retry 3 "https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-${arch}.AppImage" -o build/linuxdeploy.AppImage
chmod +x build/linuxdeploy.AppImage
arguments=(--appdir "$appdir" --executable "$appdir/usr/bin/martyrdom-desktop" --desktop-file "$packaging/org.martyrdom.Martyrdom.desktop" --icon-file "$root/apps/desktop/assets/martyrdom-icon.png" --icon-filename org.martyrdom.Martyrdom)
library_path="$appdir/usr/bin"
while IFS= read -r -d '' binary; do
  # Inspect each file once; keep the two matches independent as before.
  description=$(file "$binary") || continue
  if [[ "$description" == *ELF*executable* ]]; then arguments+=(--executable "$binary"); fi
  if [[ "$description" == *ELF*'shared object'* && "$binary" == *.so* ]]; then
    arguments+=(--library "$binary")
    directory=${binary%/*}
    case ":$library_path:" in
      *":$directory:"*) ;;
      *) library_path="$library_path:$directory" ;;
    esac
  fi
done < <(find "$appdir/usr/bin" -type f -print0)
# The bridge deliberately has no build RPATH. Let linuxdeploy resolve its
# sibling TSK/libbde and nested wheel libraries while deploying/rewrite RPATHs;
# these environment paths are not embedded in the produced AppImage.
export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export ARCH="$arch" APPIMAGE_EXTRACT_AND_RUN=1
export OUTPUT="$root/dist/Martyrdom-${version}-linux-${arch}.AppImage"
"$root/build/linuxdeploy.AppImage" "${arguments[@]}" --output appimage
chmod +x "$OUTPUT"
"$OUTPUT" --appimage-version
file "$OUTPUT"
# Verify the actual AppRun chain without requiring a graphical display.
check_dir=$(mktemp -d "$root/build/appimage-check.XXXXXX")
trap 'rm -rf -- "$check_dir"' EXIT
(cd "$check_dir" && "$OUTPUT" --appimage-extract >/dev/null)
test "$(readlink -f "$check_dir/squashfs-root/AppRun")" = \
     "$check_dir/squashfs-root/usr/bin/martyrdom-desktop"
