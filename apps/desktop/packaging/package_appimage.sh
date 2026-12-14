#!/usr/bin/env bash
set -euo pipefail
arch=${1:?x86_64 or aarch64 required}
case "$arch" in x86_64|aarch64) ;; *) exit 2;; esac
root=$(pwd)
appdir="$root/build/AppDir"
mkdir -p "$appdir/usr/bin" "$appdir/usr/share"
cp -a build/Martyrdom/bin/. "$appdir/usr/bin/"
cp -a build/Martyrdom/share/. "$appdir/usr/share/"
printf '#!/bin/sh\nexec "$(dirname "$0")/martyrdom-desktop" "$@"\n' > "$appdir/usr/bin/martyrdom"
chmod +x "$appdir/usr/bin/martyrdom"
packaging="$root/apps/desktop/packaging"
curl --fail --location --retry 3 "https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-${arch}.AppImage" -o build/linuxdeploy.AppImage
chmod +x build/linuxdeploy.AppImage
arguments=(--appdir "$appdir" --executable "$appdir/usr/bin/martyrdom-desktop" --desktop-file "$packaging/org.martyrdom.Martyrdom.desktop" --icon-file "$root/apps/desktop/assets/martyrdom-icon.png" --icon-filename org.martyrdom.Martyrdom)
while IFS= read -r -d '' binary; do
  if file "$binary" | grep -q 'ELF.*executable'; then arguments+=(--executable "$binary"); fi
  if file "$binary" | grep -q 'ELF.*shared object' && [[ "$binary" == *.so* ]]; then arguments+=(--library "$binary"); fi
done < <(find "$appdir/usr/bin" -type f -print0)
export ARCH="$arch" APPIMAGE_EXTRACT_AND_RUN=1
export OUTPUT="$root/dist/Martyrdom-1.0.0-linux-${arch}.AppImage"
"$root/build/linuxdeploy.AppImage" "${arguments[@]}" --output appimage
chmod +x "$OUTPUT"
"$OUTPUT" --appimage-version
file "$OUTPUT"
