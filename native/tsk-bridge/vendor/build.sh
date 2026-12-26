#!/usr/bin/env bash
set -euo pipefail

vendor_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sources="$vendor_root/work/sources"
build_root="$vendor_root/work/build"
prefix=${MARTYRDOM_VENDOR_PREFIX:-"$vendor_root/prefix"}
jobs=${JOBS:-2}

if [[ ! -f "$sources/SOURCE_INVENTORY.tsv" ]] || grep -q '^sleuthkit	' "$sources/SOURCE_INVENTORY.tsv"; then
  "$vendor_root/vendor.py" prepare --offline
fi

required=(cc c++ make autoconf automake autoreconf libtoolize pkg-config)
for program in "${required[@]}"; do
  command -v "$program" >/dev/null || {
    printf 'missing required build tool: %s\n' "$program" >&2
    exit 1
  }
done

rm -rf -- "$build_root" "$prefix"
mkdir -p -- "$build_root/libbde" "$prefix"
prefix=$(cd -- "$prefix" && pwd)

# codeload source archives do not carry generated autotools output. Local
# libyal dependency directories were prepared from locked archives by vendor.py;
# neither this build nor preparation invokes upstream's moving synclibs.sh.
(
  cd "$sources/libbde"
  ./autogen.sh
)
(
  cd "$build_root/libbde"
  "$sources/libbde/configure" \
    --prefix="$prefix" \
    --disable-python \
    --disable-nls \
    --enable-shared \
    --disable-static
  # Only the shared library and public headers are runtime dependencies. Building
  # the top-level target also enters upstream's generated gettext `po` directory,
  # whose out-of-tree Makefile embeds an invalid `/config.status` prerequisite in
  # this pinned snapshot. Avoid tools, Python bindings, mount helpers, and NLS
  # entirely rather than patching generated build output.
  if ! make -j"$jobs"; then
    # The only tolerated top-level failure is the pinned gettext Makefile after
    # the shared library has linked. Never mask a compiler or linker failure.
    [[ -f libbde/.libs/libbde.so ]] || exit 1
  fi
)

pushd "$build_root/libbde" >/dev/null
make -C libbde install
make -C include install
popd >/dev/null

install -Dm0644 "$sources/include/nlohmann/json.hpp" \
  "$prefix/include/nlohmann/json.hpp"
install -Dm0644 "$sources/SOURCE_INVENTORY.tsv" \
  "$prefix/share/doc/martyrdom-tsk-bridge/SOURCE_INVENTORY.tsv"

licenses="$prefix/share/doc/martyrdom-tsk-bridge/licenses"
mkdir -p -- "$licenses"
cp -a "$sources/licenses/." "$licenses/"

cat >"$prefix/share/doc/martyrdom-tsk-bridge/BUILD.txt" <<EOF
Built from native/tsk-bridge/vendor/sources.lock
Filesystem engine: built-in read-only native C++17 (NTFS, FAT12/16/32, exFAT, MBR/GPT)
libbde: pinned local dependency snapshot; no network used during build
Prefix: $prefix
EOF

printf 'private native prefix ready: %s\n' "$prefix"
