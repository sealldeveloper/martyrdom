#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -z "${POSTMORTEM_WINDOWS_RECYCLE_VHD:-}" ]]; then
  candidate="${HOME}/Documents/CTFs/24-ISITDTUQuals/CorruptedHardDrive/Deleted.vhd"
  if [[ -r "$candidate" ]]; then
    export POSTMORTEM_WINDOWS_RECYCLE_VHD="$candidate"
    export POSTMORTEM_WINDOWS_RECYCLE_OFFSET="${POSTMORTEM_WINDOWS_RECYCLE_OFFSET:-128}"
  fi
fi

if command -v rustfmt >/dev/null 2>&1; then
  cargo fmt -- --check
else
  echo "warning: rustfmt is unavailable; format check skipped" >&2
fi
cargo test --locked
if command -v clippy-driver >/dev/null 2>&1; then
  cargo clippy --all-targets --locked -- -D warnings
else
  echo "warning: clippy is unavailable; lint check skipped" >&2
fi
