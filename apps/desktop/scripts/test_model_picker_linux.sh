#!/usr/bin/env bash
# Drive rfd on a disposable X display. Only --speech loads a verified checkpoint.
set -euo pipefail
cd "$(dirname "$0")/.."
export PICKER_RUNNER
PICKER_RUNNER=$(cargo test --offline --locked -j4 --no-run --message-format=json | python3 -c '
import json, sys
runner, = [m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable") and m["profile"]["test"]]
print(runner)')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset MARTYRDOM_WHISPER_MODEL WAYLAND_DISPLAY WAYLAND_SOCKET
export LAB_PICKER_FIXTURE="$work/test model.pt" GDK_BACKEND=x11 GSK_RENDERER=cairo
export XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache" XDG_DATA_HOME="$work/data"
unset LAB_PICKER_SPEECH
picker_timeout=45
if [[ $# == 0 ]]; then
    touch "$LAB_PICKER_FIXTURE"
elif [[ $# == 2 && $1 == --speech && -f $2 ]]; then
    cp -- "$2" "$LAB_PICKER_FIXTURE"
    printf '%s  %s\n' 25a8566e1d0c1e2231d1c762132cd20e0f96a85d16145c3a00adf5d1ac670ead "$LAB_PICKER_FIXTURE" | sha256sum --check -
    export LAB_PICKER_SPEECH=1
    picker_timeout=345
    PYTHONUSERBASE=$(python3 -m site --user-base)
    export PYTHONUSERBASE
else
    echo 'Usage: test_model_picker_linux.sh [--speech /path/to/base.en.pt]' >&2
    exit 2
fi
# Use the native Zenity fallback without activating the host desktop portal.
export DBUS_SESSION_BUS_ADDRESS="unix:path=$work/no-bus" GIO_USE_VFS=local GSETTINGS_BACKEND=memory
# Keep Python's normal package search path for the Xlib driver. Only the
# application under test and its Zenity child need a disposable home.
export PICKER_HOME="$work"
python3 -c 'from Xlib import X, display'
xvfb-run -a timeout "$picker_timeout" bash -eu <<'DRIVER'
HOME="$PICKER_HOME" "$PICKER_RUNNER" --ignored --exact lab::media::tests::native_model_picker &
runner=$!
chooser() {
    # rfd's Zenity backend does not forward custom file dialog titles.
    local windows
    if ! windows=$(timeout 15 xdotool search --sync --onlyvisible --class '[Zz]enity') || [[ -z $windows ]]; then
        echo 'No visible Zenity chooser appeared on the disposable X display.' >&2
        return 1
    fi
    printf '%s\n' "${windows%%$'\n'*}"
}
first=$(chooser)
# Observe the first dialog closing naturally before targeting its replacement.
timeout 8 python3 - "$first" <<'PY'
import subprocess, sys
from Xlib import X, display
conn = display.Display()
window = conn.create_resource_object('window', int(sys.argv[1]))
window.change_attributes(event_mask=X.StructureNotifyMask)
conn.sync()
subprocess.run(['xdotool', 'windowfocus', '--sync', sys.argv[1], 'key', 'Escape'], check=True)
while conn.next_event().type not in (X.UnmapNotify, X.DestroyNotify):
    pass
conn.close()
PY
second=$(chooser)
# Select the fixture from the visible file list, not GTK's path completion popup.
xdotool windowfocus --sync "$second" key alt+Home
python3 - "$second" <<'PY'
import subprocess, sys, time
window = sys.argv[1]
deadline = time.monotonic() + 12
while time.monotonic() < deadline:
    image = subprocess.check_output(['import', '-window', window, 'png:-'])
    scaled = subprocess.check_output(['magick', 'png:-', '-resize', '200%', '-colorspace', 'Gray', 'png:-'], input=image)
    words = subprocess.check_output(['tesseract', 'stdin', 'stdout', '--psm', '11', 'tsv'], input=scaled).decode().splitlines()
    for row in words:
        fields = row.split('\t')
        if len(fields) == 12 and fields[11].lower() == 'model.pt':
            x, y, w, h = map(int, fields[6:10])
            subprocess.run(['xdotool', 'mousemove', '--window', window, str((2*x+w)//4), str((2*y+h)//4), 'click', '--repeat', '2', '--delay', '90', '1'], check=True)
            sys.exit(0)
raise SystemExit('Fixture not visible in chooser: ' + ' '.join(r.split('\t')[-1] for r in words if not r.endswith('\t')))
PY
wait "$runner"
DRIVER
