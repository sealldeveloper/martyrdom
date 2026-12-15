#!/usr/bin/env python3
"""Bounded, disposable Linux/X11 *native GUI* timing probe (no HTTP service).

After building desktop and seed_native_accounts (or seed_native_performance):
  xvfb-run -a -s '-screen 0 1350x900x24' python3 apps/desktop/scripts/gui_performance_linux.py --fixture performance
  # Omit --fixture performance to use the smaller accounts fallback.

The selected seeder creates synthetic indexed rows in a fresh private workspace;
its --check verifier runs before launch and after the GUI has exited. GUI actions
do not ingest/edit indexed evidence (the app may persist private UI preferences).
click_to_verified_capture_ms includes input dispatch, failed probes and screen
capture but excludes button lookup and final OCR. Other timings include OCR (NOT raw DB
query times); this is a diagnostic, not a browser comparison, large-corpus
benchmark, release gate, or Windows/macOS performance/parity assertion. The
accounts fixture has no second result page: paging is explicitly NOT measured
in that mode. Performance mode verifies actual GUI Next and Previous
transitions (100 rows of 320); a missing page fails the run. A repository
source-mtime guard refuses an obviously stale binary; it is not build provenance
and cannot establish which source revision a newer binary actually contains.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

import gui_os_accounts_linux as accounts
import gui_smoke_linux as gui
import gui_strings_linux as screen

TOOLS = ("xdotool", "magick", "tesseract", "import")
PERFORMANCE_SEEDER = accounts.ROOT / "apps/api/target/debug/examples/seed_native_performance"
PERF_CASE = "native-performance-fixture"
PERF_LARGE = "native-performance-source-large"
PERF_SMALL = "native-performance-source-small"


def check_binary_freshness(binary: Path, root: Path = accounts.ROOT) -> dict:
    """Reject a binary older than the native/API sources under this checkout.

    Timestamp ordering is a *necessary*, not sufficient, condition for local
    current-source measurements. A copied, touched, or incorrectly built binary
    can still pass; release provenance must be established independently.
    """
    inputs = [root / "apps/desktop/Cargo.toml", root / "apps/desktop/Cargo.lock",
              root / "apps/api/Cargo.toml", root / "apps/api/Cargo.lock"]
    for directory in (root / "apps/desktop/src", root / "apps/api/src"):
        if not directory.is_dir():
            raise RuntimeError(f"native source directory missing: {directory}")
        inputs.extend(directory.rglob("*.rs"))
    if any(not path.is_file() for path in inputs):
        raise RuntimeError("native source/manifest inventory is incomplete")
    newest = max(inputs, key=lambda path: path.stat().st_mtime_ns)
    binary_time = binary.stat().st_mtime_ns
    source_time = newest.stat().st_mtime_ns
    if binary_time < source_time:
        raise RuntimeError(f"stale native GUI binary {binary}: source {newest} is newer; "
                           "rebuild before measuring")
    return {"status": "mtime_guard_passed_not_build_provenance",
            "binary_mtime_ns": binary_time, "newest_input_mtime_ns": source_time,
            "input_count": len(inputs)}


def elapsed_ms(start: float, end: float) -> float:
    if end < start:
        raise ValueError("monotonic clock went backwards")
    return round((end - start) * 1000, 3)


def run_bounded(argv, *, deadline: float, cap: float = 12, env=None) -> str:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError(f"deadline expired before {argv[0]}")
    result = subprocess.run(argv, capture_output=True, text=True, env=env,
                            timeout=min(cap, remaining), check=True)
    return result.stdout


def wait_visible(action, process, seconds: float, *, clock=time.monotonic, sleep=time.sleep):
    """Require a positive fresh-screen observation; fail on exit/timeout.

    Only an absent OCR match (AssertionError) is retryable; subprocess errors,
    unexpected SQLite/capture errors and process termination must not look like
    a slow but successful screen transition. action receives its hard deadline.
    """
    deadline = clock() + seconds
    last = "not yet visible"
    while clock() < deadline:
        code = process.poll()
        if code is not None:
            raise RuntimeError(f"native GUI exited during observation (code {code})")
        try:
            result = action(deadline)
            if result:
                return result
        except AssertionError as exc:
            last = str(exc)
        if clock() < deadline:
            sleep(min(0.15, deadline - clock()))
    raise TimeoutError(f"native GUI screen timed out after {seconds}s: {last}")


def rss_kib(pid: int) -> int | None:
    """VmHWM from this GUI process only; /proc may disappear on process exit."""
    try:
        status = (Path("/proc") / str(pid) / "status").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    for line in status.splitlines():
        if line.startswith("VmHWM:"):
            fields = line.split()
            if len(fields) == 3 and fields[2] == "kB":
                return int(fields[1])
    return None


class PeakRSS:
    def __init__(self, pid: int):
        self.pid = pid
        self.peak_kib: int | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)

    def _sample(self):
        while not self._stop.is_set():
            value = rss_kib(self.pid)
            if value is not None:
                self.peak_kib = max(self.peak_kib or 0, value)
            self._stop.wait(0.05)
        value = rss_kib(self.pid)
        if value is not None:
            self.peak_kib = max(self.peak_kib or 0, value)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._thread.join(timeout=2)
        if self._thread.is_alive():
            raise RuntimeError("RSS sampler failed to stop")


def stop(process):
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=8)


def verify_fixture(workspace: Path, seeder: Path, fixture="accounts"):
    # The Rust verifier uses the same DuckDB format as the seeder. Do not open
    # its analytical store with a possibly incompatible Python DuckDB version.
    with closing(sqlite3.connect(f"file:{workspace / 'control.sqlite'}?mode=ro", uri=True)) as db:
        cases = db.execute("SELECT id,name FROM cases").fetchall()
        sources = db.execute("SELECT id,case_id,name,artifact_count FROM data_sources ORDER BY id").fetchall()
    if fixture == "performance":
        expected_case = [(PERF_CASE, "Synthetic indexed performance")]
        expected = [(PERF_LARGE, PERF_CASE, "Large performance source", 320),
                    (PERF_SMALL, PERF_CASE, "Small performance source", 17)]
    elif fixture == "accounts":
        expected_case = [(accounts.CASE_ID, "Synthetic indexed OS accounts")]
        expected = [(accounts.SOURCE_A, accounts.CASE_ID, "Alice fixture source", 2),
                    (accounts.SOURCE_B, accounts.CASE_ID, "Bob fixture source", 1)]
    else:
        raise ValueError(f"unknown fixture: {fixture}")
    if cases != expected_case:
        raise AssertionError(f"unexpected case fixture: {cases}")
    if sources != expected:
        raise AssertionError(f"unexpected source fixture: {sources}")
    subprocess.run((str(seeder), "--check", str(workspace)), check=True,
                   timeout=60, capture_output=True, text=True)


def frame(working: Path, deadline: float, *, top=False, controls=False):
    """OCR a real X11 root screenshot; all child commands have hard deadlines."""
    raw = working / "screen.png"
    processed = working / "ocr.png"
    run_bounded(("import", "-window", "root", str(raw)), deadline=deadline, cap=8)
    captured = time.monotonic()
    # The native window occupies 1350x850; the unused black strip of Xvfb
    # below it can wash out labels during contrast normalization.
    crop = "1350x80+0+0" if top else ("800x450+0+0" if controls else "1350x850+0+0")
    run_bounded(("magick", str(raw), "-crop", crop, "+repage", "-resize", "200%",
                 "-colorspace", "Gray", "-normalize", "-negate",
                 *(["-threshold", "48%"] if top else []), str(processed)),
                deadline=deadline, cap=8)
    tsv = run_bounded(("tesseract", str(processed), "stdout", "--psm", "11", "tsv"),
                      deadline=deadline, cap=15)
    lines = {}
    for row in tsv.splitlines()[1:]:
        fields = row.split("\t", 11)
        if len(fields) != 12 or not fields[11].strip():
            continue
        try:
            key = tuple(map(int, fields[:5]))
            x, y, width, height = map(int, fields[6:10])
        except ValueError:
            continue
        lines.setdefault(key, []).append((fields[11].lower(), x / 2, y / 2,
                                              width / 2, height / 2))
    return list(lines.values()), captured


def find_on_screen(working, deadline, text, *, top=False, **region):
    controls = region.get("x_max", 1350) <= 800 and region.get("y_max", 900) <= 450
    lines, _ = frame(working, deadline, top=top, controls=controls)
    point = screen.find(lines, text, **region)
    if not point:
        raise AssertionError(f"{text!r} not found in {region}")
    return point


def click(working, deadline, point):
    if point is None:
        raise AssertionError("no verified point to click")
    run_bounded(("xdotool", "mousemove", "--sync", str(point[0]), str(point[1]),
                 "click", "1"), deadline=deadline, cap=6)


def focus(pid, deadline):
    windows = run_bounded(("xdotool", "search", "--onlyvisible", "--pid", str(pid),
                           "--name", "Martyrdom"), deadline=deadline, cap=5).splitlines()
    if not windows:
        raise AssertionError("no visible native Martyrdom window belongs to launched PID")
    run_bounded(("xdotool", "windowfocus", "--sync", windows[-1]), deadline=deadline, cap=5)


def click_label(working, process, label, *, seconds=35, top=False, **region):
    point = wait_visible(lambda deadline: find_on_screen(working, deadline, label,
                                                         top=top, **region), process, seconds)
    deadline = time.monotonic() + 8
    focus(process.pid, deadline)
    started = time.monotonic()
    click(working, deadline, point)
    return started


def refresh(working, app):
    click_label(working, app, "more", top=True, x_min=275, x_max=650, y_max=48)
    click_label(working, app, "refresh", x_min=275, x_max=800, y_min=55, y_max=450)


def account_page(working, deadline, expected):
    lines, _ = frame(working, deadline)
    # Isolate the six-word pager from its watermark, as in the accounts probe.
    # Keep both OCR commands within this observation's deadline.
    crop = working / "account-pager.png"
    run_bounded(("magick", str(working / "screen.png"), "-crop", "119x172+275+252", "+repage",
                 "-resize", "300%", "-colorspace", "Gray", "-normalize", "-negate", str(crop)),
                deadline=deadline, cap=8)
    pager = run_bounded(("tesseract", str(crop), "stdout", "--psm", "6"), deadline=deadline)
    label = f"{len(expected)} of {len(expected)} on this page"
    if not any(screen.normalized(line) == screen.normalized(label) for line in pager.splitlines()):
        raise AssertionError(f"source account result page for {expected} not rendered")
    for name in expected:
        if not accounts.identity(lines, name):
            raise AssertionError(f"indexed account result {name} not visible")
    for other in {"alice", "alex", "bob"} - set(expected):
        if accounts.identity(lines, other):
            raise AssertionError(f"cross-source row {other} visible")
    text = " ".join(word[0] for line in lines for word in line)
    if any(error in text for error in ("workspace unavailable", "could not open", "accounts unavailable")):
        raise AssertionError("native error shown in account results")
    return True


def file_page(working, deadline, total, first_index, count):
    """Verify page identity from visible rows, not merely a persisted index."""
    lines, captured = frame(working, deadline)
    page = first_index // 100 + 1
    if not screen.find(lines, f"page {page} {count} rows", x_min=275, x_max=600, y_min=325):
        raise AssertionError(f"page {page} with {count} rows is not visible")
    if not screen.find(lines, f"{total} results", x_min=275, x_max=550, y_min=95, y_max=185):
        raise AssertionError(f"source total {total} is not visible")
    expected = f"performance file {first_index:04}.txt"
    if not screen.find(lines, expected, x_min=275, x_max=510, y_min=185, y_max=230):
        raise AssertionError(f"first expected indexed file {expected} is not visible")
    return captured


def measure(binary: Path, seeder: Path, working: Path, fixture="accounts"):
    workspace = working / "workspace"
    subprocess.run((str(seeder), str(workspace)), check=True, capture_output=True,
                   text=True, timeout=60)
    verify_fixture(workspace, seeder, fixture)
    home = working / "home"
    home.mkdir()
    catalog = working / "empty-catalog"
    catalog.mkdir()
    env = os.environ.copy()
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("WAYLAND_SOCKET", None)
    env.update({"HOME": str(home), "XDG_CONFIG_HOME": str(home / "config"),
                "XDG_DATA_HOME": str(home / "data"), "XDG_CACHE_HOME": str(home / "cache"),
                "MARTYRDOM_DATA_DIR": str(workspace),
                "MARTYRDOM_TECHNIQUE_ROOT": str(catalog),
                "MARTYRDOM_TECHNIQUE_DEV_ROOT": "", "LIBGL_ALWAYS_SOFTWARE": "1"})
    started = time.monotonic()  # new process, new workspace; excludes fixture setup
    with (working / "gui.stdout").open("wb") as stdout, (working / "gui.stderr").open("wb") as stderr:
        app = subprocess.Popen((str(binary),), env=env, stdout=stdout, stderr=stderr)
        try:
            with PeakRSS(app.pid) as monitor:
                case = wait_visible(lambda deadline: find_on_screen(
                    working, deadline, "synthetic indexed", x_max=255, y_min=150, y_max=250),
                    app, 65)
                cold_case = elapsed_ms(started, time.monotonic())
                focus(app.pid, time.monotonic() + 8)
                click(working, time.monotonic() + 8, case)
                first_page_start = time.monotonic()
                click_label(working, app, "data sources", x_max=255, y_min=100, y_max=160)
                source_region = {"x_max": 255, "y_min": 160, "y_max": 330}
                if fixture == "performance":
                    clicked = click_label(working, app, "large performance source", **source_region)
                    captured = wait_visible(lambda deadline: file_page(working, deadline, 320, 0, 100), app, 65)
                    captures = {"first_source": elapsed_ms(clicked, captured), "switch": []}
                    first_source_page = elapsed_ms(first_page_start, time.monotonic())
                    page_start = time.monotonic()
                    clicked = click_label(working, app, "next", x_min=430, x_max=600, y_min=325, y_max=850)
                    captured = wait_visible(lambda deadline: file_page(working, deadline, 320, 100, 100), app, 65)
                    captures["next"] = elapsed_ms(clicked, captured)
                    paging = {"status": "measured", "next_file_page_ms":
                              elapsed_ms(page_start, time.monotonic()),
                              "verified_transition": "source-large files 0000 -> 0100; 100 of 320"}
                    page_start = time.monotonic()
                    clicked = click_label(working, app, "previous", x_min=275, x_max=380, y_min=325, y_max=850)
                    captured = wait_visible(lambda deadline: file_page(working, deadline, 320, 0, 100), app, 65)
                    captures["previous"] = elapsed_ms(clicked, captured)
                    paging["click_to_verified_capture_ms"] = captures
                    paging["previous_file_page_ms"] = elapsed_ms(page_start, time.monotonic())
                    rounds = []
                    for _ in range(3):
                        start = time.monotonic()
                        refresh(working, app)
                        clicked = click_label(working, app, "small performance source", **source_region)
                        captured = wait_visible(lambda deadline: file_page(working, deadline, 17, 0, 17), app, 55)
                        captures["switch"].append(elapsed_ms(clicked, captured))
                        rounds.append(elapsed_ms(start, time.monotonic()))
                        click_label(working, app, "large performance source", **source_region)
                        wait_visible(lambda deadline: file_page(working, deadline, 320, 0, 100), app, 55)
                else:
                    click_label(working, app, "alice fixture source", **source_region)
                    click_label(working, app, "os accounts", x_min=275, x_max=780,
                                y_min=50, y_max=95)
                    wait_visible(lambda deadline: account_page(working, deadline, ("alice", "alex")),
                                 app, 65)
                    first_source_page = elapsed_ms(first_page_start, time.monotonic())
                    paging = {"status": "not_measured", "reason":
                              "seed_native_accounts has 3 artifacts and at most 2 per source; "
                              "there is no second result page."}
                    rounds = []
                    for _ in range(3):
                        # Require source-specific new rows; never count a click alone.
                        start = time.monotonic()
                        refresh(working, app)
                        click_label(working, app, "bob fixture source", **source_region)
                        wait_visible(lambda deadline: account_page(working, deadline, ("bob",)), app, 55)
                        rounds.append(elapsed_ms(start, time.monotonic()))
                        click_label(working, app, "alice fixture source", **source_region)
                        wait_visible(lambda deadline: account_page(working, deadline, ("alice", "alex")),
                                     app, 55)
            peak = monitor.peak_kib
        finally:
            stop(app)
    # Reopen through the fixture's Rust verifier ONLY after lock is released.
    verify_fixture(workspace, seeder, fixture)
    if peak is None:
        raise RuntimeError("/proc VmHWM unavailable; peak RSS cannot be reported")
    return {"cold_launch_to_first_visible_case_ms": cold_case,
            "first_source_result_page_after_source_selection_ms": first_source_page,
            "refresh_then_source_switch_to_visible_page_ms": rounds,
            "peak_gui_process_rss_kib": peak, "paging": paging}


def environment():
    return {"os": platform.system(), "kernel": platform.release(),
            "machine": platform.machine(), "python": platform.python_version(),
            "display": os.environ.get("DISPLAY"),
            "x11_screen": "1350x900x24 required by OCR coordinates",
            "cpu_logical": os.cpu_count(),
            "test_mode": "native desktop process; software GL; private HOME/workspace; X11 OCR"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=gui.BINARY)
    parser.add_argument("--fixture", choices=("accounts", "performance"), default="accounts",
                        help="performance requires separately built, verified >100-row seeder")
    parser.add_argument("--seeder", type=Path,
                        help="optional exact fixture seeder binary (must match --fixture)")
    parser.add_argument("--output", type=Path, help="optional new JSON report; refuses overwrite")
    args = parser.parse_args(argv)
    if platform.system() != "Linux" or not Path("/proc/self/status").is_file():
        parser.error("Linux /proc is required")
    if not os.environ.get("DISPLAY"):
        parser.error("run under isolated X11/Xvfb (DISPLAY is missing)")
    for tool in TOOLS:
        if not shutil.which(tool):
            parser.error(f"missing Linux GUI tool: {tool}")
    seeder = args.seeder or (PERFORMANCE_SEEDER if args.fixture == "performance" else accounts.SEEDER)
    for path in (args.binary, seeder):
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"build the native executable first: {path}")
    freshness = check_binary_freshness(args.binary)
    report = {"schema": "native-linux-x11-gui-performance-v1",
              "source_freshness": freshness,
              "environment": environment(),
              "scope": f"Disposable {args.fixture} indexed fixture; read-only evidence navigation "
                       "(private UI preferences may be saved); synthetic metadata; "
                       "no HTTP/API server; no user evidence; OCR-inclusive except click_to_verified_capture_ms (includes retries and capture, excludes final OCR); not web baseline, "
                       "million-row corpus, raw query latency, original evidence, other OS, or parity proof."}
    with tempfile.TemporaryDirectory(prefix="martyrdom-gui-perf-") as temp:
        report["measurements"] = measure(args.binary, seeder, Path(temp), args.fixture)
    if check_binary_freshness(args.binary) != freshness:
        raise RuntimeError("native sources or binary changed during measurement")
    serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(serialized)
    print(serialized, end="")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, TimeoutError, subprocess.SubprocessError, OSError, RuntimeError) as error:
        print(f"Native GUI performance probe FAILED (no valid measurement): {error}", file=sys.stderr)
        raise SystemExit(1) from error
