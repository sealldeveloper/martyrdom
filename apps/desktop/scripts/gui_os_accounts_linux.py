#!/usr/bin/env python3
"""Real Linux/X11 acceptance for the native indexed OS-account browser.

Seed only a disposable private workspace using the API package's typed store
fixture helper, which exits before the native process opens its exclusive lock.
The sources contain synthetic indexed artifacts, NOT acquisition evidence; no
HTTP service, browser or external network is involved. This checks the screen,
not Windows/macOS or production Windows registry parser coverage.

From apps/desktop after building both native binaries:
  xvfb-run -a -s '-screen 0 1350x900x24' python3 scripts/gui_os_accounts_linux.py
"""

import argparse
from contextlib import closing
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

import gui_smoke_linux as gui
import gui_strings_linux as screen

ROOT = pathlib.Path(__file__).resolve().parents[3]
SEEDER = ROOT / "apps/api/target/debug/examples/seed_native_accounts"
CASE_ID = "native-account-fixture"
SOURCE_A = "native-account-source-a"
SOURCE_B = "native-account-source-b"
CASE_LABEL = "synthetic indexed os accounts"


def shown(app, working, name, text, **region):
    return screen.visible(app, working, name, text, **region)


def scoped_lines(app, working, name):
    return screen.screenshot(app, working, name)


def login_header(lines):
    login = screen.find(lines, 'login', x_min=275, x_max=360, y_min=160, y_max=230)
    assert login, 'Missing Login column'
    return login


def identity(lines, name):
    # Only the three fixture rows under Login, never the realm or detail title.
    x, y = login_header(lines)
    return screen.find(lines, name, x_min=275, x_max=x + 45,
                       y_min=y + 12, y_max=y + 3 * 26 + 12)


def pager_y(lines, top=230):
    # Both pagers can show the same total. Locate the first one in this section.
    # OCR can merge the entire count label. The adjacent pager controls
    # share its baseline; the isolated crop still checks the exact count.
    matches = [point[1] for line in lines for word in ('this', 'page', 'previous', 'next')
               if (point := screen.find([line], word, x_min=325, x_max=560, y_min=top))]
    assert matches, f'Missing account pager below y={top}'
    return min(matches)


ACCOUNT_IDS = {
    'alice': 'windows:sid:s-1-5-21-1111111111-2222222222-3333333333-1001',
    'alex': 'windows:sid:s-1-5-21-1111111111-2222222222-3333333333-1002',
    'bob': 'windows:sid:s-1-5-21-4444444444-5555555555-6666666666-1001',
}


def detail_id(lines, account):
    value = ACCOUNT_IDS.get(account, f'account-{account}')
    # Long SID identities may wrap after the domain portion. Matching the
    # stable prefix identifies the selected account without depending on width.
    return screen.find(lines, value[:-5], x_min=275, y_min=pager_y(lines) + 10)


def check_page_count(shot, lines, count, *, associations=False):
    # Isolate the pager from the adjacent watermark and the other pager.
    # Sparse full-screen OCR merges '2 of' into '2o0f', and screen.find's
    # five-token limit misses the correctly split six-word label.
    crop = shot.with_name("account-pager.png")
    y = pager_y(lines)
    if associations:
        account = detail_id(lines, 'alice')
        assert account, 'Missing Alice detail ID above associations'
        y = pager_y(lines, account[1] + 10)
    region = f'119x26+275+{y - 13}'
    gui.run("magick", str(shot), "-crop", region, "+repage",
            "-resize", "300%", "-colorspace", "Gray", "-normalize", "-negate", str(crop))
    text = screen.run("tesseract", str(crop), "stdout", "--psm", "6")
    expected = f"{count} of {count} on this page"
    assert any(screen.normalized(line) == screen.normalized(expected) for line in text.splitlines()), (
        f"expected {expected!r} in {'associations' if associations else 'identities'}; OCR: {text!r}")


def check_seed(workspace, seeder=SEEDER, *, include_secret_uat=False):
    with closing(sqlite3.connect(workspace / "control.sqlite")) as db:
        case = db.execute("SELECT id,name FROM cases").fetchall()
        sources = db.execute("SELECT id,case_id,name,artifact_count FROM data_sources ORDER BY id").fetchall()
    assert case == [(CASE_ID, "Synthetic indexed OS accounts")], case
    expected_a = 6 if include_secret_uat else 3
    assert sources == [(SOURCE_A, CASE_ID, "Alice fixture source", expected_a),
                       (SOURCE_B, CASE_ID, "Bob fixture source", 1)], sources
    # The bundled Rust DuckDB writes a newer storage version than the host's
    # Python DuckDB. Verify the actual indexed projection with the same Rust
    # version that seeded it, only while the GUI is stopped.
    check_mode = "--check-secrets" if include_secret_uat else "--check"
    subprocess.run((str(seeder), check_mode, str(workspace)), check=True,
                   capture_output=True, text=True, timeout=60)


def open_case(app, working):
    gui.click(gui.until(lambda: shown(app, working, "case-probe.png", CASE_LABEL,
                                      x_max=255, y_min=150, y_max=250), 45))
    # Cases folds away after selection; Data sources starts collapsed.
    gui.click(gui.until(lambda: shown(app, working, "sources-probe.png", "data sources",
                                      x_max=255, y_min=100, y_max=160), 40))
    gui.until(lambda: shown(app, working, "sources-open-probe.png", "all data sources",
                            x_max=255, y_min=160, y_max=260), 35)


def open_accounts(app, working):
    def enabled_tab():
        # OCR can read the disabled tab while the new scope is loading.
        shot = "accounts-tab-probe.png"
        point = shown(app, working, shot, "os accounts",
                      x_min=275, x_max=780, y_min=50, y_max=95)
        if not point:
            # Sparse OCR may skip the outlined tab in this 1350x900 fixture.
            crop = working / "accounts-tab-label.png"
            gui.run("magick", str(working / shot), "-crop", "78x18+406+67", "+repage",
                    "-resize", "400%", "-colorspace", "Gray", "-normalize", "-negate", str(crop))
            label = screen.run("tesseract", str(crop), "stdout", "--psm", "7")
            if screen.normalized(label) == "osaccounts":
                point = (445, 76)
        if point:
            x, y = point
            peak = screen.run("magick", str(working / shot), "-crop",
                              f"60x14+{x-30}+{y-7}", "-colorspace", "Gray",
                              "-format", "%[fx:maxima]", "info:")
            if float(peak) > 0.65:
                return point

    gui.click(gui.until(enabled_tab, 40))
    gui.until(lambda: shown(app, working, "accounts-heading-probe.png", "indexed identities",
                            x_min=275, x_max=780, y_min=125, y_max=400), 40)


def check_scope(app, working, scope_id):
    label = {SOURCE_A: 'alice fixture source', SOURCE_B: 'bob fixture source'}.get(scope_id, scope_id)
    gui.until(lambda: shown(app, working, "scope-probe.png", label,
                            x_min=380, x_max=780, y_min=95, y_max=125), 35)


def select_source(app, working, name, scope_id, *, from_artifacts=False):
    gui.click(gui.until(lambda: shown(app, working, "sidebar-probe.png", name,
                                      x_max=255, y_min=160, y_max=330), 35))
    # Only OS Accounts prints the shared scope's exact source ID.
    if from_artifacts:
        open_accounts(app, working)
    check_scope(app, working, scope_id)


def verify_activity_link(app, working, source, expected):
    """Follow the source summary link, not the identically named sidebar facet."""
    def choose(text, **region):
        # Adding Source summary reflows the tab strip. Wait for stable hit
        # targets, not the transitional position during the scope change.
        def settled():
            def position():
                _, lines = screen.screenshot(app, working, f"{source}-navigation.png")
                return screen.find(lines, text, **region)
            point = position()
            if point and position() == point:
                return point
        x, y = gui.until(settled, 25)
        screen.run("xdotool", "mousemove", str(x), str(y))
        time.sleep(.12)
        screen.run("xdotool", "click", "1")
        time.sleep(.35)

    choose(f"{source} fixture source", x_max=255, y_min=160, y_max=330)
    choose("source summary", x_min=275, y_min=50, y_max=95)
    choose("activity", x_min=380, y_min=195, y_max=335)

    def activity_link():
        _, lines = screen.screenshot(app, working, f"{source}-activity.png")
        assert screen.find(lines, "recent activity", x_min=280, y_min=345)
        return screen.find(lines, "account", x_min=280, x_max=340, y_min=415, y_max=680)

    gui.click(gui.until(activity_link, 25))

    def linked():
        shot, lines = screen.screenshot(app, working, f"{source}-activity-results.png")
        assert screen.find(lines, "os.account", x_min=390, y_min=97, y_max=126)
        assert screen.find(lines, f"{len(expected)} result" + ("s" if len(expected) > 1 else ""),
                           x_min=275, y_min=129, y_max=160)
        # Account names are in the first (Item) column, not the optional Value column.
        crop = working / 'activity-items.png'
        gui.run('magick', str(shot), '-crop', f'130x{28*len(expected)}+280+199', '+repage',
                '-resize', '400%', '-negate', '-colorspace', 'Gray', '-normalize', str(crop))
        names = screen.run('tesseract', str(crop), 'stdout', '--psm', '6').lower().split()
        assert sorted(names) == sorted(expected), f"wrong linked rows for {source}: {names}"
        return True

    gui.until(linked, 25)


def button_lines(shot, working):
    # Suppress thin outlines around detail tabs and modal controls so OCR
    # reads their labels rather than joining them to the button borders.
    contrast = working / "button-contrast.png"
    gui.run("magick", str(shot), "-colorspace", "Gray", "-normalize",
            "-level", "10%,100%", str(contrast))
    return gui.words(contrast, working, wide=True)


def select_tab(app, working, tab):
    def button():
        assert app.poll() is None
        shot, lines = scoped_lines(app, working, f"{tab}-tab-probe.png")
        account = detail_id(lines, 'alice')
        assert account, 'Missing Alice detail ID'
        return screen.find(button_lines(shot, working), tab, x_min=275, y_min=account[1])
    gui.click(gui.until(button, 40))


def verify_all(app, working):
    def loaded():
        shot, lines = scoped_lines(app, working, "all-accounts-probe.png")
        x, y = login_header(lines)
        for label in ('realm', 'status', 'files', 'artifacts'):
            header = screen.find(lines, label, x_min=x + 1, y_min=y - 8, y_max=y + 8)
            assert header, f'Missing or out-of-order column: {label}'
            x = header[0]
        assert x > 810, 'Accounts table does not span the workspace'
        for account in ("alice", "alex", "bob"):
            assert identity(lines, account), f"missing {account} in case results"
        check_page_count(shot, lines, 3)
        shot.replace(working / "all-accounts.png")
        return True
    gui.until(loaded, 65)


def verify_compact_accounts(app, working):
    """Search and switch identities after scrolling the first account to the end."""
    win = gui.run('xdotool', 'search', '--onlyvisible', '--all', '--pid', str(app.pid),
                  '--name', 'Martyrdom').strip().splitlines()[-1]
    gui.run('xdotool', 'windowfocus', '--sync', win)
    gui.run('xdotool', 'windowmove', win, '0', '0')
    gui.run('xdotool', 'windowsize', '--sync', win, '800', '520')
    time.sleep(.55)
    for _ in range(10):
        gui.run('xdotool', 'key', 'ctrl+equal')
        time.sleep(.2)

    def expect(name, *labels):
        assert app.poll() is None
        shot = gui.capture(working, name + '.png')
        crop = working / 'compact-body.png'
        gui.run('magick', str(shot), '-crop', '744x245+25+258', '+repage', '-resize', '250%',
                '-colorspace', 'Gray', '-negate', str(crop))
        text = gui.run('tesseract', str(crop), 'stdout', '--psm', '6').lower()
        for label in labels:
            assert label in text, (name, label, text)
        return True

    gui.until(lambda: expect('compact-list', 'alex', 'alice fixture source'), 10)
    gui.click((213, 214))
    gui.until(lambda: expect(
        'compact-details',
        'windows:sid:s-1-5-21-1111111111-2222222222-3333333333-',
        'associated object',
    ), 10)
    gui.run('xdotool', 'mousemove', '499', '378', 'click', '--repeat', '7', '5')
    gui.until(lambda: expect('compact-scrolled', 'provenance'), 10)
    gui.click((70, 215))
    gui.click((156, 276))
    gui.run('xdotool', 'type', '--delay', '40', 'bob')
    gui.run('xdotool', 'key', 'Return')
    gui.until(lambda: expect('compact-filtered', 'bob fixture source', 'clear'), 10)
    # Skip the search field and click the filtered login, not its realm.
    gui.click(gui.until(lambda: shown(app, working, 'compact-bob-row.png', 'bob',
                                      x_min=25, x_max=175, y_min=305, y_max=475), 10))
    gui.until(lambda: expect(
        'compact-bob',
        'windows:sid:s-1-5-21-4444444444-5555555555-6666666666-',
        'associated object',
    ), 10)
    gui.click((70, 215))
    gui.click((691, 276))
    gui.until(lambda: expect('compact-cleared', 'alex', 'alice fixture source'), 10)
    gui.run('xdotool', 'key', 'ctrl+0')
    gui.run('xdotool', 'windowsize', '--sync', win, '1350', '850')
    print('PASS: 200% account list, search, detail scroll reset and Clear', flush=True)


def verify_alice(app, working):
    def loaded():
        shot, lines = scoped_lines(app, working, "alice-probe.png")
        alice = identity(lines, "alice")
        assert alice and identity(lines, "alex") and not identity(lines, "bob"), (
            "Alice source account isolation failed")
        check_page_count(shot, lines, 2)
        shot.replace(working / "alice-source.png")
        return alice
    return gui.until(loaded, 65)


def verify_bob(app, working):
    def loaded():
        shot, lines = scoped_lines(app, working, "bob-probe.png")
        assert identity(lines, "bob"), "Bob source account missing"
        assert not identity(lines, "alice")
        assert not identity(lines, "alex")
        check_page_count(shot, lines, 1)
        shot.replace(working / "bob-source.png")
        return True
    gui.until(loaded, 65)


def verify_detail(app, working, alice):
    gui.click(alice)
    def loaded():
        shot, lines = scoped_lines(app, working, "detail-probe.png")
        point = detail_id(lines, 'alice')
        assert point, 'Missing detail: account-alice'
        for label in ('basic properties', 'login'):
            point = screen.find(lines, label, x_min=275, y_min=point[1] + 1)
            assert point, f'Missing detail: {label}'
        shot.replace(working / "alice-overview.png")
        return True
    gui.until(loaded, 55)

    select_tab(app, working, "attributes")
    def attributes():
        shot, lines = scoped_lines(app, working, "attributes-probe.png")
        account = detail_id(lines, 'alice')
        assert account, 'Missing Alice detail ID above attributes'
        assert screen.find(lines, "rid", x_min=275, y_min=account[1]), 'Missing RID attribute'
        # One beyond JavaScript's exact-number range must remain a decimal
        # integer in the native view, never a rounded floating-point display.
        assert screen.find(lines, "9007199254740993", x_min=275, y_min=account[1])
        shot.replace(working / "alice-attributes.png")
        return True
    gui.until(attributes, 55)

    select_tab(app, working, "associations")
    def associations():
        shot, lines = scoped_lines(app, working, "associations-probe.png")
        check_page_count(shot, lines, 3, associations=True)
        assert screen.find(lines, "sam", x_min=275, y_min=detail_id(lines, 'alice')[1]), (
            "account-linked SAM file not visible")
        shot.replace(working / "alice-associations.png")
        return True
    gui.until(associations, 55)

    select_tab(app, working, "credentials")
    def credentials_masked():
        shot, lines = scoped_lines(app, working, "credentials-masked-probe.png")
        account = detail_id(lines, 'alice')
        assert account, 'Missing Alice detail ID above credentials'
        assert screen.find(lines, "windows_nt_hash", x_min=275, y_min=account[1]), (
            "credential summary missing")
        assert screen.find(lines, "sensitive fields", x_min=275, y_min=account[1]), (
            "per-field credential section missing")
        assert screen.find(lines, "nt_hash", x_min=275, y_min=account[1]), (
            "NT hash descriptor missing")
        assert screen.find(lines, "lm_hash", x_min=275, y_min=account[1]), (
            "LM hash descriptor missing")
        for marker in ("ntfieldcanary", "lmfieldcanary"):
            assert not screen.find(lines, marker, x_min=275, y_min=account[1]), (
                "credential secret leaked before per-field reveal")
        shot.replace(working / "alice-credentials-masked.png")
        return True
    gui.until(credentials_masked, 55)


def verify_refresh_keeps_account(app, working):
    alex = gui.until(lambda: identity(scoped_lines(app, working, "alex-row-probe.png")[1],
                                      "alex"), 30)
    gui.click(alex)
    gui.until(lambda: detail_id(scoped_lines(app, working, 'alex-selected-probe.png')[1],
                                 'alex'), 40)
    gui.click(gui.until(lambda: shown(app, working, "more-probe.png", "more",
                                      x_min=275, y_max=55), 30))
    gui.click(gui.until(lambda: shown(app, working, "toolbar-refresh-probe.png", "refresh",
                                      x_min=275, x_max=800, y_min=55, y_max=450), 30))
    def retained():
        shot, lines = scoped_lines(app, working, "alex-refresh-probe.png")
        assert detail_id(lines, 'alex'), 'same-source refresh discarded the selected identity'
        check_page_count(shot, lines, 2)
        shot.replace(working / "alex-after-refresh.png")
        return True
    gui.until(retained, 45)


def launch(binary, workspace, working, name):
    env = os.environ.copy()
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("WAYLAND_SOCKET", None)
    env.update({"HOME": str(working / "home"), "XDG_CONFIG_HOME": str(working / "home/config"),
                "XDG_DATA_HOME": str(working / "home/data"),
                "MARTYRDOM_DATA_DIR": str(workspace),
                "MARTYRDOM_TECHNIQUE_ROOT": str(working / "empty-catalog"),
                "MARTYRDOM_TECHNIQUE_DEV_ROOT": "", "LIBGL_ALWAYS_SOFTWARE": "1"})
    with (working / f"{name}.stdout").open("wb") as stdout, \
         (working / f"{name}.stderr").open("wb") as stderr:
        return subprocess.Popen((str(binary),), env=env, stdout=stdout, stderr=stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=pathlib.Path, default=gui.BINARY)
    parser.add_argument("--seeder", type=pathlib.Path, default=SEEDER)
    parser.add_argument("--evidence-dir", type=pathlib.Path,
                        help="archive only synthetic screenshots using exclusive create")
    args = parser.parse_args()
    if not os.environ.get("DISPLAY"):
        raise SystemExit("Run under xvfb-run -a -s '-screen 0 1350x900x24'")
    for path in (args.binary, args.seeder):
        if not path.is_file():
            raise SystemExit(f"Build required executable: {path}")
    for tool in ("xdotool", "magick", "tesseract", "import"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing Linux GUI test tool: {tool}")
    with tempfile.TemporaryDirectory(prefix="martyrdom-accounts-gui-") as temp:
        working = pathlib.Path(temp)
        (working / "home").mkdir()
        (working / "empty-catalog").mkdir()
        workspace = working / "workspace"
        subprocess.run((str(args.seeder), str(workspace)), check=True, timeout=60,
                       capture_output=True, text=True)
        check_seed(workspace, args.seeder)
        app = launch(args.binary, workspace, working, "initial")
        try:
            gui.until(lambda: shown(app, working, "ready-probe.png", "new case",
                                    x_min=950, y_max=55), 60)
            open_case(app, working)
            open_accounts(app, working)
            check_scope(app, working, "all case sources")
            verify_all(app, working)
            verify_compact_accounts(app, working)
            select_source(app, working, "alice fixture source", SOURCE_A)
            alice = verify_alice(app, working)
            verify_detail(app, working, alice)
            verify_refresh_keeps_account(app, working)
            select_source(app, working, "bob fixture source", SOURCE_B)
            verify_bob(app, working)
            select_source(app, working, "alice fixture source", SOURCE_A)
            verify_alice(app, working)
            screen.stop(app)
            # Never contend with a live coordinator's workspace lock.
            check_seed(workspace, args.seeder)
            app = launch(args.binary, workspace, working, "restart")
            gui.until(lambda: shown(app, working, "restart-ready.png", "new case",
                                    x_min=950, y_max=55), 60)
            open_case(app, working)
            open_accounts(app, working)
            check_scope(app, working, SOURCE_A)
            verify_alice(app, working)
            select_source(app, working, "all data sources", "all case sources")
            verify_all(app, working)
            verify_activity_link(app, working, "alice", {"alice", "alex"})
            verify_activity_link(app, working, "bob", {"bob"})
            screen.stop(app)
            check_seed(workspace, args.seeder)
            if args.evidence_dir:
                args.evidence_dir.mkdir(parents=True, exist_ok=True)
                for basename in ("all-accounts", "alice-source", "alice-overview",
                                 "alice-attributes", "alice-associations",
                                 "alice-credentials-masked", "alex-after-refresh",
                                 "bob-source", "alice-activity", "alice-activity-results",
                                 "bob-activity", "bob-activity-results", "compact-list", "compact-details",
                                 "compact-scrolled", "compact-filtered", "compact-bob", "compact-cleared"):
                    with (working / f"{basename}.png").open("rb") as source, \
                         (args.evidence_dir / f"linux-accounts-{basename}.png").open("xb") as dest:
                        shutil.copyfileobj(source, dest)
            print("PASS: real native OS-account list/detail/attributes/associations/credentials, "
                  "same-source refresh selection, and two-source isolation remained visible "
                  "after restart; scoped summary links opened exact artifact rows; synthetic indexed "
                  "fixture only, no HTTP service or original evidence")
        except Exception:
            destination = pathlib.Path(tempfile.mkdtemp(prefix="martyrdom-accounts-gui-failure-"))
            for source in working.glob("*.png"):
                shutil.copy2(source, destination / source.name)
            for source in working.glob("*.stderr"):
                shutil.copy2(source, destination / source.name)
            print(f"Native OS-account GUI acceptance failed; synthetic screenshots/logs: {destination}",
                  file=sys.stderr)
            raise
        finally:
            screen.stop(app)


if __name__ == "__main__":
    main()
