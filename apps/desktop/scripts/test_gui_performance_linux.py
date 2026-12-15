"""No X11/Cargo required: timing, sampling, fixture and failure behavior."""

import importlib.util
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).with_name("gui_performance_linux.py")
sys.path.insert(0, str(SCRIPT.parent))
spec = importlib.util.spec_from_file_location("gui_performance_linux", SCRIPT)
perf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(perf)


class FakeProcess:
    def __init__(self, returncode=None):
        self.returncode = returncode
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout):
        return self.returncode


class PerformanceUnitTests(unittest.TestCase):
    def test_freshness_guard_refuses_stale_native_binary(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("apps/desktop/src", "apps/api/src"):
                (root / name).mkdir(parents=True)
            inputs = [root / "apps/desktop/Cargo.toml", root / "apps/desktop/Cargo.lock",
                      root / "apps/api/Cargo.toml", root / "apps/api/Cargo.lock",
                      root / "apps/desktop/src/main.rs", root / "apps/api/src/native.rs"]
            for source in inputs:
                source.write_text("fixture")
                perf.os.utime(source, ns=(10_000_000_000, 10_000_000_000))
            binary = root / "martyrdom-desktop"
            binary.write_text("fixture")
            perf.os.utime(binary, ns=(11_000_000_000, 11_000_000_000))
            result = perf.check_binary_freshness(binary, root)
            self.assertEqual(result["input_count"], len(inputs))
            self.assertIn("not_build_provenance", result["status"])
            perf.os.utime(inputs[-1], ns=(12_000_000_000, 12_000_000_000))
            with self.assertRaisesRegex(RuntimeError, "stale native GUI binary"):
                perf.check_binary_freshness(binary, root)
            inputs[-1].unlink()
            (root / "apps/api/src").rmdir()
            with self.assertRaisesRegex(RuntimeError, "source directory missing"):
                perf.check_binary_freshness(binary, root)

    def test_monotonic_timing_is_milliseconds_and_rejects_reverse(self):
        self.assertEqual(perf.elapsed_ms(10.0, 10.1234567), 123.457)
        with self.assertRaises(ValueError):
            perf.elapsed_ms(2, 1)

    def test_wait_retries_absence_until_positive_fresh_observation(self):
        process = FakeProcess()
        current = [0.0]
        visited = []

        def action(deadline):
            visited.append(deadline)
            if len(visited) == 1:
                raise AssertionError("not visible")
            return (42, 77)

        def sleep(seconds):
            current[0] += seconds

        self.assertEqual(perf.wait_visible(action, process, 1, clock=lambda: current[0],
                                           sleep=sleep), (42, 77))
        self.assertEqual(visited, [1.0, 1.0])

    def test_wait_fails_on_deadline_and_does_not_swallow_exit(self):
        current = [0.0]
        with self.assertRaisesRegex(TimeoutError, "missing row"):
            perf.wait_visible(lambda deadline: (_ for _ in ()).throw(AssertionError("missing row")),
                              FakeProcess(), .2, clock=lambda: current[0],
                              sleep=lambda amount: current.__setitem__(0, current[0] + amount))
        with self.assertRaisesRegex(RuntimeError, "exited"):
            perf.wait_visible(lambda deadline: True, FakeProcess(2), 1)

    def test_wait_propagates_capture_and_database_errors(self):
        for problem in (subprocess.CalledProcessError(1, ["import"]), sqlite3.OperationalError("bad")):
            with self.subTest(problem=problem), self.assertRaises(type(problem)):
                perf.wait_visible(lambda deadline: (_ for _ in ()).throw(problem),
                                  FakeProcess(), 1)

    def test_bounded_command_fails_before_spawn_when_expired(self):
        with mock.patch.object(perf.time, "monotonic", return_value=4), \
             mock.patch.object(perf.subprocess, "run") as run:
            with self.assertRaises(TimeoutError):
                perf.run_bounded(["import"], deadline=4)
            run.assert_not_called()

    def test_bounded_command_propagates_subprocess_timeout(self):
        with mock.patch.object(perf.time, "monotonic", return_value=10), \
             mock.patch.object(perf.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired(["import"], 1)) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                perf.run_bounded(["import"], deadline=11, cap=5)
            self.assertEqual(run.call_args.kwargs["timeout"], 1)

    def test_rss_high_water_and_process_disappearance(self):
        with mock.patch.object(Path, "read_text", return_value="Name:\tgui\nVmRSS:\t10 kB\nVmHWM:\t512 kB\n"):
            self.assertEqual(perf.rss_kib(123), 512)
        with mock.patch.object(Path, "read_text", side_effect=FileNotFoundError):
            self.assertIsNone(perf.rss_kib(123))
        with mock.patch.object(Path, "read_text", return_value="VmRSS: 10 kB\n"):
            self.assertIsNone(perf.rss_kib(123))

    def test_peak_sampler_tracks_largest_high_water(self):
        values = iter([25, 80, 41])
        with mock.patch.object(perf, "rss_kib", side_effect=lambda _: next(values, None)):
            sampler = perf.PeakRSS(123)
            # Deterministically exercise the sampler without a real /proc PID.
            sampler._stop.wait = lambda _: sampler._stop.set()
            with sampler:
                pass
            self.assertEqual(sampler.peak_kib, 80)

    def test_stop_reaps_process_even_after_timeout(self):
        process = FakeProcess()
        process.wait = mock.Mock(side_effect=[subprocess.TimeoutExpired("gui", 8), -9])
        perf.stop(process)
        self.assertTrue(process.terminated)
        self.assertTrue(process.killed)
        self.assertEqual(process.wait.call_count, 2)

    def test_fixture_verifier_rejects_wrong_source_before_rust_check(self):
        with tempfile.TemporaryDirectory() as temp:
            dbfile = Path(temp) / "control.sqlite"
            with closing(sqlite3.connect(dbfile)) as db:
                db.executescript("CREATE TABLE cases(id TEXT,name TEXT);"
                                 "CREATE TABLE data_sources(id TEXT,case_id TEXT,name TEXT,artifact_count INTEGER);"
                                 "INSERT INTO cases VALUES('wrong','Wrong fixture');")
                db.commit()
            with mock.patch.object(perf.subprocess, "run") as run:
                with self.assertRaisesRegex(AssertionError, "unexpected case fixture"):
                    perf.verify_fixture(Path(temp), Path("/unused/seeder"))
                run.assert_not_called()

    def test_fixture_verifier_requires_successful_rust_check(self):
        with tempfile.TemporaryDirectory() as temp:
            dbfile = Path(temp) / "control.sqlite"
            with closing(sqlite3.connect(dbfile)) as db:
                db.executescript("CREATE TABLE cases(id TEXT,name TEXT);"
                                 "CREATE TABLE data_sources(id TEXT,case_id TEXT,name TEXT,artifact_count INTEGER);")
                db.execute("INSERT INTO cases VALUES(?,?)", (perf.accounts.CASE_ID,
                                                              "Synthetic indexed OS accounts"))
                db.executemany("INSERT INTO data_sources VALUES(?,?,?,?)", [
                    (perf.accounts.SOURCE_A, perf.accounts.CASE_ID, "Alice fixture source", 2),
                    (perf.accounts.SOURCE_B, perf.accounts.CASE_ID, "Bob fixture source", 1)])
                db.commit()
            with mock.patch.object(perf.subprocess, "run",
                                   side_effect=subprocess.CalledProcessError(1, ["seeder", "--check"])):
                with self.assertRaises(subprocess.CalledProcessError):
                    perf.verify_fixture(Path(temp), Path("/unused/seeder"))

    def test_performance_fixture_requires_expected_index(self):
        with tempfile.TemporaryDirectory() as temp:
            dbfile = Path(temp) / "control.sqlite"
            with closing(sqlite3.connect(dbfile)) as db:
                db.executescript("CREATE TABLE cases(id TEXT,name TEXT);"
                                 "CREATE TABLE data_sources(id TEXT,case_id TEXT,name TEXT,artifact_count INTEGER);")
                db.execute("INSERT INTO cases VALUES(?,?)", (perf.PERF_CASE,
                                                              "Synthetic indexed performance"))
                db.executemany("INSERT INTO data_sources VALUES(?,?,?,?)", [
                    (perf.PERF_LARGE, perf.PERF_CASE, "Large performance source", 320),
                    (perf.PERF_SMALL, perf.PERF_CASE, "Small performance source", 17)])
                db.commit()
            with mock.patch.object(perf.subprocess, "run") as run:
                perf.verify_fixture(Path(temp), Path("/unused/seeder"), "performance")
                run.assert_called_once()
                self.assertIn("--check", run.call_args.args[0])
            with closing(sqlite3.connect(dbfile)) as db:
                db.execute("UPDATE data_sources SET artifact_count=0 WHERE id=?", (perf.PERF_LARGE,))
                db.commit()
            with mock.patch.object(perf.subprocess, "run") as run:
                with self.assertRaisesRegex(AssertionError, "source fixture"):
                    perf.verify_fixture(Path(temp), Path("/unused/seeder"), "performance")
                run.assert_not_called()

    def test_page_requires_actual_next_page_row_and_total(self):
        def line(text, x, y):
            return [(word, x + index * 35, y, 30, 10) for index, word in enumerate(text.split())]

        total = line("320 results", 365, 148)
        first = line("Performance file 0000.txt", 280, 204)
        second = line("Performance file 0100.txt", 280, 204)
        pager = line("Page 2 · 100 rows", 350, 510)
        with mock.patch.object(perf, "frame") as frame:
            frame.return_value = [total, second, pager], 0.75
            self.assertEqual(perf.file_page(Path("/unused"), 1, 320, 100, 100), 0.75)
            frame.return_value = [total, first, line("Page 1 - 100 rows", 350, 480)], 0.75
            self.assertTrue(perf.file_page(Path("/unused"), 1, 320, 0, 100))
            # During native page loads the new number can precede the new rows.
            for lines, error in (([line("Loading", 365, 148), first, pager], "320"),
                                 ([total, first, pager], "0100"),
                                 ([total, first, pager, line("Performance file 0100.txt", 280, 570)], "0100"),
                                 ([total, second, line("Page 1 · 100 rows", 350, 510)], "page 2"),
                                 ([total, second, line("Page 2 · 17 rows", 350, 510)], "100 rows"),
                                 ([line("17 results", 365, 148), second, pager], "320")):
                with self.subTest(lines=lines), self.assertRaisesRegex(AssertionError, error):
                    frame.return_value = lines, 0.75
                    perf.file_page(Path("/unused"), 1, 320, 100, 100)

    def test_refresh_opens_more_before_clicking_menu_item(self):
        with mock.patch.object(perf, "click_label") as click:
            perf.refresh(Path("/unused"), FakeProcess())
        self.assertEqual([call.args[2] for call in click.call_args_list], ["more", "refresh"])
        self.assertTrue(click.call_args_list[0].kwargs["top"])
        self.assertGreater(click.call_args_list[1].kwargs["y_min"], 48)

    def test_accounts_check_rejects_wrong_pager_and_cross_source_identity(self):
        header = [("login", 280, 198, 35, 10)]
        alex = [("alex", 280, 224, 25, 10), ("alice", 480, 224, 25, 10)]
        alice = [("alice", 280, 250, 25, 10)]
        bob = [("bob", 280, 276, 25, 10)]
        with mock.patch.object(perf, "frame", return_value=([alex, alice], 0.75)) as frame, \
             mock.patch.object(perf, "run_bounded", return_value="2 of 2 on this page") as run:
            with self.assertRaisesRegex(AssertionError, "Missing Login column"):
                perf.account_page(Path("/unused"), 1, ("alice", "alex"))
            frame.return_value = [header, alex, alice], 0.75
            self.assertTrue(perf.account_page(Path("/unused"), 1, ("alice", "alex")))
            frame.return_value = [header, alex], 0.75
            with self.assertRaisesRegex(AssertionError, "alice not visible"):
                perf.account_page(Path("/unused"), 1, ("alice", "alex"))
            frame.return_value = [header, alex, alice, bob], 0.75
            with self.assertRaisesRegex(AssertionError, "cross-source"):
                perf.account_page(Path("/unused"), 1, ("alice", "alex"))
            run.return_value = "3 of 3 on this page"
            with self.assertRaisesRegex(AssertionError, "result page"):
                perf.account_page(Path("/unused"), 1, ("alice", "alex"))

    def test_rebuild_during_measurement_discards_timings(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "report.json"
            with mock.patch.dict(perf.os.environ, {"DISPLAY": ":99"}), \
                 mock.patch.object(perf, "TOOLS", ()), \
                 mock.patch.object(perf, "measure", return_value={}), \
                 mock.patch.object(Path, "is_file", return_value=True), \
                 mock.patch.object(perf.os, "access", return_value=True), \
                 mock.patch.object(perf, "check_binary_freshness", side_effect=[
                     {"binary_mtime_ns": 1}, {"binary_mtime_ns": 2}]):
                with self.assertRaisesRegex(RuntimeError, "changed during measurement"):
                    perf.main(["--fixture", "performance", "--output", str(output)])
            self.assertFalse(output.exists())

    def test_failure_does_not_write_success_report(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "report.json"
            with mock.patch.dict(perf.os.environ, {"DISPLAY": ":99", "WAYLAND_DISPLAY": ""}, clear=False), \
                 mock.patch.object(perf, "TOOLS", ()), \
                 mock.patch.object(perf, "measure", side_effect=RuntimeError("GUI crashed")), \
                 mock.patch.object(Path, "is_file", return_value=True), \
                 mock.patch.object(perf.os, "access", return_value=True), \
                 mock.patch.object(perf, "check_binary_freshness", return_value={"status": "test"}):
                with self.assertRaisesRegex(RuntimeError, "GUI crashed"):
                    perf.main(["--output", str(output)])
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
