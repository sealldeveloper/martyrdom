"""Check synthetic GUI fixtures without requiring Python's DuckDB storage version."""

from contextlib import closing
import pathlib
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock

import gui_browser_tree_linux as browser
import gui_os_accounts_linux as accounts


class FixtureVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native-fixture-verifier-")
        self.addCleanup(self.temp.cleanup)
        self.workspace = pathlib.Path(self.temp.name)
        self.seeder = self.workspace / "selected-seeder"

    def control(self, case, sources):
        with closing(sqlite3.connect(self.workspace / "control.sqlite")) as db, db:
            db.execute("CREATE TABLE cases(id TEXT, name TEXT)")
            db.execute("CREATE TABLE data_sources("
                       "id TEXT, case_id TEXT, name TEXT, artifact_count INTEGER, "
                       "file_count INTEGER)")
            db.execute("INSERT INTO cases VALUES (?, ?)", case)
            db.executemany("INSERT INTO data_sources VALUES (?, ?, ?, ?, ?)", sources)

    def test_account_fixture_uses_selected_version_matched_verifier(self):
        self.control((accounts.CASE_ID, "Synthetic indexed OS accounts"), [
            (accounts.SOURCE_A, accounts.CASE_ID, "Alice fixture source", 3, 1),
            (accounts.SOURCE_B, accounts.CASE_ID, "Bob fixture source", 1, 0),
        ])
        with mock.patch.object(accounts.subprocess, "run") as run:
            accounts.check_seed(self.workspace, self.seeder)
        run.assert_called_once_with(
            (str(self.seeder), "--check", str(self.workspace)),
            check=True, capture_output=True, text=True, timeout=60,
        )

    def test_account_fixture_rejects_source_drift_before_verifier(self):
        self.control((accounts.CASE_ID, "Synthetic indexed OS accounts"), [
            (accounts.SOURCE_A, accounts.CASE_ID, "Alice fixture source", 2, 1),
            (accounts.SOURCE_B, accounts.CASE_ID, "Bob fixture source", 1, 0),
        ])
        with mock.patch.object(accounts.subprocess, "run") as run:
            with self.assertRaises(AssertionError):
                accounts.check_seed(self.workspace, self.seeder)
        run.assert_not_called()

    def test_browser_fixture_rejects_failed_index_verifier(self):
        self.control((browser.CASE, "Synthetic indexed browser profiles"), [
            (browser.SOURCE_A, browser.CASE, "Alice browser source", 3, 3),
            (browser.SOURCE_B, browser.CASE, "Bob browser source", 1, 1),
        ])
        with mock.patch.object(browser.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "verifier")) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                browser.check_seed(self.workspace, self.seeder)
        run.assert_called_once_with(
            (str(self.seeder), "--check", str(self.workspace)),
            check=True, capture_output=True, text=True, timeout=60,
        )


if __name__ == "__main__":
    unittest.main()
