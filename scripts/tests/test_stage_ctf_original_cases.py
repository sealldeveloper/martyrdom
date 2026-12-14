import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).parents[1]
with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    SPEC = importlib.util.spec_from_file_location("stage_ctf_original_cases", SCRIPTS / "stage_ctf_original_cases.py")
    stage = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(stage)


@unittest.skipUnless(hasattr(os, "O_NOATIME"), "Linux original-file no-atime reads required")
class StagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.original = self.root / "ctfs" / "challenge"
        self.original.mkdir(parents=True)
        (self.original / "original.bin").write_bytes(b"PRIVATE_EVIDENCE_SENTINEL")
        self.destination = self.root / "staging"
        self.case = {"id": "case-1", "name": "Test challenge", "number": "CTF-TEST"}
        self.source = {"id": "source-1", "path": str(self.destination / "challenge"), "status": "queued"}
        self.cases = []
        self.sources = []
        self.posts = []

    def request(self, path, payload=None):
        if payload is not None:
            self.posts.append((path, payload))
            if path == "/cases":
                self.cases.append(self.case)
                return self.case
            self.sources.append(self.source)
            return self.source
        if path == "/cases":
            return self.cases
        if path == "/techniques":
            return {"techniques": [{"id": "org.postmortem.file.type"}]}
        return self.sources

    def apply(self):
        with patch.object(stage, "ROOT", self.root / "ctfs"), patch.object(stage, "STAGING", self.destination), patch.object(stage, "PLANS", [
            ("CTF-TEST", "Test challenge", "challenge", "challenge", ["original.bin"], ["file.type"])
        ]), patch.object(stage, "request", side_effect=self.request):
            return stage.apply()

    def test_verified_copy_and_idempotent_case_admission(self):
        results = self.apply()
        copy = self.destination / "challenge" / "original.bin"
        self.assertEqual(copy.read_bytes(), (self.original / "original.bin").read_bytes())
        self.assertEqual(copy.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(results[0]["originals"]), 1)
        self.assertNotIn("PRIVATE_EVIDENCE_SENTINEL", str(results))
        self.assertEqual(len(self.posts), 2)
        self.apply()
        self.assertEqual(len(self.posts), 2)

    def test_different_existing_copy_not_overwritten(self):
        self.apply()
        copy = self.destination / "challenge" / "original.bin"
        copy.write_bytes(b"different")
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(copy.read_bytes(), b"different")

    def test_original_symlink_rejected(self):
        link = self.original / "link.bin"
        link.symlink_to(self.original / "original.bin")
        with self.assertRaises(OSError):
            stage.original_bytes(link)

    def test_solver_contamination_in_stage_rejected(self):
        self.apply()
        (self.destination / "challenge" / "solver.txt").write_text("not original")
        with self.assertRaises(ValueError):
            self.apply()

    def test_nonprivate_stage_rejected(self):
        self.destination.mkdir(mode=0o755)
        with self.assertRaises(ValueError):
            self.apply()


if __name__ == "__main__":
    unittest.main()
