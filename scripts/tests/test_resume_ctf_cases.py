import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "resume_ctf_cases", Path(__file__).parents[1] / "resume_ctf_cases.py")
resume = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(resume)


class ResumeCasesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "original").mkdir()
        self.case = {"id": "case-1", "number": "CTF-TEST", "name": "Test challenge"}
        self.source = {"id": "source-1", "path": str(self.root / "original"),
                       "status": "ready", "fileCount": 4, "artifactCount": 2}
        self.posts = []
        self.cases = []
        self.sources = []
        self.available = ["org.postmortem.linux.system"]

    def request(self, path, payload=None):
        if payload is not None:
            self.posts.append((path, payload))
            if path == "/cases":
                self.cases.append(self.case)
                return self.case
            self.sources.append(self.source)
            return {"job": {"id": "job-1"}}
        if path == "/cases":
            return self.cases
        if path == "/techniques":
            return {"techniques": [{"id": item} for item in self.available]}
        if path.endswith("/technique-runs"):
            return []
        return self.sources

    def run_resume(self, apply=False):
        with patch.object(resume, "ROOT", self.root), patch.object(resume, "PLANS", [
            ("CTF-TEST", "Test challenge", "original", ["linux.system"])
        ]), patch.object(resume, "request", side_effect=self.request):
            return resume.resume(apply)

    def test_inspection_never_writes(self):
        self.assertEqual(self.run_resume()[0]["state"], "would-create-case-and-source")
        self.assertEqual(self.posts, [])

    def test_apply_creates_once_then_reuses(self):
        first = self.run_resume(True)
        self.assertEqual(first[0]["sourceId"], "source-1")
        self.assertEqual(len(self.posts), 2)
        self.run_resume(True)
        self.assertEqual(len(self.posts), 2)

    def test_failed_source_not_retried(self):
        self.cases = [self.case]
        self.source["status"] = "failed"
        self.sources = [self.source]
        self.assertEqual(self.run_resume(True)[0]["status"], "failed")
        self.assertEqual(self.posts, [])

    def test_duplicate_cases_fail_closed(self):
        self.cases = [self.case, dict(self.case, id="case-2")]
        self.assertEqual(self.run_resume(True)[0]["state"], "error")
        self.assertEqual(self.posts, [])

    def test_missing_technique_does_not_admit_case(self):
        self.available = []
        self.assertEqual(self.run_resume(True)[0]["state"], "error")
        self.assertEqual(self.posts, [])

    def test_symlink_root_rejected(self):
        (self.root / "original").rmdir()
        (self.root / "original").symlink_to(self.root, target_is_directory=True)
        self.assertEqual(self.run_resume(True)[0]["state"], "error")
        self.assertEqual(self.posts, [])


if __name__ == "__main__":
    unittest.main()
