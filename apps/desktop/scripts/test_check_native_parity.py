"""Offline, disposable checks for the native parity inventory and release gate."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import check_native_parity as parity


class NativeParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "docs").mkdir()
        self.manifest = self.root / "docs" / "native-gui-status.json"
        # Unit tests must not depend on a separately maintained production
        # inventory or imply that synthetic verification is release evidence.
        self.data = {
            "schemaVersion": 1,
            "releasable": False,
            "features": [
                {"id": identifier, "class": classification,
                 "nativeStatus": "not-started",
                 **{flag: False for flag in parity.PLATFORMS.values()}}
                for identifier, classification in parity.EXPECTED.items()
            ],
        }
        self.save()

    def save(self) -> None:
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")

    def errors(self, *, release: bool = False) -> str:
        self.save()
        return "\n".join(parity.check(self.manifest, release=release))

    def test_fixture_manifest_passes_inventory_but_blocks_release(self) -> None:
        self.assertEqual(parity.check(self.manifest), [])
        problems = "\n".join(parity.check(self.manifest, release=True))
        self.assertIn("case-management", problems)
        self.assertIn("nativeStatus=verified", problems)
        self.assertIn("linuxVerified=true", problems)
        self.assertIn("windowsVerified=true", problems)
        self.assertIn("macosVerified=true", problems)
        self.assertIn("verificationEvidence.linux", problems)
        self.assertIn("releasable=true", problems)
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(parity.main(["--manifest", str(self.manifest)]), 0)
            self.assertEqual(parity.main(["--manifest", str(self.manifest), "--release"]), 1)
        self.assertIn("inventory gate passed", stdout.getvalue())
        self.assertIn("release gate FAILED", stderr.getvalue())

    def test_missing_manifest_fails_closed(self) -> None:
        missing = self.root / "docs" / "absent-inventory.json"
        for release in (False, True):
            with self.subTest(release=release):
                self.assertIn("cannot read valid JSON", "\n".join(parity.check(missing, release=release)))

    def test_malformed_json_schema_and_rows_fail_closed(self) -> None:
        self.manifest.write_text('{"features":[],"features":[]}', encoding="utf-8")
        self.assertIn("duplicate JSON key", "\n".join(parity.check(self.manifest)))
        self.manifest.write_text('{"features": NaN}', encoding="utf-8")
        self.assertIn("non-JSON constant", "\n".join(parity.check(self.manifest)))
        self.data["schemaVersion"] = True
        self.data["releasable"] = "false"
        self.data["features"] = "not rows"
        problems = self.errors()
        self.assertIn("schemaVersion", problems)
        self.assertIn("releasable: expected boolean", problems)
        self.assertIn("features: expected an array", problems)

    def test_missing_duplicate_unknown_rows_and_class_are_rejected(self) -> None:
        self.data["features"].pop()
        problems = self.errors()
        self.assertIn("technique-inventory", problems)
        self.assertIn("expected exactly 25", problems)
        self.data["features"].append(copy.deepcopy(self.data["features"][0]))
        problems = self.errors()
        self.assertIn("duplicate feature ID", problems)
        self.data["features"][-1]["id"] = "fixture-search"
        self.data["features"][0]["class"] = "partial"
        problems = self.errors()
        self.assertIn("unknown/fixture/planned", problems)
        self.assertIn("expected 'live'", problems)

    def test_status_and_booleans_are_strict_and_claims_consistent(self) -> None:
        row = self.data["features"][0]
        row["nativeStatus"] = "shipped"
        row["linuxVerified"] = 1
        row["windowsVerified"] = "false"
        row.pop("macosVerified")
        problems = self.errors()
        self.assertIn("expected one of", problems)
        self.assertIn("linuxVerified: expected boolean", problems)
        self.assertIn("windowsVerified: expected boolean", problems)
        self.assertIn("macosVerified: expected boolean", problems)
        row["nativeStatus"] = "verified"
        row["linuxVerified"] = False
        row["windowsVerified"] = False
        row["macosVerified"] = False
        self.assertIn("verified status requires all three OS", self.errors())
        row["nativeStatus"] = "implemented"
        self.assertNotIn("case-management", self.errors())  # implementation without verification is permitted
        self.data["releasable"] = True
        self.assertIn("release requires nativeStatus=verified", self.errors())
        self.assertIn("release requires linuxVerified=true", self.errors())
        self.assertIn("releasable=true contradicts", self.errors())

    def test_spoofed_flags_and_releasable_true_cannot_pass(self) -> None:
        row = self.data["features"][0]
        row["linuxVerified"] = True
        self.data["releasable"] = True
        problems = self.errors()
        self.assertIn("verified flag needs independent", problems)
        self.assertIn("cannot have verified OS flags", problems)
        self.assertIn("releasable=true contradicts", problems)
        for row in self.data["features"]:
            row["nativeStatus"] = "verified"
            for flag in parity.PLATFORMS.values():
                row[flag] = True
        self.assertIn("verified flag needs independent", self.errors(release=True))

    def test_evidence_path_hash_uniqueness_and_excess_os_validation(self) -> None:
        row = self.data["features"][0]
        row["nativeStatus"] = "implemented"
        row["linuxVerified"] = True
        row["verificationEvidence"] = {
            "linux": {"reference": "../outside", "sha256": "0" * 64},
            "unknown": {"reference": "docs/a", "sha256": "0" * 64},
        }
        problems = self.errors()
        self.assertIn("unknown OS", problems)
        self.assertIn("traversal", problems)
        (self.root / "docs" / "a").write_bytes(b"different")
        row["verificationEvidence"]["linux"] = {"reference": "docs/a", "sha256": "0" * 64}
        self.assertIn("SHA-256 mismatch", self.errors())
        row["verificationEvidence"]["linux"]["sha256"] = "bad"
        self.assertIn("64 lowercase hex", self.errors())
        row["verificationEvidence"]["linux"] = {"reference": "docs/a", "sha256": hashlib.sha256(b"different").hexdigest()}
        row["windowsVerified"] = True
        row["verificationEvidence"]["windows"] = dict(row["verificationEvidence"]["linux"])
        problems = self.errors()
        self.assertIn("reference reused", problems)
        self.assertIn("hash reused", problems)
        row["verificationEvidence"]["windows"]["reference"] = "docs/b"
        (self.root / "docs" / "b").symlink_to(self.root / "docs" / "a")
        self.assertIn("symlink is forbidden", self.errors())
        row["windowsVerified"] = False
        self.assertIn("evidence exists but windowsVerified is not true", self.errors())

    def test_release_passes_only_with_distinct_fixture_artifacts_per_os_and_row(self) -> None:
        self.data["releasable"] = True
        for row in self.data["features"]:
            row["nativeStatus"] = "verified"
            row["verificationEvidence"] = {}
            for os_name, flag_name in parity.PLATFORMS.items():
                row[flag_name] = True
                relative = f"docs/evidence/{row['id']}-{os_name}.txt"
                artifact = self.root / relative
                artifact.parent.mkdir(exist_ok=True)
                content = f"Synthetic disposable test fixture only: {row['id']}/{os_name}\n".encode()
                artifact.write_bytes(content)
                row["verificationEvidence"][os_name] = {
                    "reference": relative, "sha256": hashlib.sha256(content).hexdigest(),
                }
        self.assertEqual(self.errors(), "")
        self.assertEqual(self.errors(release=True), "")
        self.data["features"][0]["verificationEvidence"]["linux"]["reference"] = "docs/evidence/missing"
        self.assertIn("unavailable/unsafe", self.errors(release=True))


if __name__ == "__main__":
    unittest.main()
