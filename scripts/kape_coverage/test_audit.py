"""Synthetic, offline tests for KapeFiles inventory; no KAPE installation needed."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
from audit import AuditError, inventory, main, MAX_DEFINITION_BYTES

HEAD = "454c95aa23cff83f8a568589a6207b53e3b55f8b"


class InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name) / "kape"
        for folder in (".git", "Targets/Apps", "Targets/Compound", "Targets/!Disabled", "Modules/Apps", "Modules/Compound", "Modules/!Disabled"):
            (self.root / folder).mkdir(parents=True)
        (self.root / ".git/HEAD").write_text(HEAD + "\n")

    def target(self, name: str, *, ref: str | None = None, disabled: bool = False, content: str | None = None) -> Path:
        path = self.root / "Targets" / ("!Disabled" if disabled else "Apps") / f"{name}.tkape"
        default_path = ref if ref is not None else "C:\\Users\\%user%\\AppData\\Roaming\\Signal\\"
        path.write_text(content if content is not None else (
            f"Description: test\nId: {name}\nVersion: 1\nTargets:\n"
            f"  - Name: first\n    Path: {default_path}\n"
        ))
        return path

    def module(self, name: str, *, ref: str | None = None, disabled: bool = False) -> Path:
        path = self.root / "Modules" / ("!Disabled" if disabled else "Apps") / f"{name}.mkape"
        path.write_text(
            f"Description: test\nId: {name}\nVersion: 1\n"
            "BinaryUrl: https://invalid.example/download?token=redacted\nProcessors:\n"
            f"  - Executable: {ref or 'del.exe'}\n"
            "    CommandLine: '--secret private-key'\n"
        )
        return path

    def test_enumerates_both_kinds_and_safe_statuses(self) -> None:
        self.target("Signal")
        self.module("External")
        report = inventory(self.root, HEAD)
        self.assertEqual(report["summary"]["targets"], {"total": 1, "enabled": 1, "disabled": 0})
        self.assertEqual(report["summary"]["modules"], {"total": 1, "enabled": 1, "disabled": 0})
        self.assertEqual([r["classification"] for r in report["definitions"]],
                         ["external-execution-not-supported", "acquisition-only"])
        output = json.dumps(report)
        self.assertNotIn("--secret", output)
        self.assertNotIn("private-key", output)
        self.assertNotIn("BinaryUrl", output)
        self.assertNotIn("C:\\\\Users", output)
        self.assertEqual(report, inventory(self.root, HEAD))
        self.assertEqual(len(report["source"]["definition_tree_sha256"]), 64)

    def test_resolves_compounds_and_diagnoses_disabled_cycle_and_missing(self) -> None:
        self.target("Alpha", ref="Bravo.tkape")
        self.target("Bravo", ref="Alpha.tkape")
        self.target("Disabled", disabled=True)
        self.module("Depends", ref="Missing.mkape")
        self.module("Cycle", ref="Cycle.mkape")
        # Replace Alpha's one target with two references, one into disabled.
        self.target("Alpha", content="Id: alpha\nTargets:\n  - Path: Bravo.tkape\n  - Path: Disabled.tkape\n")
        report = inventory(self.root)
        diagnostics = report["diagnostics"]
        self.assertEqual(report["summary"]["diagnostics"],
                         {"cycle": 2, "enabled-references-disabled": 1, "missing-reference": 1})
        self.assertIn(["Targets/Apps/Alpha.tkape", "Targets/Apps/Bravo.tkape"],
                      [d["definitions"][:-1] for d in diagnostics if d["code"] == "cycle"])
        self.assertEqual(next(r for r in report["definitions"] if r["path"].endswith("Alpha.tkape"))["references"],
                         ["Targets/!Disabled/Disabled.tkape", "Targets/Apps/Bravo.tkape"])
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            result = main(["--kape-root", str(self.root), "--strict"])
        self.assertEqual(result, 2)
        self.assertEqual(json.loads(stdout.getvalue()), report)
        self.assertIn("graph diagnostics", stderr.getvalue())

    def test_rejects_ambiguous_basename(self) -> None:
        self.target("Duplicate")
        self.target("Duplicate", disabled=True, content="Id: distinct\nTargets: []\n")
        with self.assertRaisesRegex(AuditError, "ambiguous target basename"):
            inventory(self.root)

    def test_rejects_duplicate_definition_ids(self) -> None:
        self.target("Original")
        self.target("Another", content="Id: Original\nTargets: []\n")
        with self.assertRaisesRegex(AuditError, "duplicate definition Id"):
            inventory(self.root)

    def test_rejects_duplicate_keys_unsafe_yaml_aliases_and_oversize(self) -> None:
        path = self.target("Bad", content="Id: a\nId: b\nTargets: []\n")
        with self.assertRaisesRegex(AuditError, "duplicate"):
            inventory(self.root)
        path.write_text("Id: a\nTargets: !!python/object/apply:os.system ['echo unsafe']\n")
        with self.assertRaisesRegex(AuditError, "invalid YAML"):
            inventory(self.root)
        path.write_text("Id: &loop a\nTargets:\n  - Path: *loop\n")
        with self.assertRaisesRegex(AuditError, "aliases and anchors"):
            inventory(self.root)
        path.write_bytes(b"a" * (MAX_DEFINITION_BYTES + 1))
        with self.assertRaisesRegex(AuditError, "exceeds"):
            inventory(self.root)

    def test_no_symlink_traversal(self) -> None:
        outside = Path(self.directory.name) / "outside.tkape"
        outside.write_text("Id: outside\nTargets: []\n")
        (self.root / "Targets/Apps/escape.tkape").symlink_to(outside)
        with self.assertRaisesRegex(AuditError, "symlink refused"):
            inventory(self.root)

    def test_missing_and_wrong_checkout_revision(self) -> None:
        self.target("Signal")
        with self.assertRaisesRegex(AuditError, "unexpected source revision"):
            inventory(self.root, "0" * 40)
        (self.root / ".git/HEAD").unlink()
        with self.assertRaisesRegex(AuditError, "cannot read"):
            inventory(self.root)

    def test_explicit_stale_or_unreviewed_mapping_refused(self) -> None:
        target = self.target("Signal")
        manifest = Path(self.directory.name) / "martyrdom"
        (manifest / "techniques/known").mkdir(parents=True)
        (manifest / "techniques/known/technique.json").write_text('{"id":"org.martyrdom.chat.signal"}')
        mapping = Path(self.directory.name) / "mappings.json"
        record = {"definition": "Targets/Apps/Signal.tkape",
                  "definition_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                  "technique_id": "org.martyrdom.chat.signal", "scope": "partial",
                  "reviewed_by": "Test reviewer", "evidence": "Synthetic test only"}
        mapping.write_text(json.dumps({"mappings": [record]}))
        report = inventory(self.root, mapping_path=mapping, manifest_root=manifest)
        self.assertEqual(report["summary"]["reviewed_partial_targets"], 1)
        self.assertEqual(report["definitions"][0]["classification"], "partial-native-parser-evidence")
        self.assertEqual(report["definitions"][0]["native_parser_mappings"],
                         [{"scope": "partial", "technique_id": "org.martyrdom.chat.signal"}])
        self.assertNotIn("Synthetic test only", json.dumps(report))
        record["definition_sha256"] = "0" * 64
        mapping.write_text(json.dumps({"mappings": [record]}))
        with self.assertRaisesRegex(AuditError, "changed target"):
            inventory(self.root, mapping_path=mapping, manifest_root=manifest)
        record["definition_sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
        record["scope"] = "full"
        mapping.write_text(json.dumps({"mappings": [record]}))
        with self.assertRaisesRegex(AuditError, "only reviewed partial"):
            inventory(self.root, mapping_path=mapping, manifest_root=manifest)

    def test_bundled_partial_mappings_match_pinned_targets_and_local_workers(self) -> None:
        root = Path(__file__).resolve().parents[2]
        snapshot = json.loads((Path(__file__).parent / "snapshot-454c95aa.json").read_text())
        mappings = json.loads((Path(__file__).parent / "reviewed-mappings.json").read_text())["mappings"]
        targets = {item["path"]: item for item in snapshot["definitions"]
                   if item["kind"] == "target" and item["enabled"]}
        workers = {json.loads(path.read_text())["id"]
                   for path in (root / "techniques").glob("*/technique.json")}
        seen = set()
        for mapping in mappings:
            key = (mapping["definition"], mapping["technique_id"])
            self.assertNotIn(key, seen)
            seen.add(key)
            self.assertIn(mapping["definition"], targets)
            self.assertEqual(mapping["definition_sha256"], targets[mapping["definition"]]["sha256"])
            self.assertEqual(mapping["scope"], "partial")
            self.assertIn(mapping["technique_id"], workers)
            self.assertTrue(mapping["reviewed_by"].strip())
            self.assertTrue(mapping["evidence"].strip())
        self.assertEqual(len(mappings), 19)
        self.assertEqual(len({definition for definition, _ in seen}), 18)

    def test_pinned_snapshot_is_deterministic_and_sanitized(self) -> None:
        snapshot = Path(__file__).parent / "snapshot-454c95aa.json"
        report = json.loads(snapshot.read_text())
        self.assertEqual(report["source"]["git_revision"], HEAD)
        self.assertEqual(report["summary"]["targets"]["total"], 432)
        self.assertEqual(report["summary"]["modules"]["total"], 465)
        self.assertEqual(report["summary"]["diagnostics"]["cycle"], 1)
        self.assertEqual(report["summary"]["diagnostics"]["enabled-references-disabled"], 12)
        self.assertEqual(len(report["definitions"]), 897)
        self.assertFalse(any(record["native_parser_mappings"] for record in report["definitions"]))
        self.assertEqual(json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n", snapshot.read_text())
        digest = hashlib.sha256()
        for definition in report["definitions"]:
            digest.update(definition["path"].encode() + b"\0" + bytes.fromhex(definition["sha256"]))
        self.assertEqual(digest.hexdigest(), report["source"]["definition_tree_sha256"])
        for definition in report["definitions"]:
            self.assertEqual(set(definition), {"path", "sha256", "kind", "id", "version", "enabled",
                                               "entry_count", "references", "compound", "classification",
                                               "native_parser_mappings"})


if __name__ == "__main__":
    unittest.main()
