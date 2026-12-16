"""Synthetic only; opt-in real sandbox conversion never selects CTF evidence."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("vmdk_bridge", Path(__file__).resolve().parents[1] / "convert_vmdk_derived.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


def fixture(path, *, virtual=1024 * 1024, descriptor=None):
    header = bytearray(512)
    header[:4] = b"KDMV"
    struct.pack_into("<IIQQQQIQQQ", header, 4, 3, 0x30001, virtual // 512, 128, 1, 2, 512, 0, 0xffffffffffffffff, 128)
    header[72:77] = b"\x00\x0a\x20\x0d\x0a"
    struct.pack_into("<H", header, 77, 1)
    descriptor = descriptor or f'# Disk DescriptorFile\nversion=1\nCID=12345678\nparentCID=ffffffff\ncreateType="streamOptimized"\nRW {virtual // 512} SPARSE "{path.name}"\n'
    body = descriptor.encode("ascii")
    assert len(body) <= 1024
    directory_bytes = ((((virtual // 512 + 128 * 512 - 1) // (128 * 512)) * 4 + 511) // 512) * 512
    footer = bytearray(header)
    struct.pack_into("<Q", footer, 56, 128)
    marker = struct.pack("<QII", 1, 0, 3) + bytes(496)
    path.write_bytes(header + body + bytes(65536 - 512 - len(body)) + bytes(directory_bytes) + marker + footer + bytes(512))
    path.chmod(0o600)
    return path


class HeaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = fixture(self.root / "input.vmdk")

    def tearDown(self):
        self.temp.cleanup()

    def parse(self):
        fd = os.open(self.source, os.O_RDONLY | os.O_NOATIME)
        try:
            return v.native_header(fd, self.source.name)
        finally:
            os.close(fd)

    def test_observed_dialect_positive_capacity_and_no_private_values(self):
        result = self.parse()
        self.assertEqual(result["virtualBytes"], 1024 * 1024)
        self.assertEqual(result["extentCount"], 1)
        self.assertEqual(result["backingReferences"], 0)
        self.assertNotIn("CID", result)
        self.assertNotIn("descriptor", result)

    def test_malformed_type_flags_compression_size_and_reserved(self):
        original = self.source.read_bytes()
        changes = [(0, b"BAD!"), (4, struct.pack("<I", 2)), (8, struct.pack("<I", 0x30003)), (12, struct.pack("<Q", 0)), (12, struct.pack("<Q", v.VIRTUAL_MAX // 512 + 1)), (20, struct.pack("<Q", 64)), (28, struct.pack("<Q", 2)), (36, struct.pack("<Q", 129)), (44, struct.pack("<I", 1024)), (48, struct.pack("<Q", 1)), (56, struct.pack("<Q", 0)), (77, b"\0\0"), (80, b"x")]
        for at, replacement in changes:
            with self.subTest(offset=at):
                data = bytearray(original)
                data[at:at + len(replacement)] = replacement
                self.source.write_bytes(data)
                with self.assertRaises(v.BridgeError):
                    self.parse()
        self.source.write_bytes(original[:511])
        with self.assertRaises(v.BridgeError):
            self.parse()

    def test_external_backing_protocol_multiple_unknown_duplicate_rejected(self):
        base = 'version=1\nCID=12345678\nparentCID=ffffffff\ncreateType="streamOptimized"\nRW 2048 SPARSE "input.vmdk"\n'
        bad = [base.replace("ffffffff", "12345678"), base + 'parentFileNameHint="private-name"\n', base.replace('"input.vmdk"', '"../private"'), base.replace('"input.vmdk"', '"https:private"'), base + 'RW 2048 SPARSE "input.vmdk"\n', base + 'unknown="private-body"\n', base + 'CID=12345678\n', base.replace("2048", "2049"), base.replace("streamOptimized", "monolithicSparse")]
        for descriptor in bad:
            with self.subTest(case=bad.index(descriptor)):
                fixture(self.source, descriptor=descriptor)
                with self.assertRaises(v.BridgeError) as error:
                    self.parse()
                self.assertNotIn("private", str(error.exception))

    def test_nonterminal_nul_descriptor_and_physical_bound(self):
        data = bytearray(self.source.read_bytes())
        data[1000:1002] = b"\0x"
        self.source.write_bytes(data)
        with self.assertRaises(v.BridgeError):
            self.parse()
        fixture(self.source)
        with mock.patch.object(v, "INPUT_MAX", 1):
            with self.assertRaises(v.BridgeError):
                self.parse()

    def test_rdonly_grain_padded_capacity_and_explicit_inert_ddb_fields(self):
        descriptor = 'version=1\nCID=12345678\nparentCID=ffffffff\ncreateType="streamOptimized"\nRDONLY 2030 SPARSE "input.vmdk"\n'
        descriptor += ''.join(f'{key}="123"\n' for key in ("ddb.geometry.biosCylinders", "ddb.geometry.biosHeads", "ddb.geometry.biosSectors"))
        descriptor += ''.join(f'{key}="01234567-89ab-cdef-0123-456789abcdef"\n' for key in ("ddb.uuid.image", "ddb.uuid.parent", "ddb.uuid.modification", "ddb.uuid.parentmodification"))
        descriptor += 'ddb.comment=""\n'
        fixture(self.source, descriptor=descriptor)
        result = self.parse()
        self.assertEqual(result["extentAccess"], "RDONLY")
        self.assertEqual(result["headerCapacitySectors"], 2048)
        self.assertEqual(result["descriptorCapacitySectors"], 2030)
        self.assertEqual(result["paddingSectors"], 18)
        self.assertEqual(result["paddingBytes"], 9216)
        self.assertEqual(result["virtualBytes"], 1048576)
        self.assertTrue(result["footerChecked"])
        self.assertEqual(result["footerBytesRead"], 1536)

    def test_bad_descriptor_padding_inert_shapes_and_raw_critical_tokens(self):
        base = 'version=1\nCID=12345678\nparentCID=ffffffff\ncreateType="streamOptimized"\nRDONLY 2030 SPARSE "input.vmdk"\n'
        invalid = [base.replace("2030", "1920"), base.replace("2030", "0"), base.replace("2030", "2049"), base.replace("RDONLY", "NOACCESS"), base + 'ddb.geometry.biosHeads="+1"\n', base + 'ddb.geometry.biosSectors="18446744073709551616"\n', base + 'ddb.uuid.image="not-a-uuid"\n', base + 'ddb.uuid.parentmodification="0123456789abcdef0123456789abcdef"\n', base + 'ddb.comment="nonempty"\n', base + 'ddb.geometry.biosUnknown="1"\n', base + '# parentFileNameHint="private"\n', base + 'ddb.adapterType="parentFileNameHint"\n', '# createType="wrong"\n' + base, '# CID=11111111\n' + base, base + '# parentCID=11111111\n', base + 'ddb.adapterType="CID"\n']
        for index, descriptor in enumerate(invalid):
            with self.subTest(case=index):
                fixture(self.source, descriptor=descriptor)
                with self.assertRaises(v.BridgeError):
                    self.parse()

    def test_footer_markers_all_header_fields_and_directory_window_bounds(self):
        original = self.source.read_bytes()
        marker = len(original) - 1536
        footer = marker + 512
        changes = [(marker, b"\x02"), (marker + 12, b"\x02"), (marker + 16, b"x"), (len(original) - 1, b"x"), (footer + 8, struct.pack("<I", 1)), (footer + 12, struct.pack("<Q", 2049)), (footer + 100, b"x"), (footer + 56, struct.pack("<Q", 0)), (footer + 56, struct.pack("<Q", 0xffffffffffffffff)), (footer + 56, struct.pack("<Q", marker // 512))]
        for at, replacement in changes:
            with self.subTest(offset=at):
                data = bytearray(original)
                data[at:at + len(replacement)] = replacement
                self.source.write_bytes(data)
                with self.assertRaises(v.BridgeError):
                    self.parse()
        data = bytearray(original)
        # Matching large capacities still fail when the declared directory table
        # cannot fit before the footer in this deliberately small physical file.
        for at in (12, footer + 12):
            struct.pack_into("<Q", data, at, v.VIRTUAL_MAX // 512)
        self.source.write_bytes(data)
        with self.assertRaises(v.BridgeError):
            self.parse()
        self.source.write_bytes(original[:-512])
        with self.assertRaises(v.BridgeError):
            self.parse()

    def test_deadline_and_byte_bound(self):
        fd = os.open(self.source, os.O_RDONLY | os.O_NOATIME)
        try:
            with self.assertRaises(v.BridgeError):
                v.stream(fd, 100, float("inf"))
            with self.assertRaises(v.BridgeError):
                v.stream(fd, v.INPUT_MAX, 0)
        finally:
            os.close(fd)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "units").mkdir(mode=0o700)
        self.generation = "e" * 32
        v.write_new_json(self.root / "workflow.json", {"schemaVersion": 1, "caseId": "CASE", "sourceId": "SOURCE", "generation": self.generation, "state": "active"})
        self.slice = f"/user.slice/user-{os.geteuid()}.slice/user@{os.geteuid()}.service/app.slice"
        self.slice_patch = mock.patch.object(v, "app_slice", return_value=self.slice)
        self.slice_patch.start()
        self.addCleanup(self.slice_patch.stop)

    def tearDown(self):
        self.temp.cleanup()

    def test_unit_intent_exists_before_probe_and_converter_launch_and_cleanup(self):
        seen = []
        def capture(argv, timeout, cleanup=None):
            entries = list((self.root / "units").iterdir())
            self.assertEqual(len(entries), 1)
            value = v.private_json(entries[0])
            self.assertEqual(value["caseId"], "CASE")
            self.assertIn("--unit=" + value["unit"], argv)
            self.assertTrue(callable(cleanup))
            self.assertIn("--property=MemoryMax=1073741824", argv)
            self.assertIn("--property=LimitFSIZE=1048576", argv)
            seen.append(value["unit"])
            return 0, json.dumps({"verified": True, "limits": {"controlGroup": value["controlGroup"]}}).encode(), {"stdoutBytes": 17, "stderrBytes": 0}
        with mock.patch.object(v.q, "_capture", side_effect=capture), mock.patch.object(v, "stop_unit") as stop:
            for mode in ("probe", "convert"):
                v.run_unit(self.root, "CASE", "SOURCE", mode, self.root / "input", self.root / "out", 1024 * 1024, "input.vmdk")
            self.assertEqual(stop.call_count, 2)
        self.assertEqual(len(set(seen)), 2)
        self.assertEqual(list((self.root / "units").iterdir()), [])

    def test_capture_failure_and_cancel_keep_intent_if_cleanup_unverified(self):
        for failure in (v.q.BridgeError("pipe deadline"), KeyboardInterrupt()):
            with mock.patch.object(v.q, "_capture", side_effect=failure), mock.patch.object(v, "stop_unit", side_effect=v.BridgeError("not stopped")):
                with self.assertRaises(v.BridgeError):
                    v.run_unit(self.root, "CASE", "SOURCE", "probe", self.root / "in", self.root / "out", 1024, "input.vmdk")
            self.assertTrue(list((self.root / "units").iterdir()))
            with mock.patch.object(v, "stop_unit"):
                v.recover_units(self.root, "CASE", "SOURCE")

    def test_recovery_exact_scope_no_foreign_units_and_invalid_intent(self):
        token = "a" * 32
        path = self.root / "units" / (token + ".json")
        v.write_new_json(path, {"caseId": "OTHER", "sourceId": "SOURCE", "unit": "postmortem-vmdk-" + token + ".service", "controlGroup": self.slice + "/postmortem-vmdk-" + token + ".service"})
        with mock.patch.object(v, "stop_unit") as stop:
            with self.assertRaises(v.BridgeError):
                v.recover_units(self.root, "CASE", "SOURCE")
            stop.assert_not_called()
        path.unlink()
        path.symlink_to(self.root / "missing")
        with self.assertRaises(v.BridgeError):
            v.recover_units(self.root, "CASE", "SOURCE")

    def test_inactive_but_populated_cgroup_retains_journal_until_actual_empty(self):
        token = "b" * 32
        unit = "postmortem-vmdk-" + token + ".service"
        group = self.slice + "/" + unit
        journal = self.root / "units" / (token + ".json")
        v.write_new_json(journal, {"caseId": "CASE", "sourceId": "SOURCE", "unit": unit, "controlGroup": group})
        fake = self.root / "synthetic-cgroup"
        fake.mkdir()
        (fake / "cgroup.events").write_text("populated 1\nfrozen 0\n")
        (fake / "cgroup.procs").write_text("123\n")
        data = f"ActiveState=inactive\nLoadState=loaded\nControlGroup={group}\n".encode()
        with mock.patch.object(v, "group_path", return_value=fake), mock.patch.object(v.subprocess, "run"), mock.patch.object(v.q, "_capture", return_value=(0, data, {})):
            with self.assertRaises(v.BridgeError):
                v.recover_units(self.root, "CASE", "SOURCE")
            self.assertTrue(journal.exists())
            (fake / "cgroup.events").write_text("populated 0\nfrozen 0\n")
            (fake / "cgroup.procs").write_text("")
            v.recover_units(self.root, "CASE", "SOURCE")
            self.assertFalse(journal.exists())

    def test_empty_service_output_is_static_failure(self):
        args = ["bridge", "--_service", "probe", "postmortem-vmdk-" + "b" * 32 + ".service", "in", "out", "1024", "input.vmdk", self.slice + "/synthetic", str(self.root), "CASE", "SOURCE", self.generation]
        with mock.patch.object(v.sys, "argv", args), mock.patch.object(v, "registered_service"), mock.patch.object(v, "service_limits", return_value={}), mock.patch.object(v.q, "_capture", return_value=(0, b"", {})):
            with self.assertRaises(v.BridgeError):
                v.main()

    def test_registered_active_service_requires_exact_pending_own_journal(self):
        unit = "postmortem-vmdk-" + "f" * 32 + ".service"
        group = self.slice + "/" + unit
        journal = self.root / "units" / ("f" * 32 + ".json")
        v.write_new_json(journal, {"caseId": "CASE", "sourceId": "SOURCE", "unit": unit, "controlGroup": group})
        v.registered_service(self.root, "CASE", "SOURCE", self.generation, unit, group)
        journal.unlink()
        with self.assertRaises(FileNotFoundError):
            v.registered_service(self.root, "CASE", "SOURCE", self.generation, unit, group)
        v.write_new_json(journal, {"caseId": "CASE", "sourceId": "OTHER", "unit": unit, "controlGroup": group})
        with self.assertRaises(v.BridgeError):
            v.registered_service(self.root, "CASE", "SOURCE", self.generation, unit, group)
        self.assertTrue(journal.exists(), "failed service gate must not clear a journal")

    def test_sandbox_fixed_format_single_writable_file_no_host_home(self):
        argv = v.sandbox_args(Path("/synthetic/in"), Path("/synthetic/out"))
        self.assertEqual(argv.count("--bind"), 1)
        self.assertIn("--unshare-all", argv)
        self.assertIn("--disable-userns", argv)
        self.assertIn("--cap-drop", argv)
        self.assertNotIn("--dev", argv)
        self.assertNotIn("--share-net", argv)


class WorkflowFenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = self.base / "workspace"
        self.root.mkdir(mode=0o700)
        (self.root / "workflow.lock").touch(mode=0o600)
        self.generation = "c" * 32
        self.intent()

    def tearDown(self):
        self.temp.cleanup()

    def intent(self):
        v.write_new_json(self.root / "workflow.json", {"schemaVersion": 1, "caseId": "CASE", "sourceId": "SOURCE", "generation": self.generation, "state": "active"})

    def test_busy_lock_refuses_recovery_and_generation_check_precedes_all_writes(self):
        with v.workflow_lock(self.root, "CASE", "SOURCE", self.generation):
            with self.assertRaises(v.BridgeError):
                v.recover_workflow(self.root, "CASE", "SOURCE")
        self.assertTrue((self.root / "workflow.json").exists())
        before = set(self.root.iterdir())
        with self.assertRaises(v.BridgeError):
            v.run_workflow(self.base / "missing.vmdk", self.root, "CASE", "SOURCE", "d" * 32)
        self.assertEqual(set(self.root.iterdir()), before)
        v.recover_workflow(self.root, "CASE", "SOURCE")
        with self.assertRaises(FileNotFoundError):
            v.run_workflow(self.base / "missing.vmdk", self.root, "CASE", "SOURCE", self.generation)
        self.assertEqual(set(p.name for p in self.root.iterdir()), {"workflow.lock"})

    def test_recovery_durably_cancels_before_inner_cleanup_failure(self):
        units = self.root / "units"
        units.mkdir(mode=0o700)
        (units / "invalid").write_text("invalid")
        with self.assertRaises(v.BridgeError):
            v.recover_workflow(self.root, "CASE", "SOURCE")
        self.assertEqual(v.private_json(self.root / "workflow.json")["state"], "cancelled")
        with self.assertRaises(v.BridgeError):
            v.run_workflow(self.base / "missing", self.root, "CASE", "SOURCE", self.generation)
        self.assertTrue((units / "invalid").exists())

    def orphan(self, phase, prelock=False):
        # A tiny owner process launches a cooperative wrapper then EXITS. The
        # independent test process represents the restarted API, without stale
        # PID signals. The orphan's finite release handshake owns no real data.
        ready, release, done = [self.base / (phase + suffix) for suffix in (".ready", ".release", ".done")]
        code = '''import importlib.util, pathlib, sys, time
spec=importlib.util.spec_from_file_location("v",sys.argv[1]);v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
root,ready,release,done=map(pathlib.Path,sys.argv[2:6]);generation=sys.argv[6];prelock=sys.argv[7]=="1"
def wait():
 deadline=time.monotonic()+5
 while not release.exists() and time.monotonic()<deadline:time.sleep(.01)
try:
 if prelock:ready.touch();wait()
 with v.workflow_lock(root,"CASE","SOURCE",generation):
  if not prelock:ready.touch();wait()
  # All post-death workspace operations would be inside this same lifetime lock.
except (v.BridgeError,FileNotFoundError):pass
finally:done.touch()
'''
        argv = ["/usr/bin/python3", "-I", "-S", "-c", code, str(Path(v.__file__).resolve()), str(self.root), str(ready), str(release), str(done), self.generation, "1" if prelock else "0"]
        owner = "import subprocess,sys;subprocess.Popen(sys.argv[1:],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True)"
        completed = subprocess.run(["/usr/bin/python3", "-I", "-S", "-c", owner, *argv], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
        self.assertEqual(completed.returncode, 0)
        import time
        deadline = time.monotonic() + 3
        while not ready.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)
        return release, done

    def finish(self, release, done):
        import time
        release.touch()
        deadline = time.monotonic() + 3
        while not done.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.01)

    def test_api_owner_death_during_copy_hash_publication_keeps_whole_fence(self):
        for phase in ("copy", "hash", "publication"):
            release, done = self.orphan(phase)
            try:
                with self.assertRaises(v.BridgeError):
                    v.recover_workflow(self.root, "CASE", "SOURCE")
                self.assertEqual(v.private_json(self.root / "workflow.json")["state"], "active")
            finally:
                self.finish(release, done)
            v.recover_workflow(self.root, "CASE", "SOURCE")
            self.assertFalse((self.root / "workflow.json").exists())
            if phase != "publication":
                self.intent()

    def test_deferred_systemd_registration_after_recovery_and_replacement_generation_is_inert(self):
        units = self.root / "units"
        units.mkdir(mode=0o700)
        unit = "postmortem-vmdk-" + "a" * 32 + ".service"
        group = f"/user.slice/user-{os.geteuid()}.slice/user@{os.geteuid()}.service/app.slice/" + unit
        v.write_new_json(units / ("a" * 32 + ".json"), {"caseId": "CASE", "sourceId": "SOURCE", "unit": unit, "controlGroup": group})
        # The generated launcher arguments are paused before registration; the
        # old wrapper has died/released its flock. Recovery stops the then-unknown
        # unit and clears its journal, then a DIFFERENT workflow is installed.
        old = ["bridge", "--_service", "convert", unit, "/synthetic/input", "/synthetic/output", "1024", "input.vmdk", group, str(self.root), "CASE", "SOURCE", self.generation]
        with mock.patch.object(v, "stop_unit"):
            v.recover_workflow(self.root, "CASE", "SOURCE")
        self.generation = "d" * 32
        self.intent()
        with mock.patch.object(v.sys, "argv", old), mock.patch.object(v, "service_limits") as limits, mock.patch.object(v, "sandbox_args") as sandbox, mock.patch.object(v.q, "_capture") as capture:
            with self.assertRaises(v.BridgeError):
                v.main()  # deferred service is registered NOW, but cannot act
            limits.assert_not_called()
            sandbox.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(v.private_json(self.root / "workflow.json")["generation"], self.generation)
        self.assertEqual(list(units.iterdir()), [])

    def test_late_prelock_orphan_cannot_launch_or_publish_after_startup_recovery(self):
        release, done = self.orphan("late", prelock=True)
        try:
            v.recover_workflow(self.root, "CASE", "SOURCE")
            self.assertFalse((self.root / "workflow.json").exists())
        finally:
            self.finish(release, done)
        self.assertEqual(set(p.name for p in self.root.iterdir()), {"workflow.lock"})


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.source = fixture(self.directory / "input.vmdk")
        self.root = self.directory / "representation"
        self.root.mkdir(mode=0o700)
        (self.root / "units").mkdir(mode=0o700)
        self.expected = bytes(range(256)) * 4096

    def tearDown(self):
        self.temp.cleanup()

    def unit(self, root, case, source, mode, staged, output, virtual, name):
        self.assertNotEqual(staged, self.source)
        if mode == "convert":
            with output.open("r+b") as file:
                file.write(self.expected)
        return {"verified": True}

    def patches(self):
        stack = __import__("contextlib").ExitStack()
        stack.enter_context(mock.patch.object(v.q, "_tools", return_value={"synthetic": True}))
        stack.enter_context(mock.patch.object(v, "helpers", return_value={"synthetic": True}))
        stack.enter_context(mock.patch.object(v, "run_unit", side_effect=self.unit))
        return stack

    def test_full_nonzero_bytes_hash_original_unchanged_private_publication(self):
        before = self.source.stat()
        with self.patches():
            result = v.convert(self.source, self.root, "CASE", "SOURCE")
        self.assertEqual((self.root / "disk.raw").read_bytes(), self.expected)
        self.assertEqual(result["rawSha256"], hashlib.sha256(self.expected).hexdigest())
        self.assertEqual(result["sourceSha256"], result["stagedSha256"])
        self.assertEqual(result["fixedArguments"], ["convert", "-n", "-f", "vmdk", "-O", "raw", "/in/source", "/out/raw"])
        self.assertEqual(self.source.stat(), before)
        self.assertEqual((self.root / "disk.raw").stat().st_mode & 0o777, 0o600)
        self.assertEqual(v.private_json(self.root / "manifest.json")["sourceId"], "SOURCE")
        with self.patches():
            with self.assertRaises(v.BridgeError):
                v.convert(self.source, self.root, "CASE", "SOURCE")

    def test_failure_no_partial_publish_and_no_source_change(self):
        before = self.source.stat()
        for failure in (v.BridgeError("converter failed"), KeyboardInterrupt()):
            with self.patches(), mock.patch.object(v, "run_unit", side_effect=failure):
                with self.assertRaises((v.BridgeError, KeyboardInterrupt)):
                    v.convert(self.source, self.root, "CASE", "SOURCE")
            self.assertFalse((self.root / "disk.raw").exists())
            self.assertFalse((self.root / "manifest.json").exists())
            self.assertEqual(self.source.stat(), before)

    def test_manifest_last_failure_cleans_only_owned_raw(self):
        original = v.s._publish
        def publish(parent, temporary, target):
            if target == "manifest.json":
                raise OSError("synthetic publication failure")
            original(parent, temporary, target)
        with self.patches(), mock.patch.object(v.s, "_publish", side_effect=publish):
            with self.assertRaises(OSError):
                v.convert(self.source, self.root, "CASE", "SOURCE")
        self.assertFalse((self.root / "disk.raw").exists())
        self.assertFalse((self.root / "manifest.json").exists())

    def test_symlink_and_existing_destination_refused(self):
        (self.root / "disk.raw").symlink_to(self.source)
        with self.patches():
            with self.assertRaises(v.BridgeError):
                v.convert(self.source, self.root, "CASE", "SOURCE")
        self.assertTrue((self.root / "disk.raw").is_symlink())
        self.assertTrue(self.source.exists())


@unittest.skipUnless(os.environ.get("POSTMORTEM_VMDK_SANDBOX_TEST") == "1", "explicit synthetic sandbox opt-in required")
class ActualConversionTests(unittest.TestCase):
    def test_actual_nonzero_streamoptimized_full_raw_parity(self):
        # Parent-only execution, TWO actual supported-footer conversions. The
        # installed QEMU generator emits a legacy finite-GD shape, normalized
        # ONLY in these new temp fixtures by the bounded shared test utility.
        # A second variant changes only its reserved synthetic descriptor.
        import re
        fixture_spec = importlib.util.spec_from_file_location("vmdk_fixture", Path(__file__).with_name("vmdk_fixture.py"))
        fixtures = importlib.util.module_from_spec(fixture_spec)
        fixture_spec.loader.exec_module(fixtures)
        expected = bytes(range(256)) * 8192
        expected_hash = hashlib.sha256(expected).hexdigest()  # independent known guest bytes
        for variant in ("constructed-footer-rw", "rdonly-rounded-ddb"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                (base / "legacy").mkdir(mode=0o700)
                (base / "supported").mkdir(mode=0o700)
                plain, legacy, source, root = base / "known.raw", base / "legacy/synthetic.vmdk", base / "supported/synthetic.vmdk", base / "representation"
                plain.write_bytes(expected)
                root.mkdir(mode=0o700)
                (root / "units").mkdir(mode=0o700)
                created = subprocess.run(["/usr/bin/qemu-img", "convert", "-f", "raw", "-O", "vmdk", "-o", "subformat=streamOptimized", str(plain), str(legacy)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                self.assertEqual(created.returncode, 0)
                legacy.chmod(0o600)
                normalized = fixtures.build_supported_stream(legacy, source, plain)
                self.assertTrue(normalized["originalPayloadUnchanged"])
                self.assertEqual(normalized["knownRawSha256"], expected_hash)
                source.chmod(0o600)
                fd = os.open(source, os.O_RDWR | os.O_NOFOLLOW | os.O_NOATIME)
                try:
                    initial = v.native_header(fd, source.name)
                    self.assertEqual(initial["extentAccess"], "RW")
                    self.assertEqual(initial["virtualBytes"], len(expected))
                    if variant == "rdonly-rounded-ddb":
                        before_image = os.pread(fd, os.fstat(fd).st_size, 0)
                        header = before_image[:512]
                        capacity, grain, descriptor_at, descriptor_sectors = struct.unpack_from("<QQQQ", header, 12)
                        self.assertGreater(capacity, 1)
                        self.assertEqual(capacity % grain, 0)
                        start, length = descriptor_at * 512, descriptor_sectors * 512
                        self.assertLessEqual(length, v.DESCRIPTOR_MAX)
                        descriptor = before_image[start:start + length].split(b"\0", 1)[0].decode("ascii")
                        line = re.compile(r'^RW ([0-9]+) SPARSE "synthetic\.vmdk"[ \t]*$', re.MULTILINE)
                        match = line.search(descriptor)
                        self.assertIsNotNone(match)
                        self.assertEqual(int(match[1]), capacity)
                        descriptor, count = line.subn(f'RDONLY {capacity - 1} SPARSE "synthetic.vmdk"', descriptor)
                        self.assertEqual(count, 1)
                        inert = {"ddb.geometry.biosCylinders": "1", "ddb.geometry.biosHeads": "1", "ddb.geometry.biosSectors": "63", "ddb.uuid.image": "01234567-89ab-cdef-0123-456789abcdef", "ddb.uuid.parent": "00000000-0000-0000-0000-000000000000", "ddb.uuid.modification": "11111111-2222-3333-4444-555555555555", "ddb.uuid.parentmodification": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "ddb.comment": ""}
                        for key, value in inert.items():
                            self.assertIsNone(re.search(r'^' + re.escape(key) + r'\s*=', descriptor, re.MULTILINE))
                            descriptor += f'\n{key}="{value}"\n'
                        encoded = descriptor.encode("ascii")
                        self.assertLessEqual(len(encoded), length)
                        self.assertEqual(os.pwrite(fd, encoded.ljust(length, b"\0"), start), length)
                        os.fsync(fd)
                        after_image = os.pread(fd, len(before_image), 0)
                        self.assertEqual(os.fstat(fd).st_size, len(before_image))
                        self.assertEqual(after_image[:start], before_image[:start])
                        self.assertEqual(after_image[start + length:], before_image[start + length:], "allocated graph and footer MUST remain untouched")
                        checked = v.native_header(fd, source.name)
                        self.assertEqual(checked["extentAccess"], "RDONLY")
                        self.assertEqual(checked["paddingSectors"], 1)
                        self.assertEqual(checked["descriptorCapacitySectors"], capacity - 1)
                        self.assertEqual(checked["virtualBytes"], len(expected))
                        self.assertTrue(checked["footerChecked"])
                finally:
                    os.close(fd)
                before = source.stat()
                generation = "1" * 32
                (root / "workflow.lock").touch(mode=0o600)
                v.write_new_json(root / "workflow.json", {"schemaVersion": 1, "caseId": "SYNTHETIC", "sourceId": "SOURCE", "generation": generation, "state": "active"})
                result = v.run_workflow(source, root, "SYNTHETIC", "SOURCE", generation)
                self.assertTrue((root / "workflow.json").exists(), "wrapper cannot clear own lifetime fence")
                v.recover_workflow(root, "SYNTHETIC", "SOURCE")
                self.assertEqual((root / "disk.raw").read_bytes(), expected)
                self.assertEqual(result["rawSha256"], expected_hash)
                self.assertEqual(result["nativeHeader"]["extentAccess"], "RW" if variant == "constructed-footer-rw" else "RDONLY")
                self.assertEqual(result["nativeHeader"]["paddingSectors"], 0 if variant == "constructed-footer-rw" else 1)
                self.assertTrue(result["nativeHeader"]["footerChecked"])
                self.assertEqual(source.stat(), before)
                self.assertTrue(result["probe"]["verified"])
                self.assertTrue(result["execution"]["verified"])


if __name__ == "__main__":
    unittest.main()
