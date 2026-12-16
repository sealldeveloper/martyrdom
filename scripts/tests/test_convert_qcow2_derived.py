import hashlib
import importlib.util
import json
import os
import select
import signal
from pathlib import Path
import struct
import sys
import tempfile
import time
import threading
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("qcow_bridge", Path(__file__).resolve().parents[1] / "convert_qcow2_derived.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


def expected_allocated_raw():
    # Expected guest bytes are specified independently of QCOW metadata offsets.
    first_cluster = bytes(range(256)) * 256
    return first_cluster + bytes(1048576 - len(first_cluster))


def fixture(path, version=3, declared=112, allocated=False):
    """Synthetic 1MiB guest, either empty or with one allocated nonzero cluster."""
    cluster = 65536
    clusters = 6 if allocated else 4
    data = bytearray(cluster * clusters)
    data[:4] = b"QFI\xfb"
    for offset, value in ((4, version), (20, 16), (32, 0), (36, 1), (56, 1), (60, 0)):
        struct.pack_into(">I", data, offset, value)
    for offset, value in ((8, 0), (24, 1048576), (40, cluster * 3), (48, cluster), (64, 0)):
        struct.pack_into(">Q", data, offset, value)
    if version == 3:
        struct.pack_into(">I", data, 96, 4)
        struct.pack_into(">I", data, 100, declared)
    # One refcount block accounts for every allocated metadata/data cluster.
    struct.pack_into(">Q", data, cluster, cluster * 2)
    for index in range(clusters):
        struct.pack_into(">H", data, cluster * 2 + index * 2, 1)
    if allocated:
        copied = 1 << 63
        struct.pack_into(">Q", data, cluster * 3, copied | (cluster * 4))  # L1 -> L2
        struct.pack_into(">Q", data, cluster * 4, copied | (cluster * 5))  # L2 -> guest data
        data[cluster * 5:cluster * 6] = bytes(range(256)) * 256
    path.write_bytes(data)
    path.chmod(0o600)


@unittest.skipUnless(sys.platform == "linux", "Linux-only explicit image bridge")
class HeaderAndWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "synthetic.qcow2"
        fixture(self.source)
        self.dest = self.root / "private" / "derived.raw"
        self.manifest = self.root / "report" / "manifest.json"

    def header(self):
        fd = os.open(self.source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME)
        try:
            return bridge.native_header(fd)
        finally:
            os.close(fd)

    def test_entire_declared_header_is_read_exactly_and_metadata_preserved(self):
        before = bridge.staging._snapshot(self.source.stat())
        read = os.pread
        calls = []
        def record(fd, length, offset):
            calls.append((length, offset))
            return read(fd, length, offset)
        with mock.patch.object(bridge.os, "pread", side_effect=record):
            result = self.header()
        self.assertEqual(result["headerBytesRead"], 112)
        self.assertEqual(sum(n for n, _ in calls), 112)
        self.assertEqual(result["virtualBytes"], 1048576)
        self.assertEqual(bridge.staging._snapshot(self.source.stat()), before)
        fixture(self.source, version=2)
        self.assertEqual(self.header()["headerBytesRead"], 72)

    def test_rejects_backing_encryption_snapshots_flags_and_header_extensions(self):
        mutations = [(8, ">Q", 200), (16, ">I", 1), (32, ">I", 1), (60, ">I", 1),
                     (72, ">Q", 4), (72, ">Q", 1), (80, ">Q", 1), (88, ">Q", 1),
                     (96, ">I", 5), (100, ">I", 8192), (100, ">I", 120), (104, ">B", 1),
                     (4, ">I", 1), (24, ">Q", bridge.VIRTUAL_MAX + 512), (24, ">Q", 0), (24, ">Q", 513), (20, ">I", 8)]
        for offset, kind, value in mutations:
            with self.subTest(offset=offset, value=value):
                fixture(self.source)
                with self.source.open("r+b") as stream:
                    stream.seek(offset)
                    stream.write(struct.pack(kind, value))
                with self.assertRaises(bridge.BridgeError):
                    self.header()
        self.source.write_bytes(b"not a QCOW")
        with self.assertRaises(bridge.BridgeError):
            self.header()
        fixture(self.source)
        os.truncate(self.source, 108)
        with self.assertRaises(bridge.BridgeError):
            self.header()

    def test_missing_resource_prerequisite_never_stages_or_converts(self):
        with mock.patch.object(bridge, "_tools", return_value={}), mock.patch.object(bridge, "_helpers", return_value={}), \
             mock.patch.object(bridge, "capability_probe", side_effect=bridge.BridgeError("unavailable")), \
             mock.patch.object(bridge.staging, "stage_file") as stage:
            with self.assertRaises(bridge.BridgeError):
                bridge.convert(self.source, self.dest, self.manifest)
        stage.assert_not_called()
        self.assertFalse(self.dest.exists())

    def test_input_bound_and_symlink_refuse_before_staging(self):
        for scenario in ("bound", "symlink"):
            with self.subTest(scenario=scenario), mock.patch.object(bridge, "_tools", return_value={}), \
                 mock.patch.object(bridge, "_helpers", return_value={}), mock.patch.object(bridge, "capability_probe", return_value={}), \
                 mock.patch.object(bridge.staging, "stage_file") as stage:
                source = self.source
                if scenario == "symlink":
                    source = self.root / "link.qcow2"
                    source.symlink_to(self.source)
                with mock.patch.object(bridge, "INPUT_MAX", 2 if scenario == "bound" else 256 * 1024 * 1024):
                    with self.assertRaises((bridge.staging.StagingError, OSError)):
                        bridge.convert(source, self.dest, self.manifest)
                stage.assert_not_called()

    def test_untrusted_tool_path_is_rejected(self):
        with self.assertRaises(bridge.BridgeError):
            bridge._trusted(self.source)

    def fake_conversion(self, mode, source, output, virtual):
        self.assertEqual(mode, "convert")
        self.assertNotEqual(Path(source), self.source)
        self.assertEqual(virtual, 1048576)
        return {"syntheticMock": True}

    def mocked(self, action):
        with mock.patch.object(bridge, "_tools", return_value={}), mock.patch.object(bridge, "_helpers", return_value={}), \
             mock.patch.object(bridge, "capability_probe", return_value={"syntheticMock": True}), \
             mock.patch.object(bridge, "_run_unit", side_effect=action):
            return bridge.convert(self.source, self.dest, self.manifest)

    def test_publication_exact_size_hash_nooverwrite_and_original_stable(self):
        before = bridge.staging._snapshot(self.source.stat())
        result = self.mocked(self.fake_conversion)
        self.assertEqual(result["rawBytes"], 1048576)
        self.assertEqual(result["rawSha256"], hashlib.sha256(bytes(1048576)).hexdigest())
        self.assertEqual(bridge.staging._snapshot(self.source.stat()), before)
        self.assertEqual(json.loads(self.manifest.read_text())["rawSha256"], result["rawSha256"])
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)
        before_inode = self.dest.stat().st_ino
        with self.assertRaises(bridge.BridgeError):
            self.mocked(self.fake_conversion)
        self.assertEqual(self.dest.stat().st_ino, before_inode)

    def test_wrong_output_size_or_staged_source_mutation_refuses_publication(self):
        for kind in ("size", "source"):
            with self.subTest(kind=kind):
                def damage(mode, source, output, virtual):
                    if kind == "size":
                        os.truncate(output, virtual - 512)
                    else:
                        with Path(source).open("r+b") as stream:
                            stream.write(b"changed")
                    return {}
                with self.assertRaises((bridge.BridgeError, bridge.staging.StagingError)):
                    self.mocked(damage)
                self.assertFalse(self.dest.exists())
                self.assertFalse(self.manifest.exists())
                if self.dest.parent.exists():
                    self.assertFalse(list(self.dest.parent.glob(".stage-original-*")))

    def test_manifest_publish_race_preserves_foreign_manifest_and_rolls_back_raw(self):
        publish = bridge.staging._publish
        def race(parent, temporary, destination):
            if destination == self.manifest.name:
                fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
                os.write(fd, b"foreign")
                os.close(fd)
            return publish(parent, temporary, destination)
        with mock.patch.object(bridge.staging, "_publish", side_effect=race):
            with self.assertRaises(FileExistsError):
                self.mocked(self.fake_conversion)
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.manifest.read_bytes(), b"foreign")

    def test_sandbox_refuses_extra_mount_or_capabilities(self):
        targets = ["/", "/usr", "/lib", "/lib64", "/proc", "/dev/null", "/in/source", "/out/raw", "/runner/bridge.py", "/runner/stage_original_file.py"]
        mounts = "\n".join(f"1 0 0:1 / {p} {'rw' if p == '/out/raw' else 'ro'} - tmpfs tmpfs ro" for p in targets)
        with mock.patch.object(Path, "read_text", return_value=mounts + "\n1 0 0:1 / /escape rw - tmpfs tmpfs rw"):
            with self.assertRaises(bridge.BridgeError):
                bridge._sandbox_validate(1048576)
        status = "\n".join(f"{k}: 1" for k in ["CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb", "NoNewPrivs"])
        with mock.patch.object(Path, "read_text", side_effect=[mounts, status]):
            with self.assertRaises(bridge.BridgeError):
                bridge._sandbox_validate(1048576)

    def test_service_refuses_unlimited_memory_before_converter(self):
        unit = "postmortem-qcow2-" + "a" * 32 + ".service"
        values = ["0::/app.slice/" + unit, "max", "0", "32", "100000 100000"]
        with mock.patch.object(Path, "read_text", side_effect=values):
            with self.assertRaises(bridge.BridgeError):
                bridge._service_limits(unit, 1048576)

    def test_fixed_sandbox_has_only_one_writable_file_and_owned_unit_names(self):
        args = bridge._sandbox_args(self.source, self.dest)
        self.assertEqual(args.count("--bind"), 1)
        index = args.index("--bind")
        self.assertEqual(args[index + 1:index + 3], [str(self.dest), "/out/raw"])
        self.assertIn("--disable-userns", args)
        self.assertNotIn("--tmpfs", args)
        self.assertEqual(args[-2:], ["--remount-ro", "/"])
        with mock.patch.object(bridge.subprocess, "run") as run:
            with self.assertRaises(bridge.BridgeError):
                bridge._stop_unit("not-an-owned-unit.service")
            run.assert_not_called()

    def test_helper_rejects_writable_ancestry_even_with_private_leaf(self):
        directory = self.root / "writable-helper-parent"
        directory.mkdir(mode=0o777)
        directory.chmod(0o777)
        helper = directory / "bridge.py"
        helper.write_text("# synthetic helper identity only\n")
        helper.chmod(0o600)
        with mock.patch.object(bridge, "__file__", str(helper)):
            with self.assertRaises(bridge.BridgeError):
                bridge._helpers()

    def test_bounded_pipe_output_never_returns_or_emits_raw_diagnostics(self):
        with self.assertRaises(bridge.BridgeError) as error:
            bridge._capture([bridge.TOOLS["python"], "-c", "import sys;sys.stderr.write('PRIVATE_TOOL_TEXT'*10000)"], 3)
        self.assertNotIn("PRIVATE_TOOL_TEXT", str(error.exception))


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"), "Linux pidfd lifecycle fixtures")
class CaptureLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="qcow2-pipe-lifecycle-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.serial = 0

    def retained(self, keep=(1, 2), flood=None, cleanup_failure=False):
        self.serial += 1
        marker = self.root / f"child-{self.serial}"
        # Child obtains the launcher's pidfd before acknowledging startup. The
        # launcher cannot exit before that handshake. It then retains selected
        # pipes until exact pidfd cleanup; an owner pidfd covers test-process exit.
        code = "\n".join([
            "import os,time,select,pathlib",
            f"marker=pathlib.Path({str(marker)!r})",
            f"ownerfd=os.pidfd_open({os.getpid()})",
            "parent=os.getpid()",
            "child=os.fork()",
            "if child:",
            " while not marker.exists(): time.sleep(.001)",
            " os._exit(0)",
            "os.setsid()",
            "parentfd=os.pidfd_open(parent)",
            "parent_watch=select.poll();parent_watch.register(parentfd,select.POLLIN)",
            "owner_watch=select.poll();owner_watch.register(ownerfd,select.POLLIN)",
            f"keep={keep!r}",
            "for fd in (1,2):",
            " if fd not in keep: os.close(fd)",
            "marker.write_text(str(os.getpid()))",
            "while not parent_watch.poll(5):",
            " if owner_watch.poll(0): os._exit(0)",
            f"flood={flood!r}",
            "if flood is not None:",
            " try:",
            "  while True: os.write(flood,b'POST_EXIT_DIAGNOSTIC'*4096)",
            " except BrokenPipeError: pass",
            "while not owner_watch.poll(5): pass",
            "os._exit(0)",
        ])
        real_popen = bridge.subprocess.Popen
        holder = {}
        handles = []
        callbacks = []
        def record(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            holder["process"] = process
            return process
        def cleanup():
            process = holder["process"]
            callbacks.append({"launcherExited": process.poll() == 0,
                              "heldPipesStillOpen": all(not (process.stdout if fd == 1 else process.stderr).closed for fd in keep)})
            handle = os.pidfd_open(int(marker.read_text()))
            handles.append(handle)
            if cleanup_failure:
                raise RuntimeError("PRIVATE_CLEANUP_ERROR_NOT_FOR_OUTPUT")
            signal.pidfd_send_signal(handle, signal.SIGKILL, None, 0)
        before_threads = {task.ident for task in threading.enumerate()}
        started = time.monotonic()
        try:
            with mock.patch.object(bridge.subprocess, "Popen", side_effect=record):
                with self.assertRaises(bridge.BridgeError) as error:
                    bridge._capture([bridge.TOOLS["python"], "-c", code], 3 if flood is not None else 1, cleanup=cleanup)
            self.assertLess(time.monotonic() - started, 4)
            self.assertEqual(len(callbacks), 1)
            self.assertTrue(callbacks[0]["launcherExited"])
            self.assertTrue(callbacks[0]["heldPipesStillOpen"])
            self.assertTrue(holder["process"].stdout.closed)
            self.assertTrue(holder["process"].stderr.closed)
            self.assertEqual({task.ident for task in threading.enumerate()}, before_threads)
            self.assertNotIn("POST_EXIT_DIAGNOSTIC", str(error.exception))
            self.assertNotIn("PRIVATE_CLEANUP_ERROR", str(error.exception))
            if cleanup_failure:
                self.assertIn("cleanup incomplete", str(error.exception))
            elif flood is not None:
                self.assertIn("output bound", str(error.exception))
            else:
                self.assertIn("deadline", str(error.exception))
        finally:
            # Every fixture cleanup uses a retained kernel identity, never kill(pid).
            if not handles and marker.exists():
                handles.append(os.pidfd_open(int(marker.read_text())))
            for handle in handles:
                try:
                    signal.pidfd_send_signal(handle, signal.SIGKILL, None, 0)
                except ProcessLookupError:
                    pass
                poll = select.poll()
                poll.register(handle, select.POLLIN)
                poll.poll(1000)
                os.close(handle)

    def test_launcher_exit_with_retained_stdout_stderr_keeps_deadline_and_cleanup(self):
        for keep in ((1,), (2,), (1, 2)):
            with self.subTest(keep=keep):
                self.retained(keep=keep)

    def test_post_launcher_exit_stdout_and_stderr_overflow_remain_bounded(self):
        for descriptor in (1, 2):
            with self.subTest(descriptor=descriptor):
                self.retained(keep=(descriptor,), flood=descriptor)

    def test_cleanup_callback_failure_cannot_pin_pipe_close_or_leave_reader_threads(self):
        self.retained(cleanup_failure=True)

    def test_partial_selector_setup_failure_still_cleans_and_reaps(self):
        cleanup = mock.Mock()
        real_popen = bridge.subprocess.Popen
        processes = []
        def record(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            processes.append(process)
            return process
        with mock.patch.object(bridge.subprocess, "Popen", side_effect=record), \
             mock.patch.object(bridge.selectors, "DefaultSelector", side_effect=OSError("synthetic setup failure")):
            with self.assertRaises(bridge.BridgeError):
                bridge._capture([bridge.TOOLS["python"], "-c", "import time;time.sleep(30)"], 1, cleanup=cleanup)
        cleanup.assert_called_once()
        self.assertIsNotNone(processes[0].returncode)
        self.assertTrue(processes[0].stdout.closed and processes[0].stderr.closed)


@unittest.skipUnless(sys.platform == "linux" and os.environ.get("POSTMORTEM_QCOW2_SANDBOX_TEST") == "1", "opt-in real synthetic sandbox conversion; no original sources")
class RealSyntheticSandboxTest(unittest.TestCase):
    def test_allocated_nonzero_guest_traverses_l1_l2_data_and_matches_independent_raw(self):
        try:
            bridge._tools()
            bridge._helpers()
            proof = bridge.capability_probe()
        except (bridge.BridgeError, bridge.staging.StagingError, OSError, ValueError) as error:
            self.skipTest("required user-manager/sandbox resource prerequisite unavailable: " + type(error).__name__)
        self.assertEqual(proof["sandbox"]["inodeCreationAttemptsDenied"], 36)
        expected = expected_allocated_raw()
        expected_sha256 = "307e2bf9feeca03ed9594705bc96b2bff5e99a41989ff150272b90e4f37ecc08"
        self.assertEqual(hashlib.sha256(expected).hexdigest(), expected_sha256)
        with tempfile.TemporaryDirectory(prefix="qcow2-allocated-synthetic-") as directory:
            root = Path(directory)
            source = root / "known-allocated.qcow2"
            fixture(source, allocated=True)
            before = bridge.staging._snapshot(source.stat())
            destination = root / "out" / "allocated.raw"
            result = bridge.convert(source, destination, root / "report" / "manifest.json")
            self.assertEqual(result["rawBytes"], len(expected))
            self.assertEqual(result["rawSha256"], expected_sha256)
            self.assertEqual(destination.read_bytes(), expected)
            self.assertEqual(bridge.staging._snapshot(source.stat()), before)
            self.assertTrue(result["execution"]["sandbox"]["capabilitiesZero"])
            print("Synthetic NONZERO QCOW conversion only: allocated L1/L2/data guest bytes and independent fixed SHA256 matched")

    def test_standalone_empty_guest_converts_with_verified_controls(self):
        try:
            bridge._tools()
            bridge._helpers()
            proof = bridge.capability_probe()
        except (bridge.BridgeError, bridge.staging.StagingError, OSError, ValueError) as error:
            self.skipTest("required user-manager/sandbox resource prerequisite unavailable: " + type(error).__name__)
        self.assertEqual(proof["sandbox"]["inodeCreationAttemptsDenied"], 36)
        self.assertTrue(proof["sandbox"]["oversizeWriteDenied"])
        with tempfile.TemporaryDirectory(prefix="qcow2-synthetic-convert-") as directory:
            root = Path(directory)
            source = root / "known-empty.qcow2"
            fixture(source)
            before = bridge.staging._snapshot(source.stat())
            result = bridge.convert(source, root / "out" / "disk.raw", root / "report" / "manifest.json")
            self.assertEqual(result["rawBytes"], 1048576)
            self.assertEqual(result["rawSha256"], hashlib.sha256(bytes(1048576)).hexdigest())
            self.assertEqual(bridge.staging._snapshot(source.stat()), before)
            self.assertTrue(result["execution"]["sandbox"]["capabilitiesZero"])
            self.assertEqual(result["execution"]["serviceControls"]["pids.max"], str(bridge.TASKS_MAX))
            print("Synthetic QCOW conversion only: 1MiB zero guest, known SHA256 matched; namespace/resource checks passed")


if __name__ == "__main__":
    unittest.main()
