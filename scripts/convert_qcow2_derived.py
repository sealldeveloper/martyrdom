#!/usr/bin/env python3
"""Explicit standalone QCOW2 -> derived RAW, never API admission or auto-discovery.

Linux, an existing current-user systemd manager, and verified Bubblewrap isolation
are mandatory. No converter is ever invoked on an original. See the workflow doc.
"""
import argparse
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import selectors
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True

# Import the specifically reviewed sibling, not a PYTHONPATH-selected module.
_spec = importlib.util.spec_from_file_location("_qcow_stager", Path(__file__).with_name("stage_original_file.py"))
staging = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(staging)
INPUT_MAX = 256 * 1024 * 1024
VIRTUAL_MAX = 512 * 1024 * 1024
HEADER_MAX = 4096
PIPE_MAX = 64 * 1024
MEMORY_MAX = 768 * 1024 * 1024
AS_MAX = 512 * 1024 * 1024
TASKS_MAX = 32
RUNTIME = 120
CPU_SECONDS = 60
TOOLS = {"qemu": "/usr/bin/qemu-img", "bwrap": "/usr/bin/bwrap", "python": "/usr/bin/python3", "run": "/usr/bin/systemd-run", "ctl": "/usr/bin/systemctl"}
UNIT_RE = re.compile(r"postmortem-qcow2-[0-9a-f]{32}\.service\Z")


class BridgeError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise BridgeError(message)


def _hash_fd(fd, maximum):
    os.lseek(fd, 0, os.SEEK_SET)
    return staging._stream(fd, maximum)


def native_header(fd):
    """Read the entire declared native header, never arbitrary filename strings."""
    first = os.pread(fd, 8, 0)
    _require(len(first) == 8 and first[:4] == b"QFI\xfb", "not a QCOW header")
    version = struct.unpack_from(">I", first, 4)[0]
    _require(version in (2, 3), "unsupported QCOW version")
    size = 72 if version == 2 else 104
    header = first + os.pread(fd, size - 8, 8)
    _require(len(header) == size, "truncated QCOW header")
    declared = 72 if version == 2 else struct.unpack_from(">I", header, 100)[0]
    _require(size <= declared <= HEADER_MAX, "invalid declared QCOW header bound")
    _require(declared in ((72,) if version == 2 else (104, 112)), "unknown extended QCOW header")
    if declared > size:
        header += os.pread(fd, declared - size, size)
    _require(len(header) == declared, "truncated declared QCOW header")
    backing, backing_length = struct.unpack_from(">Q", header, 8)[0], struct.unpack_from(">I", header, 16)[0]
    virtual = struct.unpack_from(">Q", header, 24)[0]
    cluster_bits = struct.unpack_from(">I", header, 20)[0]
    crypt = struct.unpack_from(">I", header, 32)[0]
    snapshots = struct.unpack_from(">I", header, 60)[0]
    _require(backing == 0 and backing_length == 0, "backing references are unsupported")
    _require(crypt == 0, "encrypted QCOW is unsupported")
    _require(snapshots == 0, "internal snapshots are unsupported")
    _require(9 <= cluster_bits <= 21 and declared <= (1 << cluster_bits), "invalid cluster/header bounds")
    _require(0 < virtual <= VIRTUAL_MAX and virtual % 512 == 0, "virtual size exceeds aligned standalone bound")
    if version == 3:
        _require(all(struct.unpack_from(">Q", header, at)[0] == 0 for at in (72, 80, 88)), "QCOW feature flags are unsupported")
        _require(struct.unpack_from(">I", header, 96)[0] == 4, "unsupported refcount order")
        _require(not any(header[104:]), "unsupported extended header fields")
    return {"version": version, "headerBytesRead": declared, "virtualBytes": virtual, "clusterBits": cluster_bits,
            "backingReferences": 0, "cryptMethod": 0, "incompatibleFeatures": 0, "internalSnapshots": 0}


def _capture(argv, timeout, cleanup=None):
    """Nonblocking, thread-free drain until BOTH exit and pipe EOF.

    The deadline remains active after launcher reaping. Production cleanup is
    the bounded, exact-unit _stop_unit callback; invoke it before closing pipes
    even when the launcher exited while another process retained its handles.
    """
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         bufsize=0, close_fds=True,
                         env={"PATH": "/usr/bin", "LANG": "C", "LC_ALL": "C", "XDG_RUNTIME_DIR": f"/run/user/{os.geteuid()}"})
    monitor = None
    buffers = [bytearray(), bytearray()]
    counts = [0, 0]
    deadline = time.monotonic() + timeout
    aborted = False

    def abort():
        nonlocal aborted
        if aborted:
            return False
        aborted = True
        failed = False
        # Unit cleanup is essential even after p.poll() has reaped the launcher.
        if cleanup is not None:
            try:
                cleanup()
            except BaseException:
                failed = True  # Finish local cleanup even if callback is interrupted.
        try:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            failed = True
        return failed

    try:
        monitor = selectors.DefaultSelector()
        for index, pipe in enumerate((p.stdout, p.stderr)):
            os.set_blocking(pipe.fileno(), False)
            monitor.register(pipe, selectors.EVENT_READ, index)
        while True:
            status = p.poll()
            if status is not None and not monitor.get_map():
                return status, bytes(buffers[0]), {"stdoutBytes": counts[0], "stderrBytes": counts[1]}
            remaining = deadline - time.monotonic()
            _require(remaining > 0, "subprocess pipe/exit deadline exceeded")
            for key, _ in monitor.select(min(remaining, 0.05)):
                try:
                    data = os.read(key.fd, 4096)
                except (BlockingIOError, InterruptedError):
                    continue
                if not data:
                    monitor.unregister(key.fileobj)
                    key.fileobj.close()  # Unbuffered FileIO; no reader lock/thread.
                    continue
                index = key.data
                counts[index] += len(data)
                _require(counts[index] <= PIPE_MAX, "subprocess output bound exceeded")
                buffers[index].extend(data)
    except BaseException as error:
        cleanup_failed = abort()
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            raise
        if cleanup_failed:
            raise BridgeError("subprocess aborted; owned cleanup incomplete") from None
        if isinstance(error, BridgeError):
            raise
        raise BridgeError("subprocess pipe monitoring failed") from None
    finally:
        # No blocking BufferedReader.close and no detached reader tasks survive.
        if monitor is not None:
            monitor.close()
        p.stdout.close()
        p.stderr.close()


def _trusted(path, directory=False):
    path = Path(path).resolve(strict=True)
    for part in (path, *path.parents):
        s = part.stat()
        _require(s.st_uid == 0 and not s.st_mode & 0o022, "trusted runtime is not root-owned/nonwritable")
    s = path.stat()
    _require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode), "invalid trusted runtime type")
    return path


def _tools():
    staging._require_linux()
    result = {}
    for name, value in TOOLS.items():
        path = _trusted(value)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            digest, length = _hash_fd(fd, 64 * 1024 * 1024)
        finally:
            os.close(fd)
        result[name] = {"path": str(path), "sha256": digest, "bytes": length}
    for directory in ("/usr", "/lib", "/lib64"):
        _trusted(directory, directory=True)
    rc, version, _ = _capture([result["qemu"]["path"], "--version"], 3)
    _require(rc == 0 and version.startswith(b"qemu-img version "), "QEMU version check failed")
    result["qemu"]["version"] = version.splitlines()[0].decode("ascii", "strict")[:256]
    return result


def _helpers():
    result = {}
    for label, path in (("bridge", Path(__file__).resolve()), ("stager", Path(staging.__file__).resolve())):
        for component in (path, *path.parents):
            info = component.stat()
            _require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022, "helper ancestry is not trusted/nonwritable")
        _require(stat.S_ISREG(path.stat().st_mode), "helper is not a regular file")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            digest, length = _hash_fd(fd, 1024 * 1024)
        finally:
            os.close(fd)
        result[label] = {"path": str(path), "sha256": digest, "bytes": length}
    return result


def _stop_unit(unit):
    _require(UNIT_RE.fullmatch(unit) is not None, "invalid owned unit identity")
    try:
        subprocess.run([TOOLS["ctl"], "--user", "stop", unit], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, close_fds=True,
                       env={"PATH": "/usr/bin", "LANG": "C", "XDG_RUNTIME_DIR": f"/run/user/{os.geteuid()}"})
        state = subprocess.run([TOOLS["ctl"], "--user", "show", unit, "--property=ActiveState", "--property=LoadState"],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=3, close_fds=True,
                               env={"PATH": "/usr/bin", "LANG": "C", "XDG_RUNTIME_DIR": f"/run/user/{os.geteuid()}"})
        values = dict(line.split(b"=", 1) for line in state.stdout.splitlines() if b"=" in line)
        _require(values.get(b"ActiveState") in (b"inactive", b"failed") and values.get(b"LoadState") in (b"loaded", b"not-found"), "owned unit is not stopped")
    except (OSError, subprocess.TimeoutExpired):
        raise BridgeError("owned unit cleanup failed") from None


def _service_limits(unit, virtual):
    _require(UNIT_RE.fullmatch(unit) is not None, "invalid service identity")
    entry = [line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::")]
    _require(len(entry) == 1 and entry[0].endswith("/" + unit) and ".." not in Path(entry[0]).parts, "unexpected service cgroup")
    root = Path("/sys/fs/cgroup" + entry[0])
    actual = {key: (root / key).read_text().strip() for key in ("memory.max", "memory.swap.max", "pids.max", "cpu.max")}
    _require(actual["memory.max"] == str(MEMORY_MAX) and actual["memory.swap.max"] == "0" and actual["pids.max"] == str(TASKS_MAX), "cgroup resource controls not effective")
    cpu = actual["cpu.max"].split()
    _require(len(cpu) == 2 and cpu[0].isdigit() and 0 < int(cpu[0]) <= int(cpu[1]), "aggregate CPU limit not effective")
    for key, expected in ((resource.RLIMIT_FSIZE, virtual), (resource.RLIMIT_CPU, CPU_SECONDS), (resource.RLIMIT_AS, AS_MAX)):
        _require(resource.getrlimit(key) == (expected, expected), "process resource controls not effective")
    rc, properties, _ = _capture([TOOLS["ctl"], "--user", "show", unit, "--property=RuntimeMaxUSec", "--property=KillMode"], 3)
    values = dict(line.split("=", 1) for line in properties.decode("ascii").splitlines() if "=" in line)
    _require(rc == 0 and values.get("RuntimeMaxUSec") in ("2min", "120s", "2min 0s") and values.get("KillMode") == "control-group", "service deadline/group cleanup not effective")
    actual["cgroupPath"] = str(root)
    return actual


def _sandbox_args(source, output):
    return [TOOLS["bwrap"], "--unshare-user", "--unshare-all", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--clearenv", "--setenv", "LANG", "C", "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib64", "/lib64", "--ro-bind", "/lib", "/lib",
            "--proc", "/proc", "--remount-ro", "/proc", "--dir", "/dev", "--dev-bind", "/dev/null", "/dev/null", "--remount-ro", "/dev/null",
            "--dir", "/in", "--ro-bind", str(source), "/in/source", "--dir", "/out", "--bind", str(output), "/out/raw",
            "--dir", "/runner", "--ro-bind", str(Path(__file__).resolve()), "/runner/bridge.py",
            "--ro-bind", str(Path(staging.__file__).resolve()), "/runner/stage_original_file.py",
            "--dir", "/tmp", "--dir", "/run", "--dir", "/home", "--remount-ro", "/"]


def _sandbox_validate(virtual, parent_namespaces=None):
    mounts = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        mounts.append((fields[4], "ro" in fields[5].split(",")))
    expected = {"/", "/usr", "/lib", "/lib64", "/proc", "/dev/null", "/in/source", "/out/raw", "/runner/bridge.py", "/runner/stage_original_file.py"}
    _require({p for p, _ in mounts} == expected, "unexpected sandbox mounts")
    _require(all(ro == (p != "/out/raw") for p, ro in mounts), "sandbox has an unexpected writable mount")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    _require(all(int(status[key].strip(), 16) == 0 for key in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")) and status["NoNewPrivs"].strip() == "1", "sandbox capabilities not dropped")
    descriptors = []
    for value in os.listdir("/proc/self/fd"):
        try:
            info = os.fstat(int(value))
        except OSError:
            continue
        descriptors.append(int(value))
        _require(int(value) <= 2 and not stat.S_ISREG(info.st_mode), "unexpected inherited descriptor")
    _require(set(descriptors) == {0, 1, 2}, "standard pipe descriptors missing")
    for path in ("/", "/out", "/in", "/dev", "/proc", "/tmp", "/run", "/home"):
        _require(os.statvfs(path).f_flag & os.ST_RDONLY, "writable sandbox directory")
    for path in ("/in/source", "/out/raw"):
        s = os.stat(path, follow_symlinks=False)
        _require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == 0o600, "invalid sandbox regular file")
        if path == "/in/source":
            _require(s.st_size <= INPUT_MAX, "sandbox input exceeds byte bound")
    _require(os.stat("/out/raw").st_size == virtual and resource.getrlimit(resource.RLIMIT_FSIZE) == (virtual, virtual), "raw output size limit mismatch")
    _require(parent_namespaces is not None and set(parent_namespaces) == {"mnt", "pid", "net", "user"}, "namespace reference missing")
    namespace_changed = {name: os.readlink("/proc/self/ns/" + name) != previous for name, previous in parent_namespaces.items()}
    _require(all(namespace_changed.values()), "required namespace isolation missing")
    interfaces = [line.split(":", 1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]]
    _require(interfaces == ["lo"], "sandbox network is not isolated")
    # A nested user namespace could restore mount capabilities. Verify denial.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    denied = libc.unshare(0x10000000) != 0
    _require(denied and ctypes.get_errno() in (1, 28, 87), "nested user namespace denial not established")
    return {"onlyWritableRegularFile": "/out/raw", "readOnlyDirectories": True, "capabilitiesZero": True, "nestedUsernsDenied": True, "inheritedDescriptors": 3, "namespaceChanged": namespace_changed, "networkLoopbackOnly": True}


def _probe_inode_denial(virtual):
    denied = 0
    for parent in ("/", "/out", "/in", "/dev", "/proc", "/proc/self", "/tmp", "/run", "/home", "/usr", "/lib", "/lib64"):
        for operation in ("file", "directory", "symlink"):
            name = parent.rstrip("/") + "/.__qcow2_probe_" + operation
            try:
                if operation == "file":
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    os.close(fd)
                elif operation == "directory":
                    os.mkdir(name)
                else:
                    os.symlink("synthetic", name)
            except OSError:
                denied += 1
            else:
                raise BridgeError("sandbox permitted persistent inode creation")
    fd = os.open("/out/raw", os.O_RDWR | os.O_NOFOLLOW)
    try:
        os.write(fd, b"probe")
        os.lseek(fd, virtual, os.SEEK_SET)
        import errno
        import signal
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        try:
            os.write(fd, b"x")
        except OSError as error:
            _require(error.errno == errno.EFBIG, "unexpected oversize write result")
        else:
            raise BridgeError("output byte limit was not enforced")
        try:
            os.ftruncate(fd, virtual + 1)
        except OSError as error:
            _require(error.errno == errno.EFBIG, "unexpected oversize truncate result")
        else:
            raise BridgeError("output truncate limit was not enforced")
    finally:
        os.close(fd)
    return {"inodeCreationAttemptsDenied": denied, "existingOutputWrite": True, "oversizeWriteDenied": True, "oversizeTruncateDenied": True}


def _service(mode, unit, source, output, virtual):
    limits = _service_limits(unit, virtual)
    parent_namespaces = {name: os.readlink("/proc/self/ns/" + name) for name in ("mnt", "pid", "net", "user")}
    argv = _sandbox_args(source, output) + [TOOLS["python"], "-I", "-S", "/runner/bridge.py", "--_sandbox", mode, str(virtual), json.dumps(parent_namespaces)]
    # On failure request exact-unit cleanup even if bwrap has already exited.
    # Stopping our own unit may terminate this helper; the outer owned launcher
    # independently verifies/stops it before returning or publishing anything.
    rc, stdout, counts = _capture(argv, RUNTIME - 5, cleanup=lambda: _stop_unit(unit))
    _require(rc == 0, "isolated converter/probe failed")
    first = stdout.splitlines()[0] if stdout.splitlines() else b""
    _require(first.startswith(b"QCOW2_CHECK "), "sandbox verification result missing")
    checked = json.loads(first[len(b"QCOW2_CHECK "):])
    print(json.dumps({"serviceControls": limits, "sandbox": checked, "toolOutputCounts": counts}), flush=True)


def _run_unit(mode, source, output, virtual):
    _require(mode in ("probe", "convert"), "invalid workflow mode")
    unit = "postmortem-qcow2-" + uuid.uuid4().hex + ".service"
    argv = [TOOLS["run"], "--user", "--quiet", "--wait", "--pipe", "--collect", "--unit=" + unit,
            f"--property=MemoryMax={MEMORY_MAX}", "--property=MemorySwapMax=0", f"--property=TasksMax={TASKS_MAX}",
            "--property=CPUQuota=100%", f"--property=RuntimeMaxSec={RUNTIME}s", "--property=TimeoutStopSec=1s", "--property=KillMode=control-group",
            f"--property=LimitFSIZE={virtual}", f"--property=LimitCPU={CPU_SECONDS}", f"--property=LimitAS={AS_MAX}", "--property=NoNewPrivileges=yes",
            "--property=UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONHOME",
            TOOLS["python"], "-I", "-S", str(Path(__file__).resolve()), "--_service", mode, unit, str(source), str(output), str(virtual)]
    result = None
    try:
        rc, stdout, counts = _capture(argv, RUNTIME + 10, cleanup=lambda: _stop_unit(unit))
        _require(rc == 0, "required isolated workflow is unavailable or failed")
        result = json.loads(stdout)
        result["unit"] = unit
        result["unitOutputCounts"] = counts
        return result
    finally:
        _stop_unit(unit)
        if result is not None:
            cgroup = Path(result["serviceControls"]["cgroupPath"])
            _require(not cgroup.exists() or not (cgroup / "cgroup.procs").read_text().strip(), "owned cgroup still contains processes")


def capability_probe():
    with tempfile.TemporaryDirectory(prefix="qcow2-capability-") as directory:
        root = Path(directory)
        source, output = root / "input", root / "raw"
        source.write_bytes(b"synthetic-only")
        source.chmod(0o600)
        fd = os.open(output, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.ftruncate(fd, 1024 * 1024)
        finally:
            os.close(fd)
        return _run_unit("probe", source, output, 1024 * 1024)


def convert(source, destination, manifest):
    """Explicit conversion, following successful synthetic isolation preflight."""
    tools = _tools()
    helpers = _helpers()
    probe = capability_probe()  # Mandatory before any original staging.
    source, destination, manifest = map(staging._path, (source, destination, manifest))
    _require(len({source, destination, manifest}) == 3, "source/destination/manifest must differ")
    owned = []
    success = False
    with ExitStack() as stack:
        try:
            checks = []
            source_parent = staging._walk(source.parent, stack, checks)
            original_fd, original = staging._open_regular(source_parent, source.name, stack, INPUT_MAX)
            header = native_header(original_fd)
            virtual = header["virtualBytes"]
            out_parent = staging._walk(destination.parent, stack, checks, create=True)
            report_parent = staging._walk(manifest.parent, stack, checks, create=True)
            staging._private_parent(out_parent)
            staging._private_parent(report_parent)
            _require(staging._absent(out_parent, destination.name) and staging._absent(report_parent, manifest.name), "destination and manifest must be new")
            with tempfile.TemporaryDirectory(prefix=".qcow2-input-", dir=destination.parent) as directory:
                copy = Path(directory) / "input.qcow2"
                receipt = staging.stage_file(source, copy, Path(directory) / "source-copy.json", max_bytes=INPUT_MAX)
                staging._stable(original_fd, source_parent, source.name, original)
                copy_parent = staging._walk(copy.parent, stack, checks)
                copy_fd, copy_before = staging._open_regular(copy_parent, copy.name, stack, INPUT_MAX, private=True)
                output_fd, temporary = staging._temporary(out_parent, stack, owned)
                os.ftruncate(output_fd, virtual)
                os.fsync(output_fd)
                output_identity = staging._identity(os.fstat(output_fd))
                execution = _run_unit("convert", copy, destination.parent / temporary, virtual)
                staging._stable(copy_fd, copy_parent, copy.name, copy_before)
                staged_digest, staged_length = _hash_fd(copy_fd, INPUT_MAX)
                _require(staged_digest == receipt["copySha256"] and staged_length == receipt["bytes"], "staged source changed during conversion")
                staging._stable(copy_fd, copy_parent, copy.name, copy_before)
                final = os.fstat(output_fd)
                _require(stat.S_ISREG(final.st_mode) and final.st_nlink == 1 and stat.S_IMODE(final.st_mode) == 0o600 and final.st_size == virtual and staging._identity(final) == output_identity, "derived output identity/size/privacy mismatch")
                os.fsync(output_fd)
                raw_digest, raw_length = _hash_fd(output_fd, virtual)
                _require(raw_length == virtual, "derived output length mismatch")
                staging._stable(output_fd, out_parent, temporary, final)
                staging._stable(original_fd, source_parent, source.name, original)
                # Revalidate the tool binaries after use; runtime library stability
                # is an explicit installed-runtime trust assumption, not a sandbox claim.
                _require(_tools() == tools and _helpers() == helpers, "installed tools/helpers changed during conversion")
                result = {"schemaVersion": 1, "operation": "explicit-standalone-qcow2-to-derived-raw", "source": str(source), "destination": str(destination),
                          "sourceMetadata": {"device": original.st_dev, "inode": original.st_ino, "uid": original.st_uid, "mode": stat.S_IMODE(original.st_mode), "links": original.st_nlink, "atimeNs": original.st_atime_ns, "mtimeNs": original.st_mtime_ns, "ctimeNs": original.st_ctime_ns},
                          "sourceBytes": receipt["bytes"], "sourceSha256": receipt["sha256"], "stagedSourceSha256": receipt["copySha256"],
                          "rawBytes": raw_length, "rawSha256": raw_digest, "nativeHeader": header, "tools": tools, "helpers": helpers,
                          "fixedConverterArguments": ["convert", "-n", "-f", "qcow2", "-O", "raw", "/in/source", "/out/raw"],
                          "capabilityProbe": probe, "execution": execution,
                          "limits": {"inputBytes": INPUT_MAX, "virtualBytes": VIRTUAL_MAX, "memoryCgroupBytes": MEMORY_MAX, "swapBytes": 0, "tasks": TASKS_MAX, "cpuQuota": "100%", "runtimeSeconds": RUNTIME, "perProcessCpuSeconds": CPU_SECONDS, "perProcessAddressSpaceBytes": AS_MAX},
                          "sourceReadScope": "Whole-file staging and SHA256 reads all source bytes. Native header preflight does not validate the complete QCOW metadata graph.",
                          "semantics": "Derived current disk bytes only; no guest execution/mount, API/source admission, backing resolution, deleted snapshot completeness, or whole-process-tree sandbox claim."}
                report_fd, report_temp = staging._temporary(report_parent, stack, owned)
                staging._write_all(report_fd, (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
                os.fsync(report_fd)
                staging._check_walks(checks)
                staging._stable(original_fd, source_parent, source.name, original)
                staging._publish(out_parent, temporary, destination.name)
                owned.append((out_parent, destination.name, output_identity, False))
                published = os.fstat(output_fd)
                _require(staging._snapshot(published)[:-1] == staging._snapshot(final)[:-1], "derived output changed during publication")
                staging._publish(report_parent, report_temp, manifest.name)
                owned.append((report_parent, manifest.name, staging._identity(os.fstat(report_fd)), False))
                staging._check_walks(checks)
                staging._stable(original_fd, source_parent, source.name, original)
                os.fsync(out_parent)
                os.fsync(report_parent)
                success = True
                return result
        finally:
            for parent, name, identity, temporary in reversed(owned):
                if not success or temporary:
                    staging._remove_owned(parent, name, identity)


def main():
    # Internal entry points are fixed implementation plumbing, not arbitrary
    # executable/argument options. The public CLI exposes no tool flags or URLs.
    if len(sys.argv) > 1 and sys.argv[1] == "--_sandbox":
        mode, virtual = sys.argv[2], int(sys.argv[3])
        _require(mode in ("probe", "convert") and 0 < virtual <= VIRTUAL_MAX, "invalid sandbox mode/size")
        check = _sandbox_validate(virtual, json.loads(sys.argv[4]))
        if mode == "probe":
            check.update(_probe_inode_denial(virtual))
        print("QCOW2_CHECK " + json.dumps(check), flush=True)
        if mode == "convert":
            fd = os.open("/in/source", os.O_RDONLY | os.O_NOFOLLOW)
            try:
                _require(native_header(fd)["virtualBytes"] == virtual, "staged header changed")
            finally:
                os.close(fd)
            os.execv(TOOLS["qemu"], [TOOLS["qemu"], "convert", "-n", "-f", "qcow2", "-O", "raw", "/in/source", "/out/raw"])
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--_service":
        _service(sys.argv[2], sys.argv[3], Path(sys.argv[4]), Path(sys.argv[5]), int(sys.argv[6]))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source")
    parser.add_argument("--destination")
    parser.add_argument("--manifest")
    parser.add_argument("--probe-only", action="store_true", help="synthetic resource/isolation probe; no original read/stage")
    args = parser.parse_args()
    if args.probe_only:
        _tools()
        _helpers()
        result = capability_probe()
        print(json.dumps({"probePassed": True, "controls": result}))
    else:
        _require(all((args.source, args.destination, args.manifest)), "source/destination/new manifest are required")
        result = convert(args.source, args.destination, args.manifest)
        print(json.dumps({key: result[key] for key in ("sourceBytes", "sourceSha256", "rawBytes", "rawSha256")}))


if __name__ == "__main__":
    try:
        main()
    except (BridgeError, staging.StagingError, OSError, ValueError, subprocess.SubprocessError):
        print("QCOW2 workflow refused or failed; no converter diagnostic text is emitted.", file=sys.stderr)
        sys.exit(1)
