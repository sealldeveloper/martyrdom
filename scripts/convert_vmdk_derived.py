#!/usr/bin/env python3
"""Strict standalone streamOptimized VMDK representation; no guest execution.

Only the API-owned private representation directory is writable by this runner.
The existing QCOW bridge/stager policy is NOT changed. See the VMDK workflow.
"""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import stat
import struct
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("_reviewed_qcow_lifecycle", Path(__file__).with_name("convert_qcow2_derived.py"))
q = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(q)
s = q.staging
INPUT_MAX = 8 * 1024**3
VIRTUAL_MAX = 128 * 1024**3
DESCRIPTOR_MAX = 64 * 1024
MEMORY_MAX = 1024**3
AS_MAX = 768 * 1024**2
TASKS_MAX = 32
RUNTIME = 1800
CPU_SECONDS = 900
WORKFLOW_SECONDS = 3600
UNIT_RE = re.compile(r"postmortem-vmdk-([0-9a-f]{32})\.service\Z")
NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,255}\Z")
ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
TOOLS = q.TOOLS


class BridgeError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise BridgeError(message)


def native_header(fd, expected_name):
    """Bounded preflight, NOT validation of the entire sparse metadata graph."""
    require(NAME_RE.fullmatch(expected_name) and expected_name not in (".", ".."), "invalid self extent identity")
    head = os.pread(fd, 512, 0)
    require(len(head) == 512 and head[:4] == b"KDMV", "not a sparse VMDK")
    version, flags = struct.unpack_from("<II", head, 4)
    capacity, grain, descriptor_at, descriptor_sectors = struct.unpack_from("<QQQQ", head, 12)
    gtes = struct.unpack_from("<I", head, 44)[0]
    rgd, gd, overhead = struct.unpack_from("<QQQ", head, 48)
    compression = struct.unpack_from("<H", head, 77)[0]
    size = os.fstat(fd).st_size
    require(0 < size <= INPUT_MAX, "physical size exceeds limit")
    require(version == 3 and flags == 0x30001 and compression == 1, "unsupported sparse dialect")
    require(0 < capacity <= VIRTUAL_MAX // 512 and grain == 128 and gtes == 512, "invalid capacity/grain/table bounds")
    require(descriptor_at == 1 and 0 < descriptor_sectors <= DESCRIPTOR_MAX // 512, "invalid embedded descriptor bounds")
    end = (descriptor_at + descriptor_sectors) * 512
    require(end <= size and end <= overhead * 512 <= size, "truncated descriptor or overhead")
    require(rgd == 0 and gd == 0xffffffffffffffff, "unsupported stream directory layout")
    require(head[72:77] == b"\x00\x0a\x20\x0d\x0a" and not any(head[79:]), "unsupported sparse header fields")
    raw = os.pread(fd, descriptor_sectors * 512, descriptor_at * 512)
    require(len(raw) == descriptor_sectors * 512, "truncated descriptor")
    # StreamOptimized uses its matched footer capacity, not a descriptor's
    # possibly unrounded guest-sector count. Only the GD offset may change.
    require(size % 512 == 0 and size >= end + 1536, "truncated stream footer")
    trailer = os.pread(fd, 1536, size - 1536)
    marker = struct.pack("<QII", 1, 0, 3) + bytes(496)
    require(len(trailer) == 1536 and trailer[:512] == marker and trailer[1024:] == bytes(512), "invalid stream footer markers")
    footer = trailer[512:1024]
    require(footer[:56] == head[:56] and footer[64:] == head[64:], "footer/header mismatch")
    footer_gd = struct.unpack_from("<Q", footer, 56)[0]
    tables = (capacity + grain * gtes - 1) // (grain * gtes)
    directory_bytes = ((tables * 4 + 511) // 512) * 512
    require(overhead <= footer_gd < 0xffffffffffffffff and footer_gd * 512 + directory_bytes <= size - 1536, "footer grain directory outside physical bounds")
    # Padding must be terminal NULs; no hidden second descriptor/body text.
    text, _, padding = raw.partition(b"\0")
    require(not any(padding), "nonterminal descriptor padding")
    try:
        text = text.decode("ascii", "strict")
    except UnicodeError:
        raise BridgeError("descriptor is not ASCII") from None
    # QEMU's parent scan searches the raw text, including comments/values.
    # Refuse that reference token anywhere, not merely as a parsed field.
    require(b"parentfilenamehint" not in raw.lower(), "parent reference token refused")
    critical = re.compile(r"parentcid|createtype|cid", re.IGNORECASE)
    fields, extents = {}, []
    bios = {"ddb.geometry.biosCylinders", "ddb.geometry.biosHeads", "ddb.geometry.biosSectors"}
    uuids = {"ddb.uuid.image", "ddb.uuid.parent", "ddb.uuid.modification", "ddb.uuid.parentmodification"}
    allow = {"version", "encoding", "CID", "parentCID", "createType", "ddb.adapterType", "ddb.geometry.cylinders", "ddb.geometry.heads", "ddb.geometry.sectors", "ddb.virtualHWVersion", "ddb.longContentID", "ddb.toolsVersion", "ddb.uuid", "ddb.thinProvisioned", "ddb.comment"} | bios | uuids
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            require(not critical.search(line), "critical token in descriptor comment")
            continue
        extent = re.fullmatch(r'(RW|RDONLY) ([0-9]+) SPARSE "([A-Za-z0-9_.-]+)"', line)
        if extent:
            require(not critical.search(line), "critical token outside descriptor field")
            extents.append((extent[1], int(extent[2]), extent[3]))
            continue
        match = re.fullmatch(r'([A-Za-z][A-Za-z0-9_.]*)\s*=\s*(?:"([^"\r\n]*)"|([A-Za-z0-9_-]+))', line)
        require(match is not None, "unsupported descriptor syntax")
        key, value = match[1], match[2] if match[2] is not None else match[3]
        require(key in allow and key not in fields and len(value) <= 256, "unknown or duplicate descriptor field")
        tokens = [token.lower() for token in critical.findall(line)]
        require(tokens == ([key.lower()] if key in ("CID", "parentCID", "createType") else []), "critical token outside canonical descriptor field")
        if key in bios:
            require(re.fullmatch(r"[0-9]{1,20}", value) and int(value) <= 0xffffffffffffffff, "invalid BIOS geometry number")
        if key in uuids:
            require(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value), "invalid inert UUID shape")
        if key == "ddb.comment":
            require(value == "", "nonempty DDB comment refused")
        fields[key] = value
    require(fields.get("version") == "1" and fields.get("createType") == "streamOptimized", "unsupported descriptor type")
    require(fields.get("parentCID") == "ffffffff" and re.fullmatch(r"[0-9a-fA-F]{8}", fields.get("CID", "")), "parent or invalid content identity")
    require(fields.get("encoding", "UTF-8") in ("UTF-8", "ASCII"), "unsupported descriptor encoding")
    require(len(extents) == 1 and extents[0][2] == expected_name, "external or multiple extent refused")
    access, descriptor_capacity, _ = extents[0]
    require(0 < descriptor_capacity <= capacity and (descriptor_capacity == capacity or ((descriptor_capacity + grain - 1) // grain) * grain == capacity), "descriptor/header capacity mismatch")
    return {"version": version, "flags": flags, "virtualBytes": capacity * 512, "headerCapacitySectors": capacity, "descriptorCapacitySectors": descriptor_capacity, "descriptorCapacityBytes": descriptor_capacity * 512, "paddingSectors": capacity - descriptor_capacity, "paddingBytes": (capacity - descriptor_capacity) * 512, "extentAccess": access, "grainSectors": grain, "descriptorBytes": len(raw), "compression": compression, "extentCount": 1, "backingReferences": 0, "createType": "streamOptimized", "footerChecked": True, "footerBytesRead": 1536, "footerDirectorySector": footer_gd}


def identity(info):
    return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid, "mode": stat.S_IMODE(info.st_mode), "links": info.st_nlink, "bytes": info.st_size, "atimeNs": info.st_atime_ns, "mtimeNs": info.st_mtime_ns, "ctimeNs": info.st_ctime_ns}


def private_json(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 128 * 1024, "invalid private manifest")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_CLOEXEC)
    try:
        require(s._snapshot(os.fstat(fd)) == s._snapshot(info), "manifest changed while opening")
        data = os.read(fd, 128 * 1024 + 1)
        require(len(data) <= 128 * 1024, "manifest exceeds bound")
        return json.loads(data)
    finally:
        os.close(fd)


def write_new_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        s._write_all(fd, (json.dumps(value, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def group_path(group, unit):
    require(UNIT_RE.fullmatch(unit), "invalid owned unit")
    base = f"/user.slice/user-{os.geteuid()}.slice/user@{os.geteuid()}.service/app.slice"
    require(group == base + "/" + unit, "invalid recorded control group")
    path = Path("/sys/fs/cgroup" + group)
    current = Path("/")
    for part in path.parts[1:]:
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            break
        require(stat.S_ISDIR(info.st_mode) and not current.is_symlink() and info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022, "untrusted cgroup path")
    return path


def app_slice():
    rc, data, _ = q._capture([TOOLS["ctl"], "--user", "show", "app.slice", "--property=ControlGroup"], 3)
    expected = f"/user.slice/user-{os.geteuid()}.slice/user@{os.geteuid()}.service/app.slice"
    require(rc == 0 and data.strip() == ("ControlGroup=" + expected).encode(), "unsupported user manager cgroup layout")
    require(Path("/sys/fs/cgroup" + expected).is_dir(), "app.slice is unavailable")
    return expected


def verify_empty_group(group, unit):
    path = group_path(group, unit)
    if not path.exists():
        return
    events = (path / "cgroup.events").read_text()
    processes = (path / "cgroup.procs").read_text()
    require(len(events) <= 4096 and len(processes) <= 8192, "cgroup state exceeds bound")
    values = dict(line.split() for line in events.splitlines())
    require(values.get("populated") == "0" and not processes.strip(), "owned cgroup still populated")
    require(dict(line.split() for line in (path / "cgroup.events").read_text().splitlines()).get("populated") == "0", "owned cgroup became populated")


def stop_unit(unit, group):
    group_path(group, unit)
    env = {"PATH": "/usr/bin", "LANG": "C", "XDG_RUNTIME_DIR": f"/run/user/{os.geteuid()}"}
    subprocess.run([TOOLS["ctl"], "--user", "stop", unit], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8, close_fds=True, env=env)
    _, data, _ = q._capture([TOOLS["ctl"], "--user", "show", unit, "--property=ActiveState", "--property=LoadState", "--property=ControlGroup"], 3)
    require(len(data) <= 4096, "unit state output exceeds bound")
    values = dict(line.split(b"=", 1) for line in data.splitlines() if b"=" in line)
    require(values.get(b"ActiveState") in (b"inactive", b"failed") and values.get(b"LoadState") in (b"loaded", b"not-found"), "owned unit is not quiescent")
    require(values.get(b"ControlGroup", b"") in (b"", group.encode()), "unit control group mismatch")
    verify_empty_group(group, unit)


def recover_units(root, case, source_id):
    require(ID_RE.fullmatch(case) and ID_RE.fullmatch(source_id), "invalid scoped identity")
    units = root / "units"
    if not units.exists():
        return
    require(not units.is_symlink() and stat.S_IMODE(units.stat().st_mode) == 0o700, "invalid unit journal directory")
    entries = list(units.iterdir())
    require(len(entries) <= 16, "unit journal bound exceeded")
    for path in entries:
        require(re.fullmatch(r"[0-9a-f]{32}\.json", path.name), "unknown unit journal entry")
        value = private_json(path)
        expected = "postmortem-vmdk-" + path.stem + ".service"
        require(set(value) == {"unit", "caseId", "sourceId", "controlGroup"} and value["unit"] == expected and value["caseId"] == case and value["sourceId"] == source_id, "unit journal scope mismatch")
        stop_unit(expected, value["controlGroup"])
        path.unlink()
    sync_directory(units)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace_json(path, value):
    temporary = path.with_name(".workflow-cancel-" + uuid.uuid4().hex)
    write_new_json(temporary, value)
    try:
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary.exists():
            temporary.unlink()


@contextmanager
def workflow_lock(root, case, source_id, generation=None, recovery=False):
    # No O_CREAT, mkdir, unit launch or workspace write may precede this lock
    # and the under-lock generation check. Late pre-lock orphans cannot revive.
    require(ID_RE.fullmatch(case) and ID_RE.fullmatch(source_id), "invalid workflow scope")
    lock = root / "workflow.lock"
    info = lock.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, "invalid workflow lock")
    fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOATIME)
    try:
        require(s._snapshot(os.fstat(fd)) == s._snapshot(info), "workflow lock changed")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BridgeError("workflow is still alive; recovery refused") from None
        value = private_json(root / "workflow.json")
        require(set(value) == {"schemaVersion", "caseId", "sourceId", "generation", "state"} and value["schemaVersion"] == 1 and value["caseId"] == case and value["sourceId"] == source_id and re.fullmatch(r"[0-9a-f]{32}", value["generation"]), "workflow identity mismatch")
        if recovery:
            require(value["state"] in ("active", "cancelled"), "invalid workflow state")
            value["state"] = "cancelled"
            replace_json(root / "workflow.json", value)  # durable BEFORE recovery
        else:
            require(value["state"] == "active" and generation == value["generation"], "workflow generation missing, cancelled or stale")
        yield
    finally:
        os.close(fd)


def recover_workflow(root, case, source_id):
    with workflow_lock(root, case, source_id, recovery=True):
        recover_units(root, case, source_id)
        (root / "workflow.json").unlink()
        sync_directory(root)


def run_workflow(source, root, case, source_id, generation):
    with workflow_lock(root, case, source_id, generation):
        units = root / "units"
        if not units.exists():
            units.mkdir(mode=0o700)
            sync_directory(root)
        require(not units.is_symlink() and units.stat().st_uid == os.geteuid() and stat.S_IMODE(units.stat().st_mode) == 0o700 and not list(units.iterdir()), "unexpected pending units")
        return convert(source, root, case, source_id)


def sandbox_args(source, output):
    here = Path(__file__).resolve()
    return [TOOLS["bwrap"], "--unshare-user", "--unshare-all", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv", "--setenv", "LANG", "C", "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64", "--proc", "/proc", "--remount-ro", "/proc", "--dir", "/dev", "--dev-bind", "/dev/null", "/dev/null", "--remount-ro", "/dev/null",
            "--dir", "/in", "--ro-bind", str(source), "/in/source", "--dir", "/out", "--bind", str(output), "/out/raw", "--dir", "/runner",
            "--ro-bind", str(here), "/runner/bridge.py", "--ro-bind", str(Path(q.__file__).resolve()), "/runner/convert_qcow2_derived.py", "--ro-bind", str(Path(s.__file__).resolve()), "/runner/stage_original_file.py",
            "--dir", "/tmp", "--dir", "/run", "--dir", "/home", "--remount-ro", "/"]


def sandbox_validate(virtual, previous):
    mounts = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        mounts.append((fields[4], "ro" in fields[5].split(",")))
    expected = {"/", "/usr", "/lib", "/lib64", "/proc", "/dev/null", "/in/source", "/out/raw", "/runner/bridge.py", "/runner/convert_qcow2_derived.py", "/runner/stage_original_file.py"}
    require(len(mounts) == len(expected) and {p for p, _ in mounts} == expected and all(ro == (p != "/out/raw") for p, ro in mounts), "unexpected sandbox mounts")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    require(all(int(status[k].strip(), 16) == 0 for k in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")) and status["NoNewPrivs"].strip() == "1", "capability isolation missing")
    require(set(previous) == {"mnt", "pid", "net", "user"} and all(os.readlink("/proc/self/ns/" + k) != v for k, v in previous.items()), "namespace isolation missing")
    require([line.split(":", 1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]] == ["lo"], "network isolation missing")
    descriptors = set()
    for name in os.listdir("/proc/self/fd"):
        try:
            os.fstat(int(name))
        except OSError:
            continue
        descriptors.add(int(name))
    require(descriptors == {0, 1, 2} and all(not stat.S_ISREG(os.fstat(fd).st_mode) for fd in descriptors), "inherited descriptors")
    for path in ("/", "/out", "/in", "/dev", "/proc", "/tmp", "/run", "/home"):
        require(os.statvfs(path).f_flag & os.ST_RDONLY, "writable directory")
    for name in ("/in/source", "/out/raw"):
        info = os.stat(name, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, "invalid sandbox file")
    require(os.stat("/in/source").st_size <= INPUT_MAX and os.stat("/out/raw").st_size == virtual, "sandbox file size mismatch")
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.unshare(0x10000000) != 0 and ctypes.get_errno() in (1, 28, 87), "nested user namespace not denied")
    return {"onlyWritableFile": "/out/raw", "networkIsolated": True, "readOnlyDirectories": True, "inheritedDescriptors": 3, "capabilitiesZero": True, "nestedUsernsDenied": True}


def service_limits(unit, virtual, group):
    require(UNIT_RE.fullmatch(unit), "invalid owned service")
    entries = [line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::")]
    require(entries == [group], "wrong cgroup")
    group_dir = group_path(group, unit)
    actual = {k: (group_dir / k).read_text().strip() for k in ("memory.max", "memory.swap.max", "pids.max", "cpu.max")}
    require(actual["memory.max"] == str(MEMORY_MAX) and actual["memory.swap.max"] == "0" and actual["pids.max"] == str(TASKS_MAX), "cgroup limits ineffective")
    cpu = actual["cpu.max"].split()
    require(len(cpu) == 2 and cpu[0].isdigit() and 0 < int(cpu[0]) <= int(cpu[1]), "CPU quota ineffective")
    for key, value in ((resource.RLIMIT_FSIZE, virtual), (resource.RLIMIT_CPU, CPU_SECONDS), (resource.RLIMIT_AS, AS_MAX)):
        require(resource.getrlimit(key) == (value, value), "rlimit ineffective")
    rc, data, _ = q._capture([TOOLS["ctl"], "--user", "show", unit, "--property=RuntimeMaxUSec", "--property=KillMode"], 3)
    props = dict(line.split("=", 1) for line in data.decode("ascii").splitlines() if "=" in line)
    require(rc == 0 and props.get("RuntimeMaxUSec") in ("30min", "1800s", "30min 0s") and props.get("KillMode") == "control-group", "service deadline ineffective")
    actual["controlGroup"] = group
    return actual


def active_generation(root, case, source_id, expected=None):
    require(ID_RE.fullmatch(case) and ID_RE.fullmatch(source_id), "invalid service scope")
    with ExitStack() as stack:
        checks = []
        parent = s._walk(s._path(root), stack, checks)
        s._private_parent(parent)
        value = private_json(root / "workflow.json")
        require(set(value) == {"schemaVersion", "caseId", "sourceId", "generation", "state"} and value["schemaVersion"] == 1 and value["caseId"] == case and value["sourceId"] == source_id and value["state"] == "active" and re.fullmatch(r"[0-9a-f]{32}", value["generation"]) and (expected is None or value["generation"] == expected), "registered service generation is no longer active")
        s._check_walks(checks)
        return value["generation"]


def registered_service(root, case, source_id, generation, unit, group):
    # This gate runs AFTER systemd registration but BEFORE service/property,
    # sandbox or output operations. A delayed launcher cannot revive a removed
    # or replacement workflow, even if recovery stopped a then-unknown unit.
    require(re.fullmatch(r"[0-9a-f]{32}", generation), "missing service generation")
    active_generation(root, case, source_id, generation)
    match = UNIT_RE.fullmatch(unit)
    require(match is not None, "invalid registered unit")
    group_path(group, unit)
    with ExitStack() as stack:
        checks = []
        parent = s._walk(root / "units", stack, checks)
        s._private_parent(parent)
        value = private_json(root / "units" / (match[1] + ".json"))
        require(value == {"unit": unit, "caseId": case, "sourceId": source_id, "controlGroup": group}, "registered service no longer has its exact pending journal")
        s._check_walks(checks)


def run_unit(root, case, source_id, mode, source, output, virtual, original_name):
    require(mode in ("probe", "convert"), "unknown unit mode")
    generation = active_generation(root, case, source_id)
    token = uuid.uuid4().hex
    unit = "postmortem-vmdk-" + token + ".service"
    journal = root / "units" / (token + ".json")
    group = app_slice() + "/" + unit
    group_path(group, unit)
    # Durable BEFORE every launch, including the synthetic probe.
    write_new_json(journal, {"unit": unit, "caseId": case, "sourceId": source_id, "controlGroup": group})
    argv = [TOOLS["run"], "--user", "--quiet", "--wait", "--pipe", "--collect", "--unit=" + unit, "--slice=app.slice",
            f"--property=MemoryMax={MEMORY_MAX}", "--property=MemorySwapMax=0", f"--property=TasksMax={TASKS_MAX}", "--property=CPUQuota=100%", f"--property=RuntimeMaxSec={RUNTIME}s", "--property=TimeoutStopSec=1s", "--property=KillMode=control-group", f"--property=LimitFSIZE={virtual}", f"--property=LimitCPU={CPU_SECONDS}", f"--property=LimitAS={AS_MAX}", "--property=NoNewPrivileges=yes", "--property=UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONHOME",
            TOOLS["python"], "-I", "-S", str(Path(__file__).resolve()), "--_service", mode, unit, str(source), str(output), str(virtual), original_name, group, str(root), case, source_id, generation]
    try:
        rc, data, counts = q._capture(argv, RUNTIME + 15, cleanup=lambda: stop_unit(unit, group))
        require(rc == 0, "isolated workflow failed")
        result = json.loads(data)
        require(result.get("verified") is True and result.get("limits", {}).get("controlGroup") == group, "service verification missing")
        result["pipeCounts"] = counts
        return result
    finally:
        stop_unit(unit, group)
        journal.unlink()  # Remains pending if quiescence cannot be verified.
        sync_directory(journal.parent)


def stream(fd, maximum, deadline, output=None):
    digest, total = hashlib.sha256(), 0
    while True:
        require(time.monotonic() < deadline, "workflow deadline exceeded")
        data = os.read(fd, min(1024 * 1024, maximum - total + 1))
        if not data:
            return digest.hexdigest(), total
        total += len(data)
        require(total <= maximum, "stream exceeds bound")
        digest.update(data)
        if output is not None:
            s._write_all(output, data)


def helpers():
    result = {}
    for name, path in (("vmdk", Path(__file__).resolve()), ("lifecycle", Path(q.__file__).resolve()), ("stager", Path(s.__file__).resolve())):
        for part in (path, *path.parents):
            info = part.stat()
            require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022, "untrusted helper ancestry")
        require(path.is_file(), "helper is not regular")
        data = path.read_bytes()
        require(len(data) <= 1024 * 1024, "helper exceeds bound")
        result[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    return result


def convert(source, root, case, source_id):
    deadline = time.monotonic() + WORKFLOW_SECONDS
    require(ID_RE.fullmatch(case) and ID_RE.fullmatch(source_id), "invalid scoped identity")
    tools, helper_hashes = q._tools(), helpers()
    owned, success = [], False
    with ExitStack() as stack:
        checks = []
        parent = s._walk(root, stack, checks)
        s._private_parent(parent)
        require(s._absent(parent, "disk.raw") and s._absent(parent, "manifest.json") and s._absent(parent, "scratch.vmdk"), "representation already exists or is incomplete")
        source_parent = s._walk(source.parent, stack, checks)
        original_fd, original = s._open_regular(source_parent, source.name, stack, INPUT_MAX)
        header = native_header(original_fd, source.name)
        virtual = header["virtualBytes"]
        available = os.fstatvfs(parent)
        require(available.f_bavail * available.f_frsize >= virtual + original.st_size + 2 * 1024**3, "insufficient conservative free space")
        try:
            # Fresh private probe files; no converter receives original bytes.
            probe_fd, probe_name = s._temporary(parent, stack, owned)
            os.ftruncate(probe_fd, 1024 * 1024)
            probe_in, probe_in_name = s._temporary(parent, stack, owned)
            s._write_all(probe_in, b"synthetic-only")
            probe = run_unit(root, case, source_id, "probe", root / probe_in_name, root / probe_name, 1024 * 1024, source.name)
            copy_fd, copy_name = s._temporary(parent, stack, owned)
            source_hash, copied = stream(original_fd, INPUT_MAX, deadline, copy_fd)
            require(copied == original.st_size, "source size changed")
            os.fsync(copy_fd)
            copy_info = os.fstat(copy_fd)
            os.lseek(copy_fd, 0, os.SEEK_SET)
            copy_hash, copy_bytes = stream(copy_fd, INPUT_MAX, deadline)
            require((copy_hash, copy_bytes) == (source_hash, copied), "copy verification failed")
            s._stable(original_fd, source_parent, source.name, original)
            raw_fd, raw_name = s._temporary(parent, stack, owned)
            os.ftruncate(raw_fd, virtual)
            raw_id = s._identity(os.fstat(raw_fd))
            execution = run_unit(root, case, source_id, "convert", root / copy_name, root / raw_name, virtual, source.name)
            require(time.monotonic() < deadline, "workflow deadline exceeded")
            s._stable(copy_fd, parent, copy_name, copy_info)
            os.lseek(copy_fd, 0, os.SEEK_SET)
            require(stream(copy_fd, INPUT_MAX, deadline) == (source_hash, copied), "staged copy changed")
            final = os.fstat(raw_fd)
            require(s._identity(final) == raw_id and stat.S_ISREG(final.st_mode) and stat.S_IMODE(final.st_mode) == 0o600 and final.st_nlink == 1 and final.st_size == virtual, "output identity/size mismatch")
            os.fsync(raw_fd)
            os.lseek(raw_fd, 0, os.SEEK_SET)
            raw_hash, raw_bytes = stream(raw_fd, virtual, deadline)
            require(raw_bytes == virtual, "raw length mismatch")
            s._stable(raw_fd, parent, raw_name, final)
            s._stable(original_fd, source_parent, source.name, original)
            require(q._tools() == tools and helpers() == helper_hashes, "installed runtime/helpers changed")
            result = {"schemaVersion": 1, "profile": "standalone-streamOptimized-v1", "caseId": case, "sourceId": source_id, "sourcePath": str(source), "source": identity(original), "sourceSha256": source_hash, "stagedSha256": copy_hash, "rawSha256": raw_hash, "raw": identity(final), "nativeHeader": header, "tools": tools, "helpers": helper_hashes, "probe": probe, "execution": execution, "fixedArguments": ["convert", "-n", "-f", "vmdk", "-O", "raw", "/in/source", "/out/raw"], "limits": {"inputBytes": INPUT_MAX, "virtualBytes": VIRTUAL_MAX, "memoryBytes": MEMORY_MAX, "swapBytes": 0, "tasks": TASKS_MAX, "runtimeSeconds": RUNTIME, "workflowSeconds": WORKFLOW_SECONDS}, "semantics": "Derived current disk bytes; no guest execution, backing resolution, snapshot/deleted-byte completeness guarantee"}
            report_fd, report_name = s._temporary(parent, stack, owned)
            s._write_all(report_fd, (json.dumps(result, sort_keys=True) + "\n").encode())
            os.fsync(report_fd)
            s._check_walks(checks)
            s._publish(parent, raw_name, "disk.raw")
            owned.append((parent, "disk.raw", raw_id, False))
            # rename changes ctime: capture publication identity in a NEW report
            # before publication, preserving atime/mtime and inode/length checks.
            published = os.fstat(raw_fd)
            require(s._snapshot(published)[:-1] == s._snapshot(final)[:-1], "raw changed during publication")
            result["raw"] = identity(published)
            os.ftruncate(report_fd, 0)
            os.lseek(report_fd, 0, os.SEEK_SET)
            s._write_all(report_fd, (json.dumps(result, sort_keys=True) + "\n").encode())
            os.fsync(report_fd)
            s._stable(original_fd, source_parent, source.name, original)
            s._publish(parent, report_name, "manifest.json")
            owned.append((parent, "manifest.json", s._identity(os.fstat(report_fd)), False))
            os.fsync(parent)
            success = True
            return result
        finally:
            # No inode may be removed until ALL own unit intents are quiescent.
            recover_units(root, case, source_id)
            for fd, name, inode, temporary in reversed(owned):
                if temporary or not success:
                    s._remove_owned(fd, name, inode)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--_sandbox":
        mode, virtual, original_name = sys.argv[2], int(sys.argv[3]), sys.argv[4]
        require(mode in ("probe", "convert") and 0 < virtual <= VIRTUAL_MAX, "invalid sandbox invocation")
        checked = sandbox_validate(virtual, json.loads(sys.argv[5]))
        if mode == "probe":
            checked.update(q._probe_inode_denial(virtual))
        print("VMDK_CHECK " + json.dumps(checked), flush=True)
        if mode == "convert":
            fd = os.open("/in/source", os.O_RDONLY | os.O_NOFOLLOW)
            try:
                require(native_header(fd, original_name)["virtualBytes"] == virtual, "staged header mismatch")
            finally:
                os.close(fd)
            os.execv(TOOLS["qemu"], [TOOLS["qemu"], "convert", "-n", "-f", "vmdk", "-O", "raw", "/in/source", "/out/raw"])
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--_service":
        mode, unit, source, output, virtual, name, group, root, case, source_id, generation = sys.argv[2:13]
        registered_service(s._path(root), case, source_id, generation, unit, group)
        virtual = int(virtual)
        limits = service_limits(unit, virtual, group)
        previous = {k: os.readlink("/proc/self/ns/" + k) for k in ("mnt", "pid", "net", "user")}
        rc, data, counts = q._capture(sandbox_args(Path(source), Path(output)) + [TOOLS["python"], "-I", "-S", "/runner/bridge.py", "--_sandbox", mode, str(virtual), name, json.dumps(previous)], RUNTIME - 5, cleanup=lambda: stop_unit(unit, group))
        lines = data.splitlines()
        require(rc == 0 and lines and lines[0].startswith(b"VMDK_CHECK "), "sandbox failed")
        print(json.dumps({"verified": True, "limits": limits, "sandbox": json.loads(lines[0][11:]), "counts": counts}), flush=True)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source")
    parser.add_argument("--root", required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--source-id", required=True)
    parser.add_argument("--recover", action="store_true")
    parser.add_argument("--generation")
    args = parser.parse_args()
    root = s._path(args.root)
    with ExitStack() as stack:
        checks = []
        parent = s._walk(root, stack, checks)
        s._private_parent(parent)
        if args.recover:
            recover_workflow(root, args.case_id, args.source_id)
        else:
            require(args.source is not None and args.generation is not None, "explicit source and generation required")
            run_workflow(s._path(args.source), root, args.case_id, args.source_id, args.generation)


if __name__ == "__main__":
    try:
        main()
    except (BridgeError, q.BridgeError, s.StagingError, OSError, ValueError, IndexError, KeyError, TypeError, subprocess.SubprocessError):
        print("VMDK representation refused or failed; tool/descriptor text suppressed.", file=sys.stderr)
        sys.exit(1)
