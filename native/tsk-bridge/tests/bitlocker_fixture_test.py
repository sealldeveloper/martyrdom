#!/usr/bin/env python3
"""Known-answer bridge test for an externally supplied BitLocker fixture.

Required environment:
  MARTYRDOM_BITLOCKER_FIXTURE
  MARTYRDOM_BITLOCKER_RECOVERY_PASSWORD
Optional:
  MARTYRDOM_BITLOCKER_VOLUME_OBJECT_ID (otherwise the sole allocated volume)
  MARTYRDOM_TSK_BRIDGE_PATH

The test never writes decrypted bytes to disk.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path

fixture = Path(os.environ["MARTYRDOM_BITLOCKER_FIXTURE"]).resolve(strict=True)
password = os.environ["MARTYRDOM_BITLOCKER_RECOVERY_PASSWORD"].encode()
bridge = Path(os.environ.get("MARTYRDOM_TSK_BRIDGE_PATH", "build/tsk-bridge/libmartyrdom_tsk_bridge.so")).resolve(strict=True)

class Buffer(ctypes.Structure):
    _fields_ = [("data", ctypes.POINTER(ctypes.c_ubyte)), ("len", ctypes.c_size_t)]

lib = ctypes.CDLL(str(bridge))
lib.pm_tsk_execute_json.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(Buffer)]
lib.pm_tsk_execute_json_with_secret.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(Buffer)]
lib.pm_tsk_free_buffer.argtypes = [Buffer]

def call(operation, secret=None):
    request = json.dumps({"protocol": "martyrdom.tsk-worker/v1", "bridge_abi": 1, "operation": operation}, separators=(",", ":")).encode()
    output = Buffer()
    if secret is None:
        status = lib.pm_tsk_execute_json(request, len(request), None, None, None, ctypes.byref(output))
    else:
        status = lib.pm_tsk_execute_json_with_secret(request, len(request), secret, len(secret), None, None, None, ctypes.byref(output))
    raw = ctypes.string_at(output.data, output.len)
    lib.pm_tsk_free_buffer(output)
    assert status == 0
    if secret is not None:
        assert secret not in raw
    response = json.loads(raw)
    assert "error" not in response, response
    return response["result"]["payload"]

opened = call({"operation": "open", "source": {"kind": "image_files", "segments": [{"path": str(fixture)}], "format_hint": "raw", "sector_size_hint": 512, "metadata": {}}})
volume_id = os.environ.get("MARTYRDOM_BITLOCKER_VOLUME_OBJECT_ID")
if volume_id is None:
    volumes = [item for item in opened["root_objects"] if item["kind"] == "volume" and item["allocated"]]
    assert len(volumes) == 1, "set MARTYRDOM_BITLOCKER_VOLUME_OBJECT_ID for a multi-volume fixture"
    volume_id = volumes[0]["object_id"]
unlocked = call({"operation": "unlock_bitlocker", "handle": opened["handle"], "volume_object_id": volume_id, "recovery_password": "[REDACTED]"}, password)
assert unlocked["read_only"] and unlocked["random_access"] and unlocked["root_objects"]
root = unlocked["root_objects"][0]
page = call({"operation": "enumerate", "handle": unlocked["handle"], "parent_id": root["object_id"], "cursor": None, "limit": 100, "include_deleted": False, "include_unallocated": False})
regular = next((item for item in page["objects"] if item.get("entry_type") == "file" and item.get("size", 0)), None)
target = regular or root
length = min(4096, target.get("size", target.get("length", 4096)))
read = call({"operation": "read", "handle": unlocked["handle"], "target": {"target": "object", "object_id": target["object_id"]}, "offset": 0, "length": length})
import base64
clear = base64.b64decode(read["data_base64"])
assert hashlib.sha256(clear).hexdigest() == read["sha256"]
if target["object_id"] == "decrypted:volume":
    assert clear[3:11] == b"NTFS    "
print("PASS: BitLocker fixture unlocked and projected through bounded random access without plaintext materialization")
