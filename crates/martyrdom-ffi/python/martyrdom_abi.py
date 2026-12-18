#!/usr/bin/env python3
"""Zero-dependency Python 3 SDK and CLI for the Martyrdom C ABI (libmartyrdom).

Supports both:
  1. Live Desktop ABI Session mode (drives the running martyrdom-desktop UI AND
     executes all coordinator + workbench operations against its in-process core
     with zero workspace lock conflict via MARTYRDOM_SESSION_PORT and
     MARTYRDOM_SESSION_TOKEN).
  2. Headless mode (opens an in-process MartyrdomCore directly on --data-dir).
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import os
import platform
import sys
from pathlib import Path
from typing import Any, Optional, Tuple

MARTYRDOM_STATUS_OK = 0
MARTYRDOM_CAP_COORDINATOR = 1 << 0
MARTYRDOM_CAP_SECRETS = 1 << 1
MARTYRDOM_CAP_EVENTS = 1 << 2
MARTYRDOM_CAP_REGISTRY = 1 << 3
MARTYRDOM_CAP_ACCOUNTS = 1 << 4
MARTYRDOM_CAP_WORKBENCH = 1 << 5
MARTYRDOM_CAP_LIVE_SESSION = 1 << 6


class _MartyrdomBuffer(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("capacity", ctypes.c_size_t),
    ]


class _MartyrdomSecretBuffer(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("capacity", ctypes.c_size_t),
    ]


class _MartyrdomContentSlice(ctypes.Structure):
    _fields_ = [
        ("bytes", _MartyrdomBuffer),
        ("mime_type", _MartyrdomBuffer),
        ("offset", ctypes.c_uint64),
        ("total", ctypes.c_uint64),
        ("partial", ctypes.c_bool),
    ]


class MartyrdomError(RuntimeError):
    """Error raised when a libmartyrdom ABI call returns a non-OK status."""

    def __init__(self, status: int, status_name: str, message: str) -> None:
        super().__init__(f"{status_name} ({status}): {message}")
        self.status = status
        self.status_name = status_name
        self.message = message


def _default_lib_filename() -> str:
    system = platform.system()
    if system == "Darwin":
        return "libmartyrdom.dylib"
    if system == "Windows":
        return "martyrdom.dll"
    return "libmartyrdom.so"


def find_library(explicit_path: Optional[str] = None) -> str:
    """Locate libmartyrdom shared library across env, repo build outputs, and system paths."""
    if explicit_path:
        return explicit_path
    env_path = os.environ.get("MARTYRDOM_LIB")
    if env_path:
        return env_path

    lib_name = _default_lib_filename()
    here = Path(__file__).resolve().parent
    repo_root = here.parent.parent.parent
    candidates = [
        here / lib_name,
        here.parent / "target" / "release" / lib_name,
        here.parent / "target" / "debug" / lib_name,
        repo_root / "apps" / "api" / "target" / "release" / lib_name,
        repo_root / "apps" / "api" / "target" / "debug" / lib_name,
        repo_root / "apps" / "desktop" / "target" / "release" / lib_name,
        repo_root / "apps" / "desktop" / "target" / "debug" / lib_name,
        Path.cwd() / lib_name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return lib_name


def _enc(value: Optional[str]) -> Optional[bytes]:
    if value is None:
        return None
    return value.encode("utf-8")


class MartyrdomLib:
    """Typed ctypes binding for libmartyrdom."""

    def __init__(self, lib_path: Optional[str] = None) -> None:
        self.path = find_library(lib_path)
        self.cdll = ctypes.CDLL(self.path)
        self._bind()

    def _bind(self) -> None:
        c = self.cdll
        c_vp = ctypes.c_void_p
        c_cp = ctypes.c_char_p
        c_i32 = ctypes.c_int32
        c_u16 = ctypes.c_uint16
        c_u32 = ctypes.c_uint32
        c_u64 = ctypes.c_uint64
        c_sz = ctypes.c_size_t
        c_bool = ctypes.c_bool
        p_buf = ctypes.POINTER(_MartyrdomBuffer)
        p_sbuf = ctypes.POINTER(_MartyrdomSecretBuffer)
        p_slice = ctypes.POINTER(_MartyrdomContentSlice)
        p_err = ctypes.POINTER(c_vp)

        c.martyrdom_abi_version.argtypes = []
        c.martyrdom_abi_version.restype = c_u32

        c.martyrdom_version.argtypes = []
        c.martyrdom_version.restype = c_cp

        c.martyrdom_capabilities.argtypes = []
        c.martyrdom_capabilities.restype = c_u64

        c.martyrdom_error_code_name.argtypes = [c_i32]
        c.martyrdom_error_code_name.restype = c_cp

        c.martyrdom_error_code.argtypes = [c_vp]
        c.martyrdom_error_code.restype = c_i32

        c.martyrdom_error_message.argtypes = [c_vp]
        c.martyrdom_error_message.restype = c_cp

        c.martyrdom_error_free.argtypes = [c_vp]
        c.martyrdom_error_free.restype = None

        c.martyrdom_buffer_free.argtypes = [_MartyrdomBuffer]
        c.martyrdom_buffer_free.restype = None

        c.martyrdom_secret_buffer_free.argtypes = [_MartyrdomSecretBuffer]
        c.martyrdom_secret_buffer_free.restype = None

        c.martyrdom_content_slice_free.argtypes = [_MartyrdomContentSlice]
        c.martyrdom_content_slice_free.restype = None

        # Live session API
        c.martyrdom_session_connect.argtypes = [c_u16, c_cp, ctypes.POINTER(c_vp), p_err]
        c.martyrdom_session_connect.restype = c_i32

        c.martyrdom_session_connect_env.argtypes = [ctypes.POINTER(c_vp), p_err]
        c.martyrdom_session_connect_env.restype = c_i32

        c.martyrdom_session_free.argtypes = [c_vp]
        c.martyrdom_session_free.restype = None

        c.martyrdom_session_call.argtypes = [c_vp, c_cp, c_cp, c_cp, p_buf, p_err]
        c.martyrdom_session_call.restype = c_i32

        c.martyrdom_session_call_binary.argtypes = [c_vp, c_cp, c_cp, c_cp, p_buf, p_buf, p_err]
        c.martyrdom_session_call_binary.restype = c_i32

        c.martyrdom_session_call_secret.argtypes = [c_vp, c_cp, c_cp, c_cp, p_sbuf, p_err]
        c.martyrdom_session_call_secret.restype = c_i32

        c.martyrdom_ui_get_state.argtypes = [c_vp, p_buf, p_err]
        c.martyrdom_ui_get_state.restype = c_i32

        c.martyrdom_ui_navigate.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_ui_navigate.restype = c_i32

        c.martyrdom_ui_select_case.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_ui_select_case.restype = c_i32

        c.martyrdom_ui_select_source.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_ui_select_source.restype = c_i32

        c.martyrdom_ui_select_file.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_ui_select_file.restype = c_i32

        c.martyrdom_ui_select_artifact.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_ui_select_artifact.restype = c_i32

        c.martyrdom_ui_open_tool.argtypes = [c_vp, c_cp, c_bool, p_buf, p_err]
        c.martyrdom_ui_open_tool.restype = c_i32

        c.martyrdom_ui_refresh.argtypes = [c_vp, p_buf, p_err]
        c.martyrdom_ui_refresh.restype = c_i32

        # Headless core subset
        c.martyrdom_core_open.argtypes = [c_cp, ctypes.POINTER(c_vp), p_err]
        c.martyrdom_core_open.restype = c_i32

        c.martyrdom_core_free.argtypes = [c_vp]
        c.martyrdom_core_free.restype = None

        c.martyrdom_health.argtypes = [c_vp, p_buf, p_err]
        c.martyrdom_health.restype = c_i32

        c.martyrdom_runtime_diagnostics.argtypes = [c_vp, p_buf, p_err]
        c.martyrdom_runtime_diagnostics.restype = c_i32

        c.martyrdom_list_techniques.argtypes = [c_vp, p_buf, p_err]
        c.martyrdom_list_techniques.restype = c_i32

        c.martyrdom_list_cases.argtypes = [c_vp, p_buf, p_err]
        c.martyrdom_list_cases.restype = c_i32

        c.martyrdom_get_case.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_get_case.restype = c_i32

        c.martyrdom_create_case.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_create_case.restype = c_i32

        c.martyrdom_list_sources.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_list_sources.restype = c_i32

        c.martyrdom_create_source.argtypes = [c_vp, c_cp, c_cp, c_vp, p_buf, p_err]
        c.martyrdom_create_source.restype = c_i32

        c.martyrdom_list_files.argtypes = [c_vp, c_cp, c_cp, p_buf, p_err]
        c.martyrdom_list_files.restype = c_i32

        c.martyrdom_read_file_range.argtypes = [c_vp, c_cp, c_cp, c_u64, c_u64, p_slice, p_err]
        c.martyrdom_read_file_range.restype = c_i32

        c.martyrdom_list_artifacts.argtypes = [c_vp, c_cp, c_cp, p_buf, p_err]
        c.martyrdom_list_artifacts.restype = c_i32

        c.martyrdom_artifact_facets.argtypes = [c_vp, c_cp, c_cp, p_buf, p_err]
        c.martyrdom_artifact_facets.restype = c_i32

        c.martyrdom_case_coverage.argtypes = [c_vp, c_cp, p_buf, p_err]
        c.martyrdom_case_coverage.restype = c_i32

    def abi_version(self) -> int:
        return int(self.cdll.martyrdom_abi_version())

    def version(self) -> str:
        raw = self.cdll.martyrdom_version()
        return raw.decode("utf-8") if raw else ""

    def capabilities(self) -> int:
        return int(self.cdll.martyrdom_capabilities())

    def status_name(self, status: int) -> str:
        raw = self.cdll.martyrdom_error_code_name(status)
        return raw.decode("utf-8") if raw else "unknown"

    def check(self, status: int, err_ptr: ctypes.c_void_p) -> None:
        if status == MARTYRDOM_STATUS_OK:
            if err_ptr.value:
                self.cdll.martyrdom_error_free(err_ptr)
            return
        message = ""
        if err_ptr.value:
            raw = self.cdll.martyrdom_error_message(err_ptr)
            if raw:
                message = raw.decode("utf-8", errors="replace")
            self.cdll.martyrdom_error_free(err_ptr)
        raise MartyrdomError(int(status), self.status_name(int(status)), message)

    def take_bytes(self, buf: _MartyrdomBuffer) -> bytes:
        try:
            if not buf.data or buf.len == 0:
                return b""
            return ctypes.string_at(buf.data, buf.len)
        finally:
            self.cdll.martyrdom_buffer_free(buf)

    def take_json(self, buf: _MartyrdomBuffer) -> Any:
        raw = self.take_bytes(buf)
        if not raw:
            return None
        return json.loads(raw.decode("utf-8"))

    def take_secret_json(self, buf: _MartyrdomSecretBuffer) -> Any:
        try:
            if not buf.data or buf.len == 0:
                return None
            raw = ctypes.string_at(buf.data, buf.len)
            return json.loads(raw.decode("utf-8"))
        finally:
            self.cdll.martyrdom_secret_buffer_free(buf)


class MartyrdomSession:
    """Authenticated live-session handle connected to a running martyrdom-desktop instance."""

    def __init__(self, lib: MartyrdomLib, handle: ctypes.c_void_p) -> None:
        self._lib = lib
        self._handle = handle

    @classmethod
    def connect(
        cls,
        port: int,
        token: str,
        lib: Optional[MartyrdomLib] = None,
        lib_path: Optional[str] = None,
    ) -> "MartyrdomSession":
        lib = lib or MartyrdomLib(lib_path)
        out = ctypes.c_void_p()
        err = ctypes.c_void_p()
        rc = lib.cdll.martyrdom_session_connect(
            ctypes.c_uint16(port), _enc(token), ctypes.byref(out), ctypes.byref(err)
        )
        lib.check(rc, err)
        return cls(lib, out)

    @classmethod
    def connect_env(
        cls,
        lib: Optional[MartyrdomLib] = None,
        lib_path: Optional[str] = None,
    ) -> "MartyrdomSession":
        lib = lib or MartyrdomLib(lib_path)
        out = ctypes.c_void_p()
        err = ctypes.c_void_p()
        rc = lib.cdll.martyrdom_session_connect_env(ctypes.byref(out), ctypes.byref(err))
        lib.check(rc, err)
        return cls(lib, out)

    def close(self) -> None:
        if self._handle and self._handle.value:
            self._lib.cdll.martyrdom_session_free(self._handle)
            self._handle = ctypes.c_void_p()

    def __enter__(self) -> "MartyrdomSession":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _require_handle(self) -> ctypes.c_void_p:
        if not self._handle or not self._handle.value:
            raise RuntimeError("MartyrdomSession is closed")
        return self._handle

    def call(
        self,
        op: str,
        params: Optional[dict[str, Any]] = None,
        secrets: Optional[dict[str, Any]] = None,
    ) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        params_raw = json.dumps(params).encode("utf-8") if params is not None else None
        secrets_raw = json.dumps(secrets).encode("utf-8") if secrets is not None else None
        rc = self._lib.cdll.martyrdom_session_call(
            self._require_handle(),
            _enc(op),
            params_raw,
            secrets_raw,
            ctypes.byref(buf),
            ctypes.byref(err),
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def call_binary(
        self,
        op: str,
        params: Optional[dict[str, Any]] = None,
        secrets: Optional[dict[str, Any]] = None,
    ) -> Tuple[Any, bytes]:
        meta_buf = _MartyrdomBuffer()
        bytes_buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        params_raw = json.dumps(params).encode("utf-8") if params is not None else None
        secrets_raw = json.dumps(secrets).encode("utf-8") if secrets is not None else None
        rc = self._lib.cdll.martyrdom_session_call_binary(
            self._require_handle(),
            _enc(op),
            params_raw,
            secrets_raw,
            ctypes.byref(meta_buf),
            ctypes.byref(bytes_buf),
            ctypes.byref(err),
        )
        self._lib.check(rc, err)
        meta = self._lib.take_json(meta_buf)
        data = self._lib.take_bytes(bytes_buf)
        return meta, data

    def call_secret(
        self,
        op: str,
        params: Optional[dict[str, Any]] = None,
        secrets: Optional[dict[str, Any]] = None,
    ) -> Any:
        sbuf = _MartyrdomSecretBuffer()
        err = ctypes.c_void_p()
        params_raw = json.dumps(params).encode("utf-8") if params is not None else None
        secrets_raw = json.dumps(secrets).encode("utf-8") if secrets is not None else None
        rc = self._lib.cdll.martyrdom_session_call_secret(
            self._require_handle(),
            _enc(op),
            params_raw,
            secrets_raw,
            ctypes.byref(sbuf),
            ctypes.byref(err),
        )
        self._lib.check(rc, err)
        return self._lib.take_secret_json(sbuf)

    def ops(self) -> Any:
        return self.call("session.ops")

    def ui_state(self) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_ui_get_state(
            self._require_handle(), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def ui_navigate(self, view: str) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_ui_navigate(
            self._require_handle(), _enc(view), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def ui_select_case(self, case_id: str) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_ui_select_case(
            self._require_handle(), _enc(case_id), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def ui_select_source(self, source_id: Optional[str] = None) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_ui_select_source(
            self._require_handle(), _enc(source_id), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def ui_select_file(self, file_id: str) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_ui_select_file(
            self._require_handle(), _enc(file_id), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def ui_select_artifact(self, artifact_id: str) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_ui_select_artifact(
            self._require_handle(), _enc(artifact_id), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def ui_open_tool(self, tool: str, open_tool: bool = True) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_ui_open_tool(
            self._require_handle(),
            _enc(tool),
            ctypes.c_bool(open_tool),
            ctypes.byref(buf),
            ctypes.byref(err),
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def ui_refresh(self) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_ui_refresh(
            self._require_handle(), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)


class MartyrdomCore:
    """Headless in-process coordinator handle (use when desktop is not open on the same data_dir)."""

    def __init__(self, lib: MartyrdomLib, handle: ctypes.c_void_p) -> None:
        self._lib = lib
        self._handle = handle

    @classmethod
    def open(
        cls,
        data_dir: str,
        technique_root: Optional[str] = None,
        bundle_root: Optional[str] = None,
        max_content_bytes: int = 0,
        lib: Optional[MartyrdomLib] = None,
        lib_path: Optional[str] = None,
    ) -> "MartyrdomCore":
        lib = lib or MartyrdomLib(lib_path)
        cfg: dict[str, Any] = {"dataDir": data_dir}
        if technique_root:
            cfg["techniqueRoot"] = technique_root
        if bundle_root:
            cfg["bundleRoot"] = bundle_root
        if max_content_bytes:
            cfg["maxContentBytes"] = max_content_bytes
        out = ctypes.c_void_p()
        err = ctypes.c_void_p()
        rc = lib.cdll.martyrdom_core_open(
            json.dumps(cfg).encode("utf-8"), ctypes.byref(out), ctypes.byref(err)
        )
        lib.check(rc, err)
        return cls(lib, out)

    def close(self) -> None:
        if self._handle and self._handle.value:
            self._lib.cdll.martyrdom_core_free(self._handle)
            self._handle = ctypes.c_void_p()

    def __enter__(self) -> "MartyrdomCore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _require_handle(self) -> ctypes.c_void_p:
        if not self._handle or not self._handle.value:
            raise RuntimeError("MartyrdomCore is closed")
        return self._handle

    def health(self) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_health(self._require_handle(), ctypes.byref(buf), ctypes.byref(err))
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def runtime_diagnostics(self) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_runtime_diagnostics(
            self._require_handle(), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def list_techniques(self) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_list_techniques(
            self._require_handle(), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def list_cases(self) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_list_cases(self._require_handle(), ctypes.byref(buf), ctypes.byref(err))
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def get_case(self, case_id: str) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_get_case(
            self._require_handle(), _enc(case_id), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def create_case(
        self,
        name: str,
        case_number: str = "",
        examiner: str = "",
        description: str = "",
    ) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        payload = json.dumps(
            {
                "name": name,
                "caseNumber": case_number,
                "examiner": examiner,
                "description": description,
            }
        ).encode("utf-8")
        rc = self._lib.cdll.martyrdom_create_case(
            self._require_handle(), payload, ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def list_sources(self, case_id: str) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_list_sources(
            self._require_handle(), _enc(case_id), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def create_source(
        self,
        case_id: str,
        path: str,
        name: str = "",
        kind: str = "directory",
    ) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        payload = json.dumps({"path": path, "name": name, "kind": kind}).encode("utf-8")
        rc = self._lib.cdll.martyrdom_create_source(
            self._require_handle(),
            _enc(case_id),
            payload,
            None,
            ctypes.byref(buf),
            ctypes.byref(err),
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def list_files(self, case_id: str, query: Optional[dict[str, Any]] = None) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        payload = json.dumps(query or {}).encode("utf-8")
        rc = self._lib.cdll.martyrdom_list_files(
            self._require_handle(), _enc(case_id), payload, ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def read_file_range(
        self, case_id: str, file_id: str, offset: int = 0, length: int = 65536
    ) -> bytes:
        sl = _MartyrdomContentSlice()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_read_file_range(
            self._require_handle(),
            _enc(case_id),
            _enc(file_id),
            ctypes.c_uint64(offset),
            ctypes.c_uint64(length),
            ctypes.byref(sl),
            ctypes.byref(err),
        )
        self._lib.check(rc, err)
        try:
            if not sl.bytes.data or sl.bytes.len == 0:
                return b""
            return ctypes.string_at(sl.bytes.data, sl.bytes.len)
        finally:
            self._lib.cdll.martyrdom_content_slice_free(sl)

    def list_artifacts(self, case_id: str, query: Optional[dict[str, Any]] = None) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        payload = json.dumps(query or {}).encode("utf-8")
        rc = self._lib.cdll.martyrdom_list_artifacts(
            self._require_handle(), _enc(case_id), payload, ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def artifact_facets(self, case_id: str, source_id: Optional[str] = None) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_artifact_facets(
            self._require_handle(),
            _enc(case_id),
            _enc(source_id),
            ctypes.byref(buf),
            ctypes.byref(err),
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)

    def case_coverage(self, case_id: str) -> Any:
        buf = _MartyrdomBuffer()
        err = ctypes.c_void_p()
        rc = self._lib.cdll.martyrdom_case_coverage(
            self._require_handle(), _enc(case_id), ctypes.byref(buf), ctypes.byref(err)
        )
        self._lib.check(rc, err)
        return self._lib.take_json(buf)


def _load_json_arg(raw: Optional[str], path: Optional[str]) -> Optional[dict[str, Any]]:
    if path:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    if raw is not None:
        return json.loads(raw)
    return None


def _load_secrets_stdin(enabled: bool) -> Optional[dict[str, Any]]:
    if not enabled:
        return None
    text = sys.stdin.read().strip()
    if not text:
        return None
    return json.loads(text)


def _open_session_from_args(args: argparse.Namespace, lib: MartyrdomLib) -> MartyrdomSession:
    if args.port is not None:
        token = os.environ.get(args.token_env)
        if not token:
            raise SystemExit(f"Environment variable {args.token_env} is not set")
        return MartyrdomSession.connect(args.port, token, lib=lib)
    if args.token_env != "MARTYRDOM_SESSION_TOKEN":
        port_raw = os.environ.get("MARTYRDOM_SESSION_PORT")
        token = os.environ.get(args.token_env)
        if not port_raw or not token:
            raise SystemExit(
                f"Missing MARTYRDOM_SESSION_PORT or {args.token_env} environment variable"
            )
        return MartyrdomSession.connect(int(port_raw), token, lib=lib)
    return MartyrdomSession.connect_env(lib=lib)


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=False))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="martyrdom_abi.py",
        description="Martyrdom C ABI CLI for live desktop sessions and headless workspaces.",
    )
    parser.add_argument("--lib", help="Path to libmartyrdom.so / .dylib / .dll")
    parser.add_argument(
        "--port",
        type=int,
        help="Live desktop session loopback port (defaults to MARTYRDOM_SESSION_PORT)",
    )
    parser.add_argument(
        "--token-env",
        default="MARTYRDOM_SESSION_TOKEN",
        help="Environment variable holding the 64-hex session token (default: MARTYRDOM_SESSION_TOKEN)",
    )
    parser.add_argument(
        "--data-dir",
        help="Workspace data directory for headless subcommands (when desktop is not open on it)",
    )
    parser.add_argument(
        "--techniques-dir",
        help="Optional techniques directory override for headless mode",
    )

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="Print libmartyrdom ABI version, capabilities, and library path")
    sub.add_parser("ops", help="List all supported live-session operations")

    ui = sub.add_parser("ui", help="Inspect or drive the live desktop GUI")
    ui_sub = ui.add_subparsers(dest="ui_command", required=True)
    ui_sub.add_parser("state", help="Get current live UI state snapshot")

    p_nav = ui_sub.add_parser("navigate", help="Switch active desktop tab")
    p_nav.add_argument(
        "view",
        choices=["files", "artifacts", "accounts", "registry", "summary", "explorer", "web", "geo", "deleted"],
    )

    p_case = ui_sub.add_parser("select-case", help="Open a case in the desktop GUI")
    p_case.add_argument("case_id")

    p_src = ui_sub.add_parser("select-source", help="Filter the desktop GUI to a source (or clear)")
    p_src.add_argument("source_id", nargs="?")
    p_src.add_argument("--clear", action="store_true", help="Clear the active source filter")

    p_file = ui_sub.add_parser("select-file", help="Select a file row in the desktop GUI")
    p_file.add_argument("file_id")

    p_art = ui_sub.add_parser("select-artifact", help="Select an artifact row in the desktop GUI")
    p_art.add_argument("artifact_id")

    p_tool = ui_sub.add_parser("open-tool", help="Open or close a desktop tool window")
    p_tool.add_argument(
        "tool",
        choices=[
            "coverage",
            "snapshots",
            "gallery",
            "investigation",
            "sessions",
            "memory_explorer",
            "browser_downloads",
            "cross_device_correlation",
        ],
    )
    p_tool.add_argument("--close", action="store_true", help="Close the tool instead of opening it")

    ui_sub.add_parser("refresh", help="Trigger a live UI refresh in the desktop GUI")

    p_call = sub.add_parser("call", help="Invoke any non-secret live-session operation")
    p_call.add_argument("op", help="Operation name (e.g. core.list_cases, workbench.case_coverage)")
    p_call.add_argument("params", nargs="?", help="JSON object parameters")
    p_call.add_argument("--params-file", help="Read JSON parameters from file")
    p_call.add_argument(
        "--secrets-stdin",
        action="store_true",
        help="Read SessionSecrets JSON from stdin (never pass secrets on argv)",
    )

    p_bin = sub.add_parser("call-binary", help="Invoke a live-session operation returning binary bytes")
    p_bin.add_argument("op", help="Operation name (e.g. core.read_file_range, core.export_case)")
    p_bin.add_argument("params", nargs="?", help="JSON object parameters")
    p_bin.add_argument("--params-file", help="Read JSON parameters from file")
    p_bin.add_argument("--secrets-stdin", action="store_true")
    p_bin.add_argument("--out", help="Write raw binary bytes to this file path")

    p_sec = sub.add_parser(
        "call-secret",
        help="Invoke a secret-returning live-session operation via zeroizing secret buffer",
    )
    p_sec.add_argument("op", help="Operation name (e.g. core.reveal_artifact_secret)")
    p_sec.add_argument("params", nargs="?", help="JSON object parameters")
    p_sec.add_argument("--params-file", help="Read JSON parameters from file")
    p_sec.add_argument("--secrets-stdin", action="store_true")

    hl = sub.add_parser("headless", help="Run headless in-process core commands against --data-dir")
    hl_sub = hl.add_subparsers(dest="hl_command", required=True)
    hl_sub.add_parser("health")
    hl_sub.add_parser("diagnostics")
    hl_sub.add_parser("techniques")
    hl_sub.add_parser("cases")

    hl_cc = hl_sub.add_parser("create-case")
    hl_cc.add_argument("--name", required=True)
    hl_cc.add_argument("--case-number", default="")
    hl_cc.add_argument("--examiner", default="")
    hl_cc.add_argument("--description", default="")

    hl_src = hl_sub.add_parser("sources")
    hl_src.add_argument("case_id")

    hl_cs = hl_sub.add_parser("create-source")
    hl_cs.add_argument("case_id")
    hl_cs.add_argument("--path", required=True)
    hl_cs.add_argument("--name", default="")
    hl_cs.add_argument("--kind", default="directory", choices=["directory", "disk-image", "memory-dump"])

    hl_files = hl_sub.add_parser("files")
    hl_files.add_argument("case_id")
    hl_files.add_argument("--query-json", default="{}")

    hl_read = hl_sub.add_parser("read-file")
    hl_read.add_argument("case_id")
    hl_read.add_argument("file_id")
    hl_read.add_argument("--offset", type=int, default=0)
    hl_read.add_argument("--length", type=int, default=65536)
    hl_read.add_argument("--out")

    hl_art = hl_sub.add_parser("artifacts")
    hl_art.add_argument("case_id")
    hl_art.add_argument("--query-json", default="{}")

    hl_cov = hl_sub.add_parser("coverage")
    hl_cov.add_argument("case_id")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    lib = MartyrdomLib(args.lib)

    if args.command == "info":
        caps = lib.capabilities()
        _print_json(
            {
                "library": lib.path,
                "abiVersion": lib.abi_version(),
                "capabilities": caps,
                "liveSession": bool(caps & MARTYRDOM_CAP_LIVE_SESSION),
            }
        )
        return 0

    if args.command == "headless":
        if not args.data_dir:
            parser.error("--data-dir is required for headless commands")
        with MartyrdomCore.open(
            args.data_dir, technique_root=args.techniques_dir, lib=lib
        ) as core:
            cmd = args.hl_command
            if cmd == "health":
                _print_json(core.health())
            elif cmd == "diagnostics":
                _print_json(core.runtime_diagnostics())
            elif cmd == "techniques":
                _print_json(core.list_techniques())
            elif cmd == "cases":
                _print_json(core.list_cases())
            elif cmd == "create-case":
                _print_json(
                    core.create_case(
                        args.name, args.case_number, args.examiner, args.description
                    )
                )
            elif cmd == "sources":
                _print_json(core.list_sources(args.case_id))
            elif cmd == "create-source":
                _print_json(core.create_source(args.case_id, args.path, args.name, args.kind))
            elif cmd == "files":
                _print_json(core.list_files(args.case_id, json.loads(args.query_json)))
            elif cmd == "read-file":
                data = core.read_file_range(args.case_id, args.file_id, args.offset, args.length)
                if args.out:
                    Path(args.out).write_bytes(data)
                    _print_json({"bytesWritten": len(data), "path": args.out})
                else:
                    _print_json(
                        {
                            "byteLength": len(data),
                            "base64": base64.b64encode(data).decode("ascii"),
                        }
                    )
            elif cmd == "artifacts":
                _print_json(core.list_artifacts(args.case_id, json.loads(args.query_json)))
            elif cmd == "coverage":
                _print_json(core.case_coverage(args.case_id))
        return 0

    with _open_session_from_args(args, lib) as session:
        if args.command == "ops":
            _print_json(session.ops())
        elif args.command == "ui":
            ucmd = args.ui_command
            if ucmd == "state":
                _print_json(session.ui_state())
            elif ucmd == "navigate":
                _print_json(session.ui_navigate(args.view))
            elif ucmd == "select-case":
                _print_json(session.ui_select_case(args.case_id))
            elif ucmd == "select-source":
                src = None if args.clear else args.source_id
                _print_json(session.ui_select_source(src))
            elif ucmd == "select-file":
                _print_json(session.ui_select_file(args.file_id))
            elif ucmd == "select-artifact":
                _print_json(session.ui_select_artifact(args.artifact_id))
            elif ucmd == "open-tool":
                _print_json(session.ui_open_tool(args.tool, not args.close))
            elif ucmd == "refresh":
                _print_json(session.ui_refresh())
        elif args.command == "call":
            params = _load_json_arg(args.params, args.params_file)
            secrets = _load_secrets_stdin(args.secrets_stdin)
            _print_json(session.call(args.op, params, secrets))
        elif args.command == "call-binary":
            params = _load_json_arg(args.params, args.params_file)
            secrets = _load_secrets_stdin(args.secrets_stdin)
            meta, data = session.call_binary(args.op, params, secrets)
            if args.out:
                Path(args.out).write_bytes(data)
                _print_json({"meta": meta, "bytesWritten": len(data), "path": args.out})
            else:
                _print_json(
                    {
                        "meta": meta,
                        "byteLength": len(data),
                        "base64": base64.b64encode(data).decode("ascii"),
                    }
                )
        elif args.command == "call-secret":
            params = _load_json_arg(args.params, args.params_file)
            secrets = _load_secrets_stdin(args.secrets_stdin)
            _print_json(session.call_secret(args.op, params, secrets))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except MartyrdomError as exc:
        print(json.dumps({"error": exc.message, "status": exc.status_name, "code": exc.status}), file=sys.stderr)
        raise SystemExit(2)
