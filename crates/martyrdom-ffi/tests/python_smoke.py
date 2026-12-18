#!/usr/bin/env python3
"""Minimal Python ctypes smoke test for libmartyrdom.so."""

import ctypes
import json
import os
import sys
import tempfile
import time


class MartyrdomBuffer(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("capacity", ctypes.c_size_t),
    ]


class MartyrdomContentSlice(ctypes.Structure):
    _fields_ = [
        ("bytes", MartyrdomBuffer),
        ("mime_type", MartyrdomBuffer),
        ("offset", ctypes.c_uint64),
        ("total", ctypes.c_uint64),
        ("partial", ctypes.c_bool),
    ]


def buf_to_bytes(buf: MartyrdomBuffer) -> bytes:
    if not buf.data or buf.len == 0:
        return b""
    return ctypes.string_at(buf.data, buf.len)


def main() -> int:
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} <path/to/libmartyrdom.so> <techniques_root>", file=sys.stderr)
        return 2

    lib_path = sys.argv[1]
    techniques_root = sys.argv[2]
    lib = ctypes.CDLL(lib_path)

    lib.martyrdom_abi_version.restype = ctypes.c_uint32
    lib.martyrdom_version.restype = ctypes.c_char_p
    lib.martyrdom_capabilities.restype = ctypes.c_uint64
    lib.martyrdom_buffer_free.argtypes = [MartyrdomBuffer]
    lib.martyrdom_content_slice_free.argtypes = [MartyrdomContentSlice]
    lib.martyrdom_error_code_name.argtypes = [ctypes.c_int]
    lib.martyrdom_error_code_name.restype = ctypes.c_char_p
    lib.martyrdom_error_message.argtypes = [ctypes.c_void_p]
    lib.martyrdom_error_message.restype = ctypes.c_char_p
    lib.martyrdom_error_free.argtypes = [ctypes.c_void_p]

    lib.martyrdom_runtime_diagnostics.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_runtime_diagnostics.restype = ctypes.c_int

    lib.martyrdom_get_file.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_get_file.restype = ctypes.c_int

    lib.martyrdom_event_stream_open.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_event_stream_open.restype = ctypes.c_int

    lib.martyrdom_event_stream_next.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_bool),
        ctypes.POINTER(ctypes.c_bool),
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_event_stream_next.restype = ctypes.c_int

    lib.martyrdom_event_stream_dropped.argtypes = [ctypes.c_void_p]
    lib.martyrdom_event_stream_dropped.restype = ctypes.c_uint64

    lib.martyrdom_event_stream_free.argtypes = [ctypes.c_void_p]

    lib.martyrdom_parse_safe_html.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_parse_safe_html.restype = ctypes.c_int

    lib.martyrdom_core_open.argtypes = [
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_core_open.restype = ctypes.c_int
    lib.martyrdom_core_free.argtypes = [ctypes.c_void_p]

    lib.martyrdom_create_case.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_create_case.restype = ctypes.c_int

    lib.martyrdom_create_source.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_create_source.restype = ctypes.c_int

    lib.martyrdom_list_sources.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_list_sources.restype = ctypes.c_int

    lib.martyrdom_list_files.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_list_files.restype = ctypes.c_int

    lib.martyrdom_read_file_range.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(MartyrdomContentSlice),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_read_file_range.restype = ctypes.c_int

    lib.martyrdom_export_case.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_export_case.restype = ctypes.c_int

    lib.martyrdom_delete_case.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_delete_case.restype = ctypes.c_int

    lib.martyrdom_lab_list_readers.argtypes = [
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_lab_list_readers.restype = ctypes.c_int

    lib.martyrdom_hex_search_file.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_hex_search_file.restype = ctypes.c_int

    lib.martyrdom_investigation_snapshot_load.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_investigation_snapshot_load.restype = ctypes.c_int

    lib.martyrdom_investigation_snapshot_summary.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_investigation_snapshot_summary.restype = ctypes.c_int

    lib.martyrdom_investigation_query.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_investigation_query.restype = ctypes.c_int

    lib.martyrdom_investigation_snapshot_free.argtypes = [ctypes.c_void_p]

    lib.martyrdom_notebook_upsert.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_notebook_upsert.restype = ctypes.c_int

    lib.martyrdom_notebook_remove.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_notebook_remove.restype = ctypes.c_int

    lib.martyrdom_report_render_html.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(MartyrdomBuffer),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.martyrdom_report_render_html.restype = ctypes.c_int

    assert lib.martyrdom_abi_version() == 1
    assert lib.martyrdom_version().decode("utf-8") == "1.0.2"
    assert lib.martyrdom_error_code_name(0) == b"ok"
    assert lib.martyrdom_error_code_name(8) == b"canceled"
    caps = lib.martyrdom_capabilities()
    assert caps & 1
    assert caps & (1 << 5)

    def check(status: int, err: ctypes.c_void_p, label: str) -> None:
        if status != 0:
            msg = lib.martyrdom_error_message(err).decode("utf-8") if err.value else ""
            if err.value:
                lib.martyrdom_error_free(err)
            raise RuntimeError(f"{label} failed: status={status} msg={msg}")

    with tempfile.TemporaryDirectory(prefix="martyrdom-py-abi-") as tmp:
        ws = os.path.join(tmp, "workspace")
        ev = os.path.join(tmp, "evidence")
        os.makedirs(ev)
        with open(os.path.join(ev, "note.txt"), "wb") as f:
            f.write(b"Python ctypes smoke fixture")

        core = ctypes.c_void_p()
        err = ctypes.c_void_p()
        cfg = json.dumps({
            "dataDir": ws,
            "techniqueRoot": techniques_root,
            "techniqueDevRoot": "",
        }).encode("utf-8")
        check(lib.martyrdom_core_open(cfg, ctypes.byref(core), ctypes.byref(err)), err, "core_open")

        try:
            buf = MartyrdomBuffer()
            check(lib.martyrdom_runtime_diagnostics(core, ctypes.byref(buf), ctypes.byref(err)), err, "runtime_diagnostics")
            diag = json.loads(buf_to_bytes(buf))
            lib.martyrdom_buffer_free(buf)
            assert isinstance(diag["version"], str) and len(diag["version"]) > 0 and "optionalTools" in diag and "techniqueCount" in diag

            # Pull-based event stream (GIL-friendly!)
            stream = ctypes.c_void_p()
            check(lib.martyrdom_event_stream_open(core, None, 64, ctypes.byref(stream), ctypes.byref(err)), err, "event_stream_open")
            try:
                has_ev = ctypes.c_bool(False)
                closed = ctypes.c_bool(False)
                check(lib.martyrdom_event_stream_next(stream, 0, ctypes.byref(has_ev), ctypes.byref(closed), ctypes.byref(buf), ctypes.byref(err)), err, "event_stream_next_empty")
                assert not has_ev.value and not closed.value
                lib.martyrdom_buffer_free(buf)

                case_req = json.dumps({"name": "Py Smoke Case"}).encode("utf-8")
                check(lib.martyrdom_create_case(core, case_req, ctypes.byref(buf), ctypes.byref(err)), err, "create_case")
                case = json.loads(buf_to_bytes(buf))
                lib.martyrdom_buffer_free(buf)
                case_id = case["id"].encode("utf-8")

                saw_notice = False
                for _ in range(40):
                    check(lib.martyrdom_event_stream_next(stream, 50, ctypes.byref(has_ev), ctypes.byref(closed), ctypes.byref(buf), ctypes.byref(err)), err, "event_stream_next")
                    assert not closed.value
                    if has_ev.value:
                        evt = json.loads(buf_to_bytes(buf))
                        lib.martyrdom_buffer_free(buf)
                        if evt.get("caseId") == case["id"] and evt.get("event", {}).get("type") == "case.notice":
                            saw_notice = True
                            break
                assert saw_notice, "did not pull case.notice from event stream"
                assert lib.martyrdom_event_stream_dropped(stream) == 0
            finally:
                lib.martyrdom_event_stream_free(stream)

            src_req = json.dumps({
                "name": "Ev",
                "path": ev,
                "kind": "directory",
                "techniqueIds": [],
            }).encode("utf-8")
            check(lib.martyrdom_create_source(core, case_id, src_req, None, ctypes.byref(buf), ctypes.byref(err)), err, "create_source")
            lib.martyrdom_buffer_free(buf)

            for _ in range(100):
                check(lib.martyrdom_list_sources(core, case_id, ctypes.byref(buf), ctypes.byref(err)), err, "list_sources")
                sources = json.loads(buf_to_bytes(buf))
                lib.martyrdom_buffer_free(buf)
                if sources and sources[0]["status"] == "ready":
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("source did not become ready")

            check(lib.martyrdom_list_files(core, case_id, b"{}", ctypes.byref(buf), ctypes.byref(err)), err, "list_files")
            files = json.loads(buf_to_bytes(buf))["items"]
            lib.martyrdom_buffer_free(buf)
            note = next(item for item in files if item["name"] == "note.txt")

            # O(1) direct file lookup
            check(lib.martyrdom_get_file(core, case_id, note["id"].encode("utf-8"), ctypes.byref(buf), ctypes.byref(err)), err, "get_file")
            fetched_note = json.loads(buf_to_bytes(buf))
            lib.martyrdom_buffer_free(buf)
            assert fetched_note["id"] == note["id"] and fetched_note["name"] == "note.txt"

            # Safe HTML parser (stateless)
            raw_html = b"<html><head><title>Py HTML</title></head><body><script>bad()</script><p>Hello Python</p></body></html>"
            check(lib.martyrdom_parse_safe_html(raw_html, len(raw_html), ctypes.byref(buf), ctypes.byref(err)), err, "parse_safe_html")
            safe_doc = json.loads(buf_to_bytes(buf))
            lib.martyrdom_buffer_free(buf)
            assert safe_doc["title"] == "Py HTML"
            assert "bad()" not in json.dumps(safe_doc)

            sl = MartyrdomContentSlice()
            check(
                lib.martyrdom_read_file_range(core, case_id, note["id"].encode("utf-8"), 0, 1024, ctypes.byref(sl), ctypes.byref(err)),
                err,
                "read_file_range",
            )
            content = buf_to_bytes(sl.bytes)
            lib.martyrdom_content_slice_free(sl)
            assert content == b"Python ctypes smoke fixture", f"unexpected content: {content!r}"

            # Workbench smoke checks
            check(lib.martyrdom_lab_list_readers(ctypes.byref(buf), ctypes.byref(err)), err, "lab_list_readers")
            readers = json.loads(buf_to_bytes(buf))
            lib.martyrdom_buffer_free(buf)
            assert any(r["id"] == "notes" for r in readers), f"missing notes reader: {readers!r}"

            hex_req = json.dumps({"query": "ctypes smoke", "mode": "text", "startOffset": 0, "maxMatches": 4}).encode("utf-8")
            check(
                lib.martyrdom_hex_search_file(core, case_id, note["id"].encode("utf-8"), hex_req, None, ctypes.byref(buf), ctypes.byref(err)),
                err,
                "hex_search_file",
            )
            hex_report = json.loads(buf_to_bytes(buf))
            lib.martyrdom_buffer_free(buf)
            assert hex_report["matches"] and hex_report["matches"][0]["start"] == 7, f"unexpected hex matches: {hex_report!r}"

            snap = ctypes.c_void_p()
            check(lib.martyrdom_investigation_snapshot_load(core, case_id, None, ctypes.byref(snap), ctypes.byref(err)), err, "snapshot_load")
            try:
                check(lib.martyrdom_investigation_snapshot_summary(snap, ctypes.byref(buf), ctypes.byref(err)), err, "snapshot_summary")
                summary = json.loads(buf_to_bytes(buf))
                lib.martyrdom_buffer_free(buf)
                assert summary["caseId"] == case["id"] and summary["rowCount"] >= 1, f"unexpected summary: {summary!r}"

                check(lib.martyrdom_investigation_query(snap, b"note.txt", 20, ctypes.byref(buf), ctypes.byref(err)), err, "investigation_query")
                qrep = json.loads(buf_to_bytes(buf))
                lib.martyrdom_buffer_free(buf)
                assert qrep["totalMatches"] >= 1, f"unexpected query report: {qrep!r}"
            finally:
                lib.martyrdom_investigation_snapshot_free(snap)

            source_id = sources[0]["id"].encode("utf-8")
            nb_entry = json.dumps({
                "source": sources[0]["id"],
                "kind": "file",
                "id": note["id"],
                "title": "Python Finding",
                "note": "Smoke test annotation",
            }).encode("utf-8")
            check(lib.martyrdom_notebook_upsert(core, case_id, nb_entry, ctypes.byref(buf), ctypes.byref(err)), err, "notebook_upsert")
            book = json.loads(buf_to_bytes(buf))
            lib.martyrdom_buffer_free(buf)
            assert len(book["entries"]) == 1

            rep_opts = json.dumps({"title": "Python Report", "author": "Smoke", "includeNotes": True}).encode("utf-8")
            check(lib.martyrdom_report_render_html(core, case_id, rep_opts, ctypes.byref(buf), ctypes.byref(err)), err, "report_render_html")
            html = buf_to_bytes(buf).decode("utf-8")
            lib.martyrdom_buffer_free(buf)
            assert "default-src 'none'" in html and "Python Finding" in html and "Smoke test annotation" in html

            check(lib.martyrdom_notebook_remove(core, case_id, source_id, b"file", note["id"].encode("utf-8"), ctypes.byref(buf), ctypes.byref(err)), err, "notebook_remove")
            book_after = json.loads(buf_to_bytes(buf))
            lib.martyrdom_buffer_free(buf)
            assert book_after["entries"] == []

            check(lib.martyrdom_export_case(core, case_id, ctypes.byref(buf), ctypes.byref(err)), err, "export_case")
            assert buf.len > 0
            lib.martyrdom_buffer_free(buf)

            check(lib.martyrdom_delete_case(core, case_id, ctypes.byref(err)), err, "delete_case")
        finally:
            lib.martyrdom_core_free(core)

    print("Python ctypes smoke test passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
