#!/usr/bin/python3
"""Deterministic PhotoRec command-line fixture used only by protocol tests."""
import pathlib
import sys

if "/version" in sys.argv:
    print("PhotoRec 7.2-fixture, Data Recovery Utility")
    raise SystemExit(0)

try:
    out_base = pathlib.Path(sys.argv[sys.argv.index("/d") + 1])
    cmd_index = sys.argv.index("/cmd")
    source = pathlib.Path(sys.argv[cmd_index + 1])
    commands = sys.argv[cmd_index + 2]
except (ValueError, IndexError):
    raise SystemExit(64)

if not commands.endswith("search"):
    raise SystemExit(65)

data = source.read_bytes()
start = 8
payload = data[start:start + 16]
if not payload:
    raise SystemExit(66)

result_dir = pathlib.Path(str(out_base) + ".1")
result_dir.mkdir()
name = "f0000000.jpg"
(result_dir / name).write_bytes(payload)
(result_dir / "report.xml").write_text(
    "<?xml version=\"1.0\"?>"
    "<dfxml><fileobject>"
    f"<filename>results.1/{name}</filename>"
    f"<filesize>{len(payload)}</filesize>"
    "<byte_runs>"
    f"<byte_run offset=\"0\" img_offset=\"{start}\" len=\"{len(payload)}\"/>"
    "</byte_runs></fileobject></dfxml>",
    encoding="utf-8",
)
