#!/usr/bin/env python3
import csv
import json
import pathlib
import sqlite3
import sys
import time

if "--version" in sys.argv:
    print("iLEAPP 9.9.9-postmortem-fixture")
    raise SystemExit(0)

args = sys.argv[1:]
for forbidden in ("--itunes_password", "--keychain", "--image_password_file", "--image_password_env"):
    if forbidden in args:
        print(f"forbidden credential option: {forbidden}", file=sys.stderr)
        raise SystemExit(90)

def value(flag):
    return args[args.index(flag) + 1]

input_type = value("-t")
source = pathlib.Path(value("-i"))
output = pathlib.Path(value("-o"))
if input_type not in {"fs", "zip", "tar", "gz"}:
    raise SystemExit(91)
if not source.exists():
    raise SystemExit(92)

report = output / "iLEAPP Report"
exports = report / "_TSV Exports"
timeline = report / "_Timeline"
exports.mkdir(parents=True)
timeline.mkdir(parents=True)
(report / "index.html").write_text("<html><body>fixture report</body></html>", encoding="utf-8")

if "slow" in source.name.lower():
    (report / "partial.bin").write_bytes(b"partial")
    time.sleep(30)
    raise SystemExit(0)
if "huge" in source.name.lower():
    (report / "huge.bin").write_bytes(b"x" * (2 * 1024 * 1024))
    time.sleep(30)
    raise SystemExit(0)

def tsv(name, headers, rows):
    with (exports / f"{name}.tsv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(headers)
        writer.writerows(rows)

tsv(
    "SMS Messages",
    ["Timestamp", "Direction", "From", "To", "Message", "Access Token", "Source File"],
    [["2026-02-03 04:05:06 UTC", "Incoming", "+15550001", "+15550002", "fixture text", "do-not-emit", "/private/var/mobile/Library/SMS/sms.db"]],
)
tsv(
    "Call History",
    ["Date", "Direction", "Phone Number", "Call Duration", "Source File"],
    [["2026-02-04T05:06:07Z", "Outgoing", "+15550003", "42", "/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata"]],
)
tsv(
    "Significant Locations",
    ["Timestamp", "Latitude", "Longitude", "Name", "Source File"],
    [["2026-02-05 06:07:08", "-33.8688", "151.2093", "Sydney", "/private/var/mobile/Library/Caches/location.sqlite"]],
)
tsv(
    "Device Info",
    ["Name", "Value", "Source File"],
    [["ProductType", "iPhone17,1", "/System/Library/CoreServices/SystemVersion.plist"]],
)

if "corrupttimeline" in source.name.lower():
    (timeline / "tl.db").write_bytes(b"not a sqlite database")
else:
    connection = sqlite3.connect(timeline / "tl.db")
    connection.execute("CREATE TABLE data(key TEXT, activity TEXT, datalist TEXT)")
    connection.execute(
        "INSERT INTO data VALUES(?,?,?)",
        (
            "2026-02-03 04:05:06 UTC",
            "SMS Messages",
            json.dumps({"Timestamp": "2026-02-03 04:05:06 UTC", "Message": "fixture text", "Source File": "/private/var/mobile/Library/SMS/sms.db", "Password": "do-not-emit"}),
        ),
    )
    connection.commit()
    connection.close()
print("fixture iLEAPP completed")
