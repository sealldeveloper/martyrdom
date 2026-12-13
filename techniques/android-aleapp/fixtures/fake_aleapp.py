#!/usr/bin/env python3
import csv
import json
import pathlib
import sqlite3
import sys
import time

if "--version" in sys.argv:
    print("ALEAPP 9.9.9-postmortem-fixture")
    raise SystemExit(0)

args = sys.argv[1:]
for forbidden in (
    "--image_password_file",
    "--image_password_env",
    "--image_private_key",
    "--bitlocker_key",
    "--signal_recovery_key_file",
    "--signal_recovery_key_env",
    "--custom_artifacts_path",
    "--load_profile",
    "--load_case_data",
):
    if forbidden in args:
        print(f"forbidden credential or code-loading option: {forbidden}", file=sys.stderr)
        raise SystemExit(90)

# Keep the fixture strict: the adapter may only select type/input/output and
# Autopsy's no-wrap presentation switch.
if len(args) != 7 or args[-1] != "-w":
    print(f"unexpected ALEAPP arguments: {args!r}", file=sys.stderr)
    raise SystemExit(93)


def value(flag):
    return args[args.index(flag) + 1]


input_type = value("-t")
source = pathlib.Path(value("-i"))
output = pathlib.Path(value("-o"))
if input_type not in {"fs", "zip", "tar", "gz"}:
    raise SystemExit(91)
if not source.exists():
    raise SystemExit(92)

report = output / "ALEAPP Report"
exports = report / "_TSV Exports"
timeline = report / "_Timeline"
exports.mkdir(parents=True)
timeline.mkdir(parents=True)
(report / "index.html").write_text(
    "<html><body>fixture Android report</body></html>", encoding="utf-8"
)

if "slow" in source.name.lower():
    (report / "partial.bin").write_bytes(b"partial")
    time.sleep(30)
    raise SystemExit(0)
if "huge" in source.name.lower():
    (report / "huge.bin").write_bytes(b"x" * (2 * 1024 * 1024))
    time.sleep(30)
    raise SystemExit(0)


def tsv(name, headers, rows):
    with (exports / f"{name}.tsv").open(
        "w", encoding="utf-8-sig", newline=""
    ) as handle:
        writer = csv.writer(handle, delimiter="\t")
        writer.writerow(headers)
        writer.writerows(rows)


tsv(
    "SMS Messages",
    ["Timestamp", "Direction", "From", "To", "Message", "Access Token", "Source File"],
    [[
        "2026-02-03 04:05:06 UTC",
        "Incoming",
        "+15550001",
        "+15550002",
        "fixture text",
        "do-not-emit",
        "/data/user_de/0/com.android.providers.telephony/databases/mmssms.db",
    ]],
)
tsv(
    "Call Logs",
    ["Date", "Direction", "Phone Number", "Call Duration", "Source File"],
    [[
        "2026-02-04T05:06:07Z",
        "Outgoing",
        "+15550003",
        "42",
        "/data/user/0/com.android.providers.contacts/databases/calllog.db",
    ]],
)
tsv(
    "Contacts",
    ["Contact Name", "Phone Number", "Email Address", "Source File"],
    [[
        "Fixture Contact",
        "+15550004",
        "fixture@example.test",
        "/data/user/0/com.android.providers.contacts/databases/contacts2.db",
    ]],
)
tsv(
    "Google Map Locations",
    ["Timestamp", "Latitude", "Longitude", "Name", "Source File"],
    [[
        "2026-02-05 06:07:08",
        "-33.8688",
        "151.2093",
        "Sydney",
        "/data/user/0/com.google.android.apps.maps/databases/gmm_storage.db",
    ]],
)
tsv(
    "Installed Applications",
    ["Application Name", "Package Name", "Version Name", "Source File"],
    [[
        "Fixture App",
        "test.example.fixture",
        "1.2.3",
        "/data/system/packages.xml",
    ]],
)
tsv(
    "Wi-Fi Networks",
    ["SSID", "BSSID", "Last Connected", "Source File"],
    [[
        "Fixture WiFi",
        "00:11:22:33:44:55",
        "2026-02-06T07:08:09Z",
        "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml",
    ]],
)
tsv(
    "Android Accounts",
    ["Account Name", "Account Type", "Refresh Token", "Source File"],
    [[
        "fixture@example.test",
        "com.google",
        "do-not-emit-account-token",
        "/data/system_ce/0/accounts_ce.db",
    ]],
)
tsv(
    "Build Properties",
    ["Android ID", "Device Model", "Build Fingerprint", "Source File"],
    [[
        "fixture-android-id",
        "Pixel Fixture",
        "example/product/device:16/FIXTURE/1:user/release-keys",
        "/system/build.prop",
    ]],
)

connection = sqlite3.connect(timeline / "tl.db")
connection.execute("CREATE TABLE data(key TEXT, activity TEXT, datalist TEXT)")
timeline_record = {
    "Timestamp": "2026-02-03 04:05:06 UTC",
    "Message": "fixture text",
    "Source File": "/data/user_de/0/com.android.providers.telephony/databases/mmssms.db",
    "Auth": {"Refresh Token": "do-not-emit-nested"},
}
if "timelineoversize" in source.name.lower():
    timeline_record["Message"] = "x" * (2 * 1024 * 1024)
connection.execute(
    "INSERT INTO data VALUES(?,?,?)",
    (
        "2026-02-03 04:05:06 UTC",
        "SMS Messages",
        json.dumps(timeline_record),
    ),
)
connection.commit()
connection.close()
print("fixture ALEAPP completed")
