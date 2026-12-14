#!/usr/bin/env python3
"""Generate self-contained artifact schemas from the package-owned templates.

No external refs or network resolution are required to validate case artifacts.
"""
import copy
import json
from pathlib import Path

ROOT = Path(__file__).parents[1] / "schemas"
TYPES = {
    "configuration-base.json": ["network.openwrt_interface", "network.openwrt_route", "network.openwrt_wifi", "network.openwrt_firewall", "os.router_configuration"],
    "package-base.json": ["os.installed_application", "os.package_state"],
}
for template, outputs in TYPES.items():
    base = json.loads((ROOT / template).read_text())
    for kind in outputs:
        schema = copy.deepcopy(base)
        schema.pop("$id", None)
        schema["title"] = kind
        schema["properties"]["type"] = {"const": kind}
        if kind == "os.installed_application":
            schema["properties"]["attributes"]["properties"]["installed"] = {"const": True}
        elif kind == "os.package_state":
            schema["properties"]["attributes"]["properties"]["installed"] = {"const": False}
        (ROOT / f"{kind}.v1.json").write_text(json.dumps(schema, indent=2) + "\n")
print("Generated seven self-contained OpenWrt artifact schemas")
