# Infrastructure evidence and activity sessions

Under **Start analysis > Custom selection**, choose Docker Artifacts or Bluetooth Device History under Recent Activity, and WSL Artifacts under Windows. These workers read staged files offline and do not interact with live services.

- Docker reads `config.v2.json`, bind mounts in `hostconfig.json`, JSON logs and image metadata. Podman support covers `containers/storage` JSON inventories only. Docker Desktop data must first be accessible as individual files.
- WSL reads Lxss distribution records from NTUSER.DAT, `wsl.conf` and `.wslconfig`. A matching `ext4.vhdx` signature is a candidate disk, not a validated distribution. No automatic mounting or Linux filesystem traversal.
- Bluetooth normalizes addresses from Windows SYSTEM device keys, BlueZ info records and macOS DeviceCache. Multiple control sets can contain duplicate records. Addresses can rotate and device records alone do not prove an active connection.

**More > Activity sessions** groups dated artifacts separately per data source. The default gap is 30 minutes. Adjust the gap to regroup, or refresh after analysis. Expand each event to inspect its supporting record identifiers. Missing or unparseable dates are counted separately. The scan is bounded to 40 pages of 250 records. A partial scan can split sessions. Clusters are not proof of a login, identity or continuous activity.

Run `python3 scripts/test_infrastructure_workers.py` after building the three debug binaries. Test the session grouping rule from `apps/desktop` using `cargo test --bin martyrdom-desktop sessions::gaps_and_sources`.
