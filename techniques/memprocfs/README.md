# MemProcFS snapshot inventory

`org.martyrdom.memprocfs` is a native, offline file worker for the desktop snapshot exporter. It reads only the staged regular file named `martyrdom-memprocfs.json` (case sensitive, at most 8 MiB). It does not open the original dump, mount a filesystem, or look up companion files.

The `martyrdom.memprocfs/v1` JSON document contains `system.version` (three decimal components), arrays `processes` (up to 4096), `modules` (32768), `services` (4096), and an optional `partial` boolean. All rows are validated before emitting any artifacts. Unknown keys, invalid names, out-of-range integers and invalid UTC timestamps reject the input. A valid document is not proof of authenticity.

All results are private data with `backend=memprocfs`:

- `memory.overview`: format `MemProcFS`, system version, inventory counts, and whether the exporter flagged incomplete collection. Counts describe the exported rows only.
- `memory.process`: PID, parent PID, short name, optional WOW64 flag and UTC creation/exit timestamps. Creation time also sets the artifact timestamp.
- `memory.module`: name, image size in bytes, PID.
- `memory.service`: service name and state, optional PID and display name.

Build and run the synthetic protocol tests from this directory:

```sh
cargo test --locked --offline -j2
cargo build --release --locked --offline -j2
```
