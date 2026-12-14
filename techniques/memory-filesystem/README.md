# Memory filesystem metadata

`org.martyrdom.memory-filesystem` accepts staged files over `martyrdom.plugin/v1`. It matches the exact case-sensitive, slash-separated `metadata.source_path` relative to a snapshot root, not the staged filename. It never opens the logical path, enumerates neighboring files or accesses the network.

Each valid field emits one private `memory.filesystem_entry` with `filesystem`, `entry_kind`, the fields below and logical source path provenance. These are observations of generated files, not independent process or module inventories. A matching path and syntax do not authenticate the source.

| Relative path | Entry kind | Fields |
| --- | --- | --- |
| `pid/<n>/name.txt` | process_name | pid, process_name |
| `pid/<n>/pid.txt` | pid | pid |
| `pid/<n>/ppid.txt` | ppid | pid, ppid |
| `sys/version.txt` | version | os_version |
| `proc/<n>/status` | process_status | pid, ppid, process_name |
| `proc/modules` | module | module_name, optional code_size (one row per line) |
| `sys/module/<name>/coresize` | coresize | module_name, code_size |
| `proc/sys/kernel/osrelease` | osrelease | kernel_release |

The first four paths use `filesystem=memprocfs`, the rest `linux`. The Linux formats are limited to the desktop's synthetic three-line status, two-column or name-only module list (at most 4,000 entries), decimal code sizes and numeric release hint. They are not live procfs formats. Unrelated paths are ignored. Malformed or oversized matching inputs produce a recoverable error without echoing contents. No raw data or unrelated metadata is emitted.

Run `cargo test --offline --locked` and `cargo build --release --offline --locked` in this directory.
