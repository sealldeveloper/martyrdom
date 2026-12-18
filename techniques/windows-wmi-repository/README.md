# Windows WMI repository persistence

`org.martyrdom.windows.wmi-repository` is an opt-in offline forensic technique for parsing Windows WMI CIM Repository files (`OBJECTS.DATA` plus optional `MAPPING1.MAP` / `MAPPING2.MAP` / `MAPPING3.MAP` and `INDEX.BTR` companions; KAPE `Targets/Windows/WBEM.tkape`) to extract permanent WMI event subscription persistence artifacts.

## Capabilities

- **Logical page reconstruction (`MAPPING*.MAP`) & physical fallback**:
  - Validates staged same-directory `MAPPING*.MAP` companions via `companion_source_paths`, parses `0x0000ABCD` mapping headers (supporting both Vista/7/10/11 16-byte and compact 4-byte page tables), and selects the valid mapping with the highest transaction generation.
  - Reconstructs logical 8,192-byte (8 KiB) pages in order (including multi-page record spans across reordered logical pages).
  - When no valid `.MAP` companion is staged, scans physical 8 KiB pages sequentially in bounded streaming passes (`physical_fallback: true`).
- **Page TOC, CRC32, and CIM persistence record parsing**:
  - Parses 16-byte page TOC entries `(record_id, offset, size, crc32)` up to the `(0, 0, 0, 0)` sentinel and verifies record CRC32 checksums with `crc32fast`.
  - Extracts the four core WMI persistence classes from WBEM binary instance records (Windows 8/10/11 SHA-256 and Windows XP/Vista/7 MD5 class hashes, FILETIME timestamps, CIM heaps, and binary `CreatorSID` arrays) and structured/carved records:
    - `__EventFilter` (`name`, `query_language`, `query`, `event_namespace`, `creator_sid`, `namespace`)
    - `CommandLineEventConsumer` (`name`, `executable_path`, `command_line_template`, `working_directory`, `run_interactively`, `creator_sid`)
    - `ActiveScriptEventConsumer` (`name`, `scripting_engine`, `script_text`, `script_file_name`, `creator_sid`)
    - `__FilterToConsumerBinding` (`filter_ref`, `consumer_ref`, `creator_sid`)
- **Cross-correlation**:
  - Correlates `__FilterToConsumerBinding` instances with extracted filters and consumers, recording `bound_filter`, `bound_consumer`, `binding_resolved`, `page_index`, `physical_page_index`, `record_id`, `byte_offset`, and `mapping_used`.

## Configuration

Accepted `start.config` fields (unknown fields are rejected):

- `maxInputBytes` (optional integer, `1..536870912`, default `536870912`)
- `maxRecords` (optional integer, `1..100000`, default `10000`)

## Security boundaries

- Fully offline (`network: false`); performs no network calls or evidence mutation.
- Streams `OBJECTS.DATA` with a fixed 8 KiB page buffer and 64 KiB SHA-256 buffer without loading large repositories into RAM.
- Rejects symlinks, non-regular files, oversized inputs, and cross-directory or unmapped companions.

## Verification

```bash
CARGO_TARGET_DIR=target/techniques cargo test --manifest-path techniques/windows-wmi-repository/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=target/techniques RUSTFLAGS="-D warnings" cargo check --manifest-path techniques/windows-wmi-repository/Cargo.toml --offline --all-targets
python3 scripts/techniques.py validate windows-wmi-repository
```
