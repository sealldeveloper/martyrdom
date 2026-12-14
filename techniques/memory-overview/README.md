# Memory dump overview

`org.martyrdom.memory-overview` is a native Rust `martyrdom.plugin/v1` data-source technique for `memory-dump`. The host supplies a regular file via `staged_path`. The technique opens it read-only, runs offline without a symbol store or external tools, and emits one private `memory.overview` artifact per successful input.

## Identification

`format_basis` is `signature` when `format` is recognized, otherwise `fallback` with `format: raw`. A signature suggests a format, not integrity, completeness, or even the presence of memory. `format_hint` is an optional, independent label based only on a recognized staged filename or extension. It never changes the format, platform or architecture. For example, a headerless `.vmem` has `format: raw` and `format_hint: vmware-memory`.

| Format | Recognition and optional details |
| --- | --- |
| `windows-crash` | PAGEDUMP or PAGEDU64; version, processor count, bugcheck code |
| `minidump` | MDMP; low 16 bits of `container_version`, `timestamp_unix`, `full_memory_flag`, `stream_count`, `directory_in_bounds` and SystemInfo metadata. The flag does not guarantee full memory. |
| `elf`, `elf-core` | ELF magic, ET_CORE for core files; `elf_machine`, `elf_type`, `elf_osabi`, `program_header_count` (except extended numbering). An ELF core named `vmcore` retains `format: elf-core` and `format_hint: vmcore`. |
| `vmcore` | KDUMP or DISKDUMP signatures |
| `lime` | Little or big endian LiME magic; `container_version` |
| `vmware-state` | VMware snapshot or suspend state magic; `.vmem`, `.vmsn`, `.vmss` alone are hints |
| `virtualbox-state` | VirtualBox SavedState header |
| `ewf` | EVF/LVF or EVF2/LEF2 headers; `container_version` 1 or 2 |
| `aff4`, `zip` | ZIP local header and an end-of-central-directory comment starting `aff4://` within the last 1024 bytes for AFF4. Other such ZIP files remain `zip`, even with an `.aff4` extension. |

`platform` and `architecture` are `unknown` when not identified. ELF System V ABI alone does not establish Linux. `bits`, `endianness`, `processor_count`, `version_major`, `version_minor`, `build_number` and other header fields are included only where available. Versions are reported, not inferred OS releases.

## File sampling

`size_bytes`, `page_size`, `total_pages`, `sampled_pages`, `sampled_bytes`, `zero_pages`, `nonzero_pages` describe file pages and the sample, not mapped physical memory. Headers and a short final page count. `sample_map` has one character per sampled page, in ascending file order: `0` for all-zero, `1` for any nonzero byte. It is empty for an empty file and at most 256 characters long. For multiple samples, zero-based index `i` represents file page `floor(i * (total_pages - 1) / (sampled_pages - 1))`. A single sample represents page zero. Zero does not mean missing, and unsampled pages are not represented.

Reads at most 64 header bytes, 1024 ZIP trailer bytes or 128 minidump directory entries of 12 bytes each and 24 SystemInfo bytes, and 256 evenly spaced 4096-byte samples. No archive unpacking, page contents, extracted strings, paths, companion files or identifier values are exposed.

```sh
cargo test --locked --offline --target-dir target
cargo build --release --locked --offline --target-dir target
```
