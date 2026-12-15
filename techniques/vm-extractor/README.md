# Virtual machine extractor

`org.martyrdom.vm.extractor` is a read-only Martyrdom analyzer for virtual-machine configurations, disk images, snapshot relationships, and coordinator-controlled derived-data-source candidates.

Autopsy 4.23's Virtual Machine Extractor searches a data source for virtual disks, exports related files into the case, adds each recognized disk as a new data source, and starts the original ingest profile on it. Its documented formats are VMware VMDK and Microsoft VHD; the 4.23 implementation also searches VHDX and groups files from the same evidence directory. This technique preserves that workflow boundary without silently copying, mounting, or executing guest content: it emits `vm.data_source_candidate` records and leaves copy/add/ingest decisions to the coordinator.

References:

- [Autopsy 4.23 Virtual Machine Extractor user documentation](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/vm_extractor_page.html)
- [Autopsy 4.23 `VMExtractorIngestModule` source](https://sleuthkit.org/autopsy/docs/api-docs/4.23.0/_v_m_extractor_ingest_module_8java_source.html)

## Supported evidence

| Family | Inputs | Analysis |
|---|---|---|
| VMware | `.vmx`, `.vmsd`, descriptor/sparse `.vmdk` | VM identity, guest/firmware, configured disks, descriptor extents, snapshot parent hints, sparse capacity; bounded `.vmsd` snapshot index/name/parent/state filename inventory |
| VirtualBox | `.vbox`, `.vdi` | Machine identity, nested differencing-disk relationships, VDI signature/version/capacity |
| Microsoft Hyper-V | `.vmcx`, `.vhd`, `.vhdx`, `.avhd`, `.avhdx` | VMCX identification; VHD/VHDX signatures and VHD capacity; AVHD(X) snapshot role |
| QEMU/libvirt | libvirt domain XML, `.qcow`, `.qcow2` | Domain identity, disk/backing-store relationships, QCOW version/capacity/backing filename |

Hyper-V VMCX is a proprietary binary relationship store. This release identifies it but does not claim to decode its disk links. Hyper-V disk files are independently detected. QEMU command lines and arbitrary generic XML are intentionally not selected.

## Output types

- `vm.configuration` — normalized platform/config identity and reference counts.
- `vm.snapshot_metadata` — one `.vmsd` snapshot index with optional display name, raw parent index and snapshot state filename; the source locator identifies the first recognized snapshot field. Neither snapshot existence nor a state filename proves that a guest ran, that a snapshot remains intact, or that its disk content is available.
- `vm.disk` — bounded header/footer probe, format, role, version, source and virtual sizes.
- `vm.disk_reference` — raw and normalized relationship with an exact line/key, XML element, or header offset locator.
- `vm.data_source_candidate` — a verified direct disk or uniquely resolved staged reference which the coordinator **may** copy and add as a new data source.

Every artifact is category `analysis`, sensitivity `metadata`, includes source/format/parser provenance, and explicitly records that no guest was mounted or executed.

## Safety model

- Evidence is opened read-only. Disk files are never copied, mounted, repaired, converted, or executed.
- Configuration reads default to 4 MiB and are hard-capped at 8 MiB. Disk detection reads at most a 64 KiB header plus the 512-byte VHD footer.
- XML DTDs are rejected. The streaming XML parser does not fetch external resources.
- Relative disk references are normalized. Absolute paths, drive/UNC paths, URIs, control characters, and any `..` component are retained as evidence but never resolved.
- Existing referenced files are accepted only when canonicalization keeps them below the coordinator staging root. Symlink escapes and ambiguous companion suffixes are rejected.
- Candidate readiness is false when a descriptor's required extents/backing files are unavailable.
- Reference/artifact/output limits and protocol cancellation are enforced.
- Network access is disabled.

## Protocol

The executable speaks newline-delimited `martyrdom.plugin/v1` on standard I/O. Stdout contains protocol frames only. Configuration keys are:

```json
{
  "maxConfigBytes": 4194304,
  "maxReferences": 1024,
  "maxArtifacts": 4096
}
```

Values are clamped to built-in hard limits.

## Known limitations

- The worker emits candidates; coordinator integration is required to copy and recursively ingest them.
- It does not mount guests or inspect guest filesystems.
- Encrypted disks are identified only by their outer container format.
- VHDX virtual capacity and parent locators are not decoded yet.
- VMware stream-optimized compressed grain data is not decompressed.
- Absolute paths in libvirt/VirtualBox configs are deliberately not resolved, even if a same-named staged file exists.
- Raw images, ISO media, memory/saved-state files, and generic XML are excluded to avoid broad false-positive scheduling. Snapshot state filenames in `.vmsd` are inventory-only: no state file is opened or offered as a disk candidate. VMware split `createTimeHigh`/`createTimeLow` is not converted into an event time. VirtualBox nested disk relationships are parsed, but VirtualBox snapshot name/time metadata is not yet inventoried.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
```

Validate `technique.json` against `../manifest.schema.json` before release.
