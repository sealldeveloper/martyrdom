# Memory explorer

Use **Add source > Memory dump** to attach a read-only regular file. The source is not partitioned or mounted. To work without Volatility, explicitly select Memory overview alone. For flat raw files, optionally enable Memory map (memflow). The memory map samples file offsets, not process address spaces. A zero sample does not prove a missing page.

Open **More > Memory explorer** or right-click a memory source. Choose the dump at the top. The background reader limits each type to 5,000 rows and both inventories combined to 48 MiB of serialized records. A partial inventory is not exhaustive. Refresh after changing the analysis configuration or rerunning a technique.

- **Processes**: filter by name or PID, inspect inferred relationships and linked network metadata. A network record only links back when its owner can be identified without ambiguity among loaded records.
- **Timeline**: inspect process creation and exit events. Export loaded events to a new Timesketch CSV. The export is limited to 10,000 events.
- **Compare**: select a second capture from the same machine. A difference in loaded inventory does not by itself establish a start or stop event.
- **Related evidence**: choose a disk or directory source. Matching basenames across memory and indexed Prefetch, program presence or MFT records are leads, not identity or execution proof.
- **Coverage**: check run status and warning counts before interpreting empty views. Open Jobs for more detail.
- **Symbols**: import trusted, uncompressed ISF JSON for future Volatility 3 runs. The local symbol cache is shared across cases. Structural validation does not establish that a symbol file matches a dump.

Select **Volatility 3**, **Volatility 2**, or **Both** in Add source or Analyse. Both runs the shared Windows inventories through both engines, recording each observation separately. Services and hives are v3 only. **Auto detect OS** samples up to 64 MiB locally. Ambiguous inputs skip Volatility until you select an OS manually; Linux and macOS use v3 only. The Windows profile is still required when v2 is selected.

**Use remote ISF index (GitHub)** defaults on for desktop Volatility 3 runs. On Linux and macOS dumps, the host uses Python 3 to match local kernel banners against [the Navi index](https://github.com/Abyss-W4tcher/volatility3-symbols/blob/master/banners/banners.json) and cache a matching public symbol file. The dump and raw banner are not uploaded, but the requested asset can identify the kernel build. Disable this checkbox for offline analysis. Windows is not covered by this index. Volatility workers themselves stay offline.

Desktop releases bundle Volatility 3 with its Python runtime. Matching kernel symbols are separate. Volatility 2 requires a separate Linux installation and a Windows profile. Volatility 3 supports selected inventories for one OS per run. See `../../techniques/volatility/README.md` for prerequisites. Recognizing a container signature or a filename hint is not the same as decoding the container. See `../../techniques/memory-overview/README.md` for recognition limits.

**Create MemProcFS snapshot** exports selected system and process metadata into a separate directory, not a live mount. See `scripts/MEMPROCFS.md` for platform requirements.
