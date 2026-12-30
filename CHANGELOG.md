# Martyrdom Desktop 1.0.6

Changes since the public [1.0.5 release](https://github.com/sealldeveloper/martyrdom/releases/tag/v1.0.5).

## Expanded pure-Rust disk containers, partition tables & filesystems

- **New native disk image containers:** Added pure-Rust in-process readers for **Hyper-V VHDX** (fixed and dynamic), **Oracle VirtualBox VDI 1.1**, **QEMU QCOW2 v2/v3** (compressed clusters and read-only backing chains), **Apple `.sparseimage`** (`sprs` band-mapped containers), and **0-based `.000` split-raw** sets, with magic-byte auto-detection (including misnamed `.img` files).
- **Major VMDK performance upgrade:** Added a 128-entry grain-table and 256-entry decompressed-grain LRU cache to `VmdkSparseImage`, reducing 5.3 GiB `streamOptimized` VMDK cataloging from >180 s to ~6.5 s.
- **New partition & volume topologies:** Added **nested GPT-in-MBR** recursion, **BSD Disklabel** (`0x82564557` LE/BE, top-level and MBR-nested), and **Linux LVM2** (`LABELONE` / `LVM2 001` single-PV linear logical volume discovery).
- **New desktop, server & optical filesystems:**
  - **XFS v4/v5:** Extent and B+tree directories, bigtime timestamps, and direct file reads.
  - **Classic HFS (`BD`) & HFS+/HFSX:** Direct and wrapper-embedded volume support, catalog and extents-overflow B-trees, and 1904-epoch timestamps.
  - **BSD UFS1 & UFS2:** Little-endian and big-endian superblocks (`+8 KiB`, `+64 KiB`, `+256 KiB`), cylinder-group inode lookup, direct/indirect blocks, and fast inline symlinks.
  - **UDF, Xbox XISO & Windows ReFS:** Native optical UDF, Xbox XISO, and basic ReFS cataloging alongside ext2/3/4 backup superblock fallback and small-volume FAT32 (< 65,525 clusters) support.
- **New embedded, firmware & IoT filesystems:** Added pure-Rust browsing and direct reads for **SquashFS 4.0** (gzip/xz/lzma/lz4/zstd and extended directory entries), **UBI** (`UBI#` PEB/LEB reassembly), **UEFI Firmware Volumes (`_FVH`)**, **U-Boot FIT/FDT (`.itb`)**, **CramFS** (LE/BE), **RomFS**, **JFFS2** (LE/BE, raw/zero/rtime/zlib), **YAFFS2** (2048+64 B NAND chunks with packed tags2 OOB), **ESP32 Flash partition tables**, and **CPIO** (`newc`, `crc`, POSIX `odc` `070707`, and validated embedded CPIO initramfs inside Linux kernel ELFs).

## Encrypted volume lock UI & pure-Rust LUKS1/LUKS2 unlock

- **Padlock Lock UI & interactive unlock workflow:** Encrypted partitions and containers (**LUKS v1/v2**, **BitLocker `-FVE-FS-`**, **Encrypted Apple DMG `encrcdsa`**, **Encrypted APFS `NXSB`**, **Apple FileVault 2 / CoreStorage**, and **Encrypted AD1 `ADCRYPT`**) now surface a clear padlock indicator explaining that a password or recovery key is required, with an interactive unlock flow.
- **Pure-Rust LUKS1 & LUKS2 decryption engine:** Added built-in PBKDF2-HMAC-SHA1/256/512, Argon2i/Argon2id, AF-split merging, and AES-128/256-XTS / Twofish-XTS / Serpent-XTS unlocking in `apps/api/src/luks.rs` with zero external runtime dependencies.

## Deep multi-OS & multi-architecture memory forensics

- **Broad memory dump & container coverage:** Added native support for **ELF `ET_CORE`** (`PT_LOAD`, `NT_PRPSINFO`, `NT_PRSTATUS`, `NT_SIGINFO`, `NT_FILE` across x86, x86_64, ARM, ARM64, PPC64LE, RISC-V 64, s390x BE, and LoongArch64), **macOS Mach-O `MH_CORE`** (`LC_NOTE` kernel version/UUID and Darwin-to-macOS release mapping), **Windows `PAGEDU64`/`PAGEDUMP`** crash headers (DTB, `PsActiveProcessHead`, bugcheck names/params, Vol2 profile inference), **VMware `.vmss`/`.vmsn`** snapshots, **Linux LiME** (`EMiL`/`LiME`), **Breakpad minidumps & microdumps** (full 8 KiB prefix scan for ARM/MIPS32/x86 Android/Linux microdumps), **tampered `MDMP`** header fallback, **AFF4**, and **transparent single-stream compressed memory dumps** (`.gz`, `.xz`, `.bz2`, `.zst`).
- **Deeper native Linux, macOS & Windows analysis:** Added Linux PPID/UID/cmdline/environ/sockstat and ELF `.so` module scanning, macOS XNU `proc` and Mach-O module scanning, Windows 10/11 KPTI/PCID DTB and WOW64 fixes plus Win10 14393/17134 and Win11 26100 `_EPROCESS` layouts, high-signal Linux/macOS/Windows URL/SSH/secret/shell-command indicators, and automatic Volatility 3 ISF symbol suggestions.

## Browser forensics, firmware layout & technique improvements

- **Expanded browser artifact parsers:** Added **IE/Edge Legacy `WebCacheV01.dat` ESE** and **`index.dat`** parsers, **Android WebView** Chromium/cache parsing, **Safari** iOS/macOS SQLite & WebKit storage enrichment, **Firefox** `mozlz4`/IndexedDB/LSNG and cross-platform profile selectors, and broadened Chromium-family cache/storage/extension path coverage.
- **Expanded firmware layout characterization (`org.martyrdom.firmware.layout`):** Added structural detectors for **CSA Matter OTA** (`0x1beef11e`), **SquashFS v1-v4** (LE/BE), **YAFFS2**, **CramFS**, **RomFS**, **UEFI FV**, **U-Boot FIT/FDT**, **Broadcom TRX**, **Netgear CHK/DNI**, **Buffalo `bgn`**, **UF2**, **Linux ARM64 boot images**, **ARM Cortex-M** vector tables, and large embedded kernel-ELF initramfs binaries.
- **Extracted NTFS USN journal support (`org.martyrdom.windows.usn`):** Added selector support for extracted `/$Extend/$UsnJrnl_$J` journal files alongside native `$UsnJrnl:$J` streams.

## Distribution

- Updated native builds for Linux, Windows, and macOS on x86-64 and ARM64 with all 209 packaged workers.
- Check downloaded files against the release's `SHA256SUMS`. Windows packages are unsigned. macOS builds use ad-hoc signing, not a Developer ID signature.

[Full public source comparison](https://github.com/sealldeveloper/martyrdom/compare/v1.0.5...v1.0.6)

---

# Martyrdom Desktop 1.0.5

Changes since the public [1.0.4 release](https://github.com/sealldeveloper/martyrdom/releases/tag/v1.0.4).

## Expanded disk image, archive & filesystem support

- **Raw `.ntfs` images & resident compressed attributes:** Added direct support for `.ntfs` raw partition images and fixed reading NTFS resident compressed attributes.
- **Dynamic & differencing VHD without external adapters:** Removed the TSK boundary rejection so dynamic/differencing VHD containers open natively in-process.
- **Pure-Rust Apple UDIF `.dmg` & APFS reader:** Added built-in UDIF `.dmg` (`koly`/`blkx`/`mish` raw & zlib chunks) container support and a pure-Rust APFS filesystem reader (`apps/api/src/image_content/native_fs/apfs_fs.rs`) covering GPT/APFS container & volume object maps, B-trees, extents, and `com.apple.decmpfs` inline/zlib decompression.
- **Pure-Rust BTRFS reader:** Added a built-in pure-Rust BTRFS filesystem reader (`apps/api/src/image_content/native_fs/btrfs_fs.rs`) for cataloging and direct file reads.
- **Multi-format archive & OVA disk images:** Added support for `.7z`, `.ova` (with PAX `size=`, seekable TAR, and `streamOptimized` KDMV VMDK handling), `.tar.*`, `.rar`, `.gz`, `.bz2`, `.xz`, and `.zst` containers as data sources.
- **Deleted ext4 & inline-data recovery:** Fixed reading/extracting deleted ext4 files and added ext4 inline-data file support.
- **Windows verbatim canonical path & exFAT/FAT32 evidence handling:** Fixed `Prefix::VerbatimDisk` path validation and added `GetFileInformationByHandle` (`BY_HANDLE_FILE_INFORMATION`) fallback in `martyrdom-evidence` when `FileAttributeTagInfo`/`FileIdInfo` are unsupported on exFAT/FAT32 volumes, plus normalized Windows verbatim paths passed to Volatility, so memory images and extracted-archive directories on Windows NTFS and exFAT/FAT32 drives import cleanly.

## Desktop UI, exploration & review improvements

- **Modular memory & process dump analysis techniques:** Split native memory forensics into dedicated Volatility-style workers enabled by default on `memory-dump` sources:
  - `org.martyrdom.memory-psscan` (**Memory process & DKOM scanner**): Windows `KDBG`/`_EPROCESS` pool-tag scanning (`psscan`), `PsActiveProcessHead` cross-view DKOM hidden-process detection (`psxview`), `ETHREAD` (`Thre`) correlation, per-process DTB user-space page table walking, plus Minidump & `KUSER_SHARED_DATA` support.
  - `org.martyrdom.memory-modules` (**Memory PE & module scanner**): Loaded PE modules (`ImageBase`, `SizeOfImage`, Export DLL names, CodeView PDBs) and Minidump `ModuleListStream`.
  - `org.martyrdom.memory-media` (**Memory image & framebuffer carver**): Deduplicated PNG/JPEG/BMP carving and raw 32-bit BGRA/BGRX DWM/GDI framebuffer detection.
  - `org.martyrdom.memory-netstrings` (**Memory network & indicator scanner**): ASCII & UTF-16LE network/RDP/VNC/HTTP endpoints and high-signal process/UNC/command-line indicators.
  - Upgraded `memory-overview` to recognize `KUSER_SHARED_DATA` and Windows kernel `KDBG`/PDB dumps and `memory-map` to accept `.dmp`/`.mdmp`/`.dump`.
- **Expanded Volatility 3 + 2 automation & Windows fixes:** Expanded the Volatility 3 bundle and allowlist to 23 plugins across Windows (`pslist`, `psscan`, `pstree`, `cmdline`, `modules`, `dlllist`, `netscan`, `netstat`, `svcscan`, `hivelist`, `malfind`), Linux (`pslist`, `pstree`, `psaux`, `lsmod`, `sockstat`, `bash`, `malfind`), and macOS (`pslist`, `pstree`, `lsmod`, `netstat`, `bash`), defaulted to **Both (Vol3 + Vol2)** with automatic OS + Windows Vol2 profile detection, forwarded Windows `TEMP`/`TMP`/`LOCALAPPDATA` to workers (fixing `C:\Windows\` access denied), stripped `\\?\` verbatim prefixes for MemProcFS, and added `CREATE_NO_WINDOW` to eliminate Windows console flashes.
- **Interactive Carved Image & Raw Framebuffer viewer:** Added read-only on-demand visual preview and PNG export inside Memory Explorer (`Images`, `Framebuffers`, `Indicators` tabs) and the Artifacts inspector, including GIMP-style interactive width/stride, offset delta, pixel format (`BGRA`, `RGBA`, `BGR24`, `RGB24`, `RGB565`), vertical flip, and opaque-alpha controls for reconstructing raw DWM/GDI surfaces.
- **Two-Column Split "Add data source" modal:** Redesigned the data source picker into a cleaner two-column split with a compact 4-way source-type selector (`Directory | Disk image | Memory dump | Firmware dump`), contextual configuration cards on the left, and concise `Analysis scope` presets on the right.
- **Paginated PDF & Office document preview:** Added built-in bounded paginated previews (`apps/desktop/src/office_preview.rs`) for `.pdf` (with page navigation, `[Page view | Text]` toggle, zoom, metadata, in-document search, and automatic text fallback), `.docx`/`.docm`/`.dotx`, `.xlsx`/`.xlsm`/`.xltx` (multi-sheet tabs & row pagination), `.pptx`/`.pptm`/`.ppsx`, `.odt`, `.ods`, `.odp`, `.rtf`, and legacy binary `.doc`/`.xls`/`.ppt`, automatically opening on the **Preview** tab.
- **Inline archive & image directory traversal:** Double-click archive files (`.zip`, `.7z`, `.tar.*`, `.ova`, `.rar`, etc.) or embedded disk images (including `.dmg` + APFS) directly inside **Source Explorer** and **Files** to browse inside them like normal folders with breadcrumbs, inline preview, and single-file extraction — without creating extra data sources in the case.
- **Registry Hives 3-pane redesign:** Redesigned the Registry Hives workspace into a clean, full-height 3-pane desktop layout (filterable Hives sidebar, Keys & Search tree, Values grid & Inspector) with compact toolbar, hive integrity popover, and hardened leading-slash hive path handling.
- **`$MFT` full paths, Mentioned-file navigation & safe ADS extraction:** Reconstructed full directory paths (`fullPath`) on `fs.mft_record` artifacts, fixed **Go to mentioned file** so `$MFT` artifacts jump to the referenced target file (e.g. `flag.zip`) instead of `$MFT`, and sanitized NTFS Alternate Data Stream filenames (`flag.zip:lookbehind` -> `flag.zip_ADS_lookbehind`) during extraction instead of rejecting them.
- **Artifact navigation clarity:** Split artifact jumps into **Go to mentioned file** and **Go to source of artifact · Read verbatim** so investigators can jump to either the referenced target file or the originating artifact file.
- **Multi-select batch extraction & Steganography Toolkit:** Added `Shift`/`Ctrl` multi-selection across Files and Artifacts with right-click batch extraction and a right-click **Steganography Toolkit** runner (optional password support across tools such as `deepsound`, `stegoveritas`, `aperisolve`, etc.).
- **Live technique progress bar & accurate ETAs:** Fixed the bottom progress bar staying stuck at `0 / N · 0%` while techniques completed, skipped, or failed; fixed streaming Pass 2 derived-file totals (preventing `processed > total` on `file-type` and `extension-mismatch`); added periodic live `elapsed_ms` updates during staging and worker execution plus size-interleaved batching for `embedded-extraction`; and added a sliding-window per-job ETA tracker with Pass 2 regime-change reset and capped idle clock drift.

## Distribution

- Updated native builds for Linux, Windows, and macOS on x86-64 and ARM64 with all 209 packaged workers.
- Check downloaded files against the release's `SHA256SUMS`. Windows packages are unsigned. macOS builds use ad-hoc signing, not a Developer ID signature.

[Full public source comparison](https://github.com/sealldeveloper/martyrdom/compare/v1.0.4...v1.0.5)

---

# Martyrdom Desktop 1.0.4

Changes since the public [1.0.3 release](https://github.com/sealldeveloper/martyrdom/releases/tag/v1.0.3).

## Pure-Rust disk image & filesystem engine (zero Sleuth Kit CLI reliance)

- **Dropped Sleuth Kit CLI runtime dependency (`tsk_loaddb`, `icat`, `fls`, `istat`, `blkcat`):** Replaced external Sleuth Kit subprocess cataloging and file extraction with a built-in, zero-new-dependency pure-Rust disk image and filesystem engine inside `apps/api/src/image_content/native_fs/` and `apps/api/src/direct_image.rs`.
- **Expanded native container support:** Direct in-process random-access readers for Raw (including fixed VHD footer trimming), Split-Raw (`.001`..), EWF v1 (`.E01`.. with sharded LRU cache and `zlib-rs` SIMD decompression), Dynamic VHD (`cxsparse` BAT + sector bitmap), and Monolithic/Stream-Optimized VMDK (`KDMV`).
- **Native partition-table discovery:** Pure-Rust GPT (512 B & 4096 B sectors), MBR + cycle-guarded EBR logical chains, Apple Partition Map (APM), and partitionless superfloppy fallback.
- **Native cataloging & zero-subprocess streaming across filesystems:**
  - **NTFS:** Single-pass 4 MiB sequential `$MFT` streaming, USA fixups, `$ATTRIBUTE_LIST` merging, Win32/POSIX names and hardlinks, ADS streams (`$Extend/$UsnJrnl:$J`, `Zone.Identifier`), `$EFS` (`0x100`) discovery/inspection and raw ciphertext streaming, LZNT1 decompression, deleted entries, `$Bitmap` unallocated cluster runs, plus damaged-OEM and backup-VBR recovery.
  - **ext2 / ext3 / ext4:** 1K–64K block sizes, 32-bit and 64-bit group descriptors, extent trees and direct/indirect pointers, inline symlinks, deleted directory-entry slack & orphan inode scanning, and block-bitmap unallocated runs.
  - **FAT12 / FAT16 / FAT32 & exFAT:** UTF-16LE LFN + 8.3 SFN, deleted recovery, FAT32 sector-6 backup boot sector fallback, contiguous-cluster coalesced reads, and free-FAT unallocated runs.
  - **ISO 9660 / Joliet:** Directory tree cataloging and direct sector streaming.
- **Lighter Windows packaging:** `apps/desktop/scripts/ci_package.py` no longer downloads or bundles external Sleuth Kit CLI executables by default (opt-in only via `MARTYRDOM_BUNDLE_SLEUTHKIT=1`). The separate Linux `libbde` BitLocker bridge remains available for BitLocker unlocking.

## Performance & reliability improvements

- **Up to 103× faster cataloging & 230× faster file reads vs. Sleuth Kit:** Across 7 real-world multi-OS disk images (7.17 GB total; NTFS E01, damaged-VBR VHD, GPT+ext4+FAT, 6 GB Android ext4, Split-Raw, wiped-VBR FAT32, DOS/FAT), pure-Rust cataloging is **11.8× faster** (geometric mean; 4.4× faster suite total) and direct reads are **33.3× faster** (38.8× geometric mean) with **100% (215/215) byte-for-byte SHA-256 parity**; eliminating ext4/FAT `icat` subprocesses delivers **~60×–70× faster** end-to-end processing on Linux/Android ext4 images (`router.img`: 0.71s, `userdata.img`: 0.81s).
- **Zero-allocation hot paths:** Stack-allocated 1024 B NTFS MFT record buffers (`MftRecordBuf::Inline`) and 8 KiB stack read buffers across NTFS, ext2/3/4, FAT/exFAT, and ISO 9660 readers; static zero-fill buffers and reusable inode-table scan buffers in `ext_fs.rs`.
- **4-stage branchless unrolled MD5 & SHA-1:** Removed per-round match branching in `inprocess_hash.rs` for faster single-pass multi-algorithm hashing.
- **Higher multi-core scaling:** Raised in-process worker shard cap (`12 -> 16`), fast-slot cap (`12 -> 24`), and direct image extraction concurrency (`12 -> 16`).
- **Fixed Linux technique defaults:** Fixed `org.martyrdom.linux.system` and `org.martyrdom.linux.logs` default `max_total_input_bytes` (`8 GiB -> HARD_MAX_TOTAL_INPUT_BYTES`) so Linux and Android images no longer trip `maxInputBytes cannot exceed maxTotalInputBytes`.

## Distribution

- Updated native builds for Linux, Windows, and macOS on x86-64 and ARM64 with the pure-Rust disk image engine and all 205 packaged workers.
- Check downloaded files against the release's `SHA256SUMS`. Windows packages are unsigned. macOS builds use ad-hoc signing, not a Developer ID signature.

[Full public source comparison](https://github.com/sealldeveloper/martyrdom/compare/v1.0.3...v1.0.4)

---

# Martyrdom Desktop 1.0.3

Changes since the public [1.0.2 release](https://github.com/sealldeveloper/martyrdom/releases/tag/v1.0.2).

## Multi-image workflow, source groups, and Compare workbench

- **Multi-image import and analysis:** Add multiple disk images in a single dialog (multi-file picker, "+ Add more images...", and multi-file drag-and-drop) and run analysis across multiple ready sources at once via **Analyse all** or the **Target sources** multi-select card in Run Analysis. Default concurrent ingest jobs increased from 2 to 4.
- **Named Source Groups and split Artifacts view:** Create persisted source groups in the Data sources sidebar (for example, `Time 0` vs `Time Final`), filter Files and Artifacts by group, analyse a group, or send a group directly to Compare. Added a **Combined | Split by image | Split by group** toolbar toggle in Artifacts with collapsible per-image and per-group cards.
- **DuckDB Image and Group Compare workbench:** Added a dedicated **Compare** tab comparing any baseline set of images/groups against any target set across files (added, modified, removed) and artifacts (per-artifact-type deltas and record diffs) with direct jumps to baseline or target files in Source Explorer.

## Query workbench, Event Logs, and disk image formats

- **BloodHound-style Cypher Query workbench:** Added a **Query** tab with interactive **Graph** and **Table** views running on an isolated `martyrdom-cypher` worker thread so investigators can traverse and filter ingested entities, files, accounts, and artifacts without blocking the UI.
- **Fast Event Log search and filtering:** Added Event ID quick-filter chips and structured Event Log filters backed by an isolated `martyrdom-artifacts` worker thread with superseded-request skipping so rapid filtering stays responsive on multi-million-row cases.
- **Xbox and ZIP disk image support:** Added pure-Rust Original Xbox (`FATX`) and Xbox 360 (`XTAF`) disk image cataloging and content reading, plus support for ZIP-packaged disk images and multipart ingest progress.

## Native C ABI and live ABI session bridge

- **Complete C ABI (`libmartyrdom`):** Extracted shared workbench logic into `martyrdom-workbench` and shipped `martyrdom-ffi` with 153 C ABI symbols covering cases, sources, files, artifacts, accounts, registry, memory, previews, search, comparison, cancellation, typed errors, pull/push event streams, C++17 RAII headers, and a Python driver (`crates/martyrdom-ffi/python/martyrdom_abi.py`).
- **Authenticated live desktop ABI session:** Replaced the legacy desktop MCP transport with an opt-in, session-token-authenticated loopback IPC bridge (**More > ABI session**) allowing trusted local workers to inspect and drive the running desktop's in-process core without opening a second workspace or HTTP server. Secret reveal and recovery remain disabled unless explicitly enabled for the session.

## Performance, streaming engine, and stability

- **Direct in-process EWF/Raw/NTFS reader:** Implemented direct in-process EWF (`zlib-rs` SIMD decompression with chunk deduplication), Raw, and NTFS readers (including MFT locality sorting, LZNT1 decompression, attribute-list fallback, hardlink deduplication, direct deleted-file recovery, and direct raw block extraction eliminating external `blkcat` spawns).
- **Hybrid streaming execution and fast waves:** Fixed O(N^2) TSK catalog scans with O(1) preloaded lookups, shipped a hybrid streaming execution engine with lazy worker spawning, isolated slow/high-volume external workers (`HeavyExternal` wave) so fast forensic triage techniques never stall behind multi-hour tasks, and moved high-volume analyzers (`hash.lookup`, `malware.scanner`, `image.perceptual`, `encryption.detection`, `picture.analyzer`, `steganography`) in-process with zero-temp-file in-memory hashing and typing.
- **Restart-resume with preserved timing:** Analysis runs interrupted by app shutdown or crash now pause cleanly on exit and automatically resume on next launch while preserving elapsed timing, completed sibling techniques, and exact-once per-input checkpoints.
- **Fast startup, cancellation, and DuckDB reliability:** Capped DuckDB memory and raised checkpoint thresholds, dropped secondary artifact ART indexes, fixed duplicate-key DuckDB crashes and Windows E01/SQLite contention, fixed a startup compaction bug that needlessly copied multi-GB dense live `analytics.duckdb` databases on every app reopen (blocking the case list for 30+ seconds), added transient lock-retry on fast close-and-reopen, added resilient case-open error recovery with Retry, and eliminated scan-cancellation UI freezes by routing job control onto a dedicated non-blocking thread, stopping streaming waves immediately on cancel, and batching DuckDB cleanup to skip 0-artifact runs.
- **Single-instance workspace UI:** Opening a second instance against an active workspace now shows a non-intrusive **Workspace in use** screen with a Retry action instead of failing into a raw lock error.
- **Preflight and reliability fixes:** Added backend pre-checks for PhotoRec, audio/VSS, and derived-file archive recovery; lifted process-lifetime 16-64 MiB `MAX_OUTPUT` worker caps across streaming techniques so large disk images never abort mid-run; and fixed Windows stack overflows and DPAPI config failures.

## Desktop UI and usability improvements

- **Refreshed Geolocation view:** Redesigned the Geolocation tab with an offline continent schematic map, columnar Locations table, and structured `geo.location` artifact columns (`Location | Coordinates | Kind | Timestamp | Source`).
- **Live import and progress controls:** Fixed live disk-image imports skipping selected techniques, added a multi-option **Retry / Re-run** menu in the progress detail pane (retry failed, restart same scan, etc.), added a multicoloured segmented stage progress bar with live elapsed timers and stabilized ETA calculation, and added per-technique cancel/defer actions and failed-source deletion.
- **Navigation and evidence review:** Added middle-mouse hold-and-drag autoscroll across scrolled views, wired **Open source file** to jump straight into Source Explorer with the containing folder expanded and file selected, moved OS Accounts to a non-blocking worker thread with left-aligned uncensor toggle and always-visible copy icon, preserved full uncensored URLs/paths/shell commands across 17 workers, kept revealed secrets visible across live refreshes, and added SQLite Explorer and Login password views.
- **Windows installer:** Always displays the install directory picker and supports custom drives and paths, verified by CI relocation smoke tests.

## 71 new forensic and offline recovery techniques

The catalogue grew from 135 to **206 manifests**, including one metadata-only example. The packaged desktop includes **205 worker programs**. Availability depends on source type, platform, installed components, and optional dependencies.

| Area | Additions |
| --- | --- |
| Fast forensic triage | Binary header and suspicious filename triage (`PE`/`ELF`/`Mach-O`), Windows fast triage (Everything, RDP, startup, `.url`), Windows 11 Notepad TabState, Windows Snipping Tool / ScreenSketch, Editor sessions (VS Code, Notepad++, Sublime, Vim), Hypervisor configs (VMware, VirtualBox, libvirt, Hyper-V), macOS recent items / Dock / Spotlight / Homebrew, Media player history (VLC, mpv, Photos), Network hosts / firewall / tunnel configs, Server and service configs (IIS, Apache, Nginx, sshd, sudoers) |
| Offline password, vault, and key recovery | Bitwarden, 1Password, KeePass/Password Safe (`pwsafe`), Tier-2 password managers, Desktop crypto wallets, Cloud vault recovery, Authenticator backup recovery, Mail client credentials, Terminal/SFTP/WinSCP/FileZilla/mRemoteNG/RDCMan/rclone credentials, CLI and DevOps secrets, Database client credentials, Enterprise VPN/RMM credentials, Windows PowerShell credentials, Windows EFS, Windows WireGuard, SSH/PGP key audit, Volume encryption headers |
| Archive, document, and container recovery | ZIP (`archive-password-recovery`), 7-Zip, Office document password recovery, PDF password recovery, Encrypted backup containers (RAR5, Age, AESCrypt, Restic, Borg), Apple DMG recovery, Apple Notes recovery, Dropbox `.dbx` recovery, OneDrive ODL recovery, Encrypted notes/chat recovery, Telegram `tdata` recovery, WhatsApp `.crypt` recovery, Zoom decrypted parser |
| OS artifacts (Windows, macOS, Linux) | Windows BITS, Cryptnet URL cache, Defender Quarantine, PCA/WER, PowerShell history, RDP bitmap cache, WMI repository, Outlook autocomplete, OneNote artifacts; macOS Spotlight, macOS Unified Logs; Linux `auditd`, Linux shell and SSH history |
| Apps, developer tools, network, and media | AI IDE artifacts, JetBrains IDE artifacts, API client artifacts, Live chat caches, Teams v2 artifacts, Notes apps artifacts, Gaming artifacts, Location and fitness artifacts, VPN client artifacts, RMM/VNC artifacts, Network capture artifacts, Web server and container logs, Steganography analysis |

## Distribution

- Updated native builds for Linux, Windows, and macOS on x86-64 and ARM64 with all 205 packaged workers, updated GUI Cargo cache keys, and fixed CI package inventory discovery.
- Check downloaded files against the release's `SHA256SUMS`. Windows packages are unsigned. macOS builds use ad-hoc signing, not a Developer ID signature.

[Full public source comparison](https://github.com/sealldeveloper/martyrdom/compare/v1.0.2...v1.0.3)
