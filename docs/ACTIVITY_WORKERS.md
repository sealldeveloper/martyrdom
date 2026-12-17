# Activity and similarity workers

These four opt-in file techniques run offline against staged evidence. Check warnings before interpreting missing results.

- Remote Access Artifacts reads up to 64 MiB per log. TeamViewer tab-separated connection summaries with paired local timestamps yield direction and elapsed wall-clock seconds. Other TeamViewer, AnyDesk and RustDesk entries are keyword references, not proof of a connection or transfer. Only timestamps with explicit offsets are placed on the timeline.
- NTFS $LogFile scans intact single-page transactions in 4096-byte RCRD pages with 512-byte sector fixups. It reports physical offsets, LSNs, operation codes, optional filename index entries and inline FILE record bytes. It skips split records and does not replay transactions or distinguish stale pages from the current active log. Do not equate an operation with a committed filesystem change. Maximum file size 512 MiB.
- Google Drive Activity reads selected columns from metadata_sqlite, mirror_sqlite and legacy Google snapshot.db files. Match parent links by identifier within a profile. Trashed flags and cache references do not establish deletion dates or prove local content is available.
- Perceptual Image Hashing computes 64-bit aHash, dHash and a median-thresholded 8 by 8 DCT from a 32 by 32 grayscale image. First frame only, up to 16 million pixels. In Advanced media gallery, Find similar images compares gallery rasters within eight dHash bits of the reference, including itself. Existing text and location filters still apply. The collection is not a case-wide search. Flat images can collide; compare SHA-256 separately.

Build each debug worker from techniques/{remote-access-artifacts,ntfs-logfile,cloud-google-drive,perceptual-hashing} with `cargo build --locked`. Run `python3 scripts/test_activity_workers.py` from the root for disposable protocol fixtures.
