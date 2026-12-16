# Pinned KapeFiles acquisition roots (experimental)

`Cline.tkape`, `mIRC.tkape`, `OneDrive_Metadata.tkape`, `Megasync.tkape`
and `GoogleDrive_Metadata.tkape` are byte-for-byte copies of their namesakes in `Targets/Apps/` at KapeFiles revision
`454c95aa23cff83f8a568589a6207b53e3b55f8b`. They are included solely
for read-only acquisition-root matching of indexed evidence files; no KAPE
executable or `.mkape` module is bundled, downloaded or executed. The upstream
MIT license and copyright notice are retained in `LICENSE`.

The matcher accepts only the reviewed recursive `Cline Tasks`, mIRC user-log,
`OneDrive User Profile`, `MegaSync Folder`, and **legacy** `Google Drive Backup
and Sync Metadata` subtargets, pins their complete original bytes, and
intersects target hits with the existing opt-in native worker selectors. The
separate modern DriveFS rule is deliberately not selected by the legacy worker. Other subtargets and unreviewed KAPE rules are **not** parser
claims. A hit is a path-shaped
candidate, not proof of the original Windows drive, a live installation, a
complete history or any recovered content. Image/directory indices may omit
Windows drive identity; caller-supplied root layout must be treated as an
assumption, not as established provenance. The worker still independently
validates its staged file and original source path before producing artifacts.
