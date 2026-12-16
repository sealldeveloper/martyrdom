# Pinned KapeFiles acquisition roots (experimental)

`Cline.tkape`, `mIRC.tkape`, `Telegram.tkape`, `OneDrive_Metadata.tkape`,
`Megasync.tkape`, `GoogleDrive_Metadata.tkape`, `Keepass.tkape`,
`KeepassXC.tkape`, `Syncthing.tkape`, `Skype.tkape`,
`FileZillaClient.tkape`, `MicrosoftTeams.tkape`, `Zoom.tkape` and
`OpenCode.tkape` and `RcloneConf.tkape` are
byte-for-byte copies of their namesakes in `Targets/Apps/` at KapeFiles revision
`454c95aa23cff83f8a568589a6207b53e3b55f8b`. They are included solely
for read-only acquisition-root matching of indexed evidence files; no KAPE
executable or `.mkape` module is bundled, downloaded or executed. The upstream
MIT license and copyright notice are retained in `LICENSE`.

The matcher accepts only the reviewed recursive `Cline Tasks`, mIRC user-log,
`Telegram app folder`, `OneDrive User Profile`, `MegaSync Folder`, and **legacy** `Google Drive Backup
and Sync Metadata` subtargets, pins their complete original bytes, and
intersects target hits with the existing opt-in native worker selectors. The
separate modern DriveFS rule is deliberately not selected by the legacy worker;
Telegram's downloaded-files rule is not selected by the main-log worker.
Two separately reviewed nonrecursive `FileMask` targets admit only a direct
`*.xml` user KeePass config or direct `*.ini` Local/Roaming KeePassXC config;
the Program Files wildcard is not selected by the user-config worker. The
unmasked `Syncthing Configuration and Certificates` target defaults to direct
files only; its `config.xml` worker does not select nested files or SyncTrazor
rules. Classic Skype selects only the direct `main.db` inside one Roaming
`Skype/*/` profile; Store, XP, Chromium and `skype.db` target rules are not
legacy-message parser inputs. FileZilla Client intersects its direct
`'*.xml*'` target mask with the worker's two exact saved/recent server XML
basenames; the separate SQLite3 rule and XML backups are not parsed. Classic
Teams intersects only the direct `desktop-config.json` mask under the user
Roaming `Microsoft/Teams/` root with its settings worker; modern Store logs,
Chromium caches and IndexedDB are not parsed by this worker. Zoom's modern
recursive Roaming `Zoom/logs` target explicitly has `FileMask: "*"`; the
experimental QoS worker independently narrows it to `logs/tpstat/tp_stat_*.log`
with a strict numeric filename. Recordings, XP logs, Outlook-plugin JSON and
arbitrary log files are not parsed by that worker. No complete verified Zoom
client-authored QoS fixture or Windows runtime validation exists. OpenCode
intersects only the byte-pinned recursive `OpenCode Logs` user data root;
its experimental worker independently narrows this to a direct `opencode.log`.
The target's session database, traces, snapshots, storage and configuration
are not inputs to this log worker. The public issue-uploaded log has not been
proven to originate at the indexed Windows source path, and Windows runtime
validation remains pending. Rclone intersects only the direct user Roaming
`rclone.conf` rule (v1.56+); the experimental worker must independently reject
all settings except a validated allowlisted backend type. The target's legacy,
service-profile, portable and recursive drive rules are **not** enabled by
this worker. Configuration presence is neither evidence of a transfer nor
proof of a working remote. No native Windows capture or runtime validation
exists. Other subtargets and unreviewed KAPE rules are **not** parser claims.

A hit is a path-shaped candidate, not proof of the original Windows drive, a live installation, a
complete history or any recovered content. KAPE substitutes the selected
volume for the `C:` placeholder in its definitions; an indexed one-letter DOS
drive is accepted, but its original identity is not established by the gate.
Image/directory indices may omit drive identity; caller-supplied root layout
must be treated as an
assumption, not as established provenance. The worker still independently
validates its staged file and original source path before producing artifacts.
