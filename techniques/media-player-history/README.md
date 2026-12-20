# Media Player and Photos Library History (VLC, mpv, Windows Photos)

`org.martyrdom.media.player-history` is an opt-in offline forensic technique for parsing VLC (`vlc-qt-interface.ini`, `ml.xspf`), mpv (`watch_later/*`), and Windows Photos (`MediaDb.v1.sqlite`) artifacts.

## Capabilities

- **VLC `vlc-qt-interface.ini`**:
  - Parses `[RecentsMRL]` `list=` and `times=` entries, percent-decoding `file:///` URLs and preserving network streams (`smb://`, `http://`, `https://`, `rtsp://`, etc.) and non-system/removable drive letters.
  - Emits `media.playback_history` (`category: "media"`, `sensitivity: "private"`).
- **VLC `ml.xspf`**:
  - Parses `<track>` `<location>`, `<title>`, `<duration>`, `<creator>`, and `<album>`.
  - Emits `media.library_item` (`category: "media"`, `sensitivity: "private"`).
- **mpv `watch_later/*`**:
  - Extracts the filename MD5 hash, `# redirect entry` marker, optional `# <path>` comment, `start=`, `volume=`, and other watch-later properties.
  - Emits `media.playback_history` (`category: "media"`, `sensitivity: "private"`).
- **Windows Photos `MediaDb.v1.sqlite`**:
  - Opens read-only with `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX` (with an `immutable=1` URI fallback when WAL companions are absent, and private TempDir staging when same-directory `-wal` companions exist).
  - Introspects `Item` and `Folder` columns dynamically via `PRAGMA table_info` so Windows 10 and Windows 11 schema variations are handled safely.
  - Emits `media.library_item` (`category: "media"`, `sensitivity: "private"`).

## Ephemeral configuration

Accepted `start.config` fields:

- `maxInputBytes` (optional integer, `1..=268435456`, default `268435456`)
- `maxRecords` (optional integer, `1..=100000`, default `100000`)
