use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_media_player_history::{
    CollectingSink, InputMessage, PLUGIN_ID, ParserConfig, parse_input,
};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn make_input(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_vlc_qt_interface_ini_recents_and_flags_network_and_removable() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vlc-qt-interface.ini");
    let ini = concat!(
        "[General]\n",
        "filedialog-path=/home/alice/Videos\n\n",
        "[RecentsMRL]\n",
        "list=file:///C:/Users/Alice/My%20Videos/clip%201.mp4, \"file:///E:/USB%20Drive/Meeting, 2026.mkv\", smb://192.168.1.10/share/cam01.mp4, rtsp://cam.example.local:554/live\n",
        "times=125400, 60000, 0, -1\n"
    );
    std::fs::write(&path, ini).unwrap();

    let source = r"C:\Users\Alice\AppData\Roaming\vlc\vlc-qt-interface.ini";
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("vlc-ini-1", path, source),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);
    assert_eq!(sink.artifacts[0].artifact_type, "media.playback_history");
    assert_eq!(
        sink.artifacts[0].attributes["decoded_path"],
        "C:/Users/Alice/My Videos/clip 1.mp4"
    );
    assert_eq!(sink.artifacts[0].attributes["playback_position_ms"], 125400);
    assert_eq!(sink.artifacts[0].attributes["drive_letter"], "C");
    assert_eq!(
        sink.artifacts[0].attributes["is_removable_or_non_system_drive"],
        false
    );
    assert_eq!(sink.artifacts[0].attributes["is_network_source"], false);

    assert_eq!(
        sink.artifacts[1].attributes["decoded_path"],
        "E:/USB Drive/Meeting, 2026.mkv"
    );
    assert_eq!(sink.artifacts[1].attributes["drive_letter"], "E");
    assert_eq!(
        sink.artifacts[1].attributes["is_removable_or_non_system_drive"],
        true
    );
    assert_eq!(sink.artifacts[1].attributes["playback_position_ms"], 60000);

    assert_eq!(sink.artifacts[2].attributes["scheme"], "smb");
    assert_eq!(sink.artifacts[2].attributes["is_network_source"], true);
    assert_eq!(sink.artifacts[2].attributes["playback_position_ms"], 0);

    assert_eq!(sink.artifacts[3].attributes["scheme"], "rtsp");
    assert_eq!(sink.artifacts[3].attributes["is_network_source"], true);
    assert!(sink.artifacts[3].attributes.get("playback_position_ms").is_none());
}

#[test]
fn parses_vlc_ml_xspf_tracks() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ml.xspf");
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<playlist xmlns="http://xspf.org/ns/0/" version="1">
  <title>Media Library</title>
  <trackList>
    <track>
      <location>file:///F:/Evidence%20Media/Interview%20%26%20Notes.mp4</location>
      <title>Interview &amp; Notes</title>
      <duration>342000</duration>
      <creator>Recorder</creator>
    </track>
    <track>
      <location>http://media.internal.local:8000/stream.ts</location>
      <title>Live Feed</title>
    </track>
  </trackList>
</playlist>"#;
    std::fs::write(&path, xml).unwrap();

    let source = "/home/alice/.local/share/vlc/ml.xspf";
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("vlc-xspf-1", path, source),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    let a0 = &sink.artifacts[0];
    assert_eq!(a0.artifact_type, "media.library_item");
    assert_eq!(
        a0.attributes["decoded_path"],
        "F:/Evidence Media/Interview & Notes.mp4"
    );
    assert_eq!(a0.attributes["title"], "Interview & Notes");
    assert_eq!(a0.attributes["duration_ms"], 342000);
    assert_eq!(a0.attributes["drive_letter"], "F");
    assert_eq!(a0.attributes["is_removable_or_non_system_drive"], true);

    let a1 = &sink.artifacts[1];
    assert_eq!(a1.attributes["scheme"], "http");
    assert_eq!(a1.attributes["is_network_source"], true);
}

#[test]
fn parses_mpv_watch_later_with_redirect_and_properties() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("5D41402ABC4B2A76B9719D911017C592");
    let content = concat!(
        "# redirect entry\n",
        "# /mnt/usb/surveillance_clip.mkv\n",
        "start=742.500000\n",
        "volume=65.000000\n",
        "pause=yes\n"
    );
    std::fs::write(&path, content).unwrap();

    let source = "/home/alice/.config/mpv/watch_later/5D41402ABC4B2A76B9719D911017C592";
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("mpv-1", path, source),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "media.playback_history");
    assert_eq!(a.attributes["player"], "mpv");
    assert_eq!(a.attributes["filename_hash"], "5D41402ABC4B2A76B9719D911017C592");
    assert_eq!(a.attributes["is_redirect_entry"], true);
    assert_eq!(a.attributes["media_path"], "/mnt/usb/surveillance_clip.mkv");
    assert_eq!(a.attributes["start_seconds"], 742.5);
    assert_eq!(a.attributes["volume"], 65.0);
    assert_eq!(a.attributes["options"]["pause"], "yes");
}

#[test]
fn parses_windows_photos_mediadb_full_and_minimal_schemas_and_wal_immutable_fallback() {
    let dir = TempDir::new().unwrap();

    // 1. Full Windows 11 schema with GPS coordinates and Folder join.
    let db_full = dir.path().join("MediaDb.v1.sqlite");
    {
        let conn = Connection::open(&db_full).unwrap();
        conn.execute_batch(
            "CREATE TABLE Folder (
                Folder_Id INTEGER PRIMARY KEY,
                Folder_Path TEXT
            );
            CREATE TABLE Item (
                Item_Id INTEGER PRIMARY KEY,
                Item_ParentFolderId INTEGER,
                Item_FileName TEXT,
                Item_DateTaken INTEGER,
                Item_DateCreated INTEGER,
                Item_FileSize INTEGER,
                Item_Width INTEGER,
                Item_Height INTEGER,
                Item_Latitude REAL,
                Item_Longitude REAL,
                Item_CameraManufacturer TEXT,
                Item_CameraModel TEXT
            );
            INSERT INTO Folder (Folder_Id, Folder_Path) VALUES (1, 'C:\\Users\\Alice\\Pictures\\Camera Roll');
            INSERT INTO Item VALUES (
                10, 1, 'IMG_20260501_143022.jpg',
                134221194220000000, 134221194250000000,
                4194304, 4032, 3024, 37.7749, -122.4194,
                'Pixel', 'Pixel 9'
            );",
        )
        .unwrap();
    }

    let source = r"C:\Users\Alice\AppData\Local\Packages\Microsoft.Windows.Photos_8wekyb3d8bbwe\LocalState\MediaDb.v1.sqlite";
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("photos-1", db_full, source),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "media.library_item");
    assert_eq!(a.attributes["player"], "windows_photos");
    assert_eq!(a.attributes["file_name"], "IMG_20260501_143022.jpg");
    assert_eq!(
        a.attributes["folder_path"],
        r"C:\Users\Alice\Pictures\Camera Roll"
    );
    assert_eq!(
        a.attributes["full_path"],
        r"C:\Users\Alice\Pictures\Camera Roll\IMG_20260501_143022.jpg"
    );
    assert_eq!(a.attributes["file_size"], 4194304);
    assert_eq!(a.attributes["width"], 4032);
    assert_eq!(a.attributes["height"], 3024);
    assert_eq!(a.attributes["latitude"], 37.7749);
    assert_eq!(a.attributes["longitude"], -122.4194);
    assert_eq!(a.attributes["camera_model"], "Pixel 9");
    assert!(a.timestamp.is_some());
    assert_eq!(a.provenance.parser, PLUGIN_ID);

    // 2. Minimal older schema (no Folder table, no GPS columns) + WAL mode with removed -wal/-shm.
    let db_min = dir.path().join("MediaDb_min.v1.sqlite");
    {
        let conn = Connection::open(&db_min).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE Item (
                Item_Id INTEGER PRIMARY KEY,
                Item_FileName TEXT,
                Item_DateCreated INTEGER
             );
             INSERT INTO Item VALUES (1, 'old_scan.png', 133600000000000000);",
        )
        .unwrap();
    }
    let _ = std::fs::remove_file(dir.path().join("MediaDb_min.v1.sqlite-wal"));
    let _ = std::fs::remove_file(dir.path().join("MediaDb_min.v1.sqlite-shm"));

    let mut sink2 = CollectingSink::default();
    let stats2 = parse_input(
        &make_input("photos-2", db_min, source),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink2,
    )
    .unwrap();
    assert_eq!(stats2.artifacts, 1);
    assert_eq!(sink2.artifacts[0].attributes["file_name"], "old_scan.png");
    assert!(sink2.artifacts[0].attributes.get("latitude").is_none());
}

#[test]
fn cli_protocol_roundtrip_works() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vlc-qt-interface.ini");
    std::fs::write(
        &path,
        "[RecentsMRL]\nlist=file:///home/alice/demo.mp4\ntimes=5000\n",
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-media-player-history"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "m1",
                "staged_path": path,
                "metadata": {"source_path": "/home/alice/.config/vlc/vlc-qt-interface.ini"}
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert!(frames.iter().any(|f| f["type"] == "artifact"));
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 1);
}
