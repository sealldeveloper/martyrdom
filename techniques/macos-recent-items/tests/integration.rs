use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
    time::{Duration, UNIX_EPOCH},
};

use martyrdom_macos_recent_items::{
    CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParserConfig, PluginError,
    parse_input,
};
use plist::{Date, Dictionary, Uid, Value as PlistValue};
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

/// Build a minimal valid structured macOS `book` binary bookmark containing path components
/// (TOC key `0x1004`), volume name (`0x2002`), and creation date (`0x1040`).
fn build_structured_book_blob(path_parts: &[&str], volume_name: &str) -> Vec<u8> {
    let mut data_section = Vec::new();
    // Placeholder for first TOC offset at data_section[0..4]
    data_section.extend_from_slice(&0u32.to_le_bytes());

    // Helper to append a UTF-8 string record (type 0x0101) and return its relative offset.
    fn push_string(buf: &mut Vec<u8>, s: &str) -> u32 {
        let off = buf.len() as u32;
        buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
        buf.extend_from_slice(&0x0101u32.to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
        off
    }

    let mut part_offs = Vec::new();
    for part in path_parts {
        part_offs.push(push_string(&mut data_section, part));
    }

    // Array record (type 0x0601) for path components
    let path_arr_off = data_section.len() as u32;
    data_section.extend_from_slice(&((part_offs.len() * 4) as u32).to_le_bytes());
    data_section.extend_from_slice(&0x0601u32.to_le_bytes());
    for o in part_offs {
        data_section.extend_from_slice(&o.to_le_bytes());
    }

    let vol_off = push_string(&mut data_section, volume_name);

    // Date record (type 0x0400, 8-byte BE f64 Cocoa timestamp: 737_216_585.0 -> 2024-05-12T14:23:05Z)
    let date_off = data_section.len() as u32;
    data_section.extend_from_slice(&8u32.to_le_bytes());
    data_section.extend_from_slice(&0x0400u32.to_le_bytes());
    data_section.extend_from_slice(&737_216_585.0f64.to_be_bytes());

    // TOC at current end of data_section
    let toc_rel = data_section.len() as u32;
    data_section[0..4].copy_from_slice(&toc_rel.to_le_bytes());
    // TOC header: size, type, flags, next_toc_rel, entry_count
    let entry_count = 3u32;
    data_section.extend_from_slice(&(20u32 + entry_count * 12).to_le_bytes());
    data_section.extend_from_slice(&0xFFFFFFFEu32.to_le_bytes());
    data_section.extend_from_slice(&0u32.to_le_bytes());
    data_section.extend_from_slice(&0u32.to_le_bytes());
    data_section.extend_from_slice(&entry_count.to_le_bytes());

    // Entry 1: 0x1004 path components
    data_section.extend_from_slice(&0x1004u32.to_le_bytes());
    data_section.extend_from_slice(&path_arr_off.to_le_bytes());
    data_section.extend_from_slice(&0u32.to_le_bytes());
    // Entry 2: 0x2002 volume name
    data_section.extend_from_slice(&0x2002u32.to_le_bytes());
    data_section.extend_from_slice(&vol_off.to_le_bytes());
    data_section.extend_from_slice(&0u32.to_le_bytes());
    // Entry 3: 0x1040 creation date
    data_section.extend_from_slice(&0x1040u32.to_le_bytes());
    data_section.extend_from_slice(&date_off.to_le_bytes());
    data_section.extend_from_slice(&0u32.to_le_bytes());

    // 48-byte `book` header
    let total_size = (48 + data_section.len()) as u32;
    let mut blob = Vec::with_capacity(total_size as usize);
    blob.extend_from_slice(b"book");
    blob.extend_from_slice(&total_size.to_le_bytes());
    blob.extend_from_slice(&0x1004_0000u32.to_le_bytes());
    blob.extend_from_slice(&48u32.to_le_bytes()); // data_base = 48
    blob.resize(48, 0);
    blob.extend_from_slice(&data_section);
    blob
}

#[test]
fn parses_spotlight_shortcuts_xml_and_binary() {
    let dir = TempDir::new().unwrap();

    // 1. XML plist fixture
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>term</key>
  <dict>
    <key>DISPLAY_NAME</key>
    <string>Terminal</string>
    <key>LAST_USED</key>
    <date>2024-05-12T14:23:05Z</date>
    <key>URL</key>
    <string>file:///System/Applications/Utilities/Terminal.app/</string>
  </dict>
  <key>exfil</key>
  <dict>
    <key>DISPLAY_NAME</key>
    <string>exfil_archive.zip</string>
    <key>LAST_USED</key>
    <date>2024-05-13T09:00:00Z</date>
    <key>URL</key>
    <string>file:///Users/alice/Desktop/exfil_archive.zip</string>
  </dict>
</dict>
</plist>"#;
    let xml_path = dir.path().join("com.apple.spotlight.Shortcuts");
    std::fs::write(&xml_path, xml).unwrap();

    let src = "/Users/alice/Library/Application Support/com.apple.spotlight/com.apple.spotlight.Shortcuts";
    let input = make_input("spot-1", xml_path, src);
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();

    let stats = parse_input(&input, &ParserConfig::default(), &cancelled, &mut sink).unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.warnings, 0);
    assert_eq!(sink.artifacts[0].artifact_type, "macos.spotlight_shortcut");
    assert_eq!(sink.artifacts[0].attributes["query"], "exfil");
    assert_eq!(sink.artifacts[0].attributes["display_name"], "exfil_archive.zip");
    assert_eq!(
        sink.artifacts[0].attributes["url"],
        "file:///Users/alice/Desktop/exfil_archive.zip"
    );
    assert_eq!(sink.artifacts[0].attributes["user"], "alice");
    assert_eq!(
        sink.artifacts[0].timestamp.as_deref(),
        Some("2024-05-13T09:00:00Z")
    );
    assert_eq!(sink.artifacts[1].attributes["query"], "term");
    assert_eq!(
        sink.artifacts[1].timestamp.as_deref(),
        Some("2024-05-12T14:23:05Z")
    );

    // 2. Binary plist fixture
    let mut inner = Dictionary::new();
    inner.insert("DISPLAY_NAME".into(), PlistValue::String("WireGuard".into()));
    inner.insert(
        "URL".into(),
        PlistValue::String("file:///Applications/WireGuard.app/".into()),
    );
    inner.insert(
        "LAST_USED".into(),
        PlistValue::Date(Date::from(UNIX_EPOCH + Duration::from_secs(1_715_523_785))),
    );
    let mut root_dict = Dictionary::new();
    root_dict.insert("wg".into(), PlistValue::Dictionary(inner));

    let bplist_path = dir.path().join("com.apple.spotlight.Shortcuts.plist");
    let mut bplist_bytes = Vec::new();
    plist::to_writer_binary(&mut bplist_bytes, &PlistValue::Dictionary(root_dict)).unwrap();
    std::fs::write(&bplist_path, bplist_bytes).unwrap();

    let input2 = make_input(
        "spot-2",
        bplist_path,
        "/Users/bob/Library/Application Support/com.apple.spotlight/com.apple.spotlight.Shortcuts.plist",
    );
    let mut sink2 = CollectingSink::default();
    let stats2 = parse_input(&input2, &ParserConfig::default(), &cancelled, &mut sink2).unwrap();
    assert_eq!(stats2.artifacts, 1);
    assert_eq!(sink2.artifacts[0].attributes["query"], "wg");
    assert_eq!(sink2.artifacts[0].attributes["display_name"], "WireGuard");
    assert_eq!(sink2.artifacts[0].attributes["user"], "bob");
    assert_eq!(
        sink2.artifacts[0].timestamp.as_deref(),
        Some("2024-05-12T14:23:05Z")
    );
}

#[test]
fn parses_sfl2_favorite_servers_and_sfl3_recent_documents() {
    let dir = TempDir::new().unwrap();

    // Build an NSKeyedArchiver .sfl2 for FavoriteServers with smb:// and vnc://
    let mut root_obj = Dictionary::new();
    root_obj.insert("NS.keys".into(), PlistValue::Array(vec![PlistValue::Uid(Uid::new(2))]));
    root_obj.insert("NS.objects".into(), PlistValue::Array(vec![PlistValue::Uid(Uid::new(3))]));

    let mut items_arr = Dictionary::new();
    items_arr.insert(
        "NS.objects".into(),
        PlistValue::Array(vec![PlistValue::Uid(Uid::new(4)), PlistValue::Uid(Uid::new(9))]),
    );

    // Item 1: Favorite server via NSURL
    let mut item1 = Dictionary::new();
    item1.insert("Name".into(), PlistValue::Uid(Uid::new(5)));
    item1.insert("URL".into(), PlistValue::Uid(Uid::new(6)));
    item1.insert("uuid".into(), PlistValue::Uid(Uid::new(8)));

    let mut nsurl1 = Dictionary::new();
    nsurl1.insert("NS.relative".into(), PlistValue::Uid(Uid::new(7)));

    // Item 2: Favorite server via Bookmark data blob with vnc://
    let mut item2 = Dictionary::new();
    item2.insert("Name".into(), PlistValue::Uid(Uid::new(10)));
    item2.insert("Bookmark".into(), PlistValue::Uid(Uid::new(11)));

    let objects = vec![
        PlistValue::String("$null".into()),                                    // 0
        PlistValue::Dictionary(root_obj),                                      // 1
        PlistValue::String("items".into()),                                    // 2
        PlistValue::Dictionary(items_arr),                                     // 3
        PlistValue::Dictionary(item1),                                         // 4
        PlistValue::String("Corp File Share".into()),                          // 5
        PlistValue::Dictionary(nsurl1),                                        // 6
        PlistValue::String("smb://fileserver.corp.local/Finance".into()),      // 7
        PlistValue::String("11111111-2222-3333-4444-555555555555".into()),     // 8
        PlistValue::Dictionary(item2),                                         // 9
        PlistValue::String("JumpBox VNC".into()),                              // 10
        PlistValue::Data(b"book\x00\x00vnc://10.20.30.40:5900\x00".to_vec()),  // 11
    ];

    let mut top = Dictionary::new();
    top.insert("root".into(), PlistValue::Uid(Uid::new(1)));

    let mut archive = Dictionary::new();
    archive.insert("$archiver".into(), PlistValue::String("NSKeyedArchiver".into()));
    archive.insert("$objects".into(), PlistValue::Array(objects));
    archive.insert("$top".into(), PlistValue::Dictionary(top));
    archive.insert("$version".into(), PlistValue::Integer(100_000.into()));

    let sfl2_path = dir
        .path()
        .join("com.apple.LSSharedFileList.FavoriteServers.sfl2");
    let mut sfl2_bytes = Vec::new();
    plist::to_writer_binary(&mut sfl2_bytes, &PlistValue::Dictionary(archive)).unwrap();
    std::fs::write(&sfl2_path, sfl2_bytes).unwrap();

    let src2 = "/Users/alice/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.FavoriteServers.sfl2";
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("sfl-1", sfl2_path, src2),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(sink.artifacts[0].artifact_type, "macos.recent_item");
    assert_eq!(sink.artifacts[0].attributes["list_category"], "FavoriteServers");
    assert_eq!(sink.artifacts[0].attributes["item_name"], "Corp File Share");
    assert_eq!(
        sink.artifacts[0].attributes["url"],
        "smb://fileserver.corp.local/Finance"
    );
    assert_eq!(
        sink.artifacts[0].attributes["uuid"],
        "11111111-2222-3333-4444-555555555555"
    );
    assert_eq!(sink.artifacts[1].attributes["item_name"], "JumpBox VNC");
    assert_eq!(sink.artifacts[1].attributes["url"], "vnc://10.20.30.40:5900");

    // Now test .sfl3 RecentDocuments with a structured binary `book` bookmark blob
    let book_blob = build_structured_book_blob(
        &["Users", "alice", "Documents", "Q4_Acquisition.pdf"],
        "Macintosh HD",
    );
    let mut doc_item = Dictionary::new();
    doc_item.insert("Name".into(), PlistValue::Uid(Uid::new(5)));
    doc_item.insert("Bookmark".into(), PlistValue::Uid(Uid::new(6)));

    let mut root3 = Dictionary::new();
    root3.insert("items".into(), PlistValue::Uid(Uid::new(3)));

    let mut arr3 = Dictionary::new();
    arr3.insert("NS.objects".into(), PlistValue::Array(vec![PlistValue::Uid(Uid::new(4))]));

    let objects3 = vec![
        PlistValue::String("$null".into()),
        PlistValue::Dictionary(root3),
        PlistValue::String("unused".into()),
        PlistValue::Dictionary(arr3),
        PlistValue::Dictionary(doc_item),
        PlistValue::String("Q4_Acquisition.pdf".into()),
        PlistValue::Data(book_blob),
    ];
    let mut top3 = Dictionary::new();
    top3.insert("root".into(), PlistValue::Uid(Uid::new(1)));
    let mut arch3 = Dictionary::new();
    arch3.insert("$objects".into(), PlistValue::Array(objects3));
    arch3.insert("$top".into(), PlistValue::Dictionary(top3));

    let sfl3_path = dir
        .path()
        .join("com.apple.LSSharedFileList.RecentDocuments.sfl3");
    let mut sfl3_bytes = Vec::new();
    plist::to_writer_binary(&mut sfl3_bytes, &PlistValue::Dictionary(arch3)).unwrap();
    std::fs::write(&sfl3_path, sfl3_bytes).unwrap();

    let src3 = "/Users/alice/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl3";
    let mut sink3 = CollectingSink::default();
    let stats3 = parse_input(
        &make_input("sfl-2", sfl3_path, src3),
        &ParserConfig::default(),
        &cancelled,
        &mut sink3,
    )
    .unwrap();
    assert_eq!(stats3.artifacts, 1);
    assert_eq!(sink3.artifacts[0].attributes["list_category"], "RecentDocuments");
    assert_eq!(sink3.artifacts[0].attributes["item_name"], "Q4_Acquisition.pdf");
    assert_eq!(
        sink3.artifacts[0].attributes["path"],
        "/Users/alice/Documents/Q4_Acquisition.pdf"
    );
    assert_eq!(sink3.artifacts[0].attributes["volume_name"], "Macintosh HD");
    assert_eq!(
        sink3.artifacts[0].timestamp.as_deref(),
        Some("2024-05-12T14:23:05Z")
    );
}

#[test]
fn parses_finder_and_dock_plists() {
    let dir = TempDir::new().unwrap();

    // 1. com.apple.finder.plist
    let book_blob = build_structured_book_blob(&["Users", "alice", "Staging"], "Macintosh HD");
    let mut fx_folder = Dictionary::new();
    fx_folder.insert("name".into(), PlistValue::String("Staging".into()));
    fx_folder.insert("file-bookmark".into(), PlistValue::Data(book_blob));

    let mut vol_pos = Dictionary::new();
    vol_pos.insert("x".into(), PlistValue::Real(1200.0));
    vol_pos.insert("y".into(), PlistValue::Real(80.0));
    let mut vols = Dictionary::new();
    vols.insert("USB_BACKUP_0x1.2p+29".into(), PlistValue::Dictionary(vol_pos));

    let mut finder = Dictionary::new();
    finder.insert(
        "FXRecentFolders".into(),
        PlistValue::Array(vec![PlistValue::Dictionary(fx_folder)]),
    );
    finder.insert(
        "RecentMoveAndCopyDestinations".into(),
        PlistValue::Array(vec![PlistValue::String("file:///Volumes/USB_BACKUP/Export/".into())]),
    );
    finder.insert("GoToField".into(), PlistValue::String("/private/var/db".into()));
    finder.insert(
        "GoToFieldHistory".into(),
        PlistValue::Array(vec![
            PlistValue::String("/etc/ssh".into()),
            PlistValue::String("~/Library/LaunchAgents".into()),
        ]),
    );
    finder.insert("FXDesktopVolumePositions".into(), PlistValue::Dictionary(vols));

    let finder_path = dir.path().join("com.apple.finder.plist");
    let mut finder_bytes = Vec::new();
    plist::to_writer_binary(&mut finder_bytes, &PlistValue::Dictionary(finder)).unwrap();
    std::fs::write(&finder_path, finder_bytes).unwrap();

    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(
            "finder-1",
            finder_path,
            "/Users/alice/Library/Preferences/com.apple.finder.plist",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 6);
    assert!(sink.artifacts.iter().all(|a| a.artifact_type == "macos.recent_item"));
    assert_eq!(sink.artifacts[0].attributes["list_category"], "FXRecentFolders");
    assert_eq!(sink.artifacts[0].attributes["path"], "/Users/alice/Staging");
    assert_eq!(
        sink.artifacts[1].attributes["list_category"],
        "RecentMoveAndCopyDestinations"
    );
    assert_eq!(sink.artifacts[1].attributes["path"], "/Volumes/USB_BACKUP/Export/");
    assert_eq!(sink.artifacts[2].attributes["list_category"], "GoToField");
    assert_eq!(sink.artifacts[2].attributes["path"], "/private/var/db");
    assert_eq!(sink.artifacts[3].attributes["list_category"], "GoToFieldHistory");
    assert_eq!(sink.artifacts[3].attributes["path"], "/etc/ssh");
    assert_eq!(
        sink.artifacts[5].attributes["list_category"],
        "FXDesktopVolumePositions"
    );
    assert_eq!(sink.artifacts[5].attributes["volume_name"], "USB_BACKUP");

    // 2. com.apple.dock.plist
    let make_tile = |label: &str, bundle: Option<&str>, url: &str| {
        let mut fd = Dictionary::new();
        fd.insert("_CFURLString".into(), PlistValue::String(url.into()));
        let mut td = Dictionary::new();
        td.insert("file-label".into(), PlistValue::String(label.into()));
        if let Some(b) = bundle {
            td.insert("bundle-identifier".into(), PlistValue::String(b.into()));
        }
        td.insert("file-data".into(), PlistValue::Dictionary(fd));
        let mut tile = Dictionary::new();
        tile.insert("tile-data".into(), PlistValue::Dictionary(td));
        tile.insert("tile-type".into(), PlistValue::String("file-tile".into()));
        PlistValue::Dictionary(tile)
    };

    let mut dock = Dictionary::new();
    dock.insert(
        "persistent-apps".into(),
        PlistValue::Array(vec![make_tile(
            "Terminal",
            Some("com.apple.Terminal"),
            "file:///System/Applications/Utilities/Terminal.app/",
        )]),
    );
    dock.insert(
        "persistent-others".into(),
        PlistValue::Array(vec![make_tile(
            "Downloads",
            None,
            "file:///Users/alice/Downloads/",
        )]),
    );
    dock.insert(
        "recent-apps".into(),
        PlistValue::Array(vec![make_tile(
            "Cyberduck",
            Some("ch.sudo.cyberduck"),
            "file:///Applications/Cyberduck.app/",
        )]),
    );

    let dock_path = dir.path().join("com.apple.dock.plist");
    let mut dock_bytes = Vec::new();
    plist::to_writer_xml(&mut dock_bytes, &PlistValue::Dictionary(dock)).unwrap();
    std::fs::write(&dock_path, dock_bytes).unwrap();

    let mut dock_sink = CollectingSink::default();
    let dock_stats = parse_input(
        &make_input(
            "dock-1",
            dock_path,
            "/Users/alice/Library/Preferences/com.apple.dock.plist",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut dock_sink,
    )
    .unwrap();
    assert_eq!(dock_stats.artifacts, 3);
    assert_eq!(dock_sink.artifacts[0].artifact_type, "macos.dock_item");
    assert_eq!(dock_sink.artifacts[0].attributes["section"], "persistent-apps");
    assert_eq!(dock_sink.artifacts[0].attributes["file_label"], "Terminal");
    assert_eq!(
        dock_sink.artifacts[0].attributes["bundle_identifier"],
        "com.apple.Terminal"
    );
    assert_eq!(dock_sink.artifacts[1].attributes["section"], "persistent-others");
    assert_eq!(dock_sink.artifacts[1].attributes["path"], "/Users/alice/Downloads/");
    assert_eq!(dock_sink.artifacts[2].attributes["section"], "recent-apps");
    assert_eq!(dock_sink.artifacts[2].attributes["file_label"], "Cyberduck");
}

#[test]
fn parses_homebrew_logs_success_and_error() {
    let dir = TempDir::new().unwrap();
    let ok_path = dir.path().join("01.configure");
    let ok_content = concat!(
        "2024-05-12 10:23:05 -0400\n\n",
        "./configure --prefix=/opt/homebrew/Cellar/nmap/7.95 --with-openssl\n\n",
        "checking build system type... arm-apple-darwin23.4.0\n",
        "Configuration complete.\n",
        "HOMEBREW_VERSION: 4.3.2\n"
    );
    std::fs::write(&ok_path, ok_content).unwrap();

    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(
            "brew-1",
            ok_path,
            "/Users/alice/Library/Logs/Homebrew/nmap/01.configure",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "macos.homebrew_event");
    assert_eq!(a.timestamp.as_deref(), Some("2024-05-12T14:23:05Z"));
    assert_eq!(a.attributes["formula"], "nmap");
    assert_eq!(a.attributes["log_stage"], "01.configure");
    assert_eq!(
        a.attributes["command_line"],
        "./configure --prefix=/opt/homebrew/Cellar/nmap/7.95 --with-openssl"
    );
    assert_eq!(a.attributes["result"], "completed");
    assert_eq!(a.attributes["homebrew_version"], "4.3.2");

    let err_path = dir.path().join("02.make");
    std::fs::write(
        &err_path,
        "2024-05-12 14:25:00 +0000\nmake -j8\nclang: fatal error: 'openssl/ssl.h' file not found\nmake: *** [all] Error 1\n",
    )
    .unwrap();
    let mut err_sink = CollectingSink::default();
    parse_input(
        &make_input(
            "brew-2",
            err_path,
            "/Users/alice/Library/Logs/Homebrew/nmap/02.make",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut err_sink,
    )
    .unwrap();
    assert_eq!(err_sink.artifacts[0].attributes["result"], "error");
    assert!(
        err_sink.artifacts[0].attributes["result_detail"]
            .as_str()
            .unwrap()
            .contains("fatal error")
    );
}

#[test]
fn enforces_limits_cancellation_and_protocol_stdio() {
    let dir = TempDir::new().unwrap();
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>a</key><dict><key>DISPLAY_NAME</key><string>AppA</string></dict>
  <key>b</key><dict><key>DISPLAY_NAME</key><string>AppB</string></dict>
</dict>
</plist>"#;
    let p = dir.path().join("com.apple.spotlight.Shortcuts");
    std::fs::write(&p, xml).unwrap();

    // Truncation test
    let cfg = ParserConfig::from_json(&json!({"maxRecords": 1})).unwrap();
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("trunc-1", p.clone(), "/Users/alice/com.apple.spotlight.Shortcuts"),
        &cfg,
        &cancelled,
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert!(stats.truncated);

    // Cancellation test
    let cancelled_true = AtomicBool::new(true);
    let err = parse_input(
        &make_input("cancel-1", p.clone(), "/Users/alice/com.apple.spotlight.Shortcuts"),
        &ParserConfig::default(),
        &cancelled_true,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    // Invalid config test
    assert!(ParserConfig::from_json(&json!({"unknown": 1})).is_err());

    // End-to-end binary stdio protocol test
    let bin = env!("CARGO_BIN_EXE_martyrdom-macos-recent-items");
    let mut child = Command::new(bin)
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
                "input_id": "in-1",
                "staged_path": p,
                "metadata": {"source_path": "/Users/alice/Library/Application Support/com.apple.spotlight/com.apple.spotlight.Shortcuts"}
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
    assert_eq!(frames[0]["plugin_version"], PLUGIN_VERSION);
    let artifact_frames: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifact_frames.len(), 2);
    assert_eq!(artifact_frames[0]["artifact"]["provenance"]["parser"], PLUGIN_ID);
    assert_eq!(frames.last().unwrap()["type"], "complete");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 2);
}
