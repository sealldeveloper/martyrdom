use martyrdom_macos_system::{CollectingSink, InputMessage, ParseConfig, PluginError, parse_input};
use plist::Value as Plist;
use serde_json::{Map, json};
use std::{path::PathBuf, sync::atomic::AtomicBool};

const SOURCE: &str = "/Users/fixture/Library/Preferences/com.apple.dock.plist";
fn tile(url: &str) -> Plist {
    Plist::from_reader_xml(format!(r#"<?xml version="1.0"?><plist version="1.0"><dict>
      <key>GUID</key><integer>18446744073709551615</integer><key>tile-type</key><string>file-tile</string>
      <key>tile-data</key><dict><key>file-label</key><string>Evidence Viewer</string>
      <key>bundle-identifier</key><string>org.example.viewer</string><key>file-mod-date</key><integer>123</integer>
      <key>book</key><data>AQID</data><key>file-data</key><dict><key>_CFURLString</key><string>{url}</string>
      <key>_CFURLStringType</key><integer>15</integer></dict></dict></dict></plist>"#).as_bytes()).unwrap()
}
fn root() -> Plist {
    let mut d = plist::Dictionary::new();
    for key in ["persistent-apps", "persistent-others", "recent-apps"] {
        d.insert(
            key.into(),
            Plist::Array(vec![tile("file:///Applications/Evidence%20Viewer.app/")]),
        );
    }
    Plist::Dictionary(d)
}
fn parse(value: &Plist, source: &str, config: ParseConfig) -> Result<CollectingSink, PluginError> {
    let f = tempfile::NamedTempFile::new().unwrap();
    value.to_file_binary(f.path()).unwrap();
    parse_path(f.path().into(), source, config)
}
fn parse_path(
    path: PathBuf,
    source: &str,
    config: ParseConfig,
) -> Result<CollectingSink, PluginError> {
    let input = InputMessage {
        input_id: "dock".into(),
        object_id: Some(json!(42)),
        staged_path: path,
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(source))]),
    };
    let mut sink = CollectingSink::default();
    parse_input(&input, config, &AtomicBool::new(false), &mut sink)?;
    Ok(sink)
}
#[test]
fn explicit_tiles_keep_labels_urls_and_lossless_guids_without_execution_claims() {
    let s = parse(&root(), SOURCE, ParseConfig::default()).unwrap();
    assert_eq!(s.artifacts.len(), 6);
    for pair in s.artifacts.chunks_exact(2) {
        let (a, trace) = (&pair[0], &pair[1]);
        assert_eq!(trace.artifact_type, "os.application_trace");
        assert_eq!(trace.attributes["application_name"], "Evidence Viewer");
        assert_eq!(trace.attributes["bundle_identifier"], "org.example.viewer");
        assert_eq!(trace.provenance.locator, a.provenance.locator);
        assert_eq!(a.artifact_type, "os.dock_item");
        assert_eq!(a.sensitivity, "private");
        assert_eq!(a.timestamp, None);
        assert_eq!(a.attributes["label"], "Evidence Viewer");
        assert_eq!(
            a.attributes["target_url"],
            "file:///Applications/Evidence%20Viewer.app/"
        );
        assert_eq!(a.attributes["guid"], "18446744073709551615");
        assert_eq!(a.provenance.source_object_id, Some(json!(42)));
        assert_eq!(
            a.attributes["field_provenance"]["target_url"],
            format!("{}/tile-data/file-data/_CFURLString", a.provenance.locator)
        );
        for key in [
            "book",
            "file-mod-date",
            "timestamp",
            "install_path",
            "executable_path",
        ] {
            assert!(!a.attributes.contains_key(key));
        }
    }
}
#[test]
fn qualification_and_structure_reject_lookalikes_and_malformed_inputs() {
    for path in [
        "/Users/fixture/Downloads/com.apple.dock.plist",
        "com.apple.dock.plist",
        "/Users/fixture/Library/Preferences/deeper/com.apple.dock.plist",
    ] {
        assert!(matches!(
            parse(&root(), path, ParseConfig::default()),
            Err(PluginError::UnsupportedInput(_))
        ));
    }
    for value in [
        Plist::String("not a dictionary".into()),
        Plist::Dictionary(plist::Dictionary::new()),
    ] {
        assert!(parse(&value, SOURCE, ParseConfig::default()).is_err());
    }
    for bad in [
        Plist::String("not an array".into()),
        Plist::Array(vec![Plist::String("not a tile".into())]),
    ] {
        let mut d = plist::Dictionary::new();
        d.insert("persistent-apps".into(), bad);
        assert!(matches!(
            parse(&Plist::Dictionary(d), SOURCE, ParseConfig::default()),
            Err(PluginError::Malformed(_))
        ));
    }
}
#[test]
fn bounds_and_empty_collections_are_honest() {
    let defaults = ParseConfig::default();
    for config in [
        ParseConfig {
            max_records: 2,
            ..defaults
        },
        ParseConfig {
            max_plist_depth: 2,
            ..defaults
        },
        ParseConfig {
            max_artifacts: 1,
            ..defaults
        },
        ParseConfig {
            max_text_bytes: 4,
            ..defaults
        },
        ParseConfig {
            max_input_bytes: 1,
            ..defaults
        },
    ] {
        assert!(parse(&root(), SOURCE, config).is_err());
    }
    let mut d = plist::Dictionary::new();
    d.insert("persistent-apps".into(), Plist::Array(vec![]));
    assert!(
        parse(&Plist::Dictionary(d), SOURCE, defaults)
            .unwrap()
            .artifacts
            .is_empty()
    );
}
#[test]
fn urls_are_preserved_verbatim_and_opaque_bookmarks_are_not_guessed() {
    for url in [
        "https://user:password@example.invalid/",
        "https://example.invalid/?access_token=private",
        "https://example.invalid/?session=private",
    ] {
        let mut d = plist::Dictionary::new();
        d.insert("persistent-apps".into(), Plist::Array(vec![tile(url)]));
        let s = parse(&Plist::Dictionary(d), SOURCE, ParseConfig::default()).unwrap();
        let a = &s.artifacts[0];
        assert_eq!(a.attributes["target_url"], url);
        assert!(!a.attributes.contains_key("redacted_fields"));
        assert_eq!(a.attributes["label"], "Evidence Viewer");
    }
    let mut d = plist::Dictionary::new();
    d.insert(
        "persistent-apps".into(),
        Plist::Array(vec![tile("https://example.invalid/\x01bad")]),
    );
    let s = parse(&Plist::Dictionary(d), SOURCE, ParseConfig::default()).unwrap();
    assert!(!s.artifacts[0].attributes.contains_key("target_url"));

    let mut bookmark = plist::Dictionary::new();
    bookmark.insert("book".into(), Plist::Data(vec![1, 2, 3]));
    let mut item = plist::Dictionary::new();
    item.insert("tile-data".into(), Plist::Dictionary(bookmark));
    let mut d = plist::Dictionary::new();
    d.insert(
        "persistent-others".into(),
        Plist::Array(vec![Plist::Dictionary(item)]),
    );
    let s = parse(&Plist::Dictionary(d), SOURCE, ParseConfig::default()).unwrap();
    assert_eq!(s.artifacts.len(), 1);
    assert!(!s.artifacts[0].attributes.contains_key("target_url"));
}

/// Opt-in original-corpus validation, emitting counts only. No ordinary open/read
/// of the original: Linux O_NOATIME|O_NOFOLLOW, regular-file check, 1MiB cap.
#[cfg(target_os = "linux")]
#[test]
fn optional_original_corpus_preserves_atime_and_reports_counts_only() {
    use std::{
        fs::OpenOptions,
        io::{Read, Write},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let Some(path) = std::env::var_os("MARTYRDOM_DOCK_CORPUS") else {
        return;
    };
    let before = std::fs::symlink_metadata(&path).unwrap();
    assert!(before.file_type().is_file());
    assert!(before.len() <= 1024 * 1024);
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(0x40000 | 0x20000)
        .open(&path)
        .unwrap();
    let metadata = f.metadata().unwrap();
    assert_eq!(metadata.ino(), before.ino());
    assert_eq!(metadata.dev(), before.dev());
    let mut bytes = Vec::new();
    f.take(1024 * 1024 + 1).read_to_end(&mut bytes).unwrap();
    assert!(bytes.len() <= 1024 * 1024);
    let mut copy = tempfile::NamedTempFile::new().unwrap();
    copy.write_all(&bytes).unwrap();
    let s = parse_path(copy.path().into(), SOURCE, ParseConfig::default()).unwrap();
    let after = std::fs::symlink_metadata(&path).unwrap();
    assert_eq!(
        (before.atime(), before.atime_nsec()),
        (after.atime(), after.atime_nsec())
    );
    let counts: Vec<_> = ["persistent-apps", "persistent-others", "recent-apps"]
        .iter()
        .map(|c| {
            s.artifacts
                .iter()
                .filter(|a| a.artifact_type == "os.dock_item" && a.attributes["collection"] == *c)
                .count()
        })
        .collect();
    assert_eq!(counts, vec![17, 1, 0]);
    assert!(s.artifacts.iter().all(|a| a.timestamp.is_none()
        && matches!(
            a.artifact_type.as_str(),
            "os.dock_item" | "os.application_trace"
        )));
    println!(
        "Dock original corpus: bytes={} persistent-apps={} persistent-others={} recent-apps={} atime_unchanged=true",
        bytes.len(),
        counts[0],
        counts[1],
        counts[2]
    );
}
