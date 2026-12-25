use martyrdom_linux_system::{CollectingSink, InputMessage, LinuxRun, ParseConfig, PluginError};
use serde_json::json;
use std::sync::{Arc, atomic::AtomicBool};

fn run(files: &[(&str, &[u8])], config: ParseConfig) -> Result<CollectingSink, PluginError> {
    let tmp = tempfile::tempdir().unwrap();
    let mut worker = LinuxRun::new(config, Arc::new(AtomicBool::new(false)));
    for (i, (source, data)) in files.iter().enumerate() {
        let staged_path = tmp.path().join(i.to_string());
        std::fs::write(&staged_path, data)?;
        worker.ingest(InputMessage {
            input_id: i.to_string(),
            object_id: None,
            staged_path,
            companions: vec![],
            metadata: json!({"source_path":source}).as_object().unwrap().clone(),
        })?;
    }
    let mut sink = CollectingSink::default();
    worker.finish(&mut sink)?;
    assert!(!format!("{sink:?}").contains("CANARY"));
    Ok(sink)
}
const PNG: &str = "/home/test/.cache/thumbnails/normal/a.png";
const XBEL: &str = "/home/test/.local/share/recently-used.xbel";
const GTK: &str = "/home/test/.config/gtk-4.0/bookmarks";
fn thumbnail() -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |tag: &[u8], value: &[u8]| {
        png.extend((value.len() as u32).to_be_bytes());
        let start = png.len();
        png.extend(tag);
        png.extend(value);
        png.extend(crc32fast::hash(&png[start..]).to_be_bytes());
    };
    chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]);
    chunk(b"tEXt", b"Thumb::URI\0file:///example.png");
    chunk(b"tEXt", b"Thumb::MTime\x001234");
    chunk(b"tEXt", b"Comment\0CANARY");
    chunk(b"IDAT", &[120, 156, 99, 96, 0, 0, 0, 2, 0, 1]);
    chunk(b"IEND", b"");
    png
}
#[test]
fn synthetic_desktop_metadata_only() {
    let sink=run(&[
 ("/home/test/.local/share/Trash/info/a.trashinfo",b"[Trash Info]\nPath=/tmp/a%20b\nDeletionDate=2025-02-05T12:00:00\nExtra=CANARY"),
 (XBEL,br#"<xbel><bookmark href="file:///tmp/a%20b?token=CANARY" visited="2025-02-05T12:00:00+01:00"><application exec="CANARY"/></bookmark><bookmark href="https://CANARY"/></xbel>"#),
 (GTK,b"sftp://user:CANARY@host/a\nfile:///abc CANARY\nfile:///token%3DCANARY"),
 ("/usr/share/applications/a.desktop",b"[Desktop Entry]\nType=Application\nName=Example\nExec=CANARY\nTryExec=CANARY\nMimeType=text/plain;\n[Desktop Action X]\nName=CANARY"),
 ("/home/test/.config/mimeapps.list",b"[Default Applications]\ntext/plain=a.desktop;CANARY --flag;b.desktop;"),
 (PNG,&thumbnail())],ParseConfig::default()).unwrap();
    assert!(sink.warnings.is_empty());
    assert_eq!(sink.artifacts.len(), 6);
    let find = |kind: &str| {
        &sink
            .artifacts
            .iter()
            .find(|(_, a)| a.artifact_type == kind)
            .unwrap()
            .1
    };
    assert_eq!(
        find("linux.trash_info").attributes["original_path"],
        "/tmp/a b"
    );
    assert!(find("linux.trash_info").timestamp.is_none());
    assert_eq!(
        find("linux.recent_document").timestamp.as_deref(),
        Some("2025-02-05T11:00:00Z")
    );
    assert_eq!(find("linux.gtk_bookmark").attributes["path"], "/abc");
    assert_eq!(find("linux.desktop_launcher").attributes["name"], "Example");
    assert_eq!(
        find("linux.mime_association").attributes["desktop_ids"],
        json!(["a.desktop", "b.desktop"])
    );
    assert_eq!(
        find("linux.thumbnail").attributes["original_mtime_epoch"],
        "1234"
    );
}
#[test]
fn malformed_and_bounded() {
    // Verify default config validates cleanly from empty start config JSON.
    let default_cfg = ParseConfig::from_json(&serde_json::json!({})).unwrap();
    assert!(default_cfg.max_input_bytes <= default_cfg.max_total_input_bytes);

    let mut png = thumbnail();
    png.pop();
    let deep = format!("<xbel>{}", "<x>".repeat(33));
    let sink = run(
        &[
            (PNG, &png),
            (XBEL, deep.as_bytes()),
            (XBEL, b"<!DOCTYPE xbel><xbel/>"),
            (GTK, &[b'a'; 262145]),
        ],
        ParseConfig {
            max_text_bytes: 256 * 1024,
            ..ParseConfig::default()
        },
    )
    .unwrap();
    assert!(sink.artifacts.is_empty());
    assert_eq!(sink.warnings.len(), 4);
    assert!(matches!(
        run(
            &[(GTK, b"file:///one\nfile:///two")],
            ParseConfig {
                max_records: 1,
                ..Default::default()
            }
        ),
        Err(PluginError::RecordLimit(1))
    ));
}
