use std::{
    io::Write,
    sync::{Arc, atomic::AtomicBool},
};

use flate2::{Compression, write::GzEncoder};
use martyrdom_linux_logs::{CollectingSink, InputMessage, LinuxLogsRun, ParseConfig, PluginError};
use serde_json::{Map, json};

#[test]
fn gzip_decoded_limit_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.log.1.gz");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    for _ in 0..100 {
        writeln!(gz, "Jan 20 00:00:00 host app: repeated text").unwrap();
    }
    std::fs::write(&path, gz.finish().unwrap()).unwrap();
    let input = input(path, "auth.log.1.gz");
    let mut run = LinuxLogsRun::new(
        ParseConfig {
            max_decoded_bytes: 128,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    run.ingest(input).unwrap();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        run.finish(&mut sink),
        Err(PluginError::DecodedTooLarge { .. })
    ));
    assert!(
        !sink
            .warnings
            .iter()
            .any(|(_, warning)| warning.code == "DECODED_TOO_LARGE")
    );
}

#[cfg(unix)]
#[test]
fn staged_symlink_is_rejected() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    let link = dir.path().join("auth.log");
    std::fs::write(&real, b"Jan 20 00:00:00 host app: message\n").unwrap();
    symlink(&real, &link).unwrap();
    let mut run = LinuxLogsRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
    assert!(matches!(
        run.ingest(input(link, "auth.log")),
        Err(PluginError::Malformed(_))
    ));
}

fn input(path: std::path::PathBuf, basename: &str) -> InputMessage {
    InputMessage {
        input_id: "bounded".into(),
        object_id: None,
        staged_path: path,
        companions: vec![],
        metadata: Map::from_iter([
            ("basename".into(), json!(basename)),
            ("source_path".into(), json!(format!("/var/log/{basename}"))),
        ]),
    }
}
