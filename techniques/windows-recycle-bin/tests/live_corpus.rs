use std::{
    process::Command,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_recycle_bin::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};
use tempfile::tempdir;

#[test]
fn parses_first_recycle_record_from_opt_in_disk_image_read_only() {
    let Some(vhd) = std::env::var_os("MARTYRDOM_WINDOWS_RECYCLE_VHD") else {
        eprintln!("skipping: set MARTYRDOM_WINDOWS_RECYCLE_VHD to a Windows disk image");
        return;
    };
    let offset = std::env::var("MARTYRDOM_WINDOWS_RECYCLE_OFFSET").unwrap_or_else(|_| "128".into());
    let listing = Command::new("fls")
        .args(["-r", "-p", "-o", &offset])
        .arg(&vhd)
        .output()
        .expect("fls is required for opt-in live validation");
    assert!(
        listing.status.success(),
        "fls failed: {}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let listing = String::from_utf8_lossy(&listing.stdout);
    let line = listing
        .lines()
        .find(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("$recycle.bin/")
                && line
                    .rsplit('/')
                    .next()
                    .is_some_and(|name| name.to_ascii_lowercase().starts_with("$i"))
        })
        .expect("no $I record found in image");
    let inode = line
        .split_whitespace()
        .find(|part| part.ends_with(':'))
        .expect("fls inode field")
        .trim_end_matches(':');
    let source_path = line
        .split_once('\t')
        .map(|(_, path)| format!("C:/{path}"))
        .unwrap_or_else(|| "C:/$Recycle.Bin/unknown/$I-live".into());
    let extracted = Command::new("icat")
        .args(["-o", &offset])
        .arg(&vhd)
        .arg(inode)
        .output()
        .expect("icat is required for opt-in live validation");
    assert!(
        extracted.status.success(),
        "icat failed: {}",
        String::from_utf8_lossy(&extracted.stderr)
    );
    let directory = tempdir().unwrap();
    let path = directory.path().join("$I-live");
    std::fs::write(&path, extracted.stdout).unwrap();
    let input = InputMessage {
        input_id: "live".into(),
        object_id: None,
        staged_path: path,
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(source_path))]),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert!(
        !sink.artifacts[0].attributes["original_path"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    eprintln!(
        "validated {} -> {}",
        source_path, sink.artifacts[0].attributes["original_path"]
    );
}
