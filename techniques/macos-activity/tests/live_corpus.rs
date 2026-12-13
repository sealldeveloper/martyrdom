use postmortem_macos_activity::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};
#[test]
fn optional_live_corpus_reports_honestly() {
    let Some(root) = std::env::var_os("POSTMORTEM_MACOS_ACTIVITY_CORPUS").map(PathBuf::from) else {
        eprintln!("POSTMORTEM_MACOS_ACTIVITY_CORPUS not set; live matches=0 parsed=0");
        return;
    };
    let mut found = vec![];
    collect(&root, &mut found, 0);
    eprintln!("macOS activity live matches={}", found.len());
    let mut parsed = 0;
    for p in found {
        let name = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
        let mut sink = CollectingSink::default();
        let i = InputMessage {
            input_id: format!("live-{parsed}"),
            object_id: None,
            staged_path: p.clone(),
            companions: vec![],
            metadata: Map::from_iter([
                ("basename".into(), json!(name)),
                ("source_path".into(), json!(p.display().to_string())),
            ]),
        };
        match parse_input(
            &i,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        ) {
            Ok(s) => {
                parsed += 1;
                eprintln!("parsed {} artifacts={}", p.display(), s.artifacts)
            }
            Err(e) => eprintln!("failed {}: {e}", p.display()),
        }
    }
    eprintln!("macOS activity live parsed={parsed}");
    assert!(
        parsed > 0 || std::env::var_os("POSTMORTEM_MACOS_ACTIVITY_ALLOW_ZERO").is_some(),
        "configured corpus had no successfully parsed supported files"
    );
}
fn collect(p: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 20 || out.len() >= 512 {
        return;
    }
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return;
    };
    if m.file_type().is_symlink() {
        return;
    }
    if m.is_file() {
        let n = p
            .file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let full = p.to_string_lossy().to_ascii_lowercase();
        if (!n.starts_with("._") && n.ends_with("quarantineeventsv2"))
            || n == "tcc.db"
            || n == "knowledgec.db"
            || (n == "windows.plist" && full.contains(".savedstate/"))
        {
            out.push(p.to_owned())
        }
        return;
    }
    if let Ok(entries) = std::fs::read_dir(p) {
        for e in entries.flatten() {
            collect(&e.path(), out, depth + 1)
        }
    }
}
