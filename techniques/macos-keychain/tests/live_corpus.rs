use martyrdom_macos_keychain::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};
#[test]
fn optional_live_corpus_reports_counts_without_values() {
    let Some(root) = std::env::var_os("MARTYRDOM_MACOS_KEYCHAIN_CORPUS").map(PathBuf::from) else {
        eprintln!("MARTYRDOM_MACOS_KEYCHAIN_CORPUS not set; live matches=0 parsed=0");
        return;
    };
    let mut found = vec![];
    collect(&root, &mut found, 0);
    let mut parsed = 0;
    let mut types = BTreeMap::<String, u64>::new();
    for p in &found {
        let mut sink = CollectingSink::default();
        let i = InputMessage {
            input_id: format!("live-{parsed}"),
            object_id: None,
            staged_path: p.clone(),
            companions: vec![],
            metadata: Map::from_iter([
                ("basename".into(), json!("keychain-2.db")),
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
                for (k, v) in s.artifact_types {
                    *types.entry(k).or_default() += v;
                }
            }
            Err(e) => eprintln!("failed {}: {e}", p.display()),
        }
    }
    eprintln!(
        "macOS keychain live matches={} parsed={} output_counts={types:?}",
        found.len(),
        parsed
    );
    assert!(parsed > 0 || std::env::var_os("MARTYRDOM_MACOS_KEYCHAIN_ALLOW_ZERO").is_some());
}
fn collect(p: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 24 || out.len() >= 128 {
        return;
    }
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return;
    };
    if m.file_type().is_symlink() {
        return;
    }
    if m.is_file() {
        if p.file_name()
            .and_then(|x| x.to_str())
            .is_some_and(|x| x.eq_ignore_ascii_case("keychain-2.db"))
        {
            out.push(p.to_owned())
        }
        return;
    }
    if let Ok(es) = std::fs::read_dir(p) {
        for e in es.flatten() {
            collect(&e.path(), out, depth + 1)
        }
    }
}
