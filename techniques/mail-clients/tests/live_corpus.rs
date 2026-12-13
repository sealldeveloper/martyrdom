use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use postmortem_mail_clients::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};

#[test]
fn optional_live_corpus_reports_matches_honestly() {
    let Some(root) = std::env::var_os("POSTMORTEM_MAIL_CLIENT_CORPUS").map(PathBuf::from) else {
        eprintln!("POSTMORTEM_MAIL_CLIENT_CORPUS not set; live matches=0 parsed=0");
        return;
    };
    let mut matches = Vec::new();
    collect(&root, &mut matches, 0);
    eprintln!("mail-client live matches={}", matches.len());
    let mut parsed = 0_u64;
    for path in matches {
        let basename = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_owned();
        let input = InputMessage {
            input_id: format!("live-{parsed}"),
            object_id: None,
            staged_path: path.clone(),
            companions: companions(&path),
            metadata: Map::from_iter([
                ("basename".into(), json!(basename)),
                ("source_path".into(), json!(path.display().to_string())),
            ]),
        };
        let mut sink = CollectingSink::default();
        match parse_input(
            &input,
            ParseConfig {
                include_bodies: false,
                max_artifacts: 50_000,
                max_messages: 10_000,
                max_sqlite_rows: 50_000,
                ..ParseConfig::default()
            },
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        ) {
            Ok(stats) => {
                parsed += 1;
                eprintln!(
                    "parsed {} artifacts={} messages={} adapter_required={:?}",
                    path.display(),
                    stats.artifacts,
                    stats.messages,
                    stats.adapter_required
                )
            }
            Err(error) => eprintln!("failed {}: {error}", path.display()),
        }
    }
    eprintln!("mail-client live parsed={parsed}");
}

fn collect(path: &Path, matches: &mut Vec<PathBuf>, depth: usize) {
    if depth > 20 || matches.len() >= 256 {
        return;
    }
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    if metadata.is_file() {
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let supported = name == "global-messages-db.sqlite"
            || name == "prefs.js"
            || name == "envelope index"
            || name == "accounts.plist"
            || ["emlx", "mbox", "mbx", "msf", "pst", "ost", "msg"]
                .iter()
                .any(|extension| {
                    path.extension()
                        .and_then(|value| value.to_str())
                        .is_some_and(|value| value.eq_ignore_ascii_case(extension))
                });
        if supported {
            matches.push(path.to_owned())
        }
        return;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        collect(&entry.path(), matches, depth + 1)
    }
}
fn companions(path: &Path) -> Vec<PathBuf> {
    ["-wal", "-shm"]
        .iter()
        .filter_map(|suffix| {
            let candidate = PathBuf::from(format!("{}{}", path.display(), suffix));
            candidate.is_file().then_some(candidate)
        })
        .collect()
}
