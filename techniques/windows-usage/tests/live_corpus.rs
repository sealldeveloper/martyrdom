use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_usage::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};

#[test]
fn optional_live_corpus_reports_match_count_honestly() {
    let Some(root) = std::env::var_os("MARTYRDOM_WINDOWS_USAGE_CORPUS").map(PathBuf::from) else {
        eprintln!("MARTYRDOM_WINDOWS_USAGE_CORPUS not set; live matches=0 parsed=0");
        return;
    };
    let mut matches = Vec::new();
    collect(&root, &mut matches, 0);
    eprintln!("Windows usage live matches={}", matches.len());
    let mut parsed = 0_u64;
    for path in matches {
        let basename = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        if !basename.eq_ignore_ascii_case("ActivitiesCache.db")
            && std::env::var_os("MARTYRDOM_LIBESEDB_ADAPTER").is_none()
        {
            eprintln!(
                "skipping {}: no libesedb adapter configured",
                path.display()
            );
            continue;
        }
        let input = InputMessage {
            input_id: format!("live-{parsed}"),
            object_id: None,
            staged_path: path.clone(),
            companions: Vec::new(),
            metadata: Map::from_iter([
                ("basename".into(), json!(basename)),
                ("source_path".into(), json!(path.display().to_string())),
            ]),
        };
        let mut sink = CollectingSink::default();
        match parse_input(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        ) {
            Ok(stats) => {
                parsed += 1;
                eprintln!("parsed {} artifacts={}", path.display(), stats.artifacts);
            }
            Err(error) => eprintln!("failed {}: {error}", path.display()),
        }
    }
    eprintln!("Windows usage live parsed={parsed}");
}

fn collect(path: &Path, matches: &mut Vec<PathBuf>, depth: usize) {
    if depth > 16 || matches.len() >= 256 {
        return;
    }
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    if metadata.is_file() {
        let basename = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        if basename.eq_ignore_ascii_case("SRUDB.dat")
            || basename.eq_ignore_ascii_case("ActivitiesCache.db")
            || (basename.to_ascii_lowercase().ends_with(".mdb")
                && path.parent().is_some_and(|p| {
                    p.to_string_lossy()
                        .replace('\\', "/")
                        .to_ascii_lowercase()
                        .ends_with("windows/system32/logfiles/sum")
                }))
        {
            matches.push(path.to_owned());
        }
        return;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        collect(&entry.path(), matches, depth + 1);
    }
}
