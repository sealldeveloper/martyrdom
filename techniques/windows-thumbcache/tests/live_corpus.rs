//! Optional read-only validation against the prepared Windows E01 corpus.
//! The test is skipped when the corpus is not mounted.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_thumbcache::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, Value};

#[test]
fn prepared_jimmy_corpus_matches_known_entry_and_media_counts() {
    let root = std::env::var("MARTYRDOM_WINDOWS_CORPUS")
        .unwrap_or_else(|_| "/tmp/martyrdom-windows-corpus".into());
    let root = Path::new(&root);
    if !root.is_dir() {
        eprintln!("skipping: prepared Windows corpus is not mounted");
        return;
    }
    let mut paths = std::fs::read_dir(root)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains("thumbcache_") && name.ends_with(".db"))
        })
        .collect::<Vec<_>>();
    paths.sort();
    if paths.len() < 6 {
        eprintln!("skipping: prepared thumbcache corpus is incomplete");
        return;
    }

    let mut artifact_count = 0u64;
    let mut valid_rasters = 0u64;
    let mut empty_entries = 0u64;
    let mut media_types = BTreeMap::<String, u64>::new();
    let mut warning_count = 0usize;
    for path in paths {
        let basename = path.file_name().unwrap().to_string_lossy();
        let source_path = format!(
            "/Users/Jimmy Wilson/AppData/Local/Microsoft/Windows/Explorer/{}",
            basename.rsplit("__").next().unwrap_or(&basename)
        );
        let input = InputMessage {
            input_id: basename.into_owned(),
            object_id: None,
            staged_path: path,
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), Value::String(source_path))]),
        };
        let mut sink = CollectingSink::default();
        let stats = parse_input(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_or_else(|error| panic!("{}: {error}", input.input_id));
        artifact_count += stats.artifacts;
        valid_rasters += stats.valid_rasters;
        empty_entries += stats.empty_entries;
        warning_count += sink.warnings.len();
        for (media_type, count) in stats.media_types {
            *media_types.entry(media_type).or_default() += count;
        }
        for artifact in sink.artifacts {
            assert_eq!(artifact.artifact_type, "media.thumbnail_cache_entry");
            assert_eq!(artifact.attributes["semantic_type"], "os.thumbnail_cache");
            assert_eq!(artifact.attributes["profile_name"], "Jimmy Wilson");
            assert!(artifact.timestamp.is_none());
            assert_eq!(artifact.attributes["derived_file_emitted"], false);
        }
    }

    assert_eq!(artifact_count, 201);
    assert_eq!(valid_rasters, 62);
    assert_eq!(empty_entries, 139);
    assert_eq!(warning_count, 1, "only thumbcache_idx.db should warn");
    assert_eq!(media_types.get("image/bmp"), Some(&42));
    assert_eq!(media_types.get("image/png"), Some(&10));
    assert_eq!(media_types.get("image/jpeg"), Some(&10));
    assert_eq!(media_types.get("empty"), Some(&139));
}
