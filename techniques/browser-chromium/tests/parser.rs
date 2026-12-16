use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use martyrdom_browser_chromium::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn expected(name: &str) -> Value {
    serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("expected")
                .join(name),
        )
        .unwrap(),
    )
    .unwrap()
}

fn assert_timestamp_contract(artifacts: &[martyrdom_browser_chromium::Artifact]) {
    for artifact in artifacts {
        for (key, value) in &artifact.attributes {
            if key.starts_with("raw_") {
                assert!(
                    value.is_string(),
                    "{}.{} must be a string",
                    artifact.artifact_type,
                    key
                );
            }
        }
        if artifact.timestamp.is_some() {
            let timestamps = artifact
                .attributes
                .get("timestamps")
                .and_then(Value::as_object)
                .expect("normalized timestamp requires structured timestamp metadata");
            assert!(!timestamps.is_empty());
            for metadata in timestamps.values().filter_map(Value::as_object) {
                for key in [
                    "raw",
                    "sourceField",
                    "epoch",
                    "unit",
                    "precision",
                    "timezone",
                ] {
                    assert!(
                        metadata.get(key).is_some_and(Value::is_string),
                        "missing {key}"
                    );
                }
            }
        }
        for key in [
            "browser",
            "browser_family",
            "profile",
            "profile_name",
            "profile_path",
        ] {
            assert!(
                artifact.attributes.get(key).is_some_and(Value::is_string),
                "missing {key}"
            );
        }
    }
}

fn input(path: std::path::PathBuf, basename: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String(basename.into()));
    metadata.insert(
        "source_path".into(),
        Value::String(format!(
            "/evidence/Google/Chrome/User Data/Default/{basename}"
        )),
    );
    InputMessage {
        input_id: "fixture-input".into(),
        object_id: Some(123.into()),
        staged_path: path,
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_modern_history_search_and_downloads() {
    let expected = expected("History-modern.json");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("History-modern.sqlite"), "History"),
        ParseConfig {
            progress_interval: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 3);
    assert_timestamp_contract(&sink.artifacts);
    for (kind, count) in expected["artifact_counts"].as_object().unwrap() {
        assert_eq!(
            sink.artifacts
                .iter()
                .filter(|artifact| &artifact.artifact_type == kind)
                .count() as u64,
            count.as_u64().unwrap()
        );
    }

    let history = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "web.history")
        .unwrap();
    assert_eq!(
        history.timestamp.as_deref(),
        expected["history"]["timestamp"].as_str()
    );
    assert_eq!(history.attributes["url"], expected["history"]["url"]);
    assert_eq!(history.attributes["title"], expected["history"]["title"]);
    assert_eq!(
        history.attributes["raw_visit_time"],
        expected["history"]["raw_visit_time"]
    );
    assert_eq!(history.provenance.table.as_deref(), Some("visits"));
    assert_eq!(history.provenance.rowid, Some(42.into()));
    assert_eq!(history.provenance.schema_version, Some(142));
    assert_eq!(history.attributes["browser_family"], "chromium");
    assert_eq!(history.attributes["profile"], "Default");
    assert_eq!(history.sensitivity, "private");

    let search = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "web.search")
        .unwrap();
    assert_eq!(search.attributes["term"], expected["search"]["term"]);
    assert_eq!(search.attributes["url"], expected["search"]["url"]);

    let download = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "web.download")
        .unwrap();
    assert_eq!(
        download.timestamp.as_deref(),
        expected["download"]["timestamp"].as_str()
    );
    assert_eq!(
        download.attributes["url_chain"],
        expected["download"]["url_chain"]
    );
    assert_eq!(download.provenance.rowid, Some(7.into()));
    assert!(!sink.progress_messages.is_empty());
}

#[test]
fn parses_modern_favicons_without_emitting_image_blobs() {
    let expected = expected("Favicons-modern.json");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("Favicons-modern.sqlite"), "Favicons"),
        ParseConfig {
            progress_interval: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_timestamp_contract(&sink.artifacts);
    assert_eq!(stats.tables.get("favicon_bitmaps"), Some(&2));
    assert_eq!(sink.artifacts.len(), 2);
    assert!(
        sink.artifacts
            .iter()
            .all(|artifact| artifact.artifact_type == "web.favicon")
    );

    let first = &sink.artifacts[0];
    assert_eq!(
        first.timestamp.as_deref(),
        expected["first"]["timestamp"].as_str()
    );
    for field in [
        "page_url",
        "icon_url",
        "mapping_id",
        "icon_id",
        "icon_type",
        "bitmap_id",
        "width",
        "height",
        "raw_last_updated",
        "last_updated",
        "raw_last_requested",
        "last_requested",
        "image_data_present",
        "image_data_bytes",
    ] {
        assert_eq!(first.attributes[field], expected["first"][field], "{field}");
    }
    assert_eq!(first.attributes["url"], expected["first"]["page_url"]);
    assert_eq!(first.attributes["browser_family"], "chromium");
    assert_eq!(first.attributes["browser"], "Google Chrome");
    assert_eq!(first.attributes["profile"], "Default");
    assert_eq!(first.attributes["staged_companion_count"], 0);
    assert_eq!(first.provenance.schema_version, Some(96));
    assert_eq!(
        first.provenance.table.as_deref(),
        Some("icon_mapping+favicons+favicon_bitmaps")
    );
    assert_eq!(
        first.provenance.rowid,
        Some(serde_json::json!({
            "icon_mapping": 10,
            "favicons": 20,
            "favicon_bitmaps": 30
        }))
    );
    assert!(!first.attributes.contains_key("image_data"));

    let second = &sink.artifacts[1];
    assert_eq!(
        second.timestamp.as_deref(),
        expected["second"]["timestamp"].as_str()
    );
    for field in [
        "bitmap_id",
        "width",
        "height",
        "raw_last_updated",
        "raw_last_requested",
        "image_data_present",
        "image_data_bytes",
    ] {
        assert_eq!(
            second.attributes[field], expected["second"][field],
            "{field}"
        );
    }
    assert!(!second.attributes.contains_key("last_updated"));
    assert!(!sink.progress_messages.is_empty());
}

#[test]
fn adapts_to_legacy_favicon_schema_and_reports_missing_companions() {
    let mut staged = input(fixture("Favicons-partial.sqlite"), "Favicons");
    staged.companions = vec![fixture("Favicons-partial.sqlite-wal")];
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &staged,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.tables.get("icon_mapping"), Some(&1));
    assert!(sink.warnings.iter().any(|warning| {
        warning.code == "PARTIAL_SCHEMA" && warning.message.contains("icon_type")
    }));
    assert!(sink.warnings.iter().any(|warning| {
        warning.code == "MISSING_COMPANION" && warning.message.contains("1 declared")
    }));
    let favicon = &sink.artifacts[0];
    assert_eq!(favicon.attributes["page_url"], "https://legacy.test/home");
    assert_eq!(
        favicon.attributes["icon_url"],
        "https://legacy.test/favicon.png"
    );
    assert_eq!(favicon.attributes["record_kind"], "favicon_mapping");
    assert_eq!(favicon.attributes["staged_companion_count"], 1);
    assert!(!favicon.attributes.contains_key("bitmap_id"));
    assert!(!favicon.attributes.contains_key("image_data_present"));
    assert_eq!(favicon.provenance.schema_version, Some(60));
    assert_eq!(
        favicon.provenance.table.as_deref(),
        Some("icon_mapping+favicons")
    );
}

#[test]
fn adapts_to_partial_history_schema() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("History-partial.sqlite"), "History"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert!(sink.warnings.iter().any(|warning| {
        warning.code == "PARTIAL_SCHEMA" && warning.message.contains("URL-summary")
    }));
    let history = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "web.history")
        .unwrap();
    assert_eq!(history.attributes["record_kind"], "url_summary");
    assert_eq!(history.provenance.table.as_deref(), Some("urls"));
    assert_eq!(history.provenance.schema_version, Some(60));
    let search = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "web.search")
        .unwrap();
    assert!(search.timestamp.is_none());
}

#[test]
fn parses_bookmarks_with_json_pointer_and_raw_times() {
    let expected = expected("Bookmarks-modern.json");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("Bookmarks-modern.json"), "Bookmarks"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let bookmark = &sink.artifacts[0];
    assert_eq!(
        bookmark.timestamp.as_deref(),
        expected["bookmark"]["timestamp"].as_str()
    );
    assert_eq!(bookmark.attributes["url"], expected["bookmark"]["url"]);
    assert_eq!(
        bookmark.attributes["folder_path"],
        expected["bookmark"]["folder_path"]
    );
    assert_eq!(
        bookmark.provenance.json_pointer.as_deref(),
        expected["bookmark"]["json_pointer"].as_str()
    );
    assert_eq!(bookmark.provenance.rowid, Some(Value::String("12".into())));
}

#[test]
fn parses_bookmarks_backup_with_distinct_provenance() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("Bookmarks-modern.json"), "Bookmarks.bak"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.tables.get("Bookmarks.bak"), Some(&1));
    assert_eq!(sink.artifacts[0].artifact_type, "web.bookmark");
    assert_eq!(
        sink.artifacts[0].provenance.table.as_deref(),
        Some("Bookmarks.bak")
    );
    assert_eq!(sink.artifacts[0].attributes["browser"], "Google Chrome");
    assert_eq!(sink.artifacts[0].attributes["profile"], "Default");
}

#[test]
fn warns_on_malformed_partial_bookmark_nodes() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("Bookmarks-partial.json"), "Bookmarks"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "MALFORMED_NODE");
}

#[test]
fn rejects_malformed_inputs() {
    let mut sink = CollectingSink::default();
    let sqlite_error = parse_input(
        &input(fixture("History-malformed.sqlite"), "History"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(sqlite_error, PluginError::CorruptDatabase(_)));

    let favicon_error = parse_input(
        &input(fixture("Favicons-malformed.sqlite"), "Favicons"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(favicon_error, PluginError::CorruptDatabase(_)));

    let json_error = parse_input(
        &input(fixture("Bookmarks-malformed.json"), "Bookmarks"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(json_error, PluginError::MalformedBookmarks(_)));
}

#[test]
fn enforces_cancellation_and_artifact_limits() {
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input(fixture("History-modern.sqlite"), "History"),
        ParseConfig::default(),
        cancelled.clone(),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));

    cancelled.store(false, Ordering::Relaxed);
    let error = parse_input(
        &input(fixture("History-modern.sqlite"), "History"),
        ParseConfig {
            max_artifacts: 1,
            ..ParseConfig::default()
        },
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::ArtifactLimit(1)));

    let error = parse_input(
        &input(fixture("Favicons-modern.sqlite"), "Favicons"),
        ParseConfig {
            max_artifacts: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::ArtifactLimit(1)));
}
