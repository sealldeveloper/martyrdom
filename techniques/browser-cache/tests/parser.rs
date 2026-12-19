use std::sync::atomic::{AtomicBool, Ordering};

use martyrdom_browser_cache::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn grouped_firefox_input() -> (tempfile::TempDir, InputMessage) {
    let name = std::fs::read_to_string(fixture("firefox-entry-name.txt"))
        .unwrap()
        .trim()
        .to_owned();
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("cache2");
    let entries = root.join("entries");
    std::fs::create_dir_all(&entries).unwrap();
    let index_path = root.join("index");
    let entry_path = entries.join(&name);
    std::fs::copy(
        fixture(&format!("firefox-cache2-group/entries/{name}")),
        &entry_path,
    )
    .unwrap();
    std::fs::copy(fixture("firefox-cache2-group/index"), &index_path).unwrap();

    let source_root =
        "/Users/alice/AppData/Local/Mozilla/Firefox/Profiles/abc.default-release/cache2";
    let index_size = std::fs::metadata(&index_path).unwrap().len();
    let entry_size = std::fs::metadata(&entry_path).unwrap().len();
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String("index".into()));
    metadata.insert(
        "source_path".into(),
        Value::String(format!("{source_root}/index")),
    );
    metadata.insert("browser".into(), Value::String("Mozilla Firefox".into()));
    metadata.insert(
        "profile".into(),
        Value::String("abc.default-release".into()),
    );
    metadata.insert(
        "profile_path".into(),
        Value::String(
            "/Users/alice/AppData/Local/Mozilla/Firefox/Profiles/abc.default-release".into(),
        ),
    );
    metadata.insert(
        "cacheGroup".into(),
        json!({
            "kind": "firefox-cache2",
            "sourceRoot": source_root,
            "members": [
                {"role":"index","stagedPath":index_path,"sourcePath":format!("{source_root}/index"),"size":index_size},
                {"role":"entry","stagedPath":entry_path,"sourcePath":format!("{source_root}/entries/{name}"),"size":entry_size}
            ]
        }),
    );
    let input = InputMessage {
        input_id: "grouped-firefox-cache2".into(),
        object_id: Some(Value::from(42)),
        staged_path: index_path,
        companions: vec![entry_path],
        metadata,
    };
    (temporary, input)
}

fn legacy_firefox_input_for_root(root: std::path::PathBuf) -> InputMessage {
    let source_root =
        "/Users/Jimmy Wilson/AppData/Local/Mozilla/Firefox/Profiles/8pp14cbi.default/Cache";
    let specifications = [
        ("map", "_CACHE_MAP_"),
        ("block", "_CACHE_001_"),
        ("block", "_CACHE_002_"),
        ("block", "_CACHE_003_"),
        ("data", "C/26/02356d01"),
    ];
    let members = specifications
        .iter()
        .map(|(role, relative)| {
            let staged = root.join(relative);
            json!({
                "role": role,
                "stagedPath": staged,
                "sourcePath": format!("{source_root}/{relative}"),
                "relativePath": relative,
                "size": std::fs::metadata(root.join(relative)).unwrap().len()
            })
        })
        .collect::<Vec<_>>();
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String("_CACHE_MAP_".into()));
    metadata.insert(
        "source_path".into(),
        Value::String(format!("{source_root}/_CACHE_MAP_")),
    );
    metadata.insert("browser".into(), Value::String("Mozilla Firefox".into()));
    metadata.insert("profile".into(), Value::String("8pp14cbi.default".into()));
    metadata.insert(
        "profile_path".into(),
        Value::String(
            "/Users/Jimmy Wilson/AppData/Local/Mozilla/Firefox/Profiles/8pp14cbi.default".into(),
        ),
    );
    metadata.insert(
        "cacheGroup".into(),
        json!({
            "kind": "firefox-cache-v1",
            "sourceRoot": source_root,
            "members": members
        }),
    );
    InputMessage {
        input_id: "grouped-firefox-cache-v1".into(),
        object_id: Some(Value::from(43)),
        staged_path: root.join("_CACHE_MAP_"),
        companions: specifications[1..]
            .iter()
            .map(|(_, relative)| root.join(relative))
            .collect(),
        metadata,
    }
}

fn grouped_legacy_firefox_input() -> InputMessage {
    legacy_firefox_input_for_root(fixture("firefox-cache-v1-group"))
}

fn copied_legacy_firefox_input() -> (tempfile::TempDir, InputMessage) {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("Cache");
    std::fs::create_dir_all(root.join("C/26")).unwrap();
    for relative in [
        "_CACHE_MAP_",
        "_CACHE_001_",
        "_CACHE_002_",
        "_CACHE_003_",
        "C/26/02356d01",
    ] {
        std::fs::copy(
            fixture(&format!("firefox-cache-v1-group/{relative}")),
            root.join(relative),
        )
        .unwrap();
    }
    let input = legacy_firefox_input_for_root(root);
    (temporary, input)
}

fn input(name: &str, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String(name.into()));
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: format!("test-{name}"),
        object_id: Some(Value::from(42)),
        staged_path: fixture(name),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_chromium_simple_metadata_without_body_or_cookie_secrets() {
    let input = input(
        "0123456789abcdef_0",
        "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/0123456789abcdef_0",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "web.cache");
    assert_eq!(artifact.attributes["cache_format"], "chromium-simple");
    assert_eq!(artifact.attributes["status_code"], 200);
    assert_eq!(artifact.attributes["mime_type"], "text/html; charset=utf-8");
    assert_eq!(artifact.attributes["profile"], "Default");
    assert_eq!(
        artifact.attributes["url"],
        "https://cache.example/resource?token=SECRET_TOKEN&ok=1"
    );
    assert!(artifact.attributes.get("url_redacted").is_none());
    let output = serde_json::to_string(artifact).unwrap();
    assert!(!output.contains("BODY_SECRET_SHOULD_NOT_LEAK"));
    assert!(!output.contains("COOKIE_SECRET_SHOULD_NOT_LEAK"));
}

#[test]
fn parses_conservative_chromium_blockfile_entry_records() {
    let input = input(
        "data_1",
        "/Users/alice/AppData/Local/Google/Chrome/User Data/Profile 2/Cache/data_1",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["cache_format"], "chromium-blockfile");
    assert_eq!(artifact.attributes["response_body_size"], 4096);
    assert_eq!(artifact.attributes["reuse_count"], 4);
    assert_eq!(artifact.attributes["profile"], "Profile 2");
    assert_eq!(artifact.provenance.offset, Some(8192));
    assert_eq!(
        artifact.attributes["url"],
        "https://legacy.example/cache.css?api_key=BLOCK_SECRET"
    );
    assert!(artifact.attributes.get("url_redacted").is_none());
}

#[test]
fn mixed_case_chromium_blockfile_basename_dispatches() {
    let mut input = input(
        "data_1",
        "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/DATA_1",
    );
    input
        .metadata
        .insert("basename".into(), Value::String("DATA_1".into()));
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(
        sink.artifacts[0].attributes["cache_format"],
        "chromium-blockfile"
    );
}

#[test]
fn non_entry_chromium_blockfiles_are_warning_only() {
    let input = input(
        "data_0",
        "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/data_0",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert_eq!(sink.warnings[0].code, "BLOCKFILE_METADATA_ONLY");
}

#[test]
fn parses_firefox_cache2_trailer_header_key_and_allowlisted_response_metadata() {
    let name = std::fs::read_to_string(fixture("firefox-entry-name.txt"))
        .unwrap()
        .trim()
        .to_owned();
    let input = input(
        &name,
        &format!(
            "/Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default-release/cache2/entries/{name}"
        ),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["cache_format"], "firefox-cache2");
    assert_eq!(artifact.attributes["fetch_count"], 7);
    assert_eq!(artifact.attributes["status_code"], 304);
    assert_eq!(artifact.attributes["request_method"], "GET");
    assert_eq!(artifact.attributes["filename_key_hash_matches"], true);
    assert_eq!(artifact.attributes["browser_family"], "firefox");
    assert_eq!(artifact.attributes["browser"], "Mozilla Firefox");
    assert_eq!(artifact.attributes["profile"], "abc.default-release");
    assert_eq!(artifact.attributes["profile_name"], "abc.default-release");
    assert_eq!(
        artifact.attributes["profile_path"],
        "/Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default-release"
    );
    assert_eq!(
        artifact.attributes["url"],
        "https://firefox.example/data?access_token=FF_SECRET&ok=2"
    );
    assert!(artifact.attributes.get("url_redacted").is_none());
    let output = serde_json::to_string(artifact).unwrap();
    assert!(!output.contains("FIREFOX_BODY_SECRET_SHOULD_NOT_LEAK"));
    assert!(!output.contains("COOKIE_SECRET_SHOULD_NOT_LEAK"));
}

#[test]
fn parses_grouped_firefox_cache2_index_and_entry_with_exact_provenance() {
    let (_temporary, input) = grouped_firefox_input();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["cache_format"], "firefox-cache2");
    assert_eq!(artifact.attributes["browser_family"], "firefox");
    assert_eq!(artifact.attributes["browser"], "Mozilla Firefox");
    assert_eq!(artifact.attributes["profile"], "abc.default-release");
    assert_eq!(artifact.attributes["profile_name"], "abc.default-release");
    assert_eq!(
        artifact.attributes["profile_path"],
        "/Users/alice/AppData/Local/Mozilla/Firefox/Profiles/abc.default-release"
    );
    assert_eq!(artifact.attributes["index_version"], 13);
    assert_eq!(artifact.attributes["index_fetch_count"], 9);
    assert_eq!(artifact.attributes["fetch_count"], 9);
    assert_eq!(artifact.attributes["index_frecency"], 99);
    assert_eq!(artifact.attributes["response_body_present"], true);
    assert_eq!(artifact.attributes["payload_bytes_emitted"], false);
    assert_eq!(
        artifact.attributes["timestamps"]["index_last_fetched"]["raw"],
        "1700001234"
    );
    assert_eq!(
        artifact.attributes["timestamps"]["index_last_fetched"]["sourceField"],
        "CacheIndexRecord.mLastFetched"
    );
    assert_eq!(artifact.provenance.offset, Some(35));
    assert_eq!(artifact.provenance.related.len(), 2);
    assert_eq!(artifact.provenance.related[0].offset, Some(0));
    assert_eq!(artifact.provenance.related[1].offset, Some(20));
    assert!(
        artifact
            .provenance
            .source
            .ends_with("/cache2/entries/120569FC2388153964098C0D9D0D8D8395E0C1E0")
    );
    let output = serde_json::to_string(artifact).unwrap();
    assert!(!output.contains("FIREFOX_BODY_SECRET_SHOULD_NOT_LEAK"));
    assert!(!output.contains("COOKIE_SECRET_SHOULD_NOT_LEAK"));
}

#[test]
fn rejects_group_members_that_do_not_exactly_match_staged_inputs() {
    let (_temporary, mut input) = grouped_firefox_input();
    input.companions.clear();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input,
            ParseConfig::default(),
            &AtomicBool::new(false),
            &mut sink
        ),
        Err(PluginError::Protocol(_))
    ));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn timestamp_contract_preserves_raw_strings_and_conversion_semantics() {
    let name = std::fs::read_to_string(fixture("firefox-entry-name.txt"))
        .unwrap()
        .trim()
        .to_owned();
    let firefox = input(
        &name,
        &format!("/Users/alice/AppData/Local/Mozilla/Firefox/Profiles/a/cache2/entries/{name}"),
    );
    let mut firefox_sink = CollectingSink::default();
    parse_input(
        &firefox,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut firefox_sink,
    )
    .unwrap();
    let timestamps = firefox_sink.artifacts[0].attributes["timestamps"]
        .as_object()
        .unwrap();
    for semantic in [
        "metadata_last_fetched",
        "metadata_last_modified",
        "metadata_expiration",
        "response_date",
    ] {
        assert!(timestamps[semantic]["raw"].is_string(), "{semantic}");
        assert!(
            timestamps[semantic]["sourceField"].is_string(),
            "{semantic}"
        );
        assert!(timestamps[semantic]["epoch"].is_string(), "{semantic}");
        assert!(timestamps[semantic]["unit"].is_string(), "{semantic}");
        assert!(timestamps[semantic]["precision"].is_string(), "{semantic}");
        assert!(timestamps[semantic]["timezone"].is_string(), "{semantic}");
    }
    assert!(firefox_sink.artifacts[0].attributes["raw_last_fetched"].is_string());

    let chromium_simple = input(
        "0123456789abcdef_0",
        "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/0123456789abcdef_0",
    );
    let mut chromium_simple_sink = CollectingSink::default();
    parse_input(
        &chromium_simple,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut chromium_simple_sink,
    )
    .unwrap();
    assert_eq!(
        chromium_simple_sink.artifacts[0].attributes["timestamps"]["response_date"]["raw"],
        "Tue, 14 Nov 2023 22:13:20 GMT"
    );
    assert_eq!(
        chromium_simple_sink.artifacts[0].attributes["timestamps"]["response_date"]["epoch"],
        "http-date"
    );

    let chromium = input(
        "data_1",
        "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/data_1",
    );
    let mut chromium_sink = CollectingSink::default();
    parse_input(
        &chromium,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut chromium_sink,
    )
    .unwrap();
    assert!(chromium_sink.artifacts[0].attributes["raw_creation_time"].is_string());
    assert_eq!(
        chromium_sink.artifacts[0].attributes["timestamps"]["creation"]["epoch"],
        "windows-1601"
    );

    let safari = input(
        "Cache.db",
        "/Users/alice/Library/Caches/com.apple.Safari/Cache.db",
    );
    let mut safari_sink = CollectingSink::default();
    parse_input(
        &safari,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut safari_sink,
    )
    .unwrap();
    assert!(safari_sink.artifacts[0].attributes["raw_time_stamp"].is_string());
    assert_eq!(
        safari_sink.artifacts[0].attributes["timestamps"]["response_time"]["sourceField"],
        "cfurl_cache_response.time_stamp"
    );
    assert_eq!(
        safari_sink.artifacts[0].attributes["timestamps"]["response_time"]["epoch"],
        "sqlite-current-timestamp"
    );
}

#[test]
fn encrypted_firefox_cache2_metadata_is_warning_only() {
    let name = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
    let input = input(
        name,
        &format!("/home/alice/.cache/mozilla/firefox/a.default/cache2/entries/{name}"),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert_eq!(sink.warnings[0].code, "ENCRYPTED_CACHE2_METADATA");
}

#[test]
fn parses_safari_cache_db_without_selecting_blob_values() {
    let input = input(
        "Cache.db",
        "/Users/alice/Library/Caches/com.apple.Safari/Cache.db",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["cache_format"], "safari-cache-db");
    assert_eq!(artifact.attributes["response_body_size"], 27);
    assert_eq!(artifact.attributes["response_object_size"], 32);
    assert_eq!(artifact.attributes["payload_bytes_emitted"], false);
    assert_eq!(artifact.attributes["profile"], "Default");
    assert_eq!(artifact.provenance.schema_version, Some(25));
    assert_eq!(
        artifact.attributes["url"],
        "https://safari.example/page?signature=SAFARI_SECRET&ok=3"
    );
    assert!(artifact.attributes.get("url_redacted").is_none());
    let output = serde_json::to_string(artifact).unwrap();
    assert!(!output.contains("SAFARI_COOKIE_SECRET"));
    assert!(!output.contains("BODY_SECRET"));
}

#[test]
fn parses_partial_safari_schema_without_blob_tables() {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String("Cache.db".into()));
    metadata.insert(
        "source_path".into(),
        Value::String("/Users/alice/Library/Caches/com.apple.Safari/Cache.db".into()),
    );
    let input = InputMessage {
        input_id: "partial-safari".into(),
        object_id: None,
        staged_path: fixture("Cache-partial.db"),
        companions: Vec::new(),
        metadata,
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "PARTIAL_SCHEMA");
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["url"], "https://partial.example/item");
    assert!(artifact.attributes.get("response_body_size").is_none());
    assert_eq!(artifact.provenance.schema_version, Some(7));
}

#[test]
fn parses_grouped_legacy_firefox_cache_without_body_or_header_secrets() {
    let input = grouped_legacy_firefox_input();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["cache_format"], "firefox-cache-v1");
    assert_eq!(artifact.attributes["format_version"], "1.19");
    assert_eq!(artifact.attributes["status_code"], 200);
    assert_eq!(artifact.attributes["request_method"], "GET");
    assert_eq!(artifact.attributes["response_body_size"], 42);
    assert_eq!(artifact.attributes["response_body_present"], true);
    assert_eq!(artifact.attributes["data_storage"], "separate-file");
    assert_eq!(artifact.attributes["profile"], "8pp14cbi.default");
    assert_eq!(
        artifact.attributes["timestamps"]["last_fetched"]["raw"],
        "1700000000"
    );
    assert_eq!(
        artifact.attributes["timestamps"]["last_fetched"]["sourceField"],
        "nsDiskCacheEntry.mLastFetched"
    );
    for semantic in [
        "last_fetched",
        "last_modified",
        "expiration",
        "response_date",
    ] {
        assert!(
            artifact.attributes["timestamps"][semantic]["raw"].is_string(),
            "{semantic}"
        );
        assert!(
            artifact.attributes["timestamps"][semantic]["normalizedUtc"].is_string(),
            "{semantic}"
        );
    }
    assert_eq!(artifact.provenance.offset, Some(4096));
    assert_eq!(artifact.provenance.related[1].offset, Some(276));
    assert_eq!(artifact.provenance.related[2].role, "cache-body-location");
    assert_eq!(artifact.provenance.related[2].offset, Some(0));
    assert_eq!(artifact.provenance.related[2].length, Some(42));
    assert!(
        artifact.provenance.related[2]
            .source
            .ends_with("/Cache/C/26/02356d01")
    );
    assert_eq!(
        artifact.attributes["url"],
        "https://legacy.example/item?token=LEGACY_SECRET&cookie=URL_COOKIE_SECRET&ok=1"
    );
    assert!(artifact.attributes.get("url_redacted").is_none());
    let output = serde_json::to_string(artifact).unwrap();
    assert!(!output.contains("LEGACY_COOKIE_SECRET"));
    assert!(!output.contains("LEGACY_FIREFOX_BODY_SECRET_SHOULD_NOT_LEAK"));
}

#[test]
fn legacy_firefox_group_rejects_undeclared_or_missing_members() {
    let (_temporary, mut input) = copied_legacy_firefox_input();
    input.companions.pop();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input,
            ParseConfig::default(),
            &AtomicBool::new(false),
            &mut sink
        ),
        Err(PluginError::Protocol(_))
    ));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn legacy_firefox_group_skips_unallocated_and_corrupt_entry_locations() {
    let (_temporary, input) = copied_legacy_firefox_input();
    let block_path = input.staged_path.parent().unwrap().join("_CACHE_001_");
    let mut block = std::fs::read(&block_path).unwrap();
    block[0] = 0;
    std::fs::write(&block_path, block).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert_eq!(
        sink.warnings.last().unwrap().code,
        "PARTIAL_LEGACY_FIREFOX_CACHE"
    );

    let (_temporary, input) = copied_legacy_firefox_input();
    let map_path = input.staged_path.clone();
    let mut map = std::fs::read(&map_path).unwrap();
    map[276 + 12..276 + 16].copy_from_slice(&0xd100_0000_u32.to_be_bytes());
    std::fs::write(&map_path, map).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert!(sink.artifacts.is_empty());

    let (_temporary, input) = copied_legacy_firefox_input();
    let block_path = input.staged_path.parent().unwrap().join("_CACHE_001_");
    let mut block = std::fs::read(&block_path).unwrap();
    block[4096 + 28..4096 + 32].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
    std::fs::write(&block_path, block).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert!(sink.artifacts.is_empty());
}

#[test]
fn legacy_firefox_group_marks_invalid_payload_relationship_without_reading_body() {
    let (_temporary, input) = copied_legacy_firefox_input();
    let block_path = input.staged_path.parent().unwrap().join("_CACHE_001_");
    let mut block = std::fs::read(&block_path).unwrap();
    block[4096 + 24..4096 + 28].copy_from_slice(&43_u32.to_be_bytes());
    std::fs::write(&block_path, block).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(
        sink.artifacts[0].attributes["data_relationship_valid"],
        false
    );
    assert_eq!(sink.artifacts[0].attributes["response_body_present"], false);
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "INVALID_LEGACY_DATA_RELATIONSHIPS")
    );
    let output = serde_json::to_string(&sink.artifacts[0]).unwrap();
    assert!(!output.contains("LEGACY_FIREFOX_BODY_SECRET_SHOULD_NOT_LEAK"));
}

#[test]
fn legacy_firefox_group_marks_advisory_metadata_location_copy_mismatch() {
    let (_temporary, input) = copied_legacy_firefox_input();
    let block_path = input.staged_path.parent().unwrap().join("_CACHE_001_");
    let mut block = std::fs::read(&block_path).unwrap();
    block[4096 + 4..4096 + 8].copy_from_slice(&0x9100_0030_u32.to_be_bytes());
    std::fs::write(&block_path, block).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(
        sink.artifacts[0].attributes["entry_metadata_location_copy_matches"],
        false
    );
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "LEGACY_METADATA_LOCATION_COPY_MISMATCH")
    );
}

#[test]
fn legacy_firefox_group_reports_dirty_map_but_preserves_valid_entries() {
    let (_temporary, input) = copied_legacy_firefox_input();
    let mut map = std::fs::read(&input.staged_path).unwrap();
    map[12..16].copy_from_slice(&1_i32.to_be_bytes());
    std::fs::write(&input.staged_path, map).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "DIRTY_FIREFOX_CACHE_MAP")
    );
}

#[test]
fn legacy_firefox_cache_is_not_misclassified_as_cache2() {
    let mut input = input("data_1", "/legacy/Firefox/Profiles/a/Cache/_CACHE_MAP_");
    input
        .metadata
        .insert("basename".into(), Value::String("_CACHE_MAP_".into()));
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert_eq!(sink.warnings[0].code, "LEGACY_FIREFOX_CACHE_UNSUPPORTED");
}

#[test]
fn cancellation_and_input_bounds_are_enforced() {
    let input = input(
        "Cache.db",
        "/Users/alice/Library/Caches/com.apple.Safari/Cache.db",
    );
    let cancelled = AtomicBool::new(true);
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(&input, ParseConfig::default(), &cancelled, &mut sink),
        Err(PluginError::Cancelled)
    ));

    cancelled.store(false, Ordering::Relaxed);
    let config = ParseConfig {
        max_input_bytes: 8,
        ..ParseConfig::default()
    };
    assert!(matches!(
        parse_input(&input, config, &cancelled, &mut sink),
        Err(PluginError::InputTooLarge { .. })
    ));
}

#[test]
fn malformed_simple_entry_fails_without_guessing() {
    let input = input(
        "simple-truncated_0",
        "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/simple-truncated_0",
    );
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input,
            ParseConfig::default(),
            &AtomicBool::new(false),
            &mut sink
        ),
        Err(PluginError::CorruptInput(_))
    ));
    assert!(sink.artifacts.is_empty());
}
