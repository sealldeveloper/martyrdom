use postmortem_macos_activity::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use rusqlite::Connection;
use serde_json::json;

const WEB: &str =
    "/Library/WebKit/org.example.Browser/WebsiteData/ResourceLoadStatistics/observations.db";
const HTTP: &str = "/Library/HTTPStorages/org.example.Client/httpstorages.sqlite";

fn fixture(source: &str, sql: &str) -> (tempfile::TempDir, InputMessage) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("staged");
    Connection::open(&db).unwrap().execute_batch(sql).unwrap();
    let input = serde_json::from_value(
        json!({"input_id":"fixture", "staged_path":db, "metadata":{"source_path":source}}),
    )
    .unwrap();
    (dir, input)
}

#[test]
fn webkit_projects_only_domain_count_and_times() {
    let (_dir,input) = fixture(WEB, "CREATE TABLE ObservedDomains(registrableDomain, lastSeen, mostRecentUserInteractionTime, dataRecordsRemoved, payload);
        INSERT INTO ObservedDomains VALUES ('EXAMPLE.test',1700000000.25,1699999000,3,'private'),
        ('example.test?private',1,2,3,NULL), ('private@example.test',1,2,3,NULL),
        ('https://example.test/private',1,2,3,NULL), ('other.test',0,'private','private',NULL);");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Default::default(),
        &mut sink,
    )
    .unwrap();
    assert_eq!((stats.records_seen, stats.artifacts), (5, 2));
    let first = &sink.artifacts[0];
    assert_eq!(first.artifact_type, "os.webkit_origin");
    assert_eq!(first.attributes["domain"], "example.test");
    assert_eq!(first.attributes["app"], "org.example.Browser");
    assert_eq!(first.attributes["data_records_removed"], 3);
    assert_eq!(
        first.attributes["timestamps"]["last_interaction"]["raw"],
        "1699999000"
    );
    assert!(
        first
            .timestamp
            .as_ref()
            .unwrap()
            .starts_with("2023-11-14T22:13:20.250")
    );
    assert_eq!(sink.artifacts[1].attributes.len(), 2);
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("private")
    );
}

#[test]
fn http_reads_staged_wal_without_exporting_partition_or_headers() {
    let (_dir, input) = fixture(
        HTTP,
        "CREATE TABLE alt_services(partition,host,alternateHost,creation_time,expires_time, headers);",
    );
    let writer = Connection::open(&input.staged_path).unwrap();
    writer.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        INSERT INTO alt_services VALUES ('private','cdn.example.test','private.test',1700000000,1700001000,'private'),
        (NULL,'example.test/private',NULL,0,0,NULL);").unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Default::default(),
        &mut sink,
    )
    .unwrap();
    assert!(stats.bytes_read > input.staged_path.metadata().unwrap().len());
    assert_eq!((stats.records_seen, stats.artifacts), (2, 1));
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "os.http_storage");
    assert_eq!(a.attributes["app"], "org.example.Client");
    assert_eq!(a.attributes["domain"], "cdn.example.test");
    assert_eq!(a.attributes["timestamps"]["created"]["raw"], "1700000000");
    assert_eq!(a.attributes["timestamps"]["expires"]["raw"], "1700001000");
    assert!(!serde_json::to_string(a).unwrap().contains("private"));
}

#[test]
fn enforces_limits_even_for_skipped_rows() {
    let (_dir, input) = fixture(
        HTTP,
        "CREATE TABLE alt_services(host); INSERT INTO alt_services VALUES(NULL), ('a.example'), ('b.example');",
    );
    for (config, code) in [
        (
            ParseConfig {
                max_records: 1,
                ..Default::default()
            },
            "RECORD_LIMIT",
        ),
        (
            ParseConfig {
                max_artifacts: 1,
                ..Default::default()
            },
            "ARTIFACT_LIMIT",
        ),
        (
            ParseConfig {
                max_text_bytes: 4,
                ..Default::default()
            },
            "TEXT_LIMIT",
        ),
    ] {
        let err = parse_input(
            &input,
            config,
            Default::default(),
            &mut CollectingSink::default(),
        )
        .unwrap_err();
        assert_eq!(err.code(), code);
    }
}

#[test]
fn rejects_views_and_unrelated_schemas() {
    for sql in [
        "CREATE VIEW ObservedDomains AS SELECT 'example.test' AS registrableDomain",
        "CREATE TABLE ObservedDomains(payload)",
    ] {
        let (_dir, input) = fixture(WEB, sql);
        assert!(matches!(
            parse_input(
                &input,
                ParseConfig::default(),
                Default::default(),
                &mut CollectingSink::default()
            ),
            Err(PluginError::Malformed(_))
        ));
    }
}
