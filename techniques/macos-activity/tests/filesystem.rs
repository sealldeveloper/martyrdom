use flate2::{Compression, write::GzEncoder};
use martyrdom_macos_activity::{CollectingSink, InputMessage, ParseConfig, parse_input};
use rusqlite::Connection;
use serde_json::json;
use std::io::Write;

const LOG: &str = "/Volumes/Test/.fseventsd/00000000000000af";
const INDEX: &str =
    "/private/var/folders/ab/test/C/com.apple.QuickLook.thumbnailcache/index.sqlite";

fn fixture(source: &str) -> (tempfile::TempDir, InputMessage) {
    let dir = tempfile::tempdir().unwrap();
    let input = serde_json::from_value(json!({
        "input_id":"fixture", "staged_path":dir.path().join("staged"),
        "metadata":{"source_path":source}
    }))
    .unwrap();
    (dir, input)
}

fn page(version: u8, paths: &[&str]) -> Vec<u8> {
    let mut bytes = vec![b'0' + version, b'S', b'L', b'D', 0, 0, 0, 0, 0, 0, 0, 0];
    for path in paths {
        bytes.extend_from_slice(path.as_bytes());
        bytes.push(0);
        bytes.extend(0x123456789u64.to_le_bytes());
        bytes.extend(0x80000100u32.to_le_bytes());
        if version >= 2 {
            bytes.extend(12345u64.to_le_bytes());
        }
        if version >= 3 {
            bytes.extend(42u32.to_le_bytes());
        }
    }
    let len = bytes.len() as u32;
    bytes[8..12].copy_from_slice(&len.to_le_bytes());
    bytes
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn plain_and_multimember_gzip_preserve_dls_versions_and_locations() {
    let (_dir, input) = fixture(LOG);
    let pages = [
        page(1, &["Users/test", "tmp/α"]),
        page(2, &["two"]),
        page(3, &["three"]),
    ];
    for compressed in [false, true] {
        let bytes = if compressed {
            pages.iter().flat_map(|p| gzip(p)).collect()
        } else {
            pages.concat()
        };
        std::fs::write(&input.staged_path, &bytes).unwrap();
        let mut sink = CollectingSink::default();
        let stats = parse_input(
            &input,
            ParseConfig::default(),
            Default::default(),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.bytes_read, bytes.len() as u64);
        assert_eq!((stats.records_seen, stats.artifacts), (4, 4));
        let rows = sink.artifacts;
        assert_eq!(rows[0].artifact_type, "os.fsevent");
        assert_eq!(rows[0].timestamp, None);
        assert_eq!(rows[0].attributes["event_id"], 0x123456789u64);
        assert_eq!(rows[0].attributes["flags"], 0x80000100u32);
        assert_eq!(rows[0].attributes["disk_flag_names"], json!(["chown"]));
        assert_eq!(rows[0].attributes["unknown_flags_raw"], 0x80000000u32);
        assert_eq!(rows[0].attributes["page_header_unknown_raw"], 0);
        assert!(!rows[0].attributes.contains_key("file_id"));
        assert_eq!(rows[1].attributes["path"], "tmp/α");
        assert_eq!(rows[2].attributes["file_id"], 12345);
        assert!(!rows[2].attributes.contains_key("dls3_extra_raw"));
        assert_eq!(rows[3].attributes["dls3_extra_raw"], 42);
        assert_eq!(rows[3].attributes["dls_version"], 3);
        let p = &rows[0].provenance;
        assert_eq!(p.source, LOG);
        if compressed {
            assert_eq!(p.byte_offset, None);
            assert!(p.locator.contains("uncompressed_offset=12"));
        } else {
            assert_eq!(p.byte_offset, Some(12));
            assert_eq!(p.byte_length, Some(23));
        }
    }
}

#[test]
fn flags_preserve_unknown_bits_and_do_not_infer_a_timestamp_or_deletion() {
    let (_dir, input) = fixture(LOG);
    let mut bytes = page(3, &["Users/test/old.txt"]);
    bytes[4..8].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    let flags_at = 12 + "Users/test/old.txt".len() + 1 + 8;
    bytes[flags_at..flags_at + 4].copy_from_slice(&0x8080_000au32.to_le_bytes());
    std::fs::write(&input.staged_path, bytes).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(&input, Default::default(), Default::default(), &mut sink).unwrap();
    let a = &sink.artifacts[0];
    assert_eq!(a.timestamp, None);
    assert_eq!(a.attributes["flags"], 0x8080_000au32);
    assert_eq!(
        a.attributes["disk_flag_names"],
        json!(["delete", "rename", "file"])
    );
    assert_eq!(a.attributes["unknown_flags_raw"], 0x8000_0000u32);
    assert_eq!(a.attributes["page_header_unknown_raw"], 0x1234_5678u32);
    assert_eq!(a.attributes["dls3_extra_raw"], 42);
    assert!(a.attributes.get("deleted").is_none());
    assert!(a.attributes.get("execution_claim").is_none());
}

#[test]
fn rejects_marker_and_nested_paths_before_parsing() {
    for source in [
        "/Volumes/Test/.fseventsd/fseventsd-uuid",
        "/Volumes/Test/.fseventsd/no_log",
        "/Volumes/Test/.fseventsd/00000000000000ag",
        "/Volumes/Test/.fseventsd/nested/00000000000000af",
        "/Volumes/Test/../.fseventsd/00000000000000af",
        "/Volumes/Test/Elsewhere/00000000000000af",
    ] {
        let (_dir, input) = fixture(source);
        std::fs::write(&input.staged_path, page(1, &["valid"])).unwrap();
        assert_eq!(
            error(&input, Default::default()),
            "UNSUPPORTED_INPUT",
            "{source}"
        );
    }
}

fn error(input: &InputMessage, config: ParseConfig) -> &'static str {
    parse_input(
        input,
        config,
        Default::default(),
        &mut CollectingSink::default(),
    )
    .unwrap_err()
    .code()
}

#[test]
fn rejects_damaged_pages_gzip_and_over_budget_expansion() {
    let (_dir, input) = fixture(LOG);
    let mut short = page(3, &["test"]);
    short[8] -= 1;
    let mut bad_crc = gzip(&page(1, &["test"]));
    let crc = bad_crc.len() - 8;
    bad_crc[crc] ^= 1;
    let mut bad_second_member = gzip(&page(1, &["good"]));
    bad_second_member.extend(&bad_crc);
    let mut unterminated_path = page(1, &["test"]);
    unterminated_path[16] = b'x';
    std::fs::write(&input.staged_path, bad_second_member).unwrap();
    let mut sink = CollectingSink::default();
    let err = parse_input(&input, Default::default(), Default::default(), &mut sink).unwrap_err();
    assert_eq!(err.code(), "MALFORMED_EVIDENCE");
    assert!(
        sink.artifacts.is_empty(),
        "gzip CRC must be checked before any member emits"
    );
    for bytes in [
        short,
        bad_crc,
        unterminated_path,
        page(4, &["test"]),
        b"1SLD".to_vec(),
    ] {
        std::fs::write(&input.staged_path, bytes).unwrap();
        assert_eq!(error(&input, Default::default()), "MALFORMED_EVIDENCE");
    }
    let compressed = gzip(&page(1, &[&"a".repeat(8192)]));
    assert!(compressed.len() < 512);
    std::fs::write(&input.staged_path, compressed).unwrap();
    assert_eq!(
        error(
            &input,
            ParseConfig {
                max_input_bytes: 512,
                ..Default::default()
            }
        ),
        "INPUT_TOO_LARGE"
    );
}

#[test]
fn quicklook_reads_staged_wal_and_only_projects_metadata() {
    let (_dir, input) = fixture(INDEX);
    let db = Connection::open(&input.staged_path).unwrap();
    db.execute_batch("CREATE TABLE files(folder, file_name, fs_id, version);
        CREATE TABLE thumbnails(file_id, width, height, hit_count, last_hit_date, bitmapdata_location, bitmapdata_length, payload);
        PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        INSERT INTO files(rowid, folder, file_name, fs_id, version) VALUES(27, '/Users/test', 'sample.pdf', 'fs:1', 'private');
        INSERT INTO thumbnails VALUES(27, 120, 80, 3, 1.25, 1024, 768, 'private');").unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, Default::default(), Default::default(), &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    assert!(stats.bytes_read > input.staged_path.metadata().unwrap().len());
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "os.quicklook");
    assert_eq!(a.attributes["file_id"], 27);
    assert_eq!(a.attributes["file_name"], "sample.pdf");
    assert_eq!(a.attributes["fs_id"], "fs:1");
    assert_eq!(a.attributes["width"], 120);
    assert_eq!(a.attributes["hit_count"], 3);
    assert_eq!(a.attributes["bitmapdata_location"], 1024);
    assert_eq!(a.attributes["timestamps"]["last_hit"]["raw"], "1.25");
    assert!(
        a.timestamp
            .as_ref()
            .unwrap()
            .starts_with("2001-01-01T00:00:01.250")
    );
    assert!(
        !serde_json::to_string(&a.attributes)
            .unwrap()
            .contains("private")
    );
}

#[test]
fn limits_apply_to_both_formats_including_files_only_indexes() {
    let (_dir, log) = fixture(LOG);
    std::fs::write(&log.staged_path, page(2, &["first", "second"])).unwrap();
    let (_db_dir, index) = fixture(INDEX);
    Connection::open(&index.staged_path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE files(file_name); INSERT INTO files VALUES ('first'), ('second');",
        )
        .unwrap();
    for input in [&log, &index] {
        assert_eq!(
            error(
                input,
                ParseConfig {
                    max_text_bytes: 4,
                    ..Default::default()
                }
            ),
            "TEXT_LIMIT"
        );
        assert_eq!(
            error(
                input,
                ParseConfig {
                    max_records: 1,
                    ..Default::default()
                }
            ),
            "RECORD_LIMIT"
        );
        assert_eq!(
            error(
                input,
                ParseConfig {
                    max_artifacts: 1,
                    ..Default::default()
                }
            ),
            "ARTIFACT_LIMIT"
        );
    }
}
