use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_browser_storage::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Map, Value};
use tempfile::tempdir;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cases {
    chromium_local: Vec<LocalCase>,
    chromium_session: SessionCase,
    firefox_legacy: FirefoxCase,
    safari: SafariCase,
}

#[derive(Debug, Deserialize)]
struct LocalCase {
    origin: String,
    key: String,
    value: String,
    sequence: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionCase {
    namespace: String,
    origin: String,
    map_id: String,
    key: String,
    value: String,
    sequence: u64,
}

#[derive(Debug, Deserialize)]
struct FirefoxCase {
    scope: String,
    key: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SafariCase {
    file_name: String,
    key: String,
    value: String,
}

fn cases() -> Cases {
    serde_json::from_str(include_str!("../fixtures/storage-cases.json")).unwrap()
}

fn input(path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: "storage-test".into(),
        object_id: Some(42.into()),
        staged_path: path,
        companions: Vec::new(),
        metadata,
    }
}

fn parse(input: &InputMessage, config: ParseConfig) -> Result<CollectingSink, PluginError> {
    let mut sink = CollectingSink::default();
    parse_input(input, config, Arc::new(AtomicBool::new(false)), &mut sink)?;
    Ok(sink)
}

#[test]
fn parses_chromium_local_storage_log_and_redacts_sensitive_values() {
    let cases = cases();
    let temp = tempdir().unwrap();
    let path = temp.path().join("000003.log");
    let entries = cases
        .chromium_local
        .iter()
        .map(|case| {
            let mut key = format!("_{}\0", case.origin).into_bytes();
            key.push(1);
            key.extend_from_slice(case.key.as_bytes());
            let mut value = vec![1];
            value.extend_from_slice(case.value.as_bytes());
            (case.sequence, key, Some(value))
        })
        .collect::<Vec<_>>();
    write_leveldb_log(&path, &entries);

    let sink = parse(
        &input(
            path,
            "/evidence/Chrome/User Data/Default/Local Storage/leveldb/000003.log",
        ),
        ParseConfig {
            progress_interval: 1,
            ..ParseConfig::default()
        },
    )
    .unwrap();

    assert_eq!(sink.artifacts.len(), 2);
    let theme = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["key"] == "theme")
        .unwrap();
    assert_eq!(theme.artifact_type, "web.storage");
    assert_eq!(theme.attributes["origin"], "https://example.test");
    assert_eq!(theme.attributes["value"], "dark");
    assert_eq!(theme.attributes["browser_family"], "chromium");
    assert_eq!(theme.attributes["profile"], "Default");
    assert_eq!(theme.provenance.sequence, Some(100));
    assert_eq!(theme.provenance.byte_offset, Some(0));
    assert!(theme.provenance.leveldb_key_hex.is_some());

    let secret = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["key"] == "auth_token")
        .unwrap();
    assert_eq!(secret.attributes["value_redacted"], true);
    assert!(secret.attributes.get("value").is_none());
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("SYNTHETIC_SECRET_MUST_NOT_LEAK")
    );
    assert!(!sink.progress_messages.is_empty());
}

#[test]
fn parses_explicitly_staged_extension_local_storage_without_exposing_nested_secrets() {
    let temp = tempdir().unwrap();
    let dir = temp.path().join("extension-db");
    std::fs::create_dir(&dir).unwrap();
    write_leveldb_log(
        &dir.join("000003.log"),
        &[
            (
                10,
                b"settings".to_vec(),
                Some(br#"{"password":"SYNTHETIC_SECRET_MUST_NOT_LEAK","theme":"dark"}"#.to_vec()),
            ),
            (
                11,
                b"auth_token".to_vec(),
                Some(br#""SYNTHETIC_SECRET_MUST_NOT_LEAK""#.to_vec()),
            ),
            (12, b"obsolete".to_vec(), None),
        ],
    );
    let extension_id = "abcdefghijklmnopabcdefghijklmnop";
    let source =
        format!("/evidence/Chrome/User Data/Default/Local Extension Settings/{extension_id}");
    let sink = parse(&input(dir, &source), ParseConfig::default()).unwrap();
    assert_eq!(sink.artifacts.len(), 3);
    let settings = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["key"] == "settings")
        .unwrap();
    assert_eq!(settings.attributes["extension_id"], extension_id);
    assert_eq!(
        settings.attributes["storage_type"],
        "extension_local_storage"
    );
    assert_eq!(settings.attributes["value_json_type"], "object");
    assert_eq!(settings.attributes["value_redacted"], true);
    assert_eq!(settings.attributes["profile"], "Default");
    assert!(settings.provenance.source.ends_with("/000003.log"));
    let deleted = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["key"] == "obsolete")
        .unwrap();
    assert_eq!(deleted.attributes["deleted"], true);
    assert!(deleted.attributes.get("value").is_none());
    let serialized = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!serialized.contains("SYNTHETIC_SECRET_MUST_NOT_LEAK"));
    assert!(!serialized.contains("\"password\""));
}

#[test]
fn extension_storage_requires_canonical_path_even_with_storage_type_hint() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("000004.log");
    write_leveldb_log(&path, &[(1, b"settings".to_vec(), Some(b"{}".to_vec()))]);
    for source in [
        "/evidence/Default/Local Extension Settings/not-an-id/000004.log",
        "/evidence/Default/Local Extension Settings/abcdefghijklmnopabcdefghijklmnop/other/000004.log",
        "/evidence/Default/IndexedDB/chrome-extension_abcdefghijklmnopabcdefghijklmnop.indexeddb.leveldb/000004.log",
    ] {
        let mut data = input(path.clone(), source);
        data.metadata
            .insert("storage_type".into(), Value::String("local_storage".into()));
        assert!(
            matches!(
                parse(&data, ParseConfig::default()),
                Err(PluginError::UnsupportedInput(_))
            ),
            "{source}"
        );
    }
}

#[test]
fn parses_chromium_session_storage_namespace_and_map_records() {
    let case = cases().chromium_session;
    let temp = tempdir().unwrap();
    let path = temp.path().join("000004.log");
    let namespace_key = format!("namespace-{}-{}", case.namespace, case.origin).into_bytes();
    let map_key = format!("map-{}-{}", case.map_id, case.key).into_bytes();
    let mut map_value = vec![1];
    map_value.extend_from_slice(case.value.as_bytes());
    write_leveldb_log(
        &path,
        &[
            (
                case.sequence,
                namespace_key,
                Some(case.map_id.as_bytes().to_vec()),
            ),
            (case.sequence + 1, map_key, Some(map_value)),
        ],
    );

    let sink = parse(
        &input(
            path,
            "/evidence/Chrome/User Data/Profile 2/Session Storage/000004.log",
        ),
        ParseConfig::default(),
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["storage_type"], "session_storage");
    assert_eq!(artifact.attributes["origin"], "https://session.example");
    assert_eq!(artifact.attributes["map_id"], "7");
    assert_eq!(artifact.attributes["key"], "cart");
    assert_eq!(artifact.attributes["value"], "active");
    assert!(sink.warnings.iter().any(|warning| {
        warning.code == "UNSUPPORTED_LEVELDB_KEYS" && warning.message.contains("namespace")
    }));
}

#[test]
fn parses_uncompressed_leveldb_table_records() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("000005.ldb");
    let mut user_key = b"_https://table.example\0".to_vec();
    user_key.push(1);
    user_key.extend_from_slice(b"mode");
    let mut value = vec![1];
    value.extend_from_slice(b"table");
    write_leveldb_table(&path, &user_key, &value, 300);

    let sink = parse(
        &input(
            path,
            "/evidence/Edge/User Data/Default/Local Storage/leveldb/000005.ldb",
        ),
        ParseConfig::default(),
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["origin"], "https://table.example");
    assert_eq!(artifact.attributes["key"], "mode");
    assert_eq!(artifact.attributes["value"], "table");
    assert_eq!(artifact.attributes["source_container"], "leveldb_table");
    assert_eq!(artifact.provenance.sequence, Some(300));
}

#[test]
fn latest_leveldb_sequence_wins_and_tombstones_are_preserved() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("000006.log");
    let mut key = b"_https://delete.example\0".to_vec();
    key.push(1);
    key.extend_from_slice(b"gone");
    write_leveldb_log(
        &path,
        &[
            (10, key.clone(), Some([vec![1], b"old".to_vec()].concat())),
            (11, key, None),
        ],
    );
    let sink = parse(
        &input(
            path,
            "/evidence/Chrome/User Data/Default/Local Storage/leveldb/000006.log",
        ),
        ParseConfig::default(),
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["deleted"], true);
    assert_eq!(sink.artifacts[0].attributes["record_state"], "deleted");
    assert!(sink.artifacts[0].attributes.get("value").is_none());
    assert_eq!(sink.artifacts[0].provenance.sequence, Some(11));
}

#[test]
fn parses_firefox_legacy_and_modern_storage_with_path_guard() {
    let cases = cases();
    let temp = tempdir().unwrap();
    let legacy = temp.path().join("webappsstore.sqlite");
    let connection = Connection::open(&legacy).unwrap();
    connection
        .execute_batch(
            "PRAGMA user_version=4;
             CREATE TABLE webappsstore2(scope TEXT,key TEXT,value TEXT,secure INTEGER,owner TEXT);",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO webappsstore2 VALUES(?1,?2,?3,1,'https://example.test')",
            params![
                cases.firefox_legacy.scope,
                cases.firefox_legacy.key,
                cases.firefox_legacy.value
            ],
        )
        .unwrap();
    drop(connection);
    let legacy_sink = parse(
        &input(
            legacy,
            "/evidence/Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/webappsstore.sqlite",
        ),
        ParseConfig::default(),
    )
    .unwrap();
    assert_eq!(legacy_sink.artifacts.len(), 1);
    assert_eq!(legacy_sink.artifacts[0].attributes["key"], "colour");
    assert_eq!(legacy_sink.artifacts[0].attributes["value"], "blue");
    assert_eq!(
        legacy_sink.artifacts[0].provenance.table.as_deref(),
        Some("webappsstore2")
    );

    let modern = temp.path().join("data.sqlite");
    let connection = Connection::open(&modern).unwrap();
    connection
        .execute_batch(
            "PRAGMA user_version=2;
             CREATE TABLE database(origin TEXT);
             INSERT INTO database VALUES('https://modern.example');
             CREATE TABLE data(key TEXT,value BLOB,utf16_length INTEGER,conversion_type INTEGER,compression_type INTEGER,last_access_time INTEGER);
             INSERT INTO data VALUES('setting',CAST('enabled' AS BLOB),7,0,0,1700000000000000);",
        )
        .unwrap();
    drop(connection);
    let modern_sink = parse(
        &input(
            modern.clone(),
            "/evidence/.mozilla/firefox/x.default/storage/default/https+++modern.example/ls/data.sqlite",
        ),
        ParseConfig::default(),
    )
    .unwrap();
    assert_eq!(modern_sink.artifacts.len(), 1);
    assert_eq!(
        modern_sink.artifacts[0].attributes["origin"],
        "https://modern.example"
    );
    assert_eq!(modern_sink.artifacts[0].attributes["value"], "enabled");
    assert!(modern_sink.artifacts[0].timestamp.is_some());

    let unsafe_input = input(modern, "/evidence/unrelated/data.sqlite");
    assert!(matches!(
        parse(&unsafe_input, ParseConfig::default()),
        Err(PluginError::UnsupportedInput(_))
    ));
}

#[test]
fn decodes_snappy_compressed_firefox_lsng_values_and_redacts_secrets() {
    let temp = tempdir().unwrap();
    let modern = temp.path().join("data.sqlite");
    let connection = Connection::open(&modern).unwrap();
    connection
        .execute_batch(
            "PRAGMA user_version=2;
             CREATE TABLE database(origin TEXT);
             INSERT INTO database VALUES('https://en.wikipedia.org');
             CREATE TABLE data(key TEXT,value BLOB,utf16_length INTEGER,conversion_type INTEGER,compression_type INTEGER,last_access_time INTEGER);",
        )
        .unwrap();
    // Raw Snappy block encoding of `{"sessionCount": 42}` (20 bytes):
    // varint(20) = 0x14, literal tag ((20 - 1) << 2) = 0x4c, followed by 20 literal bytes.
    let mut snappy_json = vec![0x14_u8, 0x4c];
    snappy_json.extend_from_slice(br#"{"sessionCount": 42}"#);
    // Raw Snappy block encoding of sensitive value `SECRET_SNAPPY_TOKEN` (19 bytes).
    let mut snappy_secret = vec![0x13_u8, 0x48];
    snappy_secret.extend_from_slice(b"SECRET_SNAPPY_TOKEN");
    // UTF-16LE uncompressed (`conversion_type = 0`) value "ok".
    let utf16_ok: Vec<u8> = "ok".encode_utf16().flat_map(u16::to_le_bytes).collect();
    connection
        .execute(
            "INSERT INTO data VALUES(?1,?2,?3,?4,?5,?6)",
            params!["app_state", snappy_json, 20_i64, 1_i64, 1_i64, 1705320000000000_i64],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO data VALUES(?1,?2,?3,?4,?5,?6)",
            params!["auth_token", snappy_secret, 19_i64, 1_i64, 1_i64, 1705320000000000_i64],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO data VALUES(?1,?2,?3,?4,?5,?6)",
            params!["utf16_key", utf16_ok, 2_i64, 0_i64, 0_i64, 1705320000000000_i64],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO data VALUES(?1,?2,?3,?4,?5,?6)",
            params!["bad_snappy", vec![0x10_u8, 0xff], 16_i64, 1_i64, 1_i64, 1705320000000000_i64],
        )
        .unwrap();
    drop(connection);

    let sink = parse(
        &input(
            modern,
            "/home/bob/snap/firefox/common/.mozilla/firefox/x.default/storage/default/https+++en.wikipedia.org/ls/data.sqlite",
        ),
        ParseConfig::default(),
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 4);

    let app_state = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["key"] == "app_state")
        .unwrap();
    assert_eq!(app_state.attributes["value"], r#"{"sessionCount": 42}"#);
    assert_eq!(app_state.attributes["value_compressed"], true);
    assert_eq!(app_state.attributes["compression"], "snappy");
    assert_eq!(app_state.attributes["browser"], "Mozilla Firefox");

    let token = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["key"] == "auth_token")
        .unwrap();
    assert_eq!(token.attributes["value_redacted"], true);
    assert!(token.attributes.get("value").is_none());
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("SECRET_SNAPPY_TOKEN")
    );

    let utf16 = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["key"] == "utf16_key")
        .unwrap();
    assert_eq!(utf16.attributes["value"], "ok");
    assert_eq!(utf16.attributes["value_encoding"], "utf-16le");

    let bad = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["key"] == "bad_snappy")
        .unwrap();
    assert_eq!(bad.attributes["value_opaque"], true);
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "MALFORMED_SNAPPY_VALUE")
    );
}

#[test]
fn parses_safari_webkit_sqlite_and_caps_values() {
    let case = cases().safari;
    let temp = tempdir().unwrap();
    let path = temp.path().join(case.file_name);
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE ItemTable(key TEXT UNIQUE,value BLOB NOT NULL);")
        .unwrap();
    connection
        .execute(
            "INSERT INTO ItemTable VALUES(?1,?2)",
            params![case.key, case.value.repeat(20)],
        )
        .unwrap();
    drop(connection);
    let source = format!(
        "/Users/analyst/Library/Safari/LocalStorage/{}",
        path.file_name().unwrap().to_string_lossy()
    );
    let sink = parse(
        &input(path, &source),
        ParseConfig {
            max_value_bytes: 8,
            ..ParseConfig::default()
        },
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["storage_engine"], "webkit_sqlite");
    assert_eq!(artifact.attributes["browser_family"], "safari");
    assert_eq!(artifact.attributes["origin"], "https://example.test");
    assert_eq!(artifact.attributes["value_truncated"], true);
    assert!(artifact.attributes["value"].as_str().unwrap().len() <= 8);
}

#[test]
fn malformed_leveldb_and_partial_sqlite_emit_warnings_without_guessing() {
    let temp = tempdir().unwrap();
    let log = temp.path().join("000008.log");
    let payload = b"short";
    let checksum = mask_crc32c(crc32c(&[&[1], payload.as_slice()].concat()));
    let mut file = File::create(&log).unwrap();
    file.write_all(&checksum.to_le_bytes()).unwrap();
    file.write_all(&(payload.len() as u16).to_le_bytes())
        .unwrap();
    file.write_all(&[1]).unwrap();
    file.write_all(payload).unwrap();
    drop(file);
    let malformed = parse(
        &input(
            log,
            "/evidence/Chrome/User Data/Default/Local Storage/leveldb/000008.log",
        ),
        ParseConfig::default(),
    )
    .unwrap();
    assert!(malformed.artifacts.is_empty());
    assert!(
        malformed
            .warnings
            .iter()
            .any(|warning| warning.code == "MALFORMED_WRITE_BATCH")
    );

    let partial = temp.path().join("webappsstore.sqlite");
    let connection = Connection::open(&partial).unwrap();
    connection
        .execute_batch("CREATE TABLE webappsstore2(scope TEXT,key TEXT);")
        .unwrap();
    drop(connection);
    let partial = parse(
        &input(
            partial,
            "/evidence/Mozilla/Firefox/Profiles/x.default/webappsstore.sqlite",
        ),
        ParseConfig::default(),
    )
    .unwrap();
    assert!(partial.artifacts.is_empty());
    assert!(
        partial.warnings.iter().any(|warning| {
            warning.code == "PARTIAL_SCHEMA" && warning.message.contains("value")
        })
    );
}

#[test]
fn rejects_indexeddb_and_honours_cancellation_and_input_limits() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("000007.log");
    write_leveldb_log(&path, &[(1, b"key".to_vec(), Some(b"value".to_vec()))]);
    let indexed = input(
        path.clone(),
        "/evidence/Chrome/User Data/Default/IndexedDB/000007.log",
    );
    assert!(matches!(
        parse(&indexed, ParseConfig::default()),
        Err(PluginError::UnsupportedInput(_))
    ));

    let local = input(
        path,
        "/evidence/Chrome/User Data/Default/Local Storage/leveldb/000007.log",
    );
    assert!(matches!(
        parse(
            &local,
            ParseConfig {
                max_input_bytes: 1,
                ..ParseConfig::default()
            },
        ),
        Err(PluginError::InputTooLarge { .. })
    ));
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &local,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(true)),
            &mut sink,
        ),
        Err(PluginError::Cancelled)
    ));
}

fn write_leveldb_log(path: &Path, entries: &[(u64, Vec<u8>, Option<Vec<u8>>)]) {
    let mut file = File::create(path).unwrap();
    for (sequence, key, value) in entries {
        let mut batch = Vec::new();
        batch.extend_from_slice(&sequence.to_le_bytes());
        batch.extend_from_slice(&1_u32.to_le_bytes());
        match value {
            Some(value) => {
                batch.push(1);
                put_varint(&mut batch, key.len() as u64);
                batch.extend_from_slice(key);
                put_varint(&mut batch, value.len() as u64);
                batch.extend_from_slice(value);
            }
            None => {
                batch.push(0);
                put_varint(&mut batch, key.len() as u64);
                batch.extend_from_slice(key);
            }
        }
        let checksum = mask_crc32c(crc32c(&[&[1], batch.as_slice()].concat()));
        file.write_all(&checksum.to_le_bytes()).unwrap();
        file.write_all(&(batch.len() as u16).to_le_bytes()).unwrap();
        file.write_all(&[1]).unwrap();
        file.write_all(&batch).unwrap();
    }
}

fn write_leveldb_table(path: &Path, user_key: &[u8], value: &[u8], sequence: u64) {
    let mut internal_key = user_key.to_vec();
    internal_key.extend_from_slice(&((sequence << 8) | 1).to_le_bytes());
    let data_block = block(&[(internal_key, value.to_vec())]);
    let data_encoded = encoded_block(&data_block);
    let data_handle = (0_u64, data_block.len() as u64);

    let meta_offset = data_encoded.len() as u64;
    let meta_block = block(&[]);
    let meta_encoded = encoded_block(&meta_block);
    let meta_handle = (meta_offset, meta_block.len() as u64);

    let index_offset = meta_offset + meta_encoded.len() as u64;
    let mut handle_value = Vec::new();
    put_varint(&mut handle_value, data_handle.0);
    put_varint(&mut handle_value, data_handle.1);
    let index_block = block(&[(b"z".to_vec(), handle_value)]);
    let index_encoded = encoded_block(&index_block);
    let index_handle = (index_offset, index_block.len() as u64);

    let mut footer = Vec::new();
    put_varint(&mut footer, meta_handle.0);
    put_varint(&mut footer, meta_handle.1);
    put_varint(&mut footer, index_handle.0);
    put_varint(&mut footer, index_handle.1);
    footer.resize(40, 0);
    footer.extend_from_slice(&0xdb47_7524_8b80_fb57_u64.to_le_bytes());

    let mut file = File::create(path).unwrap();
    file.write_all(&data_encoded).unwrap();
    file.write_all(&meta_encoded).unwrap();
    file.write_all(&index_encoded).unwrap();
    file.write_all(&footer).unwrap();
}

fn block(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut output = Vec::new();
    for (key, value) in entries {
        put_varint(&mut output, 0);
        put_varint(&mut output, key.len() as u64);
        put_varint(&mut output, value.len() as u64);
        output.extend_from_slice(key);
        output.extend_from_slice(value);
    }
    output.extend_from_slice(&0_u32.to_le_bytes());
    output.extend_from_slice(&1_u32.to_le_bytes());
    output
}

fn encoded_block(contents: &[u8]) -> Vec<u8> {
    let mut output = contents.to_vec();
    output.push(0);
    let checksum = mask_crc32c(crc32c(&output));
    output.extend_from_slice(&checksum.to_le_bytes());
    output
}

fn put_varint(output: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        output.push((value as u8) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0x82f6_3b78 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn mask_crc32c(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xa282_ead8)
}
