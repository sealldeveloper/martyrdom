use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_teams_v2_artifacts::{
    APP_NAME, CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

// --- Minimal LevelDB + Snappy + Blink V8 encoders for synthetic fixtures ---

const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;

fn push_varint64(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn push_varint32(out: &mut Vec<u8>, value: u32) {
    push_varint64(out, u64::from(value));
}

fn crc32c_bytes(data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in data {
        crc ^= u32::from(byte);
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

/// Simple valid raw Snappy encoder (literal chunks + optional repeat copy for compression).
fn snappy_compress_raw(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_varint32(&mut out, input.len() as u32);
    let mut cursor = 0usize;
    while cursor < input.len() {
        let chunk = (input.len() - cursor).min(60);
        // Literal tag: (len - 1) << 2 | 0
        out.push(((chunk - 1) as u8) << 2);
        out.extend_from_slice(&input[cursor..cursor + chunk]);
        cursor += chunk;
    }
    out
}

fn build_leveldb_block(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (key, value) in entries {
        push_varint32(&mut block, 0); // shared = 0
        push_varint32(&mut block, key.len() as u32);
        push_varint32(&mut block, value.len() as u32);
        block.extend_from_slice(key);
        block.extend_from_slice(value);
    }
    // Single restart point at offset 0.
    block.extend_from_slice(&0_u32.to_le_bytes());
    block.extend_from_slice(&1_u32.to_le_bytes());
    block
}

fn append_table_block(file: &mut Vec<u8>, block: &[u8], snappy: bool) -> (u64, u64) {
    let offset = file.len() as u64;
    let (payload, comp_type) = if snappy {
        (snappy_compress_raw(block), 1_u8)
    } else {
        (block.to_vec(), 0_u8)
    };
    let size = payload.len() as u64;
    file.extend_from_slice(&payload);
    file.push(comp_type);
    let crc = mask_crc32c(crc32c_bytes(&file[offset as usize..]));
    file.extend_from_slice(&crc.to_le_bytes());
    (offset, size)
}

/// Build a valid `.ldb` SSTable file with Snappy-compressed data block(s).
fn build_ldb_table(records: &[(Vec<u8>, Vec<u8>, u64, u8)], snappy: bool) -> Vec<u8> {
    let mut internal_entries: Vec<(Vec<u8>, Vec<u8>)> = records
        .iter()
        .map(|(k, v, seq, val_type)| {
            let mut ikey = k.clone();
            let trailer = (seq << 8) | u64::from(*val_type);
            ikey.extend_from_slice(&trailer.to_le_bytes());
            (ikey, v.clone())
        })
        .collect();
    internal_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut file = Vec::new();
    let data_block = build_leveldb_block(&internal_entries);
    let (data_off, data_size) = append_table_block(&mut file, &data_block, snappy);

    let meta_block = build_leveldb_block(&[]);
    let (meta_off, meta_size) = append_table_block(&mut file, &meta_block, false);

    let mut handle_bytes = Vec::new();
    push_varint64(&mut handle_bytes, data_off);
    push_varint64(&mut handle_bytes, data_size);
    let last_key = internal_entries
        .last()
        .map(|(k, _)| k.clone())
        .unwrap_or_default();
    let index_block = build_leveldb_block(&[(last_key, handle_bytes)]);
    let (index_off, index_size) = append_table_block(&mut file, &index_block, false);

    let mut footer = Vec::with_capacity(48);
    push_varint64(&mut footer, meta_off);
    push_varint64(&mut footer, meta_size);
    push_varint64(&mut footer, index_off);
    push_varint64(&mut footer, index_size);
    footer.resize(40, 0);
    footer.extend_from_slice(&TABLE_MAGIC.to_le_bytes());
    file.extend_from_slice(&footer);
    file
}

enum WalOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// Build a valid LevelDB `.log` WAL file containing a single WriteBatch.
fn build_wal_log(base_seq: u64, ops: &[WalOp]) -> Vec<u8> {
    let mut batch = Vec::new();
    batch.extend_from_slice(&base_seq.to_le_bytes());
    batch.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for op in ops {
        match op {
            WalOp::Put(k, v) => {
                batch.push(1);
                push_varint32(&mut batch, k.len() as u32);
                batch.extend_from_slice(k);
                push_varint32(&mut batch, v.len() as u32);
                batch.extend_from_slice(v);
            }
            WalOp::Delete(k) => {
                batch.push(0);
                push_varint32(&mut batch, k.len() as u32);
                batch.extend_from_slice(k);
            }
        }
    }
    let mut log = Vec::new();
    let record_type = 1_u8; // FULL
    let mut crc_input = Vec::with_capacity(1 + batch.len());
    crc_input.push(record_type);
    crc_input.extend_from_slice(&batch);
    let crc = mask_crc32c(crc32c_bytes(&crc_input));
    log.extend_from_slice(&crc.to_le_bytes());
    log.extend_from_slice(&(batch.len() as u16).to_le_bytes());
    log.push(record_type);
    log.extend_from_slice(&batch);
    log
}

/// Encode a Chromium IDB ObjectStore metadata name key (`db_id`, `store_id`) and UTF-16BE value.
fn idb_store_name_entry(db_id: u8, store_id: u64, name: &str) -> (Vec<u8>, Vec<u8>) {
    // KeyPrefix header: db_len=1 (001), store_len=0 (000), index_len=0 (00) => 0b001_000_00 = 0x20
    let mut key = vec![0x20, db_id, 50];
    push_varint64(&mut key, store_id);
    key.push(0); // kName
    let value: Vec<u8> = name
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .collect();
    (key, value)
}

/// Encode a Chromium IDB ObjectStore data key (`db_id`, `store_id`, `index_id=1`, `suffix`).
fn idb_data_key(db_id: u8, store_id: u8, suffix: &[u8]) -> Vec<u8> {
    // KeyPrefix header: db_len=1 (001), store_len=1 (001), index_len=1 (01) => 0b001_001_01 = 0x25
    let mut key = vec![0x25, db_id, store_id, 1];
    key.extend_from_slice(suffix);
    key
}

/// Minimal Blink/V8 serializer for synthetic V8-encoded records.
fn v8_encode_value(value: &Value) -> Vec<u8> {
    let mut out = vec![0x01, 0xFF, 0x14, 0xFF, 0x0F]; // IDB version + Blink v20 + V8 v15
    v8_write_val(&mut out, value);
    out
}

fn v8_write_str(out: &mut Vec<u8>, s: &str) {
    if s.is_ascii() {
        out.push(b'"');
        push_varint32(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    } else {
        let units: Vec<u16> = s.encode_utf16().collect();
        out.push(b'c');
        push_varint32(out, (units.len() * 2) as u32);
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
    }
}

fn v8_write_val(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Null => out.push(b'0'),
        Value::Bool(true) => out.push(b'T'),
        Value::Bool(false) => out.push(b'F'),
        Value::Number(n) => {
            if let Some(u) = n.as_u64()
                && u <= u32::MAX as u64
            {
                out.push(b'U');
                push_varint32(out, u as u32);
            } else if let Some(f) = n.as_f64() {
                out.push(b'N');
                out.extend_from_slice(&f.to_le_bytes());
            } else {
                out.push(b'0');
            }
        }
        Value::String(s) => v8_write_str(out, s),
        Value::Array(items) => {
            out.push(b'A');
            push_varint32(out, items.len() as u32);
            for item in items {
                v8_write_val(out, item);
            }
            out.push(b'$');
            push_varint32(out, 0);
            push_varint32(out, items.len() as u32);
        }
        Value::Object(map) => {
            out.push(b'o');
            for (k, v) in map {
                v8_write_str(out, k);
                v8_write_val(out, v);
            }
            out.push(b'{');
            push_varint32(out, map.len() as u32);
        }
    }
}

fn create_synthetic_teams_v2_store(dir: &Path) -> std::path::PathBuf {
    let current_path = dir.join("CURRENT");
    fs::write(&current_path, "MANIFEST-000001\n").unwrap();
    fs::write(dir.join("MANIFEST-000001"), b"synthetic-manifest").unwrap();

    // 1. Metadata entries mapping Chromium IDB object store IDs to Teams store names.
    let (meta_rc_k, meta_rc_v) = idb_store_name_entry(1, 1, "replychains");
    let (meta_conv_k, meta_conv_v) = idb_store_name_entry(1, 2, "conversations");
    let (meta_ppl_k, meta_ppl_v) = idb_store_name_entry(1, 3, "people");
    let (meta_call_k, meta_call_v) = idb_store_name_entry(1, 4, "calls");

    // 2. Blink V8-serialized replychain message with HTML, reactions, and attachments.
    let v8_replychain = json!({
        "conversationId": "19:incident-room@thread.v2",
        "messageMap": {
            "1768473000123": {
                "id": "1768473000123",
                "imdisplayname": "Alice Analyst",
                "from": "8:orgid:alice-guid",
                "content": "<p>Review <b>Q1 triage</b> &amp; timeline.<br/>See attached.</p><script>alert(1)</script>",
                "messagetype": "RichText/Html",
                "composetime": "2026-01-15T12:30:00.123+02:00",
                "edittime": "2026-01-15T10:35:00Z",
                "properties": {
                    "emotions": [
                        {
                            "key": "like",
                            "users": [
                                {"mri": "8:orgid:bob-guid", "time": 1768473400000_i64}
                            ]
                        }
                    ],
                    "files": "[{\"fileName\":\"triage-report.pdf\",\"fileType\":\"pdf\",\"objectUrl\":\"https://user:pass@contoso.sharepoint.com/sites/sec/triage-report.pdf?token=secret\",\"itemId\":\"item-42\",\"fileSize\":48128}]"
                }
            }
        }
    });

    // 3. JSON-encoded conversation record in `.ldb`.
    let conv_json = serde_json::to_vec(&json!({
        "id": "19:incident-room@thread.v2",
        "type": "Conversation",
        "threadProperties": {
            "topic": "Incident Response Room",
            "threadType": "chat"
        },
        "members": [
            {"mri": "8:orgid:alice-guid", "displayName": "Alice Analyst", "role": "Admin"},
            {"mri": "8:orgid:bob-guid", "displayName": "Bob Responder", "role": "User"}
        ],
        "lastMessageTime": 1768473600000_i64
    }))
    .unwrap();

    // 4. Blink V8-encoded contact record (with non-ASCII UTF-16LE display name).
    let contact_v8 = v8_encode_value(&json!({
        "mri": "8:orgid:alice-guid",
        "displayName": "Alice Analýst",
        "email": "alice@contoso.example",
        "userPrincipalName": "alice@contoso.example",
        "jobTitle": "Senior Incident Responder",
        "tenantId": "tenant-abc-123"
    }));

    // 5. JSON-encoded message in `.ldb` that will later be tombstoned in `.log`!
    let doomed_key = idb_data_key(1, 1, b"doomed-msg");
    let doomed_msg_json = serde_json::to_vec(&json!({
        "id": "1768473100000",
        "conversationId": "19:incident-room@thread.v2",
        "imdisplayname": "Bob Responder",
        "from": "8:orgid:bob-guid",
        "content": "Temporary credential note removed shortly after",
        "messagetype": "Text",
        "originalarrivaltime": 1768473100000_i64
    }))
    .unwrap();

    // 6. Snappy-compressed `.ldb` SSTable.
    let ldb_bytes = build_ldb_table(
        &[
            (meta_rc_k, meta_rc_v, 1, 1),
            (meta_conv_k, meta_conv_v, 2, 1),
            (meta_ppl_k, meta_ppl_v, 3, 1),
            (meta_call_k, meta_call_v, 4, 1),
            (
                idb_data_key(1, 1, b"rc-1"),
                v8_encode_value(&v8_replychain),
                10,
                1,
            ),
            (idb_data_key(1, 2, b"conv-1"), conv_json, 11, 1),
            (idb_data_key(1, 3, b"ppl-1"), contact_v8, 12, 1),
            (doomed_key.clone(), doomed_msg_json, 13, 1),
        ],
        true, // Snappy compressed!
    );
    fs::write(dir.join("000005.ldb"), ldb_bytes).unwrap();

    // 7. WAL `.log` containing:
    //    - A logically deleted Teams message (`isDeleted: true`, `deletetime`)
    //    - A dedicated call-log record (`calls` store)
    //    - An `Event/Call` XML message
    //    - A LevelDB deletion tombstone for `doomed_key` (seq 53 > seq 13)
    let logically_deleted_msg = serde_json::to_vec(&json!({
        "id": "1768473200000",
        "conversationId": "19:incident-room@thread.v2",
        "imdisplayname": "Alice Analyst",
        "from": "8:orgid:alice-guid",
        "content": "",
        "messagetype": "RichText/Html",
        "composetime": "2026-01-15T10:33:20Z",
        "deletetime": "2026-01-15T10:34:00Z",
        "isDeleted": true
    }))
    .unwrap();

    let call_log_v8 = v8_encode_value(&json!({
        "callId": "call-v8-77",
        "conversationId": "19:incident-room@thread.v2",
        "callDirection": "outgoing",
        "callState": "completed",
        "duration": 420,
        "participants": ["8:orgid:alice-guid", "8:orgid:bob-guid"],
        "startTime": "2026-01-15T10:40:00Z"
    }));

    let event_call_json = serde_json::to_vec(&json!({
        "id": "1768473700000",
        "conversationId": "19:incident-room@thread.v2",
        "messagetype": "Event/Call",
        "composetime": "2026-01-15T10:41:40Z",
        "content": "<partlist type=\"ended\" callId=\"call-xml-88\"><part identity=\"8:orgid:alice-guid\"><name>Alice Analyst</name><duration>95</duration></part></partlist>"
    }))
    .unwrap();

    let wal_bytes = build_wal_log(
        50,
        &[
            WalOp::Put(idb_data_key(1, 1, b"del-msg"), logically_deleted_msg),
            WalOp::Put(idb_data_key(1, 4, b"call-77"), call_log_v8),
            WalOp::Put(idb_data_key(1, 1, b"call-88"), event_call_json),
            WalOp::Delete(doomed_key),
        ],
    );
    fs::write(dir.join("000006.log"), wal_bytes).unwrap();

    current_path
}

#[test]
fn parses_synthetic_teams_v2_leveldb_json_and_blink_v8_with_deleted_preservation() {
    let dir = TempDir::new().unwrap();
    let current = create_synthetic_teams_v2_store(dir.path());

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!("C:/Users/Alice/AppData/Local/Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/Default/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/CURRENT"),
    );

    let input = InputMessage {
        input_id: "in-teams-v2".into(),
        object_id: None,
        staged_path: current,
        companions: Vec::new(),
        metadata,
    };

    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, ParseConfig::default(), &cancelled, &mut sink).unwrap();

    assert_eq!(stats.files_scanned, 2);
    assert_eq!(stats.messages, 3);
    assert_eq!(stats.conversations, 1);
    assert_eq!(stats.contacts, 1);
    assert_eq!(stats.calls, 2);
    assert_eq!(stats.attachments, 1);
    assert_eq!(stats.artifacts, 8);
    assert_eq!(stats.warnings, 0);

    // Every emitted artifact must carry common envelope and full provenance.
    for (_, art) in &sink.artifacts {
        assert_eq!(art.category, "communications");
        assert_eq!(art.sensitivity, "private");
        assert_eq!(art.attributes["app"], APP_NAME);
        assert!(art.provenance["memberFile"].as_str().is_some());
        assert!(art.provenance["sequence"].as_u64().is_some());
        assert!(art.provenance["keySha256"].as_str().is_some());
    }

    // Check Blink V8 message: HTML stripped cleanly, script dropped, timestamp normalized, reactions parsed.
    let v8_msg = sink
        .artifacts
        .iter()
        .find(|(_, a)| {
            a.artifact_type == "chat.message" && a.attributes["message_id"] == "1768473000123"
        })
        .map(|(_, a)| a)
        .expect("missing V8 message");
    assert_eq!(v8_msg.timestamp.as_deref(), Some("2026-01-15T10:30:00.123Z"));
    assert_eq!(
        v8_msg.attributes["body_text"],
        "Review Q1 triage & timeline.\nSee attached."
    );
    assert_eq!(v8_msg.attributes["content_format"], "html");
    assert!(v8_msg.attributes["body_html"].as_str().unwrap().contains("<b>Q1 triage</b>"));
    assert_eq!(v8_msg.attributes["edited_at"], "2026-01-15T10:35:00Z");
    assert_eq!(v8_msg.attributes["deleted"], false);
    assert_eq!(v8_msg.attributes["reaction_count"], 1);
    assert_eq!(v8_msg.attributes["attachment_count"], 1);
    assert_eq!(v8_msg.provenance["encoding"], "blink_v8");
    assert_eq!(v8_msg.provenance["store"], "replychains");

    // Check extracted attachment: objectUrl preserved verbatim including userinfo and query string.
    let att = sink
        .artifacts
        .iter()
        .find(|(_, a)| a.artifact_type == "chat.attachment")
        .map(|(_, a)| a)
        .expect("missing attachment");
    assert_eq!(att.attributes["file_name"], "triage-report.pdf");
    assert_eq!(att.attributes["file_type"], "pdf");
    assert_eq!(att.attributes["item_id"], "item-42");
    assert_eq!(att.attributes["file_size"], 48128);
    assert_eq!(
        att.attributes["object_url"],
        "https://user:pass@contoso.sharepoint.com/sites/sec/triage-report.pdf?token=secret"
    );
    assert_eq!(att.attributes["message_id"], "1768473000123");

    // Check logically deleted message marker preservation.
    let logical_del = sink
        .artifacts
        .iter()
        .find(|(_, a)| {
            a.artifact_type == "chat.message" && a.attributes["message_id"] == "1768473200000"
        })
        .map(|(_, a)| a)
        .expect("missing logically deleted message");
    assert_eq!(logical_del.attributes["deleted"], true);
    assert_eq!(logical_del.attributes["deleted_at"], "2026-01-15T10:34:00Z");
    assert_eq!(logical_del.attributes["deletion_source"], "teams_metadata");

    // Check LevelDB tombstone-deleted message recovery and preservation!
    let tomb_del = sink
        .artifacts
        .iter()
        .find(|(_, a)| {
            a.artifact_type == "chat.message" && a.attributes["message_id"] == "1768473100000"
        })
        .map(|(_, a)| a)
        .expect("missing tombstoned message");
    assert_eq!(tomb_del.attributes["deleted"], true);
    assert_eq!(tomb_del.attributes["deletion_source"], "leveldb_tombstone");
    assert_eq!(tomb_del.attributes["tombstone_sequence"], 53);
    assert_eq!(tomb_del.provenance["tombstoned"], true);
    assert_eq!(
        tomb_del.attributes["body_text"],
        "Temporary credential note removed shortly after"
    );

    // Check conversation.
    let conv = sink
        .artifacts
        .iter()
        .find(|(_, a)| a.artifact_type == "chat.conversation")
        .map(|(_, a)| a)
        .expect("missing conversation");
    assert_eq!(conv.attributes["topic"], "Incident Response Room");
    assert_eq!(conv.attributes["member_count"], 2);
    assert_eq!(conv.attributes["last_message_time"], "2026-01-15T10:40:00Z");
    assert_eq!(conv.provenance["store"], "conversations");

    // Check V8 UTF-16LE contact.
    let contact = sink
        .artifacts
        .iter()
        .find(|(_, a)| a.artifact_type == "chat.contact")
        .map(|(_, a)| a)
        .expect("missing contact");
    assert_eq!(contact.attributes["mri"], "8:orgid:alice-guid");
    assert_eq!(contact.attributes["display_name"], "Alice Analýst");
    assert_eq!(contact.attributes["job_title"], "Senior Incident Responder");
    assert_eq!(contact.attributes["tenant_id"], "tenant-abc-123");
    assert_eq!(contact.provenance["store"], "people");

    // Check both calls (V8 call-log and Event/Call XML).
    let v8_call = sink
        .artifacts
        .iter()
        .find(|(_, a)| a.artifact_type == "chat.call" && a.attributes["call_id"] == "call-v8-77")
        .map(|(_, a)| a)
        .expect("missing V8 call");
    assert_eq!(v8_call.attributes["call_direction"], "outgoing");
    assert_eq!(v8_call.attributes["call_state"], "completed");
    assert_eq!(v8_call.attributes["duration_seconds"], 420);
    assert_eq!(v8_call.attributes["participant_count"], 2);

    let xml_call = sink
        .artifacts
        .iter()
        .find(|(_, a)| a.artifact_type == "chat.call" && a.attributes["call_id"] == "call-xml-88")
        .map(|(_, a)| a)
        .expect("missing Event/Call XML");
    assert_eq!(xml_call.attributes["call_state"], "ended");
    assert_eq!(xml_call.attributes["duration_seconds"], 95);
    assert_eq!(xml_call.attributes["participant_count"], 1);
}

#[test]
fn handles_malformed_and_corrupt_leveldb_gracefully_with_warnings() {
    let dir = TempDir::new().unwrap();
    let current = dir.path().join("CURRENT");
    fs::write(&current, "NOT-A-VALID-MANIFEST\n").unwrap();

    // Corrupt .ldb with bad magic
    fs::write(dir.path().join("000001.ldb"), vec![0xAA; 64]).unwrap();

    // Corrupt .log with bad CRC + truncated write batch
    let mut bad_log = Vec::new();
    bad_log.extend_from_slice(&0x1234_5678_u32.to_le_bytes()); // invalid CRC
    bad_log.extend_from_slice(&4_u16.to_le_bytes());
    bad_log.push(1); // FULL
    bad_log.extend_from_slice(&[1, 2, 3, 4]); // too short for 12-byte WriteBatch header
    fs::write(dir.path().join("000002.log"), bad_log).unwrap();

    // Valid companion .log alongside corrupt files should still recover its message!
    let valid_msg = serde_json::to_vec(&json!({
        "id": "m-recovered",
        "conversationId": "19:room@thread.v2",
        "imdisplayname": "Carol",
        "content": "Recovered despite sibling corruption",
        "composetime": "2026-02-01T08:00:00Z"
    }))
    .unwrap();
    fs::write(
        dir.path().join("000003.log"),
        build_wal_log(1, &[WalOp::Put(b"messages:m-recovered".to_vec(), valid_msg)]),
    )
    .unwrap();

    let input = InputMessage {
        input_id: "in-corrupt".into(),
        object_id: None,
        staged_path: current,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, ParseConfig::default(), &cancelled, &mut sink).unwrap();

    assert_eq!(stats.messages, 1);
    assert!(stats.warnings >= 3);
    let codes: Vec<&str> = sink.warnings.iter().map(|(_, w)| w.code.as_str()).collect();
    assert!(codes.contains(&"MALFORMED_CURRENT"));
    assert!(codes.contains(&"UNSUPPORTED_LEVELDB_TABLE"));
    assert!(codes.contains(&"CHECKSUM_MISMATCH"));
    assert!(codes.contains(&"MALFORMED_WRITE_BATCH"));
}

#[cfg(unix)]
#[test]
fn rejects_symlink_in_primary_and_leveldb_directory() {
    use std::os::unix::fs::symlink;

    // 1. Symlinked CURRENT primary
    let dir1 = TempDir::new().unwrap();
    let target = dir1.path().join("real_current");
    fs::write(&target, "MANIFEST-000001\n").unwrap();
    let sym_current = dir1.path().join("CURRENT");
    symlink(&target, &sym_current).unwrap();

    let input1 = InputMessage {
        input_id: "in-sym-primary".into(),
        object_id: None,
        staged_path: sym_current,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let err = parse_input(&input1, ParseConfig::default(), &cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::UnsafeInput(_)));

    // 2. Symlinked sibling .ldb file in same directory
    let dir2 = TempDir::new().unwrap();
    let current2 = dir2.path().join("CURRENT");
    fs::write(&current2, "MANIFEST-000001\n").unwrap();
    let outside = TempDir::new().unwrap();
    let outside_ldb = outside.path().join("outside.ldb");
    fs::write(&outside_ldb, build_ldb_table(&[], false)).unwrap();
    symlink(&outside_ldb, dir2.path().join("000001.ldb")).unwrap();

    let input2 = InputMessage {
        input_id: "in-sym-sibling".into(),
        object_id: None,
        staged_path: current2,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let err2 = parse_input(&input2, ParseConfig::default(), &cancelled, &mut sink).unwrap_err();
    assert!(matches!(err2, PluginError::UnsafeInput(_)));
}

#[test]
fn enforces_cancellation_and_size_and_record_limits() {
    let dir = TempDir::new().unwrap();
    let current = create_synthetic_teams_v2_store(dir.path());
    let input = InputMessage {
        input_id: "in-limits".into(),
        object_id: None,
        staged_path: current,
        companions: Vec::new(),
        metadata: Map::new(),
    };

    // 1. Cancellation
    let cancelled = AtomicBool::new(true);
    let mut sink = CollectingSink::default();
    let err = parse_input(&input, ParseConfig::default(), &cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    // 2. Total byte limit
    let not_cancelled = AtomicBool::new(false);
    let tiny_size_cfg = ParseConfig {
        max_total_bytes: 64,
        ..ParseConfig::default()
    };
    let err = parse_input(&input, tiny_size_cfg, &not_cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::InputSetTooLarge { .. }));

    // 3. Record limit
    let tiny_rec_cfg = ParseConfig {
        max_records: 2,
        ..ParseConfig::default()
    };
    let err = parse_input(&input, tiny_rec_cfg, &not_cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::RecordLimit(2)));
}

#[test]
fn jsonl_protocol_end_to_end_and_error_handling() {
    use std::io::{BufRead, BufReader};

    let dir = TempDir::new().unwrap();
    let current = create_synthetic_teams_v2_store(dir.path());

    let bin = env!("CARGO_BIN_EXE_martyrdom-teams-v2-artifacts");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut read_frame = || -> Value {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).expect("read stdout frame");
        assert!(n > 0, "unexpected EOF from plugin stdout");
        serde_json::from_str::<Value>(&line).expect("valid JSONL frame")
    };

    // 1. Input before start -> PROTOCOL_ERROR
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "pre-start",
            "staged_path": current,
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let f0 = read_frame();
    assert_eq!(f0["type"], "error");
    assert_eq!(f0["code"], "PROTOCOL_ERROR");

    // 2. Invalid config -> INVALID_CONFIG
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad",
            "config": {"maxRecords": 0}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let f1 = read_frame();
    assert_eq!(f1["type"], "error");
    assert_eq!(f1["code"], "INVALID_CONFIG");

    // 3. Valid start -> ready
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-1",
            "config": {"maxRecords": 10000, "maxTotalBytes": 67108864}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let f2 = read_frame();
    assert_eq!(f2["type"], "ready");
    assert_eq!(f2["plugin_version"], "0.1.0");

    // 4. Valid input -> 8 artifact frames + complete frame
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "in-1",
            "staged_path": current,
            "metadata": {
                "source_path": "Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/Default/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/CURRENT"
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut artifact_frames = Vec::new();
    let complete_1 = loop {
        let frame = read_frame();
        if frame["type"] == "complete" {
            break frame;
        }
        if frame["type"] == "artifact" {
            artifact_frames.push(frame);
        }
    };
    assert_eq!(artifact_frames.len(), 8);
    assert_eq!(complete_1["input_id"], "in-1");
    assert_eq!(complete_1["stats"]["artifacts"], 8);
    assert_eq!(complete_1["stats"]["messages"], 3);
    assert_eq!(complete_1["stats"]["conversations"], 1);
    assert_eq!(complete_1["stats"]["contacts"], 1);
    assert_eq!(complete_1["stats"]["calls"], 2);
    assert_eq!(complete_1["stats"]["attachments"], 1);

    // 5. Cancel then another input -> CANCELLED error + complete(cancelled=true)
    writeln!(stdin, "{}", json!({"type": "cancel"})).unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "in-after-cancel",
            "staged_path": current,
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let cancel_err = read_frame();
    assert_eq!(cancel_err["type"], "error");
    assert_eq!(cancel_err["input_id"], "in-after-cancel");
    assert_eq!(cancel_err["code"], "CANCELLED");

    let cancel_complete = read_frame();
    assert_eq!(cancel_complete["type"], "complete");
    assert_eq!(cancel_complete["input_id"], "in-after-cancel");
    assert_eq!(cancel_complete["stats"]["cancelled"], true);

    let status = child.wait().unwrap();
    assert!(status.success());
}
