use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};

use flate2::{Compression, write::GzEncoder};
use martyrdom_live_chat_caches::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::tempdir;

// ---------- Synthetic LevelDB & Chromium Cache Builders ----------

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &b in data {
        crc ^= u32::from(b);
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

fn push_varint32(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn push_varint64(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Build a valid LevelDB `.log` file containing one FULL WriteBatch record.
/// Each item is `(key, Some(value))` for Put or `(key, None)` for Delete tombstone.
fn build_leveldb_log(start_seq: u64, ops: &[(&[u8], Option<&[u8]>)]) -> Vec<u8> {
    let mut batch = Vec::new();
    batch.extend_from_slice(&start_seq.to_le_bytes());
    batch.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for (k, v_opt) in ops {
        match v_opt {
            Some(v) => {
                batch.push(1); // Put
                push_varint32(&mut batch, k.len() as u32);
                batch.extend_from_slice(k);
                push_varint32(&mut batch, v.len() as u32);
                batch.extend_from_slice(v);
            }
            None => {
                batch.push(0); // Delete
                push_varint32(&mut batch, k.len() as u32);
                batch.extend_from_slice(k);
            }
        }
    }
    let mut crc_input = Vec::with_capacity(1 + batch.len());
    crc_input.push(1); // FULL record
    crc_input.extend_from_slice(&batch);
    let checksum = mask_crc32c(crc32c(&crc_input));

    let mut out = Vec::new();
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&(batch.len() as u16).to_le_bytes());
    out.push(1);
    out.extend_from_slice(&batch);
    out
}

/// Minimal Snappy literal-only encoder (valid Snappy raw block for table compression tests).
fn snappy_encode_literals(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_varint32(&mut out, data.len() as u32);
    let mut pos = 0;
    while pos < data.len() {
        let chunk_len = (data.len() - pos).min(60);
        out.push(((chunk_len - 1) as u8) << 2);
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    out
}

fn encode_table_block(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (k, v) in entries {
        push_varint32(&mut block, 0);
        push_varint32(&mut block, k.len() as u32);
        push_varint32(&mut block, v.len() as u32);
        block.extend_from_slice(k);
        block.extend_from_slice(v);
    }
    // Single restart point at 0
    block.extend_from_slice(&0_u32.to_le_bytes());
    block.extend_from_slice(&1_u32.to_le_bytes());
    block
}

fn write_framed_block(out: &mut Vec<u8>, payload: &[u8], snappy: bool) -> (u64, u64) {
    let offset = out.len() as u64;
    let (body, comp_type) = if snappy {
        (snappy_encode_literals(payload), 1_u8)
    } else {
        (payload.to_vec(), 0_u8)
    };
    let size = body.len() as u64;
    let mut crc_buf = Vec::with_capacity(body.len() + 1);
    crc_buf.extend_from_slice(&body);
    crc_buf.push(comp_type);
    let crc = mask_crc32c(crc32c(&crc_buf));

    out.extend_from_slice(&body);
    out.push(comp_type);
    out.extend_from_slice(&crc.to_le_bytes());
    (offset, size)
}

/// Build a valid LevelDB `.ldb` table with optional Snappy block compression.
fn build_leveldb_table(entries: &[(&[u8], &[u8], u64)], snappy: bool) -> Vec<u8> {
    let mut internal_entries: Vec<(Vec<u8>, Vec<u8>)> = entries
        .iter()
        .map(|(k, v, seq)| {
            let mut ikey = k.to_vec();
            let trailer = (seq << 8) | 1; // Put
            ikey.extend_from_slice(&trailer.to_le_bytes());
            (ikey, v.to_vec())
        })
        .collect();
    internal_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut file = Vec::new();
    let data_block = encode_table_block(&internal_entries);
    let (data_off, data_size) = write_framed_block(&mut file, &data_block, snappy);

    let mut handle = Vec::new();
    push_varint64(&mut handle, data_off);
    push_varint64(&mut handle, data_size);

    let last_key = internal_entries
        .last()
        .map(|(k, _)| k.clone())
        .unwrap_or_default();
    let index_block = encode_table_block(&[(last_key, handle)]);
    let (idx_off, idx_size) = write_framed_block(&mut file, &index_block, false);

    let mut footer = vec![0_u8; 48];
    let mut handles = Vec::new();
    // metaindex handle (0, 0)
    push_varint64(&mut handles, 0);
    push_varint64(&mut handles, 0);
    // index handle
    push_varint64(&mut handles, idx_off);
    push_varint64(&mut handles, idx_size);
    footer[..handles.len()].copy_from_slice(&handles);
    let magic: u64 = 0xdb47_7524_8b80_fb57;
    footer[40..48].copy_from_slice(&magic.to_le_bytes());
    file.extend_from_slice(&footer);
    file
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn build_simple_cache_entry(url_key: &str, stream1_body: &[u8], stream0_headers: &[u8]) -> Vec<u8> {
    let initial_magic: u64 = 0xfcfb_6d1b_a772_5c30;
    let final_magic: u64 = 0xf4fa_6f45_970d_41d8;
    let mut out = Vec::new();
    // Header (24 bytes)
    out.extend_from_slice(&initial_magic.to_le_bytes());
    out.extend_from_slice(&5_u32.to_le_bytes()); // version
    out.extend_from_slice(&(url_key.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes()); // key hash
    out.extend_from_slice(&0_u32.to_le_bytes()); // padding
    out.extend_from_slice(url_key.as_bytes());
    // Stream 1 body
    out.extend_from_slice(stream1_body);
    // Stream 1 EOF (24 bytes)
    out.extend_from_slice(&final_magic.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&(stream1_body.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    // Stream 0 HTTP metadata
    out.extend_from_slice(stream0_headers);
    // Stream 0 EOF (24 bytes)
    out.extend_from_slice(&final_magic.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&(stream0_headers.len() as u32).to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out
}

fn build_blockfile_data1_with_external_ref(url_key: &str, external_file_num: u32, body_len: i32) -> Vec<u8> {
    let mut out = vec![0_u8; 8_192 + 256];
    // BlockFileHeader
    out[0..4].copy_from_slice(&0xc104_cac3_u32.to_le_bytes());
    out[4..8].copy_from_slice(&0x0002_0000_u32.to_le_bytes());
    out[12..16].copy_from_slice(&256_i32.to_le_bytes()); // entry_size
    out[16..20].copy_from_slice(&1_i32.to_le_bytes()); // num_entries
    out[20..24].copy_from_slice(&16_i32.to_le_bytes()); // max_entries
    // Allocate block 0 in bitmap at offset 80
    out[80] = 0b0000_0001;

    // EntryStore at offset 8192
    let e = &mut out[8_192..8_192 + 256];
    e[20..24].copy_from_slice(&0_i32.to_le_bytes()); // state = ENTRY_NORMAL
    let chromium_time: u64 = 13_344_473_600_000_000; // 2023-11-14T22:13:20Z
    e[24..32].copy_from_slice(&chromium_time.to_le_bytes());
    e[32..36].copy_from_slice(&(url_key.len() as i32).to_le_bytes());
    e[36..40].copy_from_slice(&0_u32.to_le_bytes()); // inline key
    e[44..48].copy_from_slice(&body_len.to_le_bytes()); // data_size[1]
    let cache_addr: u32 = 0x8000_0000 | (external_file_num & 0x0fff_ffff); // external file f_XXXXXX
    e[60..64].copy_from_slice(&cache_addr.to_le_bytes()); // data_addr[1]
    e[96..96 + url_key.len()].copy_from_slice(url_key.as_bytes());
    e[96 + url_key.len()] = 0;
    out
}

fn make_input(id: &str, staged: PathBuf, companions: Vec<PathBuf>, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path: staged,
        companions,
        metadata,
    }
}

fn ls_key(origin: &str, key: &str) -> Vec<u8> {
    let mut k = Vec::new();
    k.push(b'_');
    k.extend_from_slice(origin.as_bytes());
    k.push(0x00);
    k.push(0x01);
    k.extend_from_slice(key.as_bytes());
    k
}

fn ls_val(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + s.len());
    v.push(0x01);
    v.extend_from_slice(s.as_bytes());
    v
}

// ---------- Tests ----------

#[test]
fn slack_root_state_and_leveldb_preserve_tokens_verbatim() {
    let dir = tempdir().unwrap();
    let slack_storage = dir.path().join("Slack/storage");
    fs::create_dir_all(&slack_storage).unwrap();

    let xoxc_tok = "xoxc-111111111111-222222222222-333333333333-abcdef0123456789";
    let xoxd_tok = "xoxd-SyntheticSlackCookieToken987654321%2Fabc==";
    let root_state_path = slack_storage.join("root-state.json");
    let root_state_json = json!({
        "workspaces": {
            "T01ACME99": {
                "id": "T01ACME99",
                "name": "Acme Incident Response",
                "domain": "acme-ir.slack.com",
                "userId": "U01ALICE1",
                "userName": "alice",
                "email": "alice@acme.example",
                "token": xoxc_tok,
                "cookie": xoxd_tok,
                "lastActive": 1700000000
            }
        },
        "recentWorkspaces": ["T01ACME99", "T02BACKUP"]
    });
    fs::write(&root_state_path, serde_json::to_vec(&root_state_json).unwrap()).unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input(
        "slack-root",
        root_state_path,
        vec![],
        "/Users/alice/Library/Application Support/Slack/storage/root-state.json",
    );
    let stats = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.accounts, 2);

    let acme = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["account_id"] == "U01ALICE1")
        .unwrap();
    assert_eq!(acme.artifact_type, "chat.account");
    assert_eq!(acme.category, "communications");
    assert_eq!(acme.sensitivity, "private");
    assert_eq!(acme.attributes["app"], "Slack");
    assert_eq!(acme.attributes["email"], "alice@acme.example");
    assert_eq!(acme.attributes["has_auth_token"], true);
    assert_eq!(acme.attributes["auth_token"], xoxc_tok);
    assert_eq!(acme.attributes["auth_cookie"], xoxd_tok);
    assert_eq!(acme.timestamp.as_deref(), Some("2023-11-14T22:13:20Z"));

    // Now test Slack IndexedDB LevelDB (.ldb Snappy + .log with tombstone)
    let idb_dir = dir.path().join("Slack/IndexedDB/https_app.slack.com_0.indexeddb.leveldb");
    fs::create_dir_all(&idb_dir).unwrap();
    let current = idb_dir.join("CURRENT");
    fs::write(&current, b"MANIFEST-000001\n").unwrap();

    let channel_json = serde_json::to_vec(&json!({
        "id": "C01IRROOM",
        "name": "incident-42",
        "is_channel": true,
        "is_private": true,
        "team_id": "T01ACME99",
        "num_members": 14,
        "topic": { "value": "Containment triage" },
        "created": 1699900000
    }))
    .unwrap();
    let user_json = serde_json::to_vec(&json!({
        "id": "U01ALICE1",
        "name": "alice",
        "team_id": "T01ACME99",
        "profile": {
            "display_name": "Alice Analyst",
            "email": "alice@acme.example"
        }
    }))
    .unwrap();
    let msg1_json = serde_json::to_vec(&json!({
        "type": "message",
        "client_msg_id": "msg-uuid-001",
        "channel": "C01IRROOM",
        "team": "T01ACME99",
        "user": "U01ALICE1",
        "ts": "1700000000.123456",
        "thread_ts": "1700000000.000100",
        "text": format!("Captured indicator; do not share {xoxc_tok}"),
        "files": [{ "name": "triage-notes.pdf" }]
    }))
    .unwrap();
    let deleted_msg_json = serde_json::to_vec(&json!({
        "type": "message",
        "client_msg_id": "msg-uuid-deleted",
        "channel": "C01IRROOM",
        "user": "U01ALICE1",
        "ts": "1700000010.500000",
        "text": "Retracted message recovered from tombstone"
    }))
    .unwrap();

    let ldb_path = idb_dir.join("000005.ldb");
    let ldb_bytes = build_leveldb_table(
        &[
            (b"chan:C01IRROOM", &channel_json, 1),
            (b"user:U01ALICE1", &user_json, 2),
            (b"msg:1", &msg1_json, 3),
            (b"msg:deleted", &deleted_msg_json, 4),
        ],
        true, // Snappy compressed
    );
    fs::write(&ldb_path, ldb_bytes).unwrap();

    let log_path = idb_dir.join("000006.log");
    let log_bytes = build_leveldb_log(10, &[(b"msg:deleted", None)]); // Delete tombstone
    fs::write(&log_path, log_bytes).unwrap();

    let mut idb_sink = CollectingSink::default();
    let idb_input = make_input(
        "slack-idb",
        current,
        vec![ldb_path, log_path],
        "/Users/alice/Library/Application Support/Slack/IndexedDB/https_app.slack.com_0.indexeddb.leveldb/CURRENT",
    );
    let idb_stats = parse_input(
        &idb_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut idb_sink,
    )
    .unwrap();

    assert_eq!(idb_stats.channels, 1);
    assert_eq!(idb_stats.accounts, 1);
    assert_eq!(idb_stats.messages, 2);

    let msg1 = idb_sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("message_id") == Some(&json!("msg-uuid-001")))
        .unwrap();
    assert_eq!(msg1.timestamp.as_deref(), Some("2023-11-14T22:13:20.123456Z"));
    assert_eq!(msg1.attributes["channel_name"], "incident-42");
    assert_eq!(msg1.attributes["sender_name"], "Alice Analyst");
    assert_eq!(msg1.attributes["thread_id"], "1700000000.000100");
    assert_eq!(msg1.attributes["attachment_names"], json!(["triage-notes.pdf"]));
    assert_eq!(msg1.attributes["is_deleted"], false);
    assert_eq!(
        msg1.attributes["body"],
        format!("Captured indicator; do not share {xoxc_tok}")
    );
    assert!(!msg1.attributes["body"].as_str().unwrap().contains("[REDACTED]"));

    let del_msg = idb_sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("message_id") == Some(&json!("msg-uuid-deleted")))
        .unwrap();
    assert_eq!(del_msg.attributes["is_deleted"], true);
}

#[test]
fn discord_sentry_leveldb_and_gzip_cache_with_snowflake_and_verbatim_tokens() {
    let dir = tempdir().unwrap();

    // 1. Sentry scope_v3.json
    let sentry_dir = dir.path().join("discord/sentry");
    fs::create_dir_all(&sentry_dir).unwrap();
    let scope_path = sentry_dir.join("scope_v3.json");
    fs::write(
        &scope_path,
        serde_json::to_vec(&json!({
            "scope": {
                "user": {
                    "id": "175928847299117063",
                    "username": "bob_ir",
                    "email": "bob@example.org"
                },
                "contexts": {
                    "os": { "name": "Linux", "version": "6.8.0" },
                    "app": { "app_version": "0.0.55", "app_build": "291001" }
                },
                "tags": {
                    "release_channel": "stable",
                    "build_number": "291001"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut scope_sink = CollectingSink::default();
    let scope_input = make_input(
        "discord-sentry",
        scope_path,
        vec![],
        "/home/bob/.config/discord/sentry/scope_v3.json",
    );
    let scope_stats = parse_input(
        &scope_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut scope_sink,
    )
    .unwrap();
    assert_eq!(scope_stats.accounts, 1);
    let acct = &scope_sink.artifacts[0];
    assert_eq!(acct.attributes["app"], "Discord");
    assert_eq!(acct.attributes["username"], "bob_ir");
    assert_eq!(acct.attributes["email"], "bob@example.org");
    assert_eq!(acct.timestamp.as_deref(), Some("2016-04-30T11:18:25.796Z"));
    assert_eq!(acct.attributes["os_metadata"]["name"], "Linux");

    // 2. Discord Local Storage LevelDB with synthetic tokens -> preserved verbatim
    let ldb_dir = dir.path().join("discord/Local Storage/leveldb");
    fs::create_dir_all(&ldb_dir).unwrap();
    let current = ldb_dir.join("CURRENT");
    fs::write(&current, b"MANIFEST-000001\n").unwrap();

    let synthetic_mfa = "mfa.SyntheticSecretDiscordMfaTokenDoNotEmit9876543210";
    let synthetic_std =
        "MTc1OTI4ODQ3Mjk5MTE3MDYz.GhIjKl.SyntheticDiscordHmacDoNotEmit1234567890";

    let tokens_map = json!({ "175928847299117063": synthetic_std }).to_string();
    let selected_ch = json!({
        "_state": {
            "selectedChannelId": "888888888888888888",
            "selectedChannelIds": { "777777777777777777": "888888888888888888" }
        }
    })
    .to_string();
    let guild_store = json!({
        "_state": {
            "guilds": {
                "777777777777777777": {
                    "id": "777777777777777777",
                    "name": "DFIR Analysts",
                    "member_count": 42
                }
            }
        }
    })
    .to_string();
    let user_store = json!({
        "_state": {
            "currentUser": {
                "id": "175928847299117063",
                "username": "bob_ir",
                "global_name": "Bob Investigator",
                "email": "bob@example.org",
                "token": synthetic_mfa
            }
        }
    })
    .to_string();
    let draft_store = json!({
        "_state": {
            "888888888888888888": {
                "0": { "draft": "Draft: escalating ticket #104", "timestamp": 1700000100000_i64 }
            }
        }
    })
    .to_string();

    let k_tok = ls_key("https://discord.com", "token");
    let v_tok = ls_val(&format!("\"{synthetic_mfa}\""));
    let k_toks = ls_key("https://discord.com", "tokens");
    let v_toks = ls_val(&tokens_map);
    let k_uid = ls_key("https://discord.com", "user_id_cache");
    let v_uid = ls_val("\"175928847299117063\"");
    let k_email = ls_key("https://discord.com", "email_cache");
    let v_email = ls_val("\"bob@example.org\"");
    let k_sel = ls_key("https://discord.com", "SelectedChannelStore");
    let v_sel = ls_val(&selected_ch);
    let k_guild = ls_key("https://discord.com", "GuildStore");
    let v_guild = ls_val(&guild_store);
    let k_user = ls_key("https://discord.com", "UserStore");
    let v_user = ls_val(&user_store);
    let k_draft = ls_key("https://discord.com", "DraftStore");
    let v_draft = ls_val(&draft_store);

    let log_bytes = build_leveldb_log(
        1,
        &[
            (&k_tok, Some(&v_tok)),
            (&k_toks, Some(&v_toks)),
            (&k_uid, Some(&v_uid)),
            (&k_email, Some(&v_email)),
            (&k_sel, Some(&v_sel)),
            (&k_guild, Some(&v_guild)),
            (&k_user, Some(&v_user)),
            (&k_draft, Some(&v_draft)),
        ],
    );
    let log_path = ldb_dir.join("000003.log");
    fs::write(&log_path, log_bytes).unwrap();

    let mut ldb_sink = CollectingSink::default();
    let ldb_input = make_input(
        "discord-ldb",
        current,
        vec![log_path],
        "/home/bob/.config/discord/Local Storage/leveldb/CURRENT",
    );
    let ldb_stats = parse_input(
        &ldb_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut ldb_sink,
    )
    .unwrap();

    assert_eq!(ldb_stats.accounts, 1);
    assert!(ldb_stats.channels >= 2);
    assert_eq!(ldb_stats.messages, 1);

    let serialized_ldb = serde_json::to_string(&ldb_sink.artifacts).unwrap();
    assert!(serialized_ldb.contains(synthetic_mfa), "MFA token missing!");
    assert!(serialized_ldb.contains(synthetic_std), "Discord 3-part token missing!");
    assert!(!serialized_ldb.contains("[REDACTED]"));

    let bob_acct = ldb_sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "chat.account")
        .unwrap();
    assert_eq!(bob_acct.attributes["has_auth_token"], true);
    assert_eq!(bob_acct.attributes["auth_token"], synthetic_mfa);
    assert_eq!(bob_acct.attributes["additional_auth_tokens"], json!([synthetic_std]));
    assert_eq!(bob_acct.attributes["account_id"], "175928847299117063");

    let draft_msg = ldb_sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "chat.message")
        .unwrap();
    assert_eq!(draft_msg.attributes["is_draft"], true);
    assert_eq!(draft_msg.attributes["channel_id"], "888888888888888888");
    assert_eq!(draft_msg.attributes["workspace_or_guild"], "DFIR Analysts");

    // 3. Discord Cache_Data/f_000001 (raw HTTP response with gzip body & missing timestamp -> Snowflake!)
    let cache_dir = dir.path().join("discord/Cache/Cache_Data");
    fs::create_dir_all(&cache_dir).unwrap();
    let api_messages = serde_json::to_vec(&json!([
        {
            "id": "175928847299117063",
            "channel_id": "888888888888888888",
            "author": { "id": "111111111111111111", "username": "eve", "global_name": "Eve" },
            "content": "Message without timestamp field relies on Snowflake",
            "attachments": [{ "filename": "dump.pcap" }]
        }
    ]))
    .unwrap();
    let gz_body = gzip_bytes(&api_messages);
    let mut http_resp = Vec::new();
    http_resp.extend_from_slice(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nX-Request-Url: https://discord.com/api/v9/channels/888888888888888888/messages\r\n\r\n",
    );
    http_resp.extend_from_slice(&gz_body);
    let f1_path = cache_dir.join("f_000001");
    fs::write(&f1_path, &http_resp).unwrap();

    let mut f1_sink = CollectingSink::default();
    let f1_input = make_input(
        "discord-cache-f1",
        f1_path,
        vec![],
        "/home/bob/.config/discord/Cache/Cache_Data/f_000001",
    );
    let f1_stats = parse_input(
        &f1_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut f1_sink,
    )
    .unwrap();
    assert_eq!(f1_stats.messages, 1);
    let cached_msg = &f1_sink.artifacts[0];
    assert_eq!(cached_msg.attributes["app"], "Discord");
    assert_eq!(cached_msg.timestamp.as_deref(), Some("2016-04-30T11:18:25.796Z"));
    assert_eq!(cached_msg.attributes["timestamp_source"], "discord_snowflake");
    assert_eq!(cached_msg.attributes["attachment_names"], json!(["dump.pcap"]));

    // 4. Chromium Simple Cache entry (`f_000002`) with gzipped `/api/v9/users/@me`
    let me_json = serde_json::to_vec(&json!({
        "id": "175928847299117063",
        "username": "bob_ir",
        "global_name": "Bob Investigator",
        "email": "bob@example.org",
        "mfa_enabled": true
    }))
    .unwrap();
    let simple_bytes = build_simple_cache_entry(
        "1/0/_dk_https://discord.com https://discord.com https://discord.com/api/v9/users/@me",
        &gzip_bytes(&me_json),
        b"HTTP/1.1 200 OK\0content-encoding: gzip\0date: Tue, 14 Nov 2023 22:13:20 GMT\0",
    );
    let f2_path = cache_dir.join("f_000002");
    fs::write(&f2_path, simple_bytes).unwrap();
    let mut f2_sink = CollectingSink::default();
    let f2_input = make_input(
        "discord-simple-cache",
        f2_path,
        vec![],
        "/home/bob/.config/discord/Cache/Cache_Data/f_000002",
    );
    let f2_stats = parse_input(
        &f2_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut f2_sink,
    )
    .unwrap();
    assert_eq!(f2_stats.accounts, 1);
    assert_eq!(
        f2_sink.artifacts[0].provenance.cache_url.as_deref(),
        Some("https://discord.com/api/v9/users/@me")
    );

    // 5. Chromium Blockfile `data_1` resolving external `f_000003`
    let f3_gz = gzip_bytes(&api_messages);
    let f3_path = cache_dir.join("f_000003");
    fs::write(&f3_path, &f3_gz).unwrap();
    let data1_bytes = build_blockfile_data1_with_external_ref(
        "https://discord.com/api/v9/channels/888888888888888888/messages?limit=50",
        3,
        f3_gz.len() as i32,
    );
    let data1_path = cache_dir.join("data_1");
    fs::write(&data1_path, data1_bytes).unwrap();
    let mut d1_sink = CollectingSink::default();
    let d1_input = make_input(
        "discord-blockfile",
        data1_path,
        vec![f3_path],
        "/home/bob/.config/discord/Cache/Cache_Data/data_1",
    );
    let d1_stats = parse_input(
        &d1_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut d1_sink,
    )
    .unwrap();
    assert_eq!(d1_stats.messages, 1);
    assert_eq!(
        d1_sink.artifacts[0].provenance.cache_url.as_deref(),
        Some("https://discord.com/api/v9/channels/888888888888888888/messages?limit=50")
    );
}

#[test]
fn element_matrix_config_and_leveldb_extract_with_verbatim_tokens() {
    let dir = tempdir().unwrap();

    // 1. Element/config.json
    let el_dir = dir.path().join("Element");
    fs::create_dir_all(&el_dir).unwrap();
    let cfg_path = el_dir.join("config.json");
    fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "default_server_config": {
                "m.homeserver": {
                    "base_url": "https://matrix.example.org",
                    "server_name": "example.org"
                }
            },
            "brand": "Element"
        }))
        .unwrap(),
    )
    .unwrap();

    let mut cfg_sink = CollectingSink::default();
    let cfg_input = make_input(
        "element-cfg",
        cfg_path,
        vec![],
        "/home/alice/.config/Element/config.json",
    );
    let cfg_stats = parse_input(
        &cfg_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut cfg_sink,
    )
    .unwrap();
    assert_eq!(cfg_stats.accounts, 1);
    assert_eq!(cfg_sink.artifacts[0].attributes["app"], "Element");
    assert_eq!(
        cfg_sink.artifacts[0].attributes["workspace_or_homeserver"],
        "https://matrix.example.org"
    );

    // 2. Element LevelDB (Local Storage + IndexedDB events) with mx_access_token & mx_refresh_token
    let ldb_dir = el_dir.join("Local Storage/leveldb");
    fs::create_dir_all(&ldb_dir).unwrap();
    let current = ldb_dir.join("CURRENT");
    fs::write(&current, b"MANIFEST-000001\n").unwrap();

    let mx_access = "syt_YWxpY2U_SyntheticMatrixAccessTokenLeakTest123456";
    let mx_refresh = "syr_YWxpY2U_SyntheticMatrixRefreshTokenLeakTest654321";

    let sync_payload = json!({
        "rooms": {
            "join": {
                "!ops:example.org": {
                    "summary": { "m.joined_member_count": 7 },
                    "state": {
                        "events": [
                            {
                                "type": "m.room.name",
                                "room_id": "!ops:example.org",
                                "origin_server_ts": 1700000000000_i64,
                                "content": { "name": "SOC Operations" }
                            },
                            {
                                "type": "m.room.topic",
                                "room_id": "!ops:example.org",
                                "content": { "topic": "24/7 Incident Triage" }
                            },
                            {
                                "type": "m.room.member",
                                "event_id": "$mem001",
                                "room_id": "!ops:example.org",
                                "sender": "@alice:example.org",
                                "state_key": "@alice:example.org",
                                "origin_server_ts": 1700000001000_i64,
                                "content": { "membership": "join", "displayname": "Alice Matrix" }
                            }
                        ]
                    },
                    "timeline": {
                        "events": [
                            {
                                "type": "m.room.message",
                                "event_id": "$ev001",
                                "room_id": "!ops:example.org",
                                "sender": "@alice:example.org",
                                "origin_server_ts": 1700000002500_i64,
                                "content": {
                                    "msgtype": "m.text",
                                    "body": "Containment complete; rotating credentials",
                                    "m.relates_to": {
                                        "rel_type": "m.thread",
                                        "event_id": "$root001"
                                    }
                                }
                            }
                        ]
                    }
                }
            }
        }
    })
    .to_string();

    let draft_json = json!({ "parts": [{ "type": "plain", "text": "Unsent Matrix draft" }] }).to_string();

    let k_uid = ls_key("vector://vector", "mx_user_id");
    let v_uid = ls_val("@alice:example.org");
    let k_dev = ls_key("vector://vector", "mx_device_id");
    let v_dev = ls_val("DEVICEXYZ1");
    let k_hs = ls_key("vector://vector", "mx_hs_url");
    let v_hs = ls_val("https://matrix.example.org");
    let k_acc = ls_key("vector://vector", "mx_access_token");
    let v_acc = ls_val(mx_access);
    let k_ref = ls_key("vector://vector", "mx_refresh_token");
    let v_ref = ls_val(mx_refresh);
    let k_sync = ls_key("vector://vector", "sync_cache");
    let v_sync = ls_val(&sync_payload);
    let k_draft = ls_key("vector://vector", "mx_cstate_!ops:example.org");
    let v_draft = ls_val(&draft_json);

    let log_bytes = build_leveldb_log(
        1,
        &[
            (&k_uid, Some(&v_uid)),
            (&k_dev, Some(&v_dev)),
            (&k_hs, Some(&v_hs)),
            (&k_acc, Some(&v_acc)),
            (&k_ref, Some(&v_ref)),
            (&k_sync, Some(&v_sync)),
            (&k_draft, Some(&v_draft)),
        ],
    );
    let log_path = ldb_dir.join("000001.log");
    fs::write(&log_path, log_bytes).unwrap();

    let mut el_sink = CollectingSink::default();
    let el_input = make_input(
        "element-ldb",
        current,
        vec![log_path],
        "/home/alice/.config/Element/Local Storage/leveldb/CURRENT",
    );
    let el_stats = parse_input(
        &el_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut el_sink,
    )
    .unwrap();

    assert_eq!(el_stats.accounts, 1);
    assert_eq!(el_stats.channels, 1);
    assert_eq!(el_stats.messages, 3); // m.room.message + m.room.member + draft

    let serialized = serde_json::to_string(&el_sink.artifacts).unwrap();
    assert!(serialized.contains(mx_access), "mx_access_token missing!");
    assert!(serialized.contains(mx_refresh), "mx_refresh_token missing!");
    assert!(!serialized.contains("[REDACTED]"));

    let acct = el_sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "chat.account")
        .unwrap();
    assert_eq!(acct.attributes["account_id"], "@alice:example.org");
    assert_eq!(acct.attributes["device_id"], "DEVICEXYZ1");
    assert_eq!(acct.attributes["has_auth_token"], true);
    assert_eq!(acct.attributes["auth_token"], mx_access);
    assert_eq!(acct.attributes["refresh_token"], mx_refresh);

    let room = el_sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "chat.channel")
        .unwrap();
    assert_eq!(room.attributes["channel_id"], "!ops:example.org");
    assert_eq!(room.attributes["channel_name"], "SOC Operations");
    assert_eq!(room.attributes["topic"], "24/7 Incident Triage");
    assert_eq!(room.attributes["member_count"], 7);

    let msg = el_sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("message_id") == Some(&json!("$ev001")))
        .unwrap();
    assert_eq!(msg.timestamp.as_deref(), Some("2023-11-14T22:13:22.500Z"));
    assert_eq!(msg.attributes["sender_name"], "Alice Matrix");
    assert_eq!(msg.attributes["channel_name"], "SOC Operations");
    assert_eq!(msg.attributes["thread_id"], "$root001");
    assert_eq!(msg.attributes["msgtype"], "m.text");
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_on_primary_and_leveldb_companions() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let target = dir.path().join("real-root-state.json");
    fs::write(&target, b"{\"workspaces\":{}}").unwrap();
    let link = dir.path().join("root-state.json");
    symlink(&target, &link).unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input("sym-primary", link, vec![], "/tmp/root-state.json");
    let err = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput));

    // Symlink on LevelDB companion
    let ldb_dir = dir.path().join("ldb");
    fs::create_dir_all(&ldb_dir).unwrap();
    let current = ldb_dir.join("CURRENT");
    fs::write(&current, b"MANIFEST-000001\n").unwrap();
    let real_log = dir.path().join("outside.log");
    fs::write(&real_log, build_leveldb_log(1, &[])).unwrap();
    let sym_log = ldb_dir.join("000001.log");
    symlink(&real_log, &sym_log).unwrap();

    let input2 = make_input("sym-comp", current, vec![sym_log], "/tmp/Slack/IndexedDB/CURRENT");
    let err2 = parse_input(
        &input2,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err2, PluginError::UnsupportedInput));
}

#[test]
fn cancellation_and_config_allowlist_are_enforced() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("root-state.json");
    fs::write(&p, b"{\"workspaces\":{}}").unwrap();

    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let input = make_input("cancel-test", p, vec![], "/tmp/root-state.json");
    let err = parse_input(&input, &ParseConfig::default(), cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    // Strict start.config allowlist
    assert!(ParseConfig::from_json(&json!({"unknownOption": 123})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxMessageBytes": 0})).is_err());
    assert!(ParseConfig::from_json(&json!({"maxMessageBytes": 32768})).is_err());
    let valid = ParseConfig::from_json(&json!({
        "maxFileBytes": 1048576,
        "maxLevelDbTotalBytes": 4194304,
        "maxRecords": 500,
        "maxMessageBytes": 4096
    }))
    .unwrap();
    assert_eq!(valid.max_message_bytes, 4096);
}

#[test]
fn subprocess_protocol_jsonl_end_to_end_and_verbatim_tokens() {
    let bin = Path::new(env!("CARGO_BIN_EXE_martyrdom-live-chat-caches"));
    let dir = tempdir().unwrap();

    // Fixture 1: Slack root-state.json with xoxc token
    let slack_tok = "xoxc-999999999999-888888888888-777777777777-deadbeefcafebabe";
    let root_state = dir.path().join("root-state.json");
    fs::write(
        &root_state,
        serde_json::to_vec(&json!({
            "workspaces": {
                "T99CORP": {
                    "id": "T99CORP",
                    "name": "Corp",
                    "userId": "U99CAROL",
                    "email": "carol@corp.example",
                    "token": slack_tok
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Fixture 2: Discord Cache_Data/f_000010 gzipped messages
    let f_cache = dir.path().join("f_000010");
    let gz = gzip_bytes(
        &serde_json::to_vec(&json!([
            {
                "id": "175928847299117063",
                "channel_id": "999999999999999999",
                "author": { "id": "222222222222222222", "username": "carol" },
                "content": "Subprocess gzip test"
            }
        ]))
        .unwrap(),
    );
    fs::write(&f_cache, gz).unwrap();

    // Fixture 3: Element LevelDB with mx_access_token
    let el_dir = dir.path().join("el_ldb");
    fs::create_dir_all(&el_dir).unwrap();
    let el_current = el_dir.join("CURRENT");
    fs::write(&el_current, b"MANIFEST-000001\n").unwrap();
    let mx_tok = "syt_Y2Fyb2w_SubprocessMatrixTokenNeverLeak1234567890";
    let k_u = ls_key("vector://vector", "mx_user_id");
    let v_u = ls_val("@carol:corp.example");
    let k_t = ls_key("vector://vector", "mx_access_token");
    let v_t = ls_val(mx_tok);
    let el_log = el_dir.join("000001.log");
    fs::write(
        &el_log,
        build_leveldb_log(1, &[(&k_u, Some(&v_u)), (&k_t, Some(&v_t))]),
    )
    .unwrap();

    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut frames: Vec<Value> = Vec::new();
    let mut raw_stdout = String::new();

    let mut read_until = |target_type: &str, target_input: Option<&str>| -> Value {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF waiting for {target_type}");
            raw_stdout.push_str(&line);
            let frame: Value = serde_json::from_str(&line).unwrap();
            let matched = frame["type"] == target_type
                && target_input.is_none_or(|id| frame["input_id"] == id);
            frames.push(frame.clone());
            if matched {
                return frame;
            }
        }
    };

    // 1. Send invalid start config first to verify strict allowlist over JSONL protocol
    writeln!(
        stdin,
        "{}",
        serde_json::to_string(&json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad",
            "config": { "forbiddenKey": true }
        }))
        .unwrap()
    )
    .unwrap();
    stdin.flush().unwrap();
    let bad_cfg_frame = read_until("error", None);
    assert_eq!(bad_cfg_frame["code"], "INVALID_CONFIG");

    // 2. Valid start + 3 live chat inputs (Slack, Discord gzip cache, Element LevelDB)
    for cmd in [
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-test-1",
            "config": { "maxMessageBytes": 8192 }
        }),
        json!({
            "type": "input",
            "input_id": "in-slack",
            "staged_path": root_state,
            "companions": [],
            "metadata": { "source_path": "/Slack/storage/root-state.json" }
        }),
        json!({
            "type": "input",
            "input_id": "in-discord-cache",
            "staged_path": f_cache,
            "companions": [],
            "metadata": { "source_path": "/discord/Cache/Cache_Data/f_000010" }
        }),
        json!({
            "type": "input",
            "input_id": "in-element",
            "staged_path": el_current,
            "companions": [el_log],
            "metadata": { "source_path": "/Element/Local Storage/leveldb/CURRENT" }
        }),
    ] {
        writeln!(stdin, "{}", serde_json::to_string(&cmd).unwrap()).unwrap();
    }
    stdin.flush().unwrap();
    read_until("complete", Some("in-element"));

    // 3. Now send cancel + subsequent input + finish
    for cmd in [
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "in-after-cancel",
            "staged_path": root_state,
            "companions": [],
            "metadata": {}
        }),
        json!({ "type": "finish" }),
    ] {
        writeln!(stdin, "{}", serde_json::to_string(&cmd).unwrap()).unwrap();
    }
    stdin.flush().unwrap();
    drop(stdin);

    read_until("complete", Some("in-after-cancel"));

    let mut stderr_str = String::new();
    child.stderr.take().unwrap().read_to_string(&mut stderr_str).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "worker exited with error: {status:?}");

    // Assert extracted tokens are preserved verbatim in stdout artifacts and never printed to stderr
    assert!(raw_stdout.contains(slack_tok), "Slack token missing on stdout!");
    assert!(raw_stdout.contains(mx_tok), "Matrix token missing on stdout!");
    assert!(!raw_stdout.contains("[REDACTED]"));
    assert!(!stderr_str.contains(slack_tok), "Slack token printed on stderr!");
    assert!(!stderr_str.contains(mx_tok), "Matrix token printed on stderr!");

    assert!(frames.iter().any(|f| f["type"] == "ready" && f["plugin_version"] == "0.1.0"));

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);
    assert!(artifacts.iter().any(|f| {
        f["input_id"] == "in-slack"
            && f["artifact"]["type"] == "chat.account"
            && f["artifact"]["attributes"]["has_auth_token"] == true
            && f["artifact"]["attributes"]["auth_token"] == slack_tok
    }));
    assert!(artifacts.iter().any(|f| {
        f["input_id"] == "in-discord-cache"
            && f["artifact"]["type"] == "chat.message"
            && f["artifact"]["timestamp"] == "2016-04-30T11:18:25.796Z"
    }));
    assert!(artifacts.iter().any(|f| {
        f["input_id"] == "in-element"
            && f["artifact"]["type"] == "chat.account"
            && f["artifact"]["attributes"]["account_id"] == "@carol:corp.example"
            && f["artifact"]["attributes"]["has_auth_token"] == true
            && f["artifact"]["attributes"]["auth_token"] == mx_tok
    }));

    // Verify cancel frame caused in-after-cancel to report CANCELLED + stats.cancelled == true
    assert!(frames.iter().any(|f| {
        f["type"] == "error" && f["input_id"] == "in-after-cancel" && f["code"] == "CANCELLED"
    }));
    assert!(frames.iter().any(|f| {
        f["type"] == "complete"
            && f["input_id"] == "in-after-cancel"
            && f["stats"]["cancelled"] == true
    }));
}
