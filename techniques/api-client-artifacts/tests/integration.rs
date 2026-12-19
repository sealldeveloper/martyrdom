use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_api_client_artifacts::{
    CollectingSink, InputMessage, PLUGIN_ID, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn make_input(id: &str, staged: PathBuf, source_path: &str, companions: Vec<PathBuf>) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path: staged,
        companions,
        metadata,
    }
}

fn assert_no_secrets_in_requests(artifacts: &[martyrdom_api_client_artifacts::Artifact], secrets: &[&str]) {
    for art in artifacts {
        if art.artifact_type == "dev.api_request" {
            assert_eq!(art.category, "developer");
            assert_eq!(art.sensitivity, "private");
            let serialized = serde_json::to_string(art).unwrap();
            for secret in secrets {
                assert!(
                    !serialized.contains(secret),
                    "secret `{secret}` leaked into dev.api_request: {serialized}"
                );
            }
        }
    }
}

#[test]
fn postman_backup_extracts_requests_environments_and_classifies_secrets() {
    let dir = TempDir::new().unwrap();
    let backup_path = dir.path().join("backup-2025-05-01T12-00-00.json");
    let backup = json!({
        "version": 1,
        "collections": [
            {
                "id": "col-1",
                "name": "Payments API",
                "requests": [
                    {
                        "id": "req-1",
                        "name": "Create Charge",
                        "method": "POST",
                        "url": "https://svc:urlPass99@api.payments.example/v1/charges?api_key=qry_secret_777&currency=usd",
                        "headers": "Content-Type: application/json\nAuthorization: Bearer pm_bearer_live_abc123\nX-API-Key: pm_xapikey_xyz789\nCookie: sid=pm_cookie_sess_456\n",
                        "createdAt": "2025-04-20T08:00:00Z",
                        "updatedAt": "2025-05-01T10:15:30Z"
                    },
                    {
                        "id": "req-2",
                        "name": "Health Check",
                        "method": "GET",
                        "url": "https://api.payments.example/health",
                        "headers": "Accept: application/json\nAuthorization: Bearer {{env_token}}\n"
                    }
                ]
            }
        ],
        "environments": [
            {
                "id": "env-1",
                "name": "Production",
                "timestamp": 1700000000000_i64,
                "values": [
                    { "key": "base_url", "value": "https://api.payments.example", "type": "default", "enabled": true },
                    { "key": "STRIPE_SECRET_KEY", "value": "sk_live_pm_env_secret_111", "type": "secret", "enabled": true },
                    { "key": "admin_password", "value": "EnvPass!2025", "type": "default", "enabled": true },
                    { "key": "custom_opaque", "value": "typed_secret_val_222", "type": "secret", "enabled": true }
                ]
            }
        ]
    });
    std::fs::write(&backup_path, serde_json::to_vec_pretty(&backup).unwrap()).unwrap();

    let input = make_input(
        "in-pm-backup",
        backup_path,
        "/Users/alice/Library/Application Support/Postman/backup-2025-05-01T12-00-00.json",
        Vec::new(),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.requests, 3); // 2 requests + 1 environment metadata
    assert_eq!(stats.credentials, 8); // url_credential, query_secret, bearer, x-api-key, cookie, + 3 env secrets

    let non_url_secrets = [
        "pm_bearer_live_abc123",
        "pm_xapikey_xyz789",
        "pm_cookie_sess_456",
        "sk_live_pm_env_secret_111",
        "EnvPass!2025",
        "typed_secret_val_222",
    ];
    assert_no_secrets_in_requests(&sink.artifacts, &non_url_secrets);

    let charge_req = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "dev.api_request" && a.attributes["name"] == "Create Charge")
        .unwrap();
    assert_eq!(charge_req.attributes["client"], "Postman");
    assert_eq!(charge_req.attributes["method"], "POST");
    assert_eq!(
        charge_req.attributes["url"],
        "https://svc:urlPass99@api.payments.example/v1/charges?api_key=qry_secret_777&currency=usd"
    );
    assert_eq!(charge_req.attributes["url_host"], "api.payments.example");
    assert_eq!(charge_req.attributes["has_credentials"], true);
    assert_eq!(charge_req.attributes["auth_type"], "bearer");
    assert_eq!(
        charge_req.timestamp.as_deref(),
        Some("2025-05-01T10:15:30Z")
    );
    assert_eq!(charge_req.provenance.parser, PLUGIN_ID);
    assert_eq!(charge_req.provenance.sha256.len(), 64);

    // Health Check used a {{env_token}} placeholder so has_credentials is false.
    let health_req = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "dev.api_request" && a.attributes["name"] == "Health Check")
        .unwrap();
    assert_eq!(health_req.attributes["has_credentials"], false);
    assert_eq!(health_req.attributes["auth_type"], "bearer");

    // Verify all credentials have sensitivity: "secret" and secret_fields: ["secret"].
    let cred_arts: Vec<_> = sink
        .artifacts
        .iter()
        .filter(|a| a.artifact_type == "app.credential")
        .collect();
    assert_eq!(cred_arts.len(), 8);
    for c in &cred_arts {
        assert_eq!(c.category, "credential-access");
        assert_eq!(c.sensitivity, "secret");
        assert_eq!(c.attributes["secret_fields"], json!(["secret"]));
        assert_eq!(c.attributes["client"], "Postman");
    }
    assert!(cred_arts.iter().any(|c| {
        c.attributes["credential_kind"] == "url_credential"
            && c.attributes["username"] == "svc"
            && c.attributes["secret"] == "urlPass99"
            && c.attributes["target_url"]
                == "https://svc:urlPass99@api.payments.example/v1/charges?api_key=qry_secret_777&currency=usd"
    }));
    assert!(cred_arts.iter().any(|c| {
        c.attributes["credential_kind"] == "query_secret"
            && c.attributes["key_name"] == "api_key"
            && c.attributes["secret"] == "qry_secret_777"
    }));
    assert!(cred_arts.iter().any(|c| {
        c.attributes["credential_kind"] == "env_secret"
            && c.attributes["key_name"] == "STRIPE_SECRET_KEY"
            && c.attributes["secret"] == "sk_live_pm_env_secret_111"
    }));
}

#[test]
fn postman_exported_collection_and_environment_parse_cleanly() {
    let dir = TempDir::new().unwrap();
    let coll_path = dir.path().join("internal.postman_collection.json");
    let coll = json!({
        "info": {
            "_postman_id": "abc-123",
            "name": "Internal Admin",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
        },
        "auth": {
            "type": "bearer",
            "bearer": [{ "key": "token", "value": "coll_inherited_bearer_999", "type": "string" }]
        },
        "item": [
            {
                "name": "Users Folder",
                "item": [
                    {
                        "name": "List Users",
                        "request": {
                            "method": "GET",
                            "header": [{ "key": "Accept", "value": "application/json" }],
                            "url": {
                                "raw": "https://admin.internal.local/v2/users",
                                "protocol": "https",
                                "host": ["admin", "internal", "local"],
                                "path": ["v2", "users"]
                            }
                        }
                    },
                    {
                        "name": "Basic Endpoint",
                        "request": {
                            "method": "POST",
                            "auth": {
                                "type": "basic",
                                "basic": [
                                    { "key": "username", "value": "ops_user" },
                                    { "key": "password", "value": "ops_basic_pass_888" }
                                ]
                            },
                            "url": "https://admin.internal.local/v2/rotate"
                        }
                    }
                ]
            }
        ]
    });
    std::fs::write(&coll_path, serde_json::to_vec(&coll).unwrap()).unwrap();

    let input = make_input(
        "in-pm-coll",
        coll_path,
        "/home/bob/Postman/internal.postman_collection.json",
        Vec::new(),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.requests, 2);
    assert_eq!(stats.credentials, 2);
    assert_no_secrets_in_requests(
        &sink.artifacts,
        &["coll_inherited_bearer_999", "ops_basic_pass_888"],
    );

    let basic_cred = sink
        .artifacts
        .iter()
        .find(|a| {
            a.artifact_type == "app.credential" && a.attributes["credential_kind"] == "basic_auth"
        })
        .unwrap();
    assert_eq!(basic_cred.attributes["username"], "ops_user");
    assert_eq!(basic_cred.attributes["secret"], "ops_basic_pass_888");

    // Exported environment JSON
    let env_path = dir.path().join("staging.postman_environment.json");
    let env = json!({
        "id": "env-stg",
        "name": "Staging",
        "_postman_variable_scope": "environment",
        "_postman_exported_at": "2025-06-01T00:00:00.000Z",
        "values": [
            { "key": "region", "value": "us-east-1", "type": "default" },
            { "key": "oauth_refresh_token", "value": "rt_staging_secret_555", "type": "default" }
        ]
    });
    std::fs::write(&env_path, serde_json::to_vec(&env).unwrap()).unwrap();
    let env_input = make_input(
        "in-pm-env",
        env_path,
        "/home/bob/Postman/staging.postman_environment.json",
        Vec::new(),
    );
    let mut env_sink = CollectingSink::default();
    let env_stats = parse_input(
        &env_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut env_sink,
    )
    .unwrap();
    assert_eq!(env_stats.requests, 1);
    assert_eq!(env_stats.credentials, 1);
    assert_no_secrets_in_requests(&env_sink.artifacts, &["rt_staging_secret_555"]);
}

/// Build a valid LevelDB SSTable (`.ldb`) with a Snappy-compressed data block.
fn build_snappy_ldb(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let data_block = encode_leveldb_block(entries);
    let compressed_data = snappy_compress_literals(&data_block);
    let mut file = Vec::new();

    // Write data block (compression = 1 = Snappy)
    let data_offset = file.len() as u64;
    let data_size = compressed_data.len() as u64;
    write_table_block(&mut file, &compressed_data, 1);

    // Empty metaindex block (compression = 0)
    let meta_block = encode_leveldb_block(&[]);
    let meta_offset = file.len() as u64;
    let meta_size = meta_block.len() as u64;
    write_table_block(&mut file, &meta_block, 0);

    // Index block pointing to data block
    let mut handle = Vec::new();
    encode_varint64(data_offset, &mut handle);
    encode_varint64(data_size, &mut handle);
    let index_block = encode_leveldb_block(&[(b"z", &handle)]);
    let idx_offset = file.len() as u64;
    let idx_size = index_block.len() as u64;
    write_table_block(&mut file, &index_block, 0);

    // 48-byte footer
    let mut footer = Vec::new();
    encode_varint64(meta_offset, &mut footer);
    encode_varint64(meta_size, &mut footer);
    encode_varint64(idx_offset, &mut footer);
    encode_varint64(idx_size, &mut footer);
    footer.resize(40, 0);
    footer.extend_from_slice(&0xdb47_7524_8b80_fb57_u64.to_le_bytes());
    file.extend_from_slice(&footer);
    file
}

fn encode_leveldb_block(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in entries {
        encode_varint64(0, &mut out);
        encode_varint64(k.len() as u64, &mut out);
        encode_varint64(v.len() as u64, &mut out);
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    // Single restart point at offset 0
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&1_u32.to_le_bytes());
    out
}

fn snappy_compress_literals(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint64(input.len() as u64, &mut out);
    let mut offset = 0;
    while offset < input.len() {
        let chunk_len = (input.len() - offset).min(60);
        let tag = ((chunk_len - 1) as u8) << 2;
        out.push(tag);
        out.extend_from_slice(&input[offset..offset + chunk_len]);
        offset += chunk_len;
    }
    out
}

fn write_table_block(file: &mut Vec<u8>, payload: &[u8], compression: u8) {
    file.extend_from_slice(payload);
    file.push(compression);
    let mut crc_buf = Vec::with_capacity(payload.len() + 1);
    crc_buf.extend_from_slice(payload);
    crc_buf.push(compression);
    let masked = mask_crc32c_test(crc32c_test(&crc_buf));
    file.extend_from_slice(&masked.to_le_bytes());
}

fn build_leveldb_log_put(seq: u64, key: &[u8], val: &[u8]) -> Vec<u8> {
    let mut batch = Vec::new();
    batch.extend_from_slice(&seq.to_le_bytes());
    batch.extend_from_slice(&1_u32.to_le_bytes());
    batch.push(1); // Put
    encode_varint64(key.len() as u64, &mut batch);
    batch.extend_from_slice(key);
    encode_varint64(val.len() as u64, &mut batch);
    batch.extend_from_slice(val);

    let record_type = 1_u8; // FULL
    let mut crc_in = Vec::with_capacity(1 + batch.len());
    crc_in.push(record_type);
    crc_in.extend_from_slice(&batch);
    let crc = mask_crc32c_test(crc32c_test(&crc_in));

    let mut rec = Vec::new();
    rec.extend_from_slice(&crc.to_le_bytes());
    rec.extend_from_slice(&(batch.len() as u16).to_le_bytes());
    rec.push(record_type);
    rec.extend_from_slice(&batch);
    rec
}

fn encode_varint64(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn crc32c_test(data: &[u8]) -> u32 {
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

fn mask_crc32c_test(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xa282_ead8)
}

#[test]
fn postman_indexeddb_leveldb_snappy_ldb_and_log_extract_requests_and_secrets() {
    let dir = TempDir::new().unwrap();
    let current = dir.path().join("CURRENT");
    std::fs::write(&current, b"MANIFEST-000001\n").unwrap();

    // 1. Snappy-compressed `.ldb` SSTable entry with a Postman request JSON
    let mut internal_key = b"idb_req_1".to_vec();
    let trailer = (10_u64 << 8) | 1_u64; // seq 10, type Put
    internal_key.extend_from_slice(&trailer.to_le_bytes());
    let req_json = serde_json::to_vec(&json!({
        "name": "IndexedDB Deploy Hook",
        "method": "POST",
        "url": "https://deploy.example.org/v1/trigger",
        "headers": "Authorization: Bearer idb_snappy_token_42\n"
    }))
    .unwrap();
    let ldb_bytes = build_snappy_ldb(&[(&internal_key, &req_json)]);
    let ldb_path = dir.path().join("000005.ldb");
    std::fs::write(&ldb_path, &ldb_bytes).unwrap();

    // 2. `.log` WAL entry with binary V8 prefix wrapping an embedded Postman environment JSON
    let mut v8_wrapped = vec![0xff, 0x0d, 0x5c, 0x01];
    v8_wrapped.extend_from_slice(
        &serde_json::to_vec(&json!({
            "name": "IDB Env",
            "values": [
                { "key": "github_token", "value": "ghp_idb_log_secret_987654321", "type": "secret" }
            ]
        }))
        .unwrap(),
    );
    v8_wrapped.extend_from_slice(&[0x00, 0x00]);
    let log_bytes = build_leveldb_log_put(20, b"idb_env_1", &v8_wrapped);
    let log_path = dir.path().join("000006.log");
    std::fs::write(&log_path, &log_bytes).unwrap();

    let input = make_input(
        "in-pm-idb",
        current,
        "/Users/alice/AppData/Roaming/Postman/IndexedDB/file__0.indexeddb.leveldb/CURRENT",
        vec![ldb_path, log_path],
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.requests, 2);
    assert_eq!(stats.credentials, 2);
    assert_no_secrets_in_requests(
        &sink.artifacts,
        &["idb_snappy_token_42", "ghp_idb_log_secret_987654321"],
    );
    assert!(sink.artifacts.iter().any(|a| {
        a.artifact_type == "app.credential"
            && a.attributes["secret"] == "idb_snappy_token_42"
            && a.attributes["storage_format"] == "postman_indexeddb_leveldb"
    }));
    assert!(sink.artifacts.iter().any(|a| {
        a.artifact_type == "app.credential"
            && a.attributes["secret"] == "ghp_idb_log_secret_987654321"
            && a.attributes["key_name"] == "github_token"
    }));
}

#[test]
fn insomnia_request_environment_and_workspace_nedb_parse_correctly() {
    let dir = TempDir::new().unwrap();

    // 1. insomnia.Request.db (with bearer, basic, apikey, update & tombstone)
    let req_db = dir.path().join("insomnia.Request.db");
    let lines = [
        json!({
            "_id": "req_1",
            "type": "Request",
            "parentId": "wrk_1",
            "name": "Get Orders",
            "method": "GET",
            "url": "https://shop.example.com/api/orders",
            "headers": [
                { "name": "Accept", "value": "application/json" },
                { "name": "Cookie", "value": "session=ins_cookie_val_111" }
            ],
            "authentication": {
                "type": "bearer",
                "token": "ins_bearer_tok_222"
            },
            "created": 1700000000000_i64,
            "modified": 1700003600000_i64
        })
        .to_string(),
        json!({
            "_id": "req_2",
            "type": "Request",
            "parentId": "wrk_1",
            "name": "Sync Inventory",
            "method": "PUT",
            "url": "https://shop.example.com/api/inventory",
            "headers": [],
            "authentication": {
                "type": "basic",
                "username": "sync_bot",
                "password": "ins_basic_pw_333"
            },
            "created": 1700000000000_i64,
            "modified": 1700007200000_i64
        })
        .to_string(),
        json!({
            "_id": "req_3",
            "type": "Request",
            "parentId": "wrk_1",
            "name": "Legacy Metrics",
            "method": "POST",
            "url": "https://metrics.example.com/ingest",
            "headers": [],
            "authentication": {
                "type": "apikey",
                "key": "X-Metrics-Key",
                "value": "ins_apikey_444",
                "addTo": "header"
            },
            "created": 1700000000000_i64,
            "modified": 1700009000000_i64
        })
        .to_string(),
        json!({ "_id": "req_3", "$$deleted": true }).to_string(),
    ];
    std::fs::write(&req_db, lines.join("\n")).unwrap();

    let req_input = make_input(
        "in-ins-req",
        req_db,
        "/home/alice/.config/Insomnia/insomnia.Request.db",
        Vec::new(),
    );
    let mut req_sink = CollectingSink::default();
    let req_stats = parse_input(
        &req_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut req_sink,
    )
    .unwrap();
    assert_eq!(req_stats.requests, 3);
    assert_eq!(req_stats.credentials, 4); // cookie + bearer + basic + apikey
    assert_no_secrets_in_requests(
        &req_sink.artifacts,
        &[
            "ins_cookie_val_111",
            "ins_bearer_tok_222",
            "ins_basic_pw_333",
            "ins_apikey_444",
        ],
    );

    let first_req = req_sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "dev.api_request" && a.attributes["name"] == "Get Orders")
        .unwrap();
    assert_eq!(first_req.attributes["client"], "Insomnia");
    assert_eq!(
        first_req.timestamp.as_deref(),
        Some("2023-11-14T23:13:20Z")
    );
    assert_eq!(first_req.attributes["auth_type"], "bearer");

    // Deleted request is preserved forensically with is_deleted: true.
    let deleted_req = req_sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "dev.api_request" && a.attributes["name"] == "Legacy Metrics")
        .unwrap();
    assert_eq!(deleted_req.attributes["is_deleted"], true);

    // 2. insomnia.Environment.db
    let env_db = dir.path().join("insomnia.Environment.db");
    let env_line = json!({
        "_id": "env_1",
        "type": "Environment",
        "parentId": "wrk_1",
        "name": "Prod Secrets",
        "created": 1700000000000_i64,
        "modified": 1700003600000_i64,
        "data": {
            "base_url": "https://shop.example.com",
            "auth": {
                "api_token": "ins_env_nested_tok_555",
                "client_secret": "ins_env_client_sec_666"
            }
        }
    })
    .to_string();
    std::fs::write(&env_db, env_line).unwrap();

    let env_input = make_input(
        "in-ins-env",
        env_db,
        "/home/alice/.config/Insomnia/insomnia.Environment.db",
        Vec::new(),
    );
    let mut env_sink = CollectingSink::default();
    let env_stats = parse_input(
        &env_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut env_sink,
    )
    .unwrap();
    assert_eq!(env_stats.requests, 1);
    assert_eq!(env_stats.credentials, 2);
    assert_no_secrets_in_requests(
        &env_sink.artifacts,
        &["ins_env_nested_tok_555", "ins_env_client_sec_666"],
    );

    // 3. insomnia.Workspace.db
    let ws_db = dir.path().join("insomnia.Workspace.db");
    let ws_line = json!({
        "_id": "wrk_1",
        "type": "Workspace",
        "name": "Commerce Platform",
        "description": "Production payment & order endpoints",
        "scope": "collection",
        "created": 1700000000000_i64,
        "modified": 1700003600000_i64
    })
    .to_string();
    std::fs::write(&ws_db, ws_line).unwrap();
    let ws_input = make_input(
        "in-ins-ws",
        ws_db,
        "/home/alice/.config/Insomnia/insomnia.Workspace.db",
        Vec::new(),
    );
    let mut ws_sink = CollectingSink::default();
    let ws_stats = parse_input(
        &ws_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut ws_sink,
    )
    .unwrap();
    assert_eq!(ws_stats.requests, 1);
    assert_eq!(ws_stats.credentials, 0);
    assert_eq!(ws_sink.artifacts[0].attributes["record_kind"], "workspace");
    assert_eq!(ws_sink.artifacts[0].attributes["name"], "Commerce Platform");
}

#[test]
fn bruno_bru_dsl_and_manifest_parse_cleanly_without_leaking_secrets() {
    let dir = TempDir::new().unwrap();

    // 1. Request .bru with auth:bearer, headers, body:json with braces, and vars
    let bru_bearer_path = dir.path().join("create-token.bru");
    let bru_bearer = r#"
meta {
  name: Create Session Token
  type: http
  seq: 1
}

post {
  url: https://auth.bruno.example/v1/sessions
  body: json
  auth: bearer
}

headers {
  Content-Type: application/json
  X-API-Key: bru_header_apikey_111
  Cookie: session=bru_cookie_222
}

auth:bearer {
  token: bru_bearer_secret_333
}

body:json {
  {
    "nested": {
      "grant": "client_credentials"
    }
  }
}

vars:pre-request {
  env_label: staging
  signing_secret: bru_var_signing_444
}
"#;
    std::fs::write(&bru_bearer_path, bru_bearer).unwrap();

    let bru_input = make_input(
        "in-bru-1",
        bru_bearer_path,
        "/home/dev/api-collections/auth/create-token.bru",
        Vec::new(),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &bru_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.requests, 1);
    assert_eq!(stats.credentials, 4); // X-API-Key, Cookie, auth:bearer, vars signing_secret
    assert_no_secrets_in_requests(
        &sink.artifacts,
        &[
            "bru_header_apikey_111",
            "bru_cookie_222",
            "bru_bearer_secret_333",
            "bru_var_signing_444",
        ],
    );
    let req = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "dev.api_request")
        .unwrap();
    assert_eq!(req.attributes["client"], "Bruno");
    assert_eq!(req.attributes["name"], "Create Session Token");
    assert_eq!(req.attributes["method"], "POST");
    assert_eq!(req.attributes["url_host"], "auth.bruno.example");
    assert_eq!(req.attributes["auth_type"], "bearer");
    assert_eq!(req.attributes["has_credentials"], true);

    // 2. Request .bru with auth:basic & auth:apikey
    let bru_basic_path = dir.path().join("admin-basic.bru");
    let bru_basic = r#"
meta {
  name: Admin Basic Sync
  type: http
}

get {
  url: https://admin.bruno.example/status
  auth: basic
}

auth:basic {
  username: bruno_admin
  password: bru_basic_password_555
}

auth:apikey {
  key: X-Custom-Key
  value: bru_apikey_value_666
  placement: header
}
"#;
    std::fs::write(&bru_basic_path, bru_basic).unwrap();
    let basic_input = make_input(
        "in-bru-2",
        bru_basic_path,
        "/home/dev/api-collections/admin-basic.bru",
        Vec::new(),
    );
    let mut basic_sink = CollectingSink::default();
    let basic_stats = parse_input(
        &basic_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut basic_sink,
    )
    .unwrap();
    assert_eq!(basic_stats.requests, 1);
    assert_eq!(basic_stats.credentials, 2);
    assert_no_secrets_in_requests(
        &basic_sink.artifacts,
        &["bru_basic_password_555", "bru_apikey_value_666"],
    );
    assert!(basic_sink.artifacts.iter().any(|a| {
        a.artifact_type == "app.credential"
            && a.attributes["credential_kind"] == "basic_auth"
            && a.attributes["username"] == "bruno_admin"
            && a.attributes["secret"] == "bru_basic_password_555"
    }));

    // 3. Bruno environment .bru with vars:secret
    let bru_env_path = dir.path().join("production.bru");
    let bru_env = r#"
vars {
  host: https://api.prod.example
  opaque_blob: bru_marked_secret_777
}
vars:secret [
  opaque_blob
]
"#;
    std::fs::write(&bru_env_path, bru_env).unwrap();
    let env_input = make_input(
        "in-bru-env",
        bru_env_path,
        "/home/dev/api-collections/environments/production.bru",
        Vec::new(),
    );
    let mut env_sink = CollectingSink::default();
    let env_stats = parse_input(
        &env_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut env_sink,
    )
    .unwrap();
    assert_eq!(env_stats.requests, 1);
    assert_eq!(env_stats.credentials, 1);
    assert_no_secrets_in_requests(&env_sink.artifacts, &["bru_marked_secret_777"]);

    // 4. bruno.json manifest
    let manifest_path = dir.path().join("bruno.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&json!({
            "version": "1",
            "name": "Core Services",
            "type": "collection",
            "ignore": ["node_modules", ".git"]
        }))
        .unwrap(),
    )
    .unwrap();
    let man_input = make_input(
        "in-bru-man",
        manifest_path,
        "/home/dev/api-collections/bruno.json",
        Vec::new(),
    );
    let mut man_sink = CollectingSink::default();
    let man_stats = parse_input(
        &man_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut man_sink,
    )
    .unwrap();
    assert_eq!(man_stats.requests, 1);
    assert_eq!(man_stats.credentials, 0);
    assert_eq!(man_sink.artifacts[0].attributes["name"], "Core Services");
    assert_eq!(man_sink.artifacts[0].attributes["record_kind"], "collection");
}

#[test]
fn url_credentials_and_query_secrets_preserve_verbatim_url_across_clients() {
    let dir = TempDir::new().unwrap();

    // Insomnia request with inline userinfo + query secret
    let ins_url = "https://ops:insPass123@api.insomnia.test/v1/jobs?access_token=ins_qry_tok_456&limit=10";
    let ins_db = dir.path().join("insomnia.Request.db");
    std::fs::write(
        &ins_db,
        json!({
            "_id": "req_url_1",
            "type": "Request",
            "name": "Inline URL Creds",
            "method": "GET",
            "url": ins_url,
            "headers": []
        })
        .to_string(),
    )
    .unwrap();
    let ins_input = make_input(
        "in-ins-url",
        ins_db,
        "/home/alice/.config/Insomnia/insomnia.Request.db",
        Vec::new(),
    );
    let mut ins_sink = CollectingSink::default();
    let ins_stats = parse_input(
        &ins_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut ins_sink,
    )
    .unwrap();
    assert_eq!(ins_stats.requests, 1);
    assert_eq!(ins_stats.credentials, 2);
    let ins_req = ins_sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "dev.api_request")
        .unwrap();
    assert_eq!(ins_req.attributes["url"], ins_url);
    assert_eq!(ins_req.attributes["url_host"], "api.insomnia.test");
    assert!(ins_sink.artifacts.iter().any(|a| {
        a.artifact_type == "app.credential"
            && a.attributes["credential_kind"] == "url_credential"
            && a.attributes["secret"] == "insPass123"
    }));
    assert!(ins_sink.artifacts.iter().any(|a| {
        a.artifact_type == "app.credential"
            && a.attributes["credential_kind"] == "query_secret"
            && a.attributes["secret"] == "ins_qry_tok_456"
    }));

    // Bruno .bru request with inline userinfo + query secret
    let bru_url = "https://svc:bruPass789@api.bruno.test/v2/export?api_key=bru_qry_key_012&fmt=csv";
    let bru_path = dir.path().join("inline-url.bru");
    std::fs::write(
        &bru_path,
        format!("meta {{\n  name: Inline Bruno URL\n}}\nget {{\n  url: {bru_url}\n}}\n"),
    )
    .unwrap();
    let bru_input = make_input(
        "in-bru-url",
        bru_path,
        "/home/dev/bruno/inline-url.bru",
        Vec::new(),
    );
    let mut bru_sink = CollectingSink::default();
    let bru_stats = parse_input(
        &bru_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut bru_sink,
    )
    .unwrap();
    assert_eq!(bru_stats.requests, 1);
    assert_eq!(bru_stats.credentials, 2);
    let bru_req = bru_sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "dev.api_request")
        .unwrap();
    assert_eq!(bru_req.attributes["url"], bru_url);
    assert_eq!(bru_req.attributes["url_host"], "api.bruno.test");
    assert!(bru_sink.artifacts.iter().any(|a| {
        a.artifact_type == "app.credential"
            && a.attributes["credential_kind"] == "url_credential"
            && a.attributes["secret"] == "bruPass789"
    }));
    assert!(bru_sink.artifacts.iter().any(|a| {
        a.artifact_type == "app.credential"
            && a.attributes["credential_kind"] == "query_secret"
            && a.attributes["secret"] == "bru_qry_key_012"
    }));
}

#[cfg(unix)]
#[test]
fn symlinks_are_rejected_for_primary_and_leveldb_companions() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real.bru");
    std::fs::write(&real, "meta {\n  name: Real\n}\nget {\n  url: https://a.test\n}\n").unwrap();
    let link = dir.path().join("link.bru");
    symlink(&real, &link).unwrap();

    let input = make_input("in-sym", link, "/tmp/link.bru", Vec::new());
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput));
    assert!(sink.artifacts.is_empty());

    // Companion symlink for LevelDB CURRENT
    let current = dir.path().join("CURRENT");
    std::fs::write(&current, b"MANIFEST-000001\n").unwrap();
    let real_ldb = dir.path().join("real.ldb");
    std::fs::write(&real_ldb, b"not-a-table").unwrap();
    let link_ldb = dir.path().join("000001.ldb");
    symlink(&real_ldb, &link_ldb).unwrap();

    let idb_input = make_input(
        "in-idb-sym",
        current,
        "/Users/a/Postman/IndexedDB/CURRENT",
        vec![link_ldb],
    );
    let err2 = parse_input(
        &idb_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err2, PluginError::UnsupportedInput));
}

#[test]
fn cancellation_aborts_immediately() {
    let dir = TempDir::new().unwrap();
    let bru = dir.path().join("req.bru");
    std::fs::write(
        &bru,
        "meta {\n  name: Test\n}\nget {\n  url: https://example.com\n}\n",
    )
    .unwrap();
    let input = make_input("in-cancel", bru, "/tmp/req.bru", Vec::new());
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = parse_input(&input, &ParseConfig::default(), cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn protocol_jsonl_round_trip_and_secret_isolation() {
    let dir = TempDir::new().unwrap();
    let bru_path = dir.path().join("login.bru");
    std::fs::write(
        &bru_path,
        r#"
meta {
  name: Login Endpoint
  type: http
}
post {
  url: https://idp.example.net/oauth/token
  auth: bearer
}
auth:bearer {
  token: proto_super_secret_token_999
}
"#,
    )
    .unwrap();

    let bad_path = dir.path().join("corrupt.json");
    std::fs::write(&bad_path, b"{not valid json").unwrap();

    let bin = Path::new(env!("CARGO_BIN_EXE_martyrdom-api-client-artifacts"));
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let frames = [
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-test-1",
                "config": {}
            }),
            json!({
                "type": "input",
                "input_id": "inp-1",
                "staged_path": bru_path,
                "metadata": { "path": "/Users/dev/bruno/login.bru" }
            }),
            json!({
                "type": "input",
                "input_id": "inp-2",
                "staged_path": bad_path,
                "metadata": { "path": "/Users/dev/Postman/corrupt.json" }
            }),
            json!({ "type": "finish" }),
        ];
        for f in frames {
            writeln!(stdin, "{}", serde_json::to_string(&f).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr_str.contains("proto_super_secret_token_999"));

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let frames: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["postman_indexeddb_leveldb"], true);
    assert_eq!(frames[0]["capabilities"]["secret_classification"], true);

    let req_frames: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["artifact"]["type"] == "dev.api_request")
        .collect();
    assert_eq!(req_frames.len(), 1);
    assert!(
        !serde_json::to_string(req_frames[0])
            .unwrap()
            .contains("proto_super_secret_token_999")
    );

    let cred_frames: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["artifact"]["type"] == "app.credential")
        .collect();
    assert_eq!(cred_frames.len(), 1);
    assert_eq!(cred_frames[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(
        cred_frames[0]["artifact"]["attributes"]["secret_fields"],
        json!(["secret"])
    );
    assert_eq!(
        cred_frames[0]["artifact"]["attributes"]["secret"],
        "proto_super_secret_token_999"
    );

    // Malformed second input emits a recoverable error + complete frame without crashing worker.
    assert!(frames.iter().any(|f| {
        f["type"] == "error"
            && f["input_id"] == "inp-2"
            && f["code"] == "MALFORMED_INPUT"
            && f["recoverable"] == true
    }));
    assert!(frames.iter().any(|f| {
        f["type"] == "complete" && f["input_id"] == "inp-1" && f["stats"]["artifacts"] == 2
    }));
    assert!(frames.iter().any(|f| {
        f["type"] == "complete" && f["input_id"] == "inp-2" && f["stats"]["warnings"] == 1
    }));
}
