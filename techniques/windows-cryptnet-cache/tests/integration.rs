use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::AtomicBool,
    },
};

use martyrdom_windows_cryptnet_cache::{
    CollectingSink, InputMessage, ParseConfig, PluginError, compute_url_md5, parse_input,
    parse_metadata_bytes,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

fn utf16le_with_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn utf16le_without_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Builds a synthetic 116-byte (`0x74`) header + UTF-16LE URL + optional UTF-16LE ETag.
fn build_cryptnet_metadata(
    url: &str,
    etag: Option<&str>,
    last_download_ft: u64,
    last_mod_ft_at_48: u64,
    last_mod_ft_at_50: u64,
    file_size_at_64: u32,
    trailing: &[u8],
) -> Vec<u8> {
    let url_bytes = utf16le_with_nul(url);
    let etag_bytes = etag.map(utf16le_with_nul).unwrap_or_default();

    let mut buf = vec![0u8; 0x74];
    buf[0x00..0x04].copy_from_slice(&(url_bytes.len() as u32).to_le_bytes());
    buf[0x04..0x08].copy_from_slice(&0x0000_0001u32.to_le_bytes());
    buf[0x10..0x18].copy_from_slice(&last_download_ft.to_le_bytes());
    buf[0x48..0x50].copy_from_slice(&last_mod_ft_at_48.to_le_bytes());
    buf[0x50..0x58].copy_from_slice(&last_mod_ft_at_50.to_le_bytes());
    buf[0x58..0x5C].copy_from_slice(&(etag_bytes.len() as u32).to_le_bytes());
    buf[0x64..0x68].copy_from_slice(&file_size_at_64.to_le_bytes());

    buf.extend_from_slice(&url_bytes);
    buf.extend_from_slice(&etag_bytes);
    buf.extend_from_slice(trailing);
    buf
}

fn minimal_pe_bytes() -> Vec<u8> {
    let mut pe = vec![0u8; 0x100];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    // Machine = x86_64 (0x8664)
    pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    pe
}

fn minimal_x509_der_crl_bytes() -> Vec<u8> {
    // ASN.1 DER SEQUENCE (long-form length 0x82) containing TBSCertList SEQUENCE
    let mut der = vec![0x30, 0x82, 0x01, 0x00, 0x30, 0x81, 0xF0, 0x02, 0x01, 0x01];
    der.extend(std::iter::repeat_n(0xAA, 250));
    der
}

fn run_worker(lines: &[Value]) -> Vec<Value> {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-cryptnet-cache");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn worker binary");

    {
        let stdin = child.stdin.as_mut().expect("worker stdin");
        for line in lines {
            writeln!(stdin, "{}", serde_json::to_string(line).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().expect("wait for worker");
    assert!(
        output.status.success(),
        "worker exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8(output.stdout)
        .expect("UTF-8 stdout")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSONL frame"))
        .collect()
}

#[test]
fn parses_benign_crl_metadata_and_x509_der_companion() {
    let tmp = tempfile::tempdir().unwrap();
    let meta_dir = tmp.path().join("MetaData");
    let content_dir = tmp.path().join("Content");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::create_dir_all(&content_dir).unwrap();

    let url = "http://crl.microsoft.com/pki/crl/products/MicRooCerAut_2010-06-23.crl";
    let expected_md5 = compute_url_md5(&utf16le_without_nul(url));
    let filename = expected_md5.to_ascii_uppercase();

    // 2024-06-15T10:30:00Z -> unix 1718447400
    let dl_ft: u64 = ((1_718_447_400_i128 + 11_644_473_600) * 10_000_000) as u64;
    // 2024-06-14T08:00:00Z -> unix 1718352000 (stored at 0x48)
    let mod_ft: u64 = ((1_718_352_000_i128 + 11_644_473_600) * 10_000_000) as u64;

    let der_bytes = minimal_x509_der_crl_bytes();
    let meta_bytes = build_cryptnet_metadata(
        url,
        Some("\"0a1b2c3d4e5f\""),
        dl_ft,
        mod_ft,
        0,
        der_bytes.len() as u32,
        &[0u8; 8],
    );

    let meta_path = meta_dir.join(&filename);
    let content_path = content_dir.join(&filename);
    fs::write(&meta_path, &meta_bytes).unwrap();
    fs::write(&content_path, &der_bytes).unwrap();

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!(format!(
            "C:\\Users\\Alice\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\MetaData\\{filename}"
        )),
    );
    let input = InputMessage {
        input_id: "inp-crl".into(),
        object_id: Some(json!("obj-101")),
        staged_path: meta_path.clone(),
        companions: vec![content_path.clone()],
        metadata,
    };

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse benign CRL");

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 0);
    assert_eq!(sink.artifacts.len(), 1);

    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "windows.cryptnet_cache");
    assert_eq!(art.category, "network");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.timestamp.as_deref(), Some("2024-06-15T10:30:00Z"));

    let attrs = &art.attributes;
    assert_eq!(attrs["url"], url);
    assert_eq!(attrs["url_scheme"], "http");
    assert_eq!(attrs["url_host"], "crl.microsoft.com");
    assert_eq!(attrs["url_domain"], "crl.microsoft.com");
    assert_eq!(attrs["etag"], "\"0a1b2c3d4e5f\"");
    assert_eq!(attrs["cached_file_size"], der_bytes.len() as u64);
    assert_eq!(attrs["last_download_time"], "2024-06-15T10:30:00Z");
    assert_eq!(attrs["last_modification_time"], "2024-06-14T08:00:00Z");
    assert_eq!(attrs["url_md5"], expected_md5);
    assert_eq!(attrs["computed_url_md5"], expected_md5);
    assert_eq!(attrs["url_md5_matches_filename"], true);
    assert_eq!(attrs["is_suspicious_payload_url"], false);
    assert_eq!(attrs["content_supplied"], true);
    assert_eq!(
        attrs["content_sha256"],
        hex::encode(Sha256::digest(&der_bytes))
    );
    assert_eq!(attrs["content_size"], der_bytes.len() as u64);
    assert_eq!(attrs["content_type_hint"], "X509 DER");
    assert_eq!(attrs["user_profile"], "Alice");
    assert_eq!(attrs["cache_scope"], "user");
    assert_eq!(attrs["trailing_bytes"], 8);

    // Provenance checks
    assert_eq!(art.provenance.parser, "org.martyrdom.windows.cryptnet-cache");
    assert_eq!(art.provenance.schema_version, "windows.cryptnet_cache/v1");
    assert_eq!(art.provenance.source_object_id, Some(json!("obj-101")));
    assert_eq!(art.provenance.sha256, hex::encode(Sha256::digest(&meta_bytes)));
}

#[test]
fn parses_suspicious_certutil_ip_exe_download_with_pe_companion_and_0x50_modtime() {
    let tmp = tempfile::tempdir().unwrap();
    let meta_dir = tmp.path().join("MetaData");
    let content_dir = tmp.path().join("Content");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::create_dir_all(&content_dir).unwrap();

    let url = "http://198.51.100.42/payload.exe";
    let expected_md5 = compute_url_md5(&utf16le_without_nul(url));
    let filename = expected_md5.to_ascii_uppercase();

    // 2025-01-20T15:45:12.500Z -> unix 1737387912 + 5_000_000 ticks
    let dl_ft: u64 = ((1_737_387_912_i128 + 11_644_473_600) * 10_000_000 + 5_000_000) as u64;
    // 2025-01-20T15:00:00Z stored at 0x50 (alternative Windows offset)
    let mod_ft_50: u64 = ((1_737_385_200_i128 + 11_644_473_600) * 10_000_000) as u64;

    let pe_bytes = minimal_pe_bytes();
    let pe_sha256 = hex::encode(Sha256::digest(&pe_bytes));
    let meta_bytes = build_cryptnet_metadata(
        url,
        None,
        dl_ft,
        0,
        mod_ft_50,
        pe_bytes.len() as u32,
        &[],
    );

    let meta_path = meta_dir.join(&filename);
    let content_path = content_dir.join(&filename);
    fs::write(&meta_path, &meta_bytes).unwrap();
    fs::write(&content_path, &pe_bytes).unwrap();

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!(format!(
            "Windows/System32/config/systemprofile/AppData/LocalLow/Microsoft/CryptnetUrlCache/MetaData/{filename}"
        )),
    );
    let input = InputMessage {
        input_id: "inp-certutil".into(),
        object_id: None,
        staged_path: meta_path.clone(),
        companions: vec![content_path.clone()],
        metadata,
    };

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse suspicious certutil payload");

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 0);
    let attrs = &sink.artifacts[0].attributes;

    assert_eq!(attrs["url"], url);
    assert_eq!(attrs["url_scheme"], "http");
    assert_eq!(attrs["url_host"], "198.51.100.42");
    assert_eq!(attrs["url_domain"], Value::Null);
    assert_eq!(attrs["etag"], Value::Null);
    assert_eq!(attrs["cached_file_size"], pe_bytes.len() as u64);
    assert_eq!(attrs["last_download_time"], "2025-01-20T15:45:12.500Z");
    assert_eq!(attrs["last_modification_time"], "2025-01-20T15:00:00Z");
    assert_eq!(attrs["is_suspicious_payload_url"], true);
    let reasons: Vec<&str> = attrs["suspicious_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(reasons.contains(&"ip_literal_host"));
    assert!(reasons.contains(&"suspicious_extension:.exe"));
    assert_eq!(attrs["content_supplied"], true);
    assert_eq!(attrs["content_sha256"], pe_sha256);
    assert_eq!(attrs["content_size"], pe_bytes.len() as u64);
    assert_eq!(attrs["content_type_hint"], "PE");
    assert_eq!(attrs["user_profile"], "systemprofile");
    assert_eq!(attrs["cache_scope"], "systemprofile");

    // Verify evidence files were not modified
    assert_eq!(fs::read(&meta_path).unwrap(), meta_bytes);
    assert_eq!(fs::read(&content_path).unwrap(), pe_bytes);
}

#[test]
fn rejects_truncated_and_malformed_metadata() {
    // 1. Shorter than 0x74 (116 bytes)
    assert!(matches!(
        parse_metadata_bytes(&[0u8; 115]),
        Err(PluginError::Malformed(_))
    ));

    // 2. url_size == 0
    let zero_url = vec![0u8; 0x74];
    assert!(matches!(
        parse_metadata_bytes(&zero_url),
        Err(PluginError::Malformed(_))
    ));

    // 3. Odd url_size (invalid UTF-16LE byte count)
    let mut odd_url = vec![0u8; 0x80];
    odd_url[0..4].copy_from_slice(&5u32.to_le_bytes());
    assert!(matches!(
        parse_metadata_bytes(&odd_url),
        Err(PluginError::Malformed(_))
    ));

    // 4. 0x74 + url_size + etag_size > data.len()
    let mut truncated = build_cryptnet_metadata(
        "http://example.invalid/a.crl",
        Some("\"etag-1234\""),
        133_000_000_000_000_000,
        0,
        0,
        128,
        &[],
    );
    truncated.pop();
    assert!(matches!(
        parse_metadata_bytes(&truncated),
        Err(PluginError::Malformed(_))
    ));

    // 5. Invalid UTF-16LE lone surrogate in URL
    let mut bad_utf16 = vec![0u8; 0x74 + 6];
    bad_utf16[0..4].copy_from_slice(&6u32.to_le_bytes());
    bad_utf16[0x74..0x76].copy_from_slice(&0xD800u16.to_le_bytes());
    bad_utf16[0x76..0x78].copy_from_slice(&u16::from(b'a').to_le_bytes());
    assert!(matches!(
        parse_metadata_bytes(&bad_utf16),
        Err(PluginError::Malformed(_))
    ));

    // 6. Empty URL (NUL only)
    let mut empty_url = vec![0u8; 0x74 + 2];
    empty_url[0..4].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        parse_metadata_bytes(&empty_url),
        Err(PluginError::Malformed(_))
    ));

    // 7. Oversized input rejected by max_input_bytes
    let tmp = tempfile::tempdir().unwrap();
    let big_path = tmp.path().join("ABCDEF0123456789ABCDEF0123456789");
    fs::write(&big_path, vec![0u8; 512]).unwrap();
    let input = InputMessage {
        input_id: "inp-big".into(),
        object_id: None,
        staged_path: big_path,
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let cfg = ParseConfig {
        max_input_bytes: 256,
        ..ParseConfig::default()
    };
    assert!(matches!(
        parse_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink),
        Err(PluginError::InputTooLarge { .. })
    ));
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_for_staged_metadata_and_content_companion() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let url = "http://198.51.100.42/payload.exe";
    let md5 = compute_url_md5(&utf16le_without_nul(url)).to_ascii_uppercase();
    let meta_bytes =
        build_cryptnet_metadata(url, None, 133_500_000_000_000_000, 0, 0, 256, &[]);

    let real_meta = tmp.path().join("real_meta");
    fs::write(&real_meta, &meta_bytes).unwrap();
    let link_meta = tmp.path().join(&md5);
    symlink(&real_meta, &link_meta).unwrap();

    // 1. Staged MetaData symlink MUST fail closed with UnsupportedInput
    let input_symlink = InputMessage {
        input_id: "inp-sym".into(),
        object_id: None,
        staged_path: link_meta,
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input_symlink,
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::UnsupportedInput(_))
    ));

    // 2. Staged Content/<MD5> companion symlink MUST be rejected with warning and NOT hashed
    let meta_dir = tmp.path().join("MetaData");
    let content_dir = tmp.path().join("Content");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::create_dir_all(&content_dir).unwrap();
    let regular_meta = meta_dir.join(&md5);
    fs::write(&regular_meta, &meta_bytes).unwrap();

    let secret_target = tmp.path().join("secret.bin");
    fs::write(&secret_target, minimal_pe_bytes()).unwrap();
    let link_companion = content_dir.join(&md5);
    symlink(&secret_target, &link_companion).unwrap();

    let input_comp_sym = InputMessage {
        input_id: "inp-comp-sym".into(),
        object_id: None,
        staged_path: regular_meta,
        companions: vec![link_companion],
        metadata: Map::new(),
    };
    let mut sink2 = CollectingSink::default();
    let stats = parse_input(
        &input_comp_sym,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink2,
    )
    .expect("metadata parses while symlink companion is rejected");

    assert_eq!(stats.artifacts, 1);
    assert!(
        sink2
            .warnings
            .iter()
            .any(|w| w.code == "UNSAFE_CONTENT_COMPANION")
    );
    assert_eq!(sink2.artifacts[0].attributes["content_supplied"], false);
    assert_eq!(sink2.artifacts[0].attributes["content_sha256"], Value::Null);
}

#[test]
fn enforces_companion_size_limit_and_warns_on_md5_and_content_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let meta_dir = tmp.path().join("MetaData");
    let content_dir = tmp.path().join("Content");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::create_dir_all(&content_dir).unwrap();

    // URL claims .crl but companion is a PE, AND filename MD5 does not match URL MD5
    let url = "http://evil-pki.example.invalid/fake.crl";
    let wrong_md5 = "00000000000000000000000000000000";
    let meta_bytes =
        build_cryptnet_metadata(url, None, 133_500_000_000_000_000, 0, 0, 256, &[]);
    let meta_path = meta_dir.join(wrong_md5);
    let content_path = content_dir.join(wrong_md5);
    fs::write(&meta_path, &meta_bytes).unwrap();
    fs::write(&content_path, minimal_pe_bytes()).unwrap();

    let input = InputMessage {
        input_id: "inp-mismatch".into(),
        object_id: None,
        staged_path: meta_path.clone(),
        companions: vec![content_path.clone()],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert!(
        sink.warnings
            .iter()
            .any(|w| w.code == "URL_MD5_FILENAME_MISMATCH")
    );
    assert!(
        sink.warnings
            .iter()
            .any(|w| w.code == "CONTENT_TYPE_MISMATCH")
    );
    assert_eq!(sink.artifacts[0].attributes["url_md5_matches_filename"], false);

    // Oversized companion skipped with CONTENT_COMPANION_TOO_LARGE
    let mut sink_limit = CollectingSink::default();
    let cfg = ParseConfig {
        max_companion_bytes: 32,
        ..ParseConfig::default()
    };
    parse_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink_limit).unwrap();
    assert!(
        sink_limit
            .warnings
            .iter()
            .any(|w| w.code == "CONTENT_COMPANION_TOO_LARGE")
    );
    assert_eq!(sink_limit.artifacts[0].attributes["content_supplied"], false);
}

#[test]
fn cancellation_aborts_cleanly_in_library() {
    let tmp = tempfile::tempdir().unwrap();
    let url = "http://crl.microsoft.com/pki/crl/products/test.crl";
    let path = tmp.path().join("AABBCCDD00112233445566778899EEFF");
    fs::write(
        &path,
        build_cryptnet_metadata(url, None, 133_500_000_000_000_000, 0, 0, 10, &[]),
    )
    .unwrap();

    let input = InputMessage {
        input_id: "inp-cancel".into(),
        object_id: None,
        staged_path: path,
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .expect_err("pre-cancelled parse should fail");
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn protocol_end_to_end_benign_suspicious_malformed_and_cancel() {
    let tmp = tempfile::tempdir().unwrap();
    let meta_dir = tmp.path().join("MetaData");
    let content_dir = tmp.path().join("Content");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::create_dir_all(&content_dir).unwrap();

    let url = "http://198.51.100.42/payload.exe";
    let md5 = compute_url_md5(&utf16le_without_nul(url)).to_ascii_uppercase();
    let pe = minimal_pe_bytes();
    let pe_sha256 = hex::encode(Sha256::digest(&pe));
    let dl_ft: u64 = ((1_737_387_912_i128 + 11_644_473_600) * 10_000_000) as u64;

    let meta_path = meta_dir.join(&md5);
    let content_path = content_dir.join(&md5);
    fs::write(
        &meta_path,
        build_cryptnet_metadata(url, Some("\"deadbeef\""), dl_ft, 0, 0, pe.len() as u32, &[]),
    )
    .unwrap();
    fs::write(&content_path, &pe).unwrap();

    let bad_path = meta_dir.join("BADFILE");
    fs::write(&bad_path, b"truncated").unwrap();

    let frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cryptnet-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "inp-bad",
            "staged_path": bad_path
        }),
        json!({
            "type": "input",
            "input_id": "inp-good",
            "object_id": "obj-42",
            "staged_path": meta_path,
            "companions": [content_path],
            "metadata": {
                "source_path": format!("C:\\Users\\Bob\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\MetaData\\{md5}")
            }
        }),
        json!({ "type": "finish" }),
    ]);

    assert_eq!(frames[0]["type"], "ready");

    // Malformed input yields recoverable error + complete, then worker continues
    let bad_err = frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "inp-bad")
        .expect("error frame for malformed input");
    assert_eq!(bad_err["code"], "MALFORMED_CRYPTNET_METADATA");
    assert_eq!(bad_err["recoverable"], true);

    let artifact_frame = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "inp-good")
        .expect("artifact frame for valid input");
    let art = &artifact_frame["artifact"];
    assert_eq!(art["type"], "windows.cryptnet_cache");
    assert_eq!(art["category"], "network");
    assert_eq!(art["sensitivity"], "private");
    assert_eq!(art["attributes"]["url"], url);
    assert_eq!(art["attributes"]["is_suspicious_payload_url"], true);
    assert_eq!(art["attributes"]["content_sha256"], pe_sha256);
    assert_eq!(art["attributes"]["content_type_hint"], "PE");
    assert_eq!(art["attributes"]["user_profile"], "Bob");

    let complete = frames.last().unwrap();
    assert_eq!(complete["type"], "complete");
    assert_eq!(complete["input_id"], "inp-good");
    assert_eq!(complete["stats"]["artifacts"], 1);
    assert_eq!(complete["stats"]["cancelled"], false);

    // Protocol error handling: input before start, wrong protocol, bad config
    let err_frames = run_worker(&[
        json!({ "type": "input", "input_id": "early", "staged_path": meta_path }),
        json!({ "type": "start", "protocol": "wrong/v0", "run_id": "r0", "config": {} }),
        json!({ "type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": { "unknownKey": 1 } }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(err_frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(err_frames[1]["code"], "PROTOCOL_ERROR");
    assert_eq!(err_frames[2]["code"], "INVALID_CONFIG");

    // Cancel before input arrives
    let cancel_frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel",
            "config": {}
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "inp-after-cancel",
            "staged_path": meta_path
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(cancel_frames[0]["type"], "ready");
    assert_eq!(cancel_frames[1]["type"], "error");
    assert_eq!(cancel_frames[1]["code"], "CANCELLED");
    assert_eq!(cancel_frames[2]["type"], "complete");
    assert_eq!(cancel_frames[2]["stats"]["cancelled"], true);
}
