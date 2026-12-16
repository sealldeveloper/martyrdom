use martyrdom_email_parser::{
    CollectingSink, HeaderArtifact, HeaderConfig, HeaderError, InputMessage, ParseConfig,
    parse_headers_input, parse_input,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, FileTimes},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, UNIX_EPOCH},
};
use tempfile::TempDir;

fn input(path: PathBuf) -> InputMessage {
    InputMessage {
        input_id: "headers-test".into(),
        object_id: Some(json!("source-1")),
        staged_path: path,
        companions: vec![],
        metadata: serde_json::Map::from_iter([("source_path".into(), json!("evidence/mail.eml"))]),
    }
}
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn parse(
    path: PathBuf,
    c: HeaderConfig,
) -> (
    Result<martyrdom_email_parser::HeaderStats, HeaderError>,
    Vec<HeaderArtifact>,
) {
    let mut artifacts = vec![];
    let stats = parse_headers_input(&input(path), c, Arc::new(AtomicBool::new(false)), |a| {
        artifacts.push(a);
        Ok(())
    });
    (stats, artifacts)
}
fn file(data: &[u8]) -> (TempDir, PathBuf) {
    let d = TempDir::new().unwrap();
    let p = d.path().join("message.eml");
    fs::write(&p, data).unwrap();
    (d, p)
}
#[test]
fn typed_header_metadata_excludes_auth_body_and_mime_parameters() {
    let path = fixture("headers-only.eml");
    let raw = fs::read(&path).unwrap();
    let end = raw.windows(2).position(|b| b == b"\n\n").unwrap() + 2;
    let (stats, artifacts) = parse(path, HeaderConfig::default());
    let stats = stats.unwrap();
    assert_eq!(stats.header_records, 1);
    assert_eq!(stats.messages, 0);
    assert_eq!(stats.attachments, 0);
    assert_eq!(stats.read_prefix_bytes, end as u64);
    let a = serde_json::to_value(&artifacts[0]).unwrap();
    let attrs = &a["attributes"];
    assert_eq!(a["type"], "email.message_headers");
    assert_eq!(a["timestamp"], "2024-01-02T03:04:05Z");
    assert_eq!(attrs["subject"], "Safe folded header metadata");
    assert_eq!(attrs["from"][0]["address"], "reader@example.invalid");
    assert_eq!(attrs["media_type"], "multipart/mixed");
    assert_eq!(attrs["header_field_count"], 10);
    assert_eq!(attrs["omitted_field_count"], 2);
    assert_eq!(
        attrs["header_prefix_sha256"],
        format!("{:x}", Sha256::digest(&raw[..end]))
    );
    assert_eq!(attrs["header_bytes"], end);
    assert_eq!(a["provenance"]["byteLength"], end);
    assert_eq!(a["provenance"]["byteOffset"], 0);
    assert_eq!(a["provenance"]["sourceObjectId"], "source-1");
    assert_eq!(attrs["body_analysis"]["status"], "not_performed");
    assert_eq!(attrs["attachment_analysis"]["status"], "not_performed");
    let text = a.to_string();
    for secret in [
        "RAW_AUTH_SENTINEL",
        "RAW_TOKEN_SENTINEL",
        "RAW_BOUNDARY_SENTINEL",
        "BODY_MUST_NOT_BE_READ_OR_HASHED",
        "message_sha256",
    ] {
        assert!(!text.contains(secret));
    }
}
#[test]
fn sparse_150mb_source_reads_and_hashes_only_header_span() {
    let d = TempDir::new().unwrap();
    let p = d.path().join("large.eml");
    let prefix = b"From: a@example.invalid\r\nSubject: sparse\r\n\r\n";
    let mut f = File::create(&p).unwrap();
    f.write_all(prefix).unwrap();
    f.write_all(b"BODY_SENTINEL").unwrap();
    f.set_len(150_364_310).unwrap();
    drop(f);
    let (stats, a) = parse(p, HeaderConfig::default());
    let stats = stats.unwrap();
    assert_eq!(stats.source_bytes, 150_364_310);
    assert_eq!(stats.read_prefix_bytes, prefix.len() as u64);
    assert_eq!(
        a[0].attributes["header_prefix_sha256"],
        format!("{:x}", Sha256::digest(prefix))
    );
    assert!(!serde_json::to_string(&a).unwrap().contains("BODY_SENTINEL"));
}
#[test]
fn source_header_and_prefix_bounds_plus_minus_one() {
    let data = b"Subject: boundary\r\n\r\nbody";
    let prefix_len = data.windows(4).position(|b| b == b"\r\n\r\n").unwrap() + 4;
    let (_d, p) = file(data);
    for delta in [0, 1] {
        let c = HeaderConfig {
            max_input_bytes: data.len() as u64 + delta,
            ..HeaderConfig::default()
        };
        assert!(parse(p.clone(), c).0.is_ok());
        let c = HeaderConfig {
            max_header_bytes: prefix_len + delta as usize,
            ..HeaderConfig::default()
        };
        assert!(parse(p.clone(), c).0.is_ok());
        let c = HeaderConfig {
            max_read_prefix_bytes: prefix_len + delta as usize,
            ..HeaderConfig::default()
        };
        assert!(parse(p.clone(), c).0.is_ok());
    }
    assert_eq!(
        parse(
            p.clone(),
            HeaderConfig {
                max_input_bytes: data.len() as u64 - 1,
                ..HeaderConfig::default()
            }
        )
        .0
        .unwrap_err(),
        HeaderError::InputTooLarge
    );
    assert_eq!(
        parse(
            p.clone(),
            HeaderConfig {
                max_header_bytes: prefix_len - 1,
                ..HeaderConfig::default()
            }
        )
        .0
        .unwrap_err(),
        HeaderError::HeaderLimit
    );
    assert_eq!(
        parse(
            p,
            HeaderConfig {
                max_read_prefix_bytes: prefix_len - 1,
                ..HeaderConfig::default()
            }
        )
        .0
        .unwrap_err(),
        HeaderError::ReadPrefixLimit
    );
}
fn exact_header_size(target: usize) -> Vec<u8> {
    let mut out = b"Subject: exact\r\n".to_vec();
    let before_separator = target - 2;
    while before_separator - out.len() > 998 {
        out.extend_from_slice(format!("X: {}\r\n", "a".repeat(985)).as_bytes());
    }
    let remaining = before_separator - out.len();
    assert!(remaining >= 5);
    out.extend_from_slice(format!("X: {}\r\n", "a".repeat(remaining - 5)).as_bytes());
    out.extend_from_slice(b"\r\n");
    assert_eq!(out.len(), target);
    out
}
#[test]
fn exact_64k_header_boundary_and_one_over() {
    for len in [65535, 65536] {
        let (_d, p) = file(&exact_header_size(len));
        assert_eq!(
            parse(p, HeaderConfig::default())
                .0
                .unwrap()
                .read_prefix_bytes,
            len as u64
        );
    }
    let (_d, p) = file(&exact_header_size(65537));
    assert_eq!(
        parse(p, HeaderConfig::default()).0.unwrap_err(),
        HeaderError::HeaderLimit
    );
}
#[test]
fn malformed_missing_truncated_and_duplicate_headers_fail_closed() {
    let bad: Vec<&[u8]> = vec![
        b"",
        b"body only",
        b"Subject: no separator\r\n",
        b"\r\n",
        b" invalid folding\n\n",
        b"not a header\n\n",
        b"Subject: a\r\nTo: x\n\n",
        b"Subject: a\nSUBJECT: b\n\n",
        b"Authorization: SECRET\n\n",
        b"Subject: a\0b\n\n",
        b"From : x\n\n",
    ];
    for data in bad {
        let (_d, p) = file(data);
        let (s, a) = parse(p, HeaderConfig::default());
        assert!(s.is_err());
        assert!(a.is_empty());
    }
    let mut data = b"Subject: yes\n".to_vec();
    for _ in 0..256 {
        data.extend_from_slice(b"X: x\n");
    }
    data.extend_from_slice(b"\n");
    let (_d, p) = file(&data);
    assert_eq!(
        parse(p, HeaderConfig::default()).0.unwrap_err(),
        HeaderError::HeaderLimit
    );
}
#[test]
fn reduced_text_output_and_bad_configuration_never_succeed_silently() {
    let (_d, p) = file(b"Subject: abcdef\n\nbody");
    assert_eq!(
        parse(
            p.clone(),
            HeaderConfig {
                max_field_bytes: 3,
                ..HeaderConfig::default()
            }
        )
        .0
        .unwrap_err(),
        HeaderError::TextLimit
    );
    assert_eq!(
        parse(
            p,
            HeaderConfig {
                max_output_bytes: 1,
                ..HeaderConfig::default()
            }
        )
        .0
        .unwrap_err(),
        HeaderError::OutputLimit
    );
    for v in [
        json!({"maxInputBytes":0}),
        json!({"maxInputBytes":268435457u64}),
        json!({"maxHeaderBytes":65537}),
        json!({"maxReadPrefixBytes":65538}),
        json!({"maxFieldBytes":4097}),
        json!({"unknown":1}),
        json!({"maxHeaderBytes":"2"}),
        json!({"headerOnly":false}),
    ] {
        assert!(HeaderConfig::from_json(&v).is_err());
    }
}
#[test]
fn pre_cancel_and_companions_and_non_eml_input_are_rejected() {
    let (_d, p) = file(b"Subject: ok\n\nbody");
    let i = input(p.clone());
    assert_eq!(
        parse_headers_input(
            &i,
            HeaderConfig::default(),
            Arc::new(AtomicBool::new(true)),
            |_| panic!("must not emit")
        )
        .unwrap_err(),
        HeaderError::Cancelled
    );
    let mut i = input(p.clone());
    i.companions.push(p.clone());
    assert_eq!(
        parse_headers_input(
            &i,
            HeaderConfig::default(),
            Arc::new(AtomicBool::new(false)),
            |_| panic!("must not emit")
        )
        .unwrap_err(),
        HeaderError::UnsafeInput
    );
    let mut i = input(p);
    i.metadata.insert("source_path".into(), json!("mail.mbox"));
    assert_eq!(
        parse_headers_input(
            &i,
            HeaderConfig::default(),
            Arc::new(AtomicBool::new(false)),
            |_| panic!("must not emit")
        )
        .unwrap_err(),
        HeaderError::UnsafeInput
    );
}
#[cfg(target_os = "linux")]
#[test]
fn safe_open_parent_leaf_symlinks_fifo_and_access_timestamp() {
    use std::os::unix::fs::symlink;
    let (d, p) = file(b"Subject: no-atime\n\nbody");
    let link = d.path().join("link.eml");
    symlink(&p, &link).unwrap();
    assert_eq!(
        parse(link, HeaderConfig::default()).0.unwrap_err(),
        HeaderError::SafeOpen
    );
    let sub = d.path().join("directory");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("mail.eml"), b"Subject: ok\n\n").unwrap();
    let parent = d.path().join("parentlink");
    symlink(&sub, &parent).unwrap();
    assert_eq!(
        parse(parent.join("mail.eml"), HeaderConfig::default())
            .0
            .unwrap_err(),
        HeaderError::SafeOpen
    );
    let fifo = d.path().join("pipe.eml");
    let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(parse(fifo, HeaderConfig::default()).0.is_err());
    let f = File::options().write(true).open(&p).unwrap();
    f.set_times(FileTimes::new().set_accessed(UNIX_EPOCH + Duration::from_secs(12345)))
        .unwrap();
    let before = f.metadata().unwrap().accessed().unwrap();
    parse(p, HeaderConfig::default()).0.unwrap();
    assert_eq!(f.metadata().unwrap().accessed().unwrap(), before);
}
#[test]
fn normal_parser_outputs_caps_and_manifest_are_unchanged() {
    let p = fixture("sample.eml");
    let i = input(p.clone());
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &i,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert!(stats.messages > 0);
    assert!(
        !sink
            .artifacts
            .iter()
            .any(|a| a.artifact_type == "email.message_headers")
    );
    let (s, a) = parse(p, HeaderConfig::default());
    assert_eq!(s.unwrap().messages, 0);
    assert_eq!(a[0].artifact_type, "email.message_headers");
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert!(
        !manifest["outputs"]
            .as_array()
            .unwrap()
            .contains(&json!("email.message_headers"))
    );
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["maximumBytes"] == 134217728u64)
    );
    assert_eq!(ParseConfig::default().max_input_bytes, 134217728);
}
