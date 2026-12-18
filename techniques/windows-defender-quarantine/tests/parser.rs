use std::{
    fs,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_defender_quarantine::{
    CollectingSink, InputMessage, MSE_KEY, PluginError, QuarantineConfig, Rc4, RecordKind,
    apply_defender_rc4, filetime_to_rfc3339, format_mixed_endian_guid, parse_input,
};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};

fn build_container(data1: &[u8], data2: &[u8]) -> Vec<u8> {
    let mut plain = vec![0u8; 0x3C];
    plain[0..4].copy_from_slice(&0x0000_0B0Bu32.to_le_bytes());
    plain[0x28..0x2C].copy_from_slice(&(data1.len() as u32).to_le_bytes());
    plain[0x2C..0x30].copy_from_slice(&(data2.len() as u32).to_le_bytes());
    plain.extend_from_slice(data1);
    plain.extend_from_slice(data2);
    apply_defender_rc4(&plain).to_vec()
}

fn encode_utf16le_nul(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((text.len() + 1) * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_entries_data1(
    guid_bytes: [u8; 16],
    filetime: u64,
    threat_id: u64,
    threat_name: &str,
) -> Vec<u8> {
    let mut data1 = Vec::new();
    data1.extend_from_slice(&guid_bytes);
    data1.extend_from_slice(&[0xAA; 16]); // secondary / unknown 16B
    data1.extend_from_slice(&filetime.to_le_bytes());
    data1.extend_from_slice(&threat_id.to_le_bytes());
    data1.extend_from_slice(&0x0000_0005u32.to_le_bytes());
    data1.extend_from_slice(threat_name.as_bytes());
    data1.push(0);
    data1
}

fn build_data2_entry(
    path: &str,
    sub_count: u16,
    entry_type: &str,
    sha1: Option<[u8; 20]>,
) -> Vec<u8> {
    let mut entry = encode_utf16le_nul(path);
    entry.extend_from_slice(&sub_count.to_le_bytes());
    entry.extend_from_slice(entry_type.as_bytes());
    entry.push(0);
    while entry.len() % 4 != 0 {
        entry.push(0);
    }
    if let Some(hash) = sha1 {
        entry.extend_from_slice(&0x0000_0004u32.to_le_bytes());
        entry.extend_from_slice(&hash);
    }
    entry
}

fn build_data2_entry_u32_count(
    path: &str,
    sub_count: u32,
    entry_type: &str,
    sha1: Option<[u8; 20]>,
) -> Vec<u8> {
    let mut entry = encode_utf16le_nul(path);
    entry.extend_from_slice(&sub_count.to_le_bytes());
    entry.extend_from_slice(entry_type.as_bytes());
    entry.push(0);
    while entry.len() % 4 != 0 {
        entry.push(0);
    }
    if let Some(hash) = sha1 {
        entry.extend_from_slice(&0x0000_0014u32.to_le_bytes());
        entry.extend_from_slice(&hash);
    }
    entry
}

fn build_entries_data2(entries: &[Vec<u8>]) -> Vec<u8> {
    let header_len = 4 + entries.len() * 4;
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    let mut cursor = header_len;
    for item in entries {
        out.extend_from_slice(&(cursor as u32).to_le_bytes());
        cursor += item.len();
    }
    for item in entries {
        out.extend_from_slice(item);
    }
    out
}

fn build_resource_data_direct(sd: &[u8], sample: &[u8]) -> Vec<u8> {
    build_container(sd, sample)
}

fn build_resource_data_with_inner_header(sd: &[u8], inner_len: usize, sample: &[u8]) -> Vec<u8> {
    assert!(inner_len == 0x28 || inner_len == 0x38);
    let mut payload = vec![0u8; inner_len];
    payload[0..4].copy_from_slice(&(inner_len as u32).to_le_bytes());
    payload[inner_len - 8..inner_len].copy_from_slice(&(sample.len() as u64).to_le_bytes());
    payload.extend_from_slice(sample);
    build_container(sd, &payload)
}

fn make_input(id: &str, staged_path: PathBuf, source_path: Option<&str>) -> InputMessage {
    let mut metadata = Map::new();
    if let Some(sp) = source_path {
        metadata.insert("source_path".into(), json!(sp));
    }
    InputMessage {
        input_id: id.into(),
        object_id: Some(json!("obj-1")),
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn rc4_uses_full_256_byte_defender_key_and_streams_identically() {
    assert_eq!(MSE_KEY.len(), 256);
    assert_eq!(MSE_KEY[0], 0x1E);
    assert_eq!(MSE_KEY[255], 0x68);

    // Ensure full 256-byte key produces different keystream than a 16-byte truncated key.
    let mut truncated_key = [0u8; 256];
    for (i, slot) in truncated_key.iter_mut().enumerate() {
        *slot = MSE_KEY[i % 16];
    }
    let mut full_stream = [0u8; 64];
    let mut trunc_stream = [0u8; 64];
    Rc4::new_defender().apply_keystream(&mut full_stream);
    Rc4::new_256(&truncated_key).apply_keystream(&mut trunc_stream);
    assert_ne!(full_stream, trunc_stream);

    // Streaming chunk-by-chunk equals single-shot decryption.
    let plaintext = b"Windows Defender Quarantine synthetic streaming payload test 0123456789";
    let ciphertext = apply_defender_rc4(plaintext);
    assert_ne!(&ciphertext[..], plaintext);

    let mut decrypted = ciphertext.to_vec();
    let mut cipher = Rc4::new_defender();
    cipher.apply_keystream(&mut decrypted[..11]);
    cipher.apply_keystream(&mut decrypted[11..37]);
    cipher.apply_keystream(&mut decrypted[37..]);
    assert_eq!(&decrypted[..], plaintext);
}

#[test]
fn guid_and_filetime_helpers_match_windows_specs() {
    let raw_guid: [u8; 16] = [
        0x78, 0x56, 0x34, 0x12, // Data1 LE -> 12345678
        0xBC, 0x9A, // Data2 LE -> 9abc
        0xF0, 0xDE, // Data3 LE -> def0
        0x11, 0x22, // Data4 BE -> 1122
        0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // Data5 BE
    ];
    assert_eq!(
        format_mixed_endian_guid(raw_guid),
        "12345678-9abc-def0-1122-334455667788"
    );

    // 1970-01-01T00:00:00Z
    assert_eq!(
        filetime_to_rfc3339(116_444_736_000_000_000).as_deref(),
        Some("1970-01-01T00:00:00Z")
    );
    // 2024-06-15T14:30:45.125Z
    // Days from 1970-01-01 to 2024-06-15: 19889 days
    let unix_secs: u64 = 19_889 * 86_400 + 14 * 3_600 + 30 * 60 + 45;
    let ft = 116_444_736_000_000_000 + unix_secs * 10_000_000 + 1_250_000;
    assert_eq!(
        filetime_to_rfc3339(ft).as_deref(),
        Some("2024-06-15T14:30:45.125Z")
    );
}

#[test]
fn parses_synthetic_entries_file_with_file_and_regkey_records() {
    let tmp = tempfile::tempdir().unwrap();
    let guid_bytes: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10,
    ];
    let unix_secs: u64 = 19_889 * 86_400 + 8 * 3_600 + 15 * 60; // 2024-06-15T08:15:00Z
    let filetime = 116_444_736_000_000_000 + unix_secs * 10_000_000;
    let threat_id: u64 = 2_147_735_503;

    let sha1_a: [u8; 20] = [
        0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88,
    ];
    let sha1_b: [u8; 20] = [0x12; 20];

    let data1 = build_entries_data1(guid_bytes, filetime, threat_id, "Trojan:Win32/Synthetic.A!ml");
    let data2 = build_entries_data2(&[
        build_data2_entry(
            r"\\?\C:\Users\Alice\Downloads\payload.exe",
            1,
            "file",
            Some(sha1_a),
        ),
        build_data2_entry(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil",
            1,
            "regkey",
            None,
        ),
        build_data2_entry_u32_count(
            r"\\?\UNC\fileserver\share\helper.dll",
            2,
            "file",
            Some(sha1_b),
        ),
    ]);

    let entry_path = tmp
        .path()
        .join("{04030201-0605-0807-090A-0B0C0D0E0F10}");
    fs::write(&entry_path, build_container(&data1, &data2)).unwrap();

    let input = make_input(
        "inp-entry-1",
        entry_path,
        Some("ProgramData/Microsoft/Windows Defender/Quarantine/Entries/{04030201-0605-0807-090A-0B0C0D0E0F10}"),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &QuarantineConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse Entries fixture");

    assert_eq!(stats.record_kind, Some(RecordKind::Entry));
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.derived_files, 0);
    assert_eq!(stats.entries_parsed, 3);
    assert!(!stats.materialized);
    assert_eq!(sink.artifacts.len(), 1);
    assert!(sink.derived_files.is_empty());

    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "windows.defender_quarantine");
    assert_eq!(art.category, "malware");
    assert_eq!(art.sensitivity, "restricted");
    assert_eq!(art.timestamp.as_deref(), Some("2024-06-15T08:15:00Z"));
    assert_eq!(art.attributes["record_kind"], "entry");
    assert_eq!(
        art.attributes["detection_guid"],
        "04030201-0605-0807-090a-0b0c0d0e0f10"
    );
    assert_eq!(art.attributes["threat_name"], "Trojan:Win32/Synthetic.A!ml");
    assert_eq!(art.attributes["threat_id"], threat_id);
    assert_eq!(
        art.attributes["original_paths"],
        json!([
            r"C:\Users\Alice\Downloads\payload.exe",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil",
            r"\\fileserver\share\helper.dll"
        ])
    );
    assert_eq!(
        art.attributes["resource_sha1s"],
        json!([hex::encode(sha1_a), hex::encode(sha1_b)])
    );
    assert_eq!(art.attributes["materialized"], false);
    assert_eq!(
        art.attributes["entries"][0]["resource_data_relative_path"],
        format!(
            "ResourceData/{}/{}",
            &hex::encode_upper(sha1_a)[..2],
            hex::encode_upper(sha1_a)
        )
    );
}

#[test]
fn resource_data_default_mode_emits_hashes_without_writing_sample() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("output");
    fs::create_dir(&out_dir).unwrap();

    let sha1_name = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
    let sample_bytes = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-SYNTHETIC-TEST-PAYLOAD!$H+H*";
    let expected_sha256 = hex::encode(Sha256::digest(sample_bytes));

    let res_path = tmp.path().join(sha1_name);
    let sd = vec![0x01, 0x00, 0x04, 0x80, 0x14, 0x00, 0x00, 0x00];
    fs::write(&res_path, build_resource_data_direct(&sd, sample_bytes)).unwrap();

    // Even with outputDirectory supplied, default extractQuarantinedSample=false MUST NOT write files!
    let config = QuarantineConfig {
        extract_quarantined_sample: false,
        output_directory: Some(out_dir.clone()),
        ..QuarantineConfig::default()
    };

    let input = make_input(
        "inp-res-meta",
        res_path,
        Some(&format!(
            "ProgramData/Microsoft/Windows Defender/Quarantine/ResourceData/AB/{sha1_name}"
        )),
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink)
        .expect("parse ResourceData metadata only");

    assert_eq!(stats.record_kind, Some(RecordKind::ResourceData));
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.derived_files, 0);
    assert!(!stats.materialized);
    assert!(sink.derived_files.is_empty());
    assert_eq!(
        fs::read_dir(&out_dir).unwrap().count(),
        0,
        "no directory or file should be written when extractQuarantinedSample is false"
    );

    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "windows.defender_quarantine");
    assert_eq!(art.category, "malware");
    assert_eq!(art.sensitivity, "restricted");
    assert_eq!(art.attributes["record_kind"], "resource_data");
    assert_eq!(art.attributes["sample_sha256"], expected_sha256);
    assert_eq!(art.attributes["sample_size"], sample_bytes.len() as u64);
    assert_eq!(art.attributes["materialized"], false);
    assert_eq!(
        art.attributes["resource_sha1s"],
        json!([sha1_name.to_ascii_lowercase()])
    );
}

#[test]
fn resource_data_opt_in_extraction_writes_readonly_quarantined_file_and_strips_inner_headers() {
    for inner_len in [0x28usize, 0x38usize] {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("output");
        fs::create_dir(&out_dir).unwrap();

        let sha1_name = "0123456789ABCDEF0123456789ABCDEF01234567";
        let sample_bytes = b"MZ\x90\x00SYNTHETIC_PE_PAYLOAD_NEVER_EXECUTED_TEST_BYTES_1234567890";
        let expected_sha256 = hex::encode(Sha256::digest(sample_bytes));

        let sd = vec![0x55; 32];
        let container = build_resource_data_with_inner_header(&sd, inner_len, sample_bytes);
        let res_path = tmp.path().join(sha1_name);
        fs::write(&res_path, container).unwrap();

        let config = QuarantineConfig {
            extract_quarantined_sample: true,
            output_directory: Some(out_dir.clone()),
            ..QuarantineConfig::default()
        };

        let input = make_input(
            &format!("inp-extract-{inner_len}"),
            res_path,
            Some(&format!(
                "ProgramData/Microsoft/Windows Defender/Quarantine/ResourceData/01/{sha1_name}"
            )),
        );
        let mut sink = CollectingSink::default();
        let stats = parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink)
            .expect("extract ResourceData sample");

        assert_eq!(stats.record_kind, Some(RecordKind::ResourceData));
        assert_eq!(stats.derived_files, 1);
        assert_eq!(stats.derived_bytes, sample_bytes.len() as u64);
        assert!(stats.materialized);
        assert_eq!(sink.derived_files.len(), 1);

        let derived = &sink.derived_files[0];
        assert_eq!(derived.relationship, "defender_quarantine_sample");
        assert_eq!(derived.sensitivity, "restricted");
        assert_eq!(derived.mime_type, "application/octet-stream");
        assert_eq!(
            derived.name,
            format!("{}.quarantined", sha1_name.to_ascii_lowercase())
        );
        assert_eq!(derived.size, sample_bytes.len() as u64);
        assert_eq!(derived.sha256, expected_sha256);
        assert_eq!(
            derived.source_offset,
            (0x3C + sd.len() + inner_len) as u64
        );
        assert_eq!(derived.source_length, sample_bytes.len() as u64);

        let written = fs::read(&derived.path).expect("read extracted quarantined sample");
        assert_eq!(written, sample_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::symlink_metadata(&derived.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o400, "extracted sample must be 0400 read-only");
            let parent_mode = fs::symlink_metadata(derived.path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700, "per-input output dir must be 0700");
        }

        let art = &sink.artifacts[0];
        assert_eq!(art.attributes["sample_sha256"], expected_sha256);
        assert_eq!(art.attributes["sample_size"], sample_bytes.len() as u64);
        assert_eq!(art.attributes["original_file_size"], sample_bytes.len() as u64);
        assert_eq!(art.attributes["inner_metadata_bytes"], inner_len as u64);
        assert_eq!(art.attributes["materialized"], true);
        assert_eq!(
            art.attributes["derived_relative_path"],
            derived.relative_path
        );
    }
}

#[test]
fn rejects_invalid_magic_truncation_symlink_and_cancellation() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Invalid magic
    let bad_magic = tmp.path().join("bad-magic");
    fs::write(&bad_magic, apply_defender_rc4(&[0xDE; 80]).as_slice()).unwrap();
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("bad-magic", bad_magic, None),
        &QuarantineConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));
    assert_eq!(err.code(), "MALFORMED_DEFENDER_QUARANTINE");

    // 2. Truncated header (< 60 bytes)
    let short_hdr = tmp.path().join("short");
    fs::write(&short_hdr, [0u8; 32]).unwrap();
    let err = parse_input(
        &make_input("short", short_hdr, None),
        &QuarantineConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 3. Truncated section payload
    let mut trunc_plain = vec![0u8; 0x3C];
    trunc_plain[0..4].copy_from_slice(&0x0000_0B0Bu32.to_le_bytes());
    trunc_plain[0x28..0x2C].copy_from_slice(&16u32.to_le_bytes());
    trunc_plain[0x2C..0x30].copy_from_slice(&1000u32.to_le_bytes());
    trunc_plain.extend_from_slice(&[0x11; 32]); // far shorter than 16 + 1000
    let trunc_path = tmp.path().join("truncated");
    fs::write(&trunc_path, apply_defender_rc4(&trunc_plain).as_slice()).unwrap();
    let err = parse_input(
        &make_input("trunc", trunc_path, None),
        &QuarantineConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));

    // 4. Symlink rejection
    #[cfg(unix)]
    {
        let target = tmp.path().join("real-target");
        fs::write(&target, build_resource_data_direct(&[0; 8], b"abc")).unwrap();
        let link = tmp.path().join("symlink-input");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = parse_input(
            &make_input("symlink", link, None),
            &QuarantineConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::UnsupportedInput(_)));
        assert_eq!(err.code(), "UNSUPPORTED_INPUT");
    }

    // 5. Cancellation
    let valid = tmp.path().join("valid-cancel");
    fs::write(&valid, build_resource_data_direct(&[0; 8], b"payload")).unwrap();
    let err = parse_input(
        &make_input("cancel", valid, None),
        &QuarantineConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");
}

#[test]
fn detects_entries_and_resource_data_without_path_hints() {
    let tmp = tempfile::tempdir().unwrap();

    // Ambiguous filename containing Entries structure
    let unix_secs: u64 = 19_889 * 86_400;
    let ft = 116_444_736_000_000_000 + unix_secs * 10_000_000;
    let data1 = build_entries_data1([0x42; 16], ft, 12345, "PUA:Win32/Generic");
    let data2 = build_entries_data2(&[build_data2_entry(
        r"\\?\C:\Temp\pua.bin",
        1,
        "file",
        Some([0x77; 20]),
    )]);
    let entry_generic = tmp.path().join("opaque-blob-1");
    fs::write(&entry_generic, build_container(&data1, &data2)).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("auto-entry", entry_generic, None),
        &QuarantineConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.record_kind, Some(RecordKind::Entry));
    assert_eq!(sink.artifacts[0].attributes["threat_name"], "PUA:Win32/Generic");

    // Ambiguous filename containing ResourceData structure
    let res_generic = tmp.path().join("opaque-blob-2");
    let raw = b"raw-quarantined-script-content";
    fs::write(&res_generic, build_resource_data_direct(&[0x01; 24], raw)).unwrap();

    let mut sink2 = CollectingSink::default();
    let stats2 = parse_input(
        &make_input("auto-res", res_generic, None),
        &QuarantineConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink2,
    )
    .unwrap();
    assert_eq!(stats2.record_kind, Some(RecordKind::ResourceData));
    assert_eq!(
        sink2.artifacts[0].attributes["sample_sha256"],
        hex::encode(Sha256::digest(raw))
    );
}

#[test]
fn streaming_large_resource_data_and_safety_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("output");
    fs::create_dir(&out_dir).unwrap();

    // Multi-chunk (~150 KiB) synthetic sample to exercise streaming RC4 + SHA-256 + write
    let large_sample: Vec<u8> = (0..150_000usize)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
        .collect();
    let expected_sha256 = hex::encode(Sha256::digest(&large_sample));
    let sha1 = "FEDCBA9876543210FEDCBA9876543210FEDCBA98";
    let res_path = tmp.path().join(sha1);
    fs::write(
        &res_path,
        build_resource_data_with_inner_header(&[0x01; 40], 0x28, &large_sample),
    )
    .unwrap();

    // 1. extractQuarantinedSample=true without outputDirectory warns and stays metadata-only
    let mut warn_sink = CollectingSink::default();
    let warn_stats = parse_input(
        &make_input(
            "no-outdir",
            res_path.clone(),
            Some(&format!("Windows Defender/Quarantine/ResourceData/FE/{sha1}")),
        ),
        &QuarantineConfig {
            extract_quarantined_sample: true,
            output_directory: None,
            ..QuarantineConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut warn_sink,
    )
    .unwrap();
    assert!(!warn_stats.materialized);
    assert!(warn_sink.derived_files.is_empty());
    assert!(
        warn_sink
            .warnings
            .iter()
            .any(|w| w.code == "OUTPUT_DIRECTORY_REQUIRED")
    );
    assert_eq!(
        warn_sink.artifacts[0].attributes["sample_sha256"],
        expected_sha256
    );
    assert_eq!(
        warn_sink.artifacts[0].attributes["sample_size"],
        large_sample.len() as u64
    );

    // 2. maxDerivedBytes exceeded fails closed without leaving any files in outputDirectory
    let mut limit_sink = CollectingSink::default();
    let limit_err = parse_input(
        &make_input(
            "over-derived-limit",
            res_path.clone(),
            Some(&format!("Windows Defender/Quarantine/ResourceData/FE/{sha1}")),
        ),
        &QuarantineConfig {
            extract_quarantined_sample: true,
            output_directory: Some(out_dir.clone()),
            max_derived_bytes: 1024,
            ..QuarantineConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut limit_sink,
    )
    .unwrap_err();
    assert!(matches!(limit_err, PluginError::ExportFailed(_)));
    assert_eq!(limit_err.code(), "EXPORT_FAILED");
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // 3. Full multi-chunk opt-in extraction succeeds with verified SHA-256 and 0400 perms
    let mut extract_sink = CollectingSink::default();
    let extract_stats = parse_input(
        &make_input(
            "large-extract",
            res_path,
            Some(&format!("Windows Defender/Quarantine/ResourceData/FE/{sha1}")),
        ),
        &QuarantineConfig {
            extract_quarantined_sample: true,
            output_directory: Some(out_dir.clone()),
            ..QuarantineConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut extract_sink,
    )
    .unwrap();
    assert!(extract_stats.materialized);
    assert_eq!(extract_stats.derived_bytes, large_sample.len() as u64);
    assert_eq!(extract_sink.derived_files[0].sha256, expected_sha256);
    assert_eq!(
        fs::read(&extract_sink.derived_files[0].path).unwrap(),
        large_sample
    );

    // 4. Symlink outputDirectory rejected by config parser
    #[cfg(unix)]
    {
        let link_dir = tmp.path().join("out-symlink");
        std::os::unix::fs::symlink(&out_dir, &link_dir).unwrap();
        let err = QuarantineConfig::from_json(&json!({
            "extractQuarantinedSample": true,
            "outputDirectory": link_dir
        }))
        .unwrap_err();
        assert!(matches!(err, PluginError::InvalidConfig(_)));
        assert_eq!(err.code(), "INVALID_CONFIG");
    }
}
