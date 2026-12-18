use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

use martyrdom_windows_defender_quarantine::apply_defender_rc4;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn run_worker(lines: &[Value]) -> Vec<Value> {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-defender-quarantine");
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

fn build_container(data1: &[u8], data2: &[u8]) -> Vec<u8> {
    let mut plain = vec![0u8; 0x3C];
    plain[0..4].copy_from_slice(&0x0000_0B0Bu32.to_le_bytes());
    plain[0x28..0x2C].copy_from_slice(&(data1.len() as u32).to_le_bytes());
    plain[0x2C..0x30].copy_from_slice(&(data2.len() as u32).to_le_bytes());
    plain.extend_from_slice(data1);
    plain.extend_from_slice(data2);
    apply_defender_rc4(&plain).to_vec()
}

fn sample_resource_data(sample: &[u8]) -> Vec<u8> {
    let sd = vec![0x01, 0x00, 0x04, 0x80, 0x20, 0x00, 0x00, 0x00];
    let mut payload = vec![0u8; 0x28];
    payload[0..4].copy_from_slice(&0x28u32.to_le_bytes());
    payload[0x20..0x28].copy_from_slice(&(sample.len() as u64).to_le_bytes());
    payload.extend_from_slice(sample);
    build_container(&sd, &payload)
}

fn sample_entries_file() -> Vec<u8> {
    let mut data1 = Vec::new();
    data1.extend_from_slice(&[
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00,
    ]);
    data1.extend_from_slice(&[0x00; 16]);
    let ft: u64 = 116_444_736_000_000_000 + (19_889 * 86_400 + 3600) * 10_000_000;
    data1.extend_from_slice(&ft.to_le_bytes());
    data1.extend_from_slice(&99_001u64.to_le_bytes());
    data1.extend_from_slice(&1u32.to_le_bytes());
    data1.extend_from_slice(b"Backdoor:Win64/SyntheticTest\0");

    let mut entry = Vec::new();
    for u in r"\\?\C:\Users\Bob\evil.bin".encode_utf16() {
        entry.extend_from_slice(&u.to_le_bytes());
    }
    entry.extend_from_slice(&0u16.to_le_bytes());
    entry.extend_from_slice(&1u16.to_le_bytes());
    entry.extend_from_slice(b"file\0");
    while entry.len() % 4 != 0 {
        entry.push(0);
    }
    entry.extend_from_slice(&4u32.to_le_bytes());
    entry.extend_from_slice(&[0xAB; 20]);

    let mut data2 = Vec::new();
    data2.extend_from_slice(&1u32.to_le_bytes());
    data2.extend_from_slice(&8u32.to_le_bytes());
    data2.extend_from_slice(&entry);

    build_container(&data1, &data2)
}

#[test]
fn protocol_metadata_only_default_for_entries_and_resource_data() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("output");
    fs::create_dir(&out_dir).unwrap();

    let entry_path = tmp
        .path()
        .join("{44332211-6655-8877-99AA-BBCCDDEEFF00}");
    fs::write(&entry_path, sample_entries_file()).unwrap();

    let sha1 = "ABABABABABABABABABABABABABABABABABABABAB";
    let raw_sample = b"synthetic-quarantined-malware-content-safe-metadata-only";
    let expected_sha256 = hex::encode(Sha256::digest(raw_sample));
    let res_path = tmp.path().join(sha1);
    fs::write(&res_path, sample_resource_data(raw_sample)).unwrap();

    let frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-meta",
            "config": {
                "outputDirectory": out_dir
            }
        }),
        json!({
            "type": "input",
            "input_id": "inp-entry",
            "staged_path": entry_path,
            "metadata": {
                "source_path": "ProgramData/Microsoft/Windows Defender/Quarantine/Entries/{44332211-6655-8877-99AA-BBCCDDEEFF00}"
            }
        }),
        json!({
            "type": "input",
            "input_id": "inp-res",
            "staged_path": res_path,
            "metadata": {
                "source_path": format!("ProgramData/Microsoft/Windows Defender/Quarantine/ResourceData/AB/{sha1}")
            }
        }),
        json!({ "type": "finish" }),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["derived_file"], true);
    assert_eq!(frames[0]["capabilities"]["metadata_only"], true);
    assert_eq!(
        frames[0]["capabilities"]["sample_extraction_opt_in_config"],
        "extractQuarantinedSample"
    );

    // No derived_file emitted by default even though outputDirectory was provided.
    assert!(!frames.iter().any(|f| f["type"] == "derived_file"));
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    let entry_art = &artifacts[0]["artifact"];
    assert_eq!(entry_art["type"], "windows.defender_quarantine");
    assert_eq!(entry_art["category"], "malware");
    assert_eq!(entry_art["sensitivity"], "restricted");
    assert_eq!(entry_art["timestamp"], "2024-06-15T01:00:00Z");
    assert_eq!(entry_art["attributes"]["record_kind"], "entry");
    assert_eq!(
        entry_art["attributes"]["threat_name"],
        "Backdoor:Win64/SyntheticTest"
    );
    assert_eq!(
        entry_art["attributes"]["original_paths"],
        json!([r"C:\Users\Bob\evil.bin"])
    );
    assert_eq!(
        entry_art["attributes"]["resource_sha1s"],
        json!([sha1.to_ascii_lowercase()])
    );

    let res_art = &artifacts[1]["artifact"];
    assert_eq!(res_art["type"], "windows.defender_quarantine");
    assert_eq!(res_art["category"], "malware");
    assert_eq!(res_art["sensitivity"], "restricted");
    assert_eq!(res_art["attributes"]["record_kind"], "resource_data");
    assert_eq!(res_art["attributes"]["sample_sha256"], expected_sha256);
    assert_eq!(res_art["attributes"]["sample_size"], raw_sample.len() as u64);
    assert_eq!(res_art["attributes"]["materialized"], false);
}

#[test]
fn protocol_opt_in_extract_materializes_readonly_quarantined_derived_file() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("output");
    fs::create_dir(&out_dir).unwrap();

    let sha1 = "CAFEBABECAFEBABECAFEBABECAFEBABECAFEBABE";
    let raw_sample = b"SYNTHETIC_QUARANTINED_SAMPLE_BYTES_OPT_IN_MATERIALIZATION";
    let expected_sha256 = hex::encode(Sha256::digest(raw_sample));

    let res_path = tmp.path().join(sha1);
    fs::write(&res_path, sample_resource_data(raw_sample)).unwrap();

    let frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-extract",
            "config": {
                "extractQuarantinedSample": true,
                "outputDirectory": out_dir
            }
        }),
        json!({
            "type": "input",
            "input_id": "inp-extract-1",
            "staged_path": res_path,
            "metadata": {
                "source_path": format!("ProgramData/Microsoft/Windows Defender/Quarantine/ResourceData/CA/{sha1}")
            }
        }),
        json!({ "type": "finish" }),
    ]);

    assert_eq!(frames[0]["type"], "ready");

    let derived = frames
        .iter()
        .find(|f| f["type"] == "derived_file")
        .expect("derived_file frame");
    assert_eq!(derived["input_id"], "inp-extract-1");
    assert_eq!(derived["relationship"], "defender_quarantine_sample");
    assert_eq!(derived["sensitivity"], "restricted");
    assert_eq!(derived["mime_type"], "application/octet-stream");
    assert_eq!(
        derived["name"],
        format!("{}.quarantined", sha1.to_ascii_lowercase())
    );
    assert_eq!(derived["size"], raw_sample.len() as u64);
    assert_eq!(derived["sha256"], expected_sha256);

    let extracted_path = derived["path"].as_str().unwrap();
    let extracted_bytes = fs::read(extracted_path).expect("read extracted quarantined file");
    assert_eq!(extracted_bytes, raw_sample);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(extracted_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o400);
    }

    let artifact = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("artifact frame");
    assert_eq!(artifact["artifact"]["attributes"]["materialized"], true);
    assert_eq!(
        artifact["artifact"]["attributes"]["derived_relative_path"],
        derived["relative_path"]
    );

    let complete = frames.last().unwrap();
    assert_eq!(complete["type"], "complete");
    assert_eq!(complete["stats"]["artifacts"], 1);
    assert_eq!(complete["stats"]["derived_files"], 1);
    assert_eq!(complete["stats"]["materialized"], true);
    assert_eq!(complete["stats"]["cancelled"], false);
}

#[test]
fn protocol_handles_errors_cancel_and_isolated_output_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("output");
    fs::create_dir(&out_dir).unwrap();

    let res_a = tmp.path().join("1111111111111111111111111111111111111111");
    let res_b = tmp.path().join("2222222222222222222222222222222222222222");
    fs::write(&res_a, sample_resource_data(b"sample-a")).unwrap();
    fs::write(&res_b, sample_resource_data(b"sample-b")).unwrap();

    // Input before start, unsupported protocol, unsupported config key, relative outputDirectory
    let error_frames = run_worker(&[
        json!({
            "type": "input",
            "input_id": "early",
            "staged_path": res_a
        }),
        json!({
            "type": "start",
            "protocol": "wrong/v0",
            "run_id": "bad",
            "config": {}
        }),
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "bad-key",
            "config": { "unknownKey": true }
        }),
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "rel-dir",
            "config": { "outputDirectory": "relative/path" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(error_frames.len(), 4);
    assert_eq!(error_frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(error_frames[1]["code"], "PROTOCOL_ERROR");
    assert_eq!(error_frames[2]["code"], "INVALID_CONFIG");
    assert_eq!(error_frames[3]["code"], "INVALID_CONFIG");

    // Cancel before input
    let cancel_frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "cancel-run",
            "config": {}
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "inp-cancel",
            "staged_path": res_a
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(cancel_frames[0]["type"], "ready");
    assert_eq!(cancel_frames[1]["type"], "error");
    assert_eq!(cancel_frames[1]["code"], "CANCELLED");
    assert_eq!(cancel_frames[2]["type"], "complete");
    assert_eq!(cancel_frames[2]["stats"]["cancelled"], true);

    // Multiple inputs get isolated per-input directories
    let multi_frames = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "multi-extract",
            "config": {
                "extractQuarantinedSample": true,
                "outputDirectory": out_dir
            }
        }),
        json!({
            "type": "input",
            "input_id": "inp-a",
            "staged_path": res_a,
            "metadata": { "source_path": "Windows Defender/Quarantine/ResourceData/11/1111111111111111111111111111111111111111" }
        }),
        json!({
            "type": "input",
            "input_id": "inp-b",
            "staged_path": res_b,
            "metadata": { "source_path": "Windows Defender/Quarantine/ResourceData/22/2222222222222222222222222222222222222222" }
        }),
        json!({ "type": "finish" }),
    ]);
    let derived: Vec<&Value> = multi_frames
        .iter()
        .filter(|f| f["type"] == "derived_file")
        .collect();
    assert_eq!(derived.len(), 2);
    assert_ne!(derived[0]["relative_path"], derived[1]["relative_path"]);
    assert_ne!(derived[0]["path"], derived[1]["path"]);
}
