//! Disposable synthetic files only. No real evidence, jobs or API endpoints.
#![cfg(target_os = "linux")]
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{AppState, Config, models::DataSourceRecord, router};
use serde_json::{Value, json};
use std::{fs, path::Path, time::Duration};
use tower::ServiceExt;

async fn call(
    state: &AppState,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    let body = if let Some(value) = body {
        request = request.header("content-type", "application/json");
        Body::from(value.to_string())
    } else {
        Body::empty()
    };
    let response = router(state.clone())
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let data = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&data).unwrap_or(Value::Null))
}
fn fat12(path: &Path) -> Vec<u8> {
    let mut bytes = vec![0; 1_474_560];
    bytes[..3].copy_from_slice(&[0xeb, 0x3c, 0x90]);
    bytes[3..11].copy_from_slice(b"MSDOS5.0");
    bytes[11..13].copy_from_slice(&512u16.to_le_bytes());
    bytes[13] = 1;
    bytes[14..16].copy_from_slice(&1u16.to_le_bytes());
    bytes[16] = 2;
    bytes[17..19].copy_from_slice(&224u16.to_le_bytes());
    bytes[19..21].copy_from_slice(&2880u16.to_le_bytes());
    bytes[21] = 0xf0;
    bytes[22..24].copy_from_slice(&9u16.to_le_bytes());
    bytes[24..26].copy_from_slice(&18u16.to_le_bytes());
    bytes[26..28].copy_from_slice(&2u16.to_le_bytes());
    bytes[38] = 0x29;
    bytes[39..43].copy_from_slice(&123u32.to_le_bytes());
    bytes[43..54].copy_from_slice(b"SYNTHETIC  ");
    bytes[54..62].copy_from_slice(b"FAT12   ");
    bytes[510..512].copy_from_slice(&[0x55, 0xaa]);
    for at in [512, 5120] {
        bytes[at..at + 5].copy_from_slice(&[0xf0, 0xff, 0xff, 0xff, 0x0f]);
    }
    let expected = b"VMDK TEST OK\n";
    let root = 19 * 512;
    bytes[root..root + 11].copy_from_slice(b"HELLO   TXT");
    bytes[root + 11] = 0x20;
    bytes[root + 26..root + 28].copy_from_slice(&2u16.to_le_bytes());
    bytes[root + 28..root + 32].copy_from_slice(&(expected.len() as u32).to_le_bytes());
    bytes[33 * 512..33 * 512 + expected.len()].copy_from_slice(expected);
    fs::write(path, &bytes).unwrap();
    bytes
}

#[tokio::test]
async fn unresolved_conversion_intents_block_source_and_case_delete_without_touching_siblings() {
    let temp = tempfile::tempdir().unwrap();
    let config = Config::for_data_dir(temp.path().join("state"));
    let state = AppState::bootstrap(config.clone()).unwrap();
    let (status, case) = call(
        &state,
        Method::POST,
        "/cases",
        Some(json!({"name":"Synthetic representation quarantine"})),
    )
    .await;
    assert!(status.is_success());
    let case = case["id"].as_str().unwrap();
    let original = temp.path().join("source");
    fs::create_dir(&original).unwrap();
    // A detached terminal source is created directly to avoid starting workers.
    let source = DataSourceRecord {
        id: "SOURCE".into(),
        case_id: case.into(),
        name: "Sentinel source".into(),
        path: original.display().to_string(),
        canonical_path: original.canonicalize().unwrap().display().to_string(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: 0,
        artifact_count: 0,
        technique_ids: vec![],
        error: None,
        created_at: martyrdom_api::control::now(),
        updated_at: martyrdom_api::control::now(),
    };
    state.control.create_source(&source).unwrap();
    let root = config
        .data_dir
        .join("cases")
        .join(case)
        .join("sources/SOURCE/image-representation/units");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("invalid-intent.json"), b"invalid").unwrap();
    let (status, sibling) = call(
        &state,
        Method::POST,
        "/cases",
        Some(json!({"name":"Survivor"})),
    )
    .await;
    assert!(status.is_success());
    let sibling = sibling["id"].as_str().unwrap();
    for path in [
        format!("/cases/{case}/data-sources/SOURCE"),
        format!("/cases/{case}"),
    ] {
        assert_eq!(
            call(&state, Method::DELETE, &path, None).await.0,
            StatusCode::CONFLICT
        );
    }
    assert!(state.control.get_case(sibling).unwrap().is_some());
    assert!(state.control.get_source(case, "SOURCE").unwrap().is_some());
    assert!(!state.deletion.pending(case, Some("SOURCE")).unwrap());
    assert!(root.join("invalid-intent.json").exists());
    assert!(original.exists());
    fs::remove_file(root.join("invalid-intent.json")).unwrap();
    fs::write(
        root.parent().unwrap().join("workflow.json"),
        b"invalid whole workflow intent",
    )
    .unwrap();
    for path in [
        format!("/cases/{case}/data-sources/SOURCE"),
        format!("/cases/{case}"),
    ] {
        assert_eq!(
            call(&state, Method::DELETE, &path, None).await.0,
            StatusCode::CONFLICT
        );
    }
    drop(state);
    assert!(
        AppState::bootstrap(config).is_err(),
        "invalid intent must fail startup before reconciliation"
    );
}

#[tokio::test]
async fn busy_whole_wrapper_lock_fails_startup_without_cancelling_then_recovers_after_exit() {
    use std::os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    };
    let temp = tempfile::tempdir().unwrap();
    let config = Config::for_data_dir(temp.path().join("state"));
    let state = AppState::bootstrap(config.clone()).unwrap();
    let (status, case) = call(
        &state,
        Method::POST,
        "/cases",
        Some(json!({"name":"Synthetic lifetime fence"})),
    )
    .await;
    assert!(status.is_success());
    let case = case["id"].as_str().unwrap().to_owned();
    let root = config
        .data_dir
        .join("cases")
        .join(&case)
        .join("sources/SOURCE/image-representation");
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("workflow.lock"))
        .unwrap();
    let intent = json!({"schemaVersion":1,"caseId":case,"sourceId":"SOURCE","generation":"c".repeat(32),"state":"active"});
    fs::write(
        root.join("workflow.json"),
        serde_json::to_vec(&intent).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        root.join("workflow.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    drop(state);
    assert!(AppState::bootstrap(config.clone()).is_err());
    let still: Value =
        serde_json::from_slice(&fs::read(root.join("workflow.json")).unwrap()).unwrap();
    assert_eq!(still["state"], "active");
    drop(lock);
    let restarted = AppState::bootstrap(config).unwrap();
    assert!(!root.join("workflow.json").exists());
    assert!(restarted.control.get_case(&case).unwrap().is_some());
}

#[tokio::test]
async fn completed_validated_representation_can_be_deleted_without_original_or_survivor_loss() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fn metadata(m: &fs::Metadata) -> Value {
        json!({"device":m.dev(),"inode":m.ino(),"uid":m.uid(),"mode":m.mode()&0o7777,"links":m.nlink(),"bytes":m.len(),"atimeNs":m.atime()*1_000_000_000+m.atime_nsec(),"mtimeNs":m.mtime()*1_000_000_000+m.mtime_nsec(),"ctimeNs":m.ctime()*1_000_000_000+m.ctime_nsec()})
    }
    let temp = tempfile::tempdir().unwrap();
    let config = Config::for_data_dir(temp.path().join("state"));
    let state = AppState::bootstrap(config.clone()).unwrap();
    let (_, case) = call(
        &state,
        Method::POST,
        "/cases",
        Some(json!({"name":"Synthetic completed representation"})),
    )
    .await;
    let case = case["id"].as_str().unwrap();
    let (_, survivor) = call(
        &state,
        Method::POST,
        "/cases",
        Some(json!({"name":"Survivor"})),
    )
    .await;
    let original = temp.path().join("synthetic.vmdk");
    let mut header = vec![0; 65536];
    header[..4].copy_from_slice(b"KDMV");
    header[4..8].copy_from_slice(&3u32.to_le_bytes());
    header[8..12].copy_from_slice(&0x30001u32.to_le_bytes());
    header[12..20].copy_from_slice(&2048u64.to_le_bytes());
    header[77..79].copy_from_slice(&1u16.to_le_bytes());
    fs::write(&original, header).unwrap();
    fs::set_permissions(&original, fs::Permissions::from_mode(0o600)).unwrap();
    let source = DataSourceRecord {
        id: "SOURCE".into(),
        case_id: case.into(),
        name: "Synthetic VMDK".into(),
        path: original.display().to_string(),
        canonical_path: original.canonicalize().unwrap().display().to_string(),
        kind: "disk-image".into(),
        status: "ready".into(),
        file_count: 0,
        artifact_count: 0,
        technique_ids: vec![],
        error: None,
        created_at: martyrdom_api::control::now(),
        updated_at: martyrdom_api::control::now(),
    };
    state.control.create_source(&source).unwrap();
    let root = config
        .data_dir
        .join("cases")
        .join(case)
        .join("sources/SOURCE/image-representation");
    fs::create_dir_all(root.join("units")).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let raw = root.join("disk.raw");
    fs::write(&raw, vec![0; 1024 * 1024]).unwrap();
    fs::set_permissions(&raw, fs::Permissions::from_mode(0o600)).unwrap();
    let before = metadata(&original.metadata().unwrap());
    let manifest = json!({"schemaVersion":1,"profile":"standalone-streamOptimized-v1","caseId":case,"sourceId":"SOURCE","sourcePath":source.canonical_path,"source":before,"raw":metadata(&raw.metadata().unwrap()),"sourceSha256":"a".repeat(64),"stagedSha256":"a".repeat(64),"rawSha256":"b".repeat(64),"probe":{"verified":true},"execution":{"verified":true},"nativeHeader":{"virtualBytes":1024*1024}});
    fs::write(
        root.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        root.join("manifest.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        martyrdom_api::image_representation::resolve(&config.data_dir, &source)
            .unwrap()
            .primary,
        raw
    );
    assert_eq!(
        call(
            &state,
            Method::DELETE,
            &format!("/cases/{case}/data-sources/SOURCE"),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(!root.exists());
    assert_eq!(metadata(&original.metadata().unwrap()), before);
    assert!(
        state
            .control
            .get_case(survivor["id"].as_str().unwrap())
            .unwrap()
            .is_some()
    );
}

/// Parent explicitly runs this ignored test only after synthetic sandbox
/// prerequisites. It exercises real VMDK admission, TSK filesystem traversal and
/// content preview, not a fake ready marker or an empty-image conversion.
#[tokio::test]
#[ignore = "explicit synthetic systemd/bwrap/QEMU/TSK integration"]
async fn actual_vmdk_api_ingest_and_content_traverse_same_permanent_raw() {
    assert_eq!(
        std::env::var("MARTYRDOM_VMDK_SANDBOX_TEST").as_deref(),
        Ok("1")
    );
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    let plain = temp.path().join("known.raw");
    let expected_raw = fat12(&plain);
    fs::create_dir(temp.path().join("legacy")).unwrap();
    fs::create_dir(temp.path().join("supported")).unwrap();
    let legacy = temp.path().join("legacy/synthetic.vmdk");
    let source = temp.path().join("supported/synthetic.vmdk");
    let status = std::process::Command::new("/usr/bin/qemu-img")
        .args([
            "convert",
            "-f",
            "raw",
            "-O",
            "vmdk",
            "-o",
            "subformat=streamOptimized",
        ])
        .arg(&plain)
        .arg(&legacy)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    fs::set_permissions(&legacy, fs::Permissions::from_mode(0o600)).unwrap();
    // TEST ONLY: installed QEMU emits finite-GD/redundant-directory flags.
    // The shared bounded fixture utility copies its unchanged allocated graph,
    // replaces only initial flags/RGD/GD and APPENDS a new GD+matching footer.
    // This is explicit fixture construction, never production image repair.
    let fixture_helper =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/tests/vmdk_fixture.py");
    let status = std::process::Command::new("/usr/bin/python3")
        .args(["-I", "-S"])
        .arg(fixture_helper)
        .arg("--source")
        .arg(&legacy)
        .arg("--destination")
        .arg(&source)
        .arg("--known-raw")
        .arg(&plain)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(
        status.success(),
        "supported synthetic footer construction failed"
    );
    let before = source.metadata().unwrap();
    let config = Config::for_data_dir(temp.path().join("state"));
    let state = AppState::bootstrap(config.clone()).unwrap();
    let (status, case) = call(
        &state,
        Method::POST,
        "/cases",
        Some(json!({"name":"Synthetic VMDK filesystem"})),
    )
    .await;
    assert!(status.is_success());
    let case = case["id"].as_str().unwrap();
    let (status, record) = call(
        &state,
        Method::POST,
        &format!("/cases/{case}/data-sources"),
        Some(json!({"path":source,"kind":"disk-image","techniqueIds":[]})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = record["id"].as_str().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let record = loop {
        let record = state.control.get_source(case, id).unwrap().unwrap();
        if record.status == "ready" {
            break record;
        }
        assert_ne!(
            record.status, "failed",
            "synthetic VMDK source failed: {:?}",
            record.error
        );
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(
        record.canonical_path,
        source.canonicalize().unwrap().display().to_string()
    );
    assert!(record.file_count > 0);
    let resolved = martyrdom_api::image_representation::resolve(&config.data_dir, &record).unwrap();
    assert_eq!(resolved.tsk_image_type, Some("raw"));
    assert_ne!(resolved.primary, source);
    assert_eq!(fs::read(&resolved.primary).unwrap(), expected_raw);
    let (status, files) = call(
        &state,
        Method::GET,
        &format!("/cases/{case}/files?data_source_id={id}&search=HELLO.TXT"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let file = files["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["name"] == "HELLO.TXT")
        .expect("known FAT file must be traversable");
    let file_id = file["id"].as_str().unwrap();
    // Explicit offset/length follows the existing 206 range contract, even
    // when the requested range covers the whole file. Verify both transports.
    let response = router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/cases/{case}/files/{file_id}/content"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-length"], "13");
    assert_eq!(
        &response.into_body().collect().await.unwrap().to_bytes()[..],
        b"VMDK TEST OK\n"
    );
    let response = router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/cases/{case}/files/{file_id}/content?offset=0&length=13"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()["content-range"], "bytes 0-12/13");
    assert_eq!(response.headers()["accept-ranges"], "bytes");
    assert_eq!(response.headers()["content-length"], "13");
    assert_eq!(
        &response.into_body().collect().await.unwrap().to_bytes()[..],
        b"VMDK TEST OK\n"
    );
    let after = source.metadata().unwrap();
    assert_eq!(
        (
            after.dev(),
            after.ino(),
            after.len(),
            after.atime(),
            after.atime_nsec(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec()
        ),
        (
            before.dev(),
            before.ino(),
            before.len(),
            before.atime(),
            before.atime_nsec(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec()
        )
    );
    let raw = resolved.primary;
    drop(state);
    let restarted = AppState::bootstrap(config).unwrap();
    let record = restarted.control.get_source(case, id).unwrap().unwrap();
    assert_eq!(
        martyrdom_api::image_representation::resolve(&restarted.config.data_dir, &record)
            .unwrap()
            .primary,
        raw
    );
}
