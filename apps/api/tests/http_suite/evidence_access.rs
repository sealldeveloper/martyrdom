use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config,
    control::now,
    models::{CaseRecord, DataSourceRecord, FileBatch, FileRecord},
    router,
};
use tempfile::TempDir;
use tower::ServiceExt;

struct Fixture {
    _temp: TempDir,
    root: std::path::PathBuf,
    app: axum::Router,
}

fn file(id: &str, path: &str, size: u64) -> FileRecord {
    FileRecord {
        id: id.into(),
        case_id: "case-evidence".into(),
        data_source_id: "source-evidence".into(),
        parent_id: None,
        name: path.rsplit('/').next().unwrap_or(path).into(),
        path: path.into(),
        extension: String::new(),
        mime_type: "application/octet-stream".into(),
        acquisition_mime_type: "application/octet-stream".into(),
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: Some(size),
        modified_at: None,
        created_at: None,
        accessed_at: None,
        hash: None,
        kind: "file".into(),
        allocation: "allocated".into(),
        artifact_count: 0,
        tags: vec![],
        owner: None,
        permissions: None,
        preview_text: None,
        content_path: None,
        derivation_depth: 0,
        content_sha256: None,
        ancestry_hashes: Vec::new(),
    }
}

fn fixture(rows: Vec<FileRecord>) -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("evidence");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("sample.bin"), b"0123456789").unwrap();
    std::fs::write(temp.path().join("outside-secret.txt"), b"outside").unwrap();

    let config = Config::for_data_dir(temp.path().join("state"));
    let state = AppState::bootstrap(config).unwrap();
    let timestamp = now();
    state
        .control
        .create_case(&CaseRecord {
            id: "case-evidence".into(),
            name: "Evidence access".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
            status: "open".into(),
            data_source_count: 0,
        })
        .unwrap();
    state
        .control
        .create_source(&DataSourceRecord {
            id: "source-evidence".into(),
            case_id: "case-evidence".into(),
            name: "Evidence".into(),
            path: root.display().to_string(),
            canonical_path: root.canonicalize().unwrap().display().to_string(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: rows.len() as u64,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: timestamp.clone(),
            updated_at: timestamp,
        })
        .unwrap();
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: "case-evidence".into(),
            source_id: "source-evidence".into(),
            rows,
            batch_sequence: 1,
        })
        .unwrap();

    Fixture {
        _temp: temp,
        root,
        app: router(state),
    }
}

async fn preview(
    app: &axum::Router,
    file_id: &str,
    range: Option<&str>,
) -> axum::response::Response {
    let mut builder =
        Request::builder().uri(format!("/cases/case-evidence/files/{file_id}/content"));
    if let Some(value) = range {
        builder = builder.header(header::RANGE, value);
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn capability_preview_preserves_bounded_http_ranges() {
    let fixture = fixture(vec![file("sample", "sample.bin", 10)]);
    let response = preview(&fixture.app, "sample", Some("bytes=2-5")).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 2-5/10");
    assert_eq!(response.headers()[header::CONTENT_LENGTH], "4");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"2345");

    let response = preview(&fixture.app, "sample", Some("bytes=20-21")).await;
    assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes */10");
}

#[cfg(unix)]
#[tokio::test]
async fn traversal_links_and_root_substitution_fail_without_host_path_leakage() {
    use std::os::unix::fs::symlink;

    let fixture = fixture(vec![
        file("traversal", "../outside-secret.txt", 7),
        file("linked", "linked.bin", 7),
        file("sample", "sample.bin", 10),
    ]);
    symlink(
        fixture.root.parent().unwrap().join("outside-secret.txt"),
        fixture.root.join("linked.bin"),
    )
    .unwrap();

    for id in ["traversal", "linked"] {
        let response = preview(&fixture.app, id, Some("bytes=0-3")).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains(&fixture.root.display().to_string()));
        assert!(!text.contains("outside-secret.txt"));
    }

    let original = fixture.root.parent().unwrap().join("evidence-original");
    let replacement = fixture.root.parent().unwrap().join("replacement");
    std::fs::create_dir(&replacement).unwrap();
    std::fs::write(replacement.join("sample.bin"), b"attacker!!").unwrap();
    std::fs::rename(&fixture.root, &original).unwrap();
    symlink(&replacement, &fixture.root).unwrap();

    let response = preview(&fixture.app, "sample", Some("bytes=0-3")).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains(&fixture.root.display().to_string()));
    assert!(!text.contains(&replacement.display().to_string()));
    assert!(!text.contains("attacker"));
}
