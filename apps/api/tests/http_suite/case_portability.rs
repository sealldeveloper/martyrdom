use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config,
    models::{
        ArtifactBatch, ArtifactQuery, ArtifactRecord, CaseRecord, DataSourceRecord, FileBatch,
        FileQuery, FileRecord,
    },
    portability::{MAX_PACKAGE_BYTES, PACKAGE_MEDIA_TYPE, PortableCasePackage, payload_digest},
    router,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;

fn file(case_id: &str, source_id: &str) -> FileRecord {
    FileRecord {
        id: "file-original".into(),
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        parent_id: None,
        name: "Cookies.sqlite".into(),
        path: "Users/alice/Browser/Cookies.sqlite".into(),
        extension: "sqlite".into(),
        mime_type: "application/vnd.sqlite3".into(),
        acquisition_mime_type: "application/octet-stream".into(),
        detected_mime_type: Some("application/vnd.sqlite3".into()),
        detected_mime_confidence: Some(99),
        detected_mime_parser: Some("org.martyrdom.file-type".into()),
        detected_mime_version: Some("1.0.0".into()),
        size: Some(4096),
        modified_at: Some("2026-01-01T00:00:00Z".into()),
        created_at: None,
        accessed_at: None,
        hash: Some("abc123".into()),
        kind: "file".into(),
        allocation: "allocated".into(),
        artifact_count: 5,
        tags: vec!["Browser data".into()],
        owner: Some("alice".into()),
        permissions: None,
        preview_text: Some("FILE_PREVIEW_SECRET_MUST_NOT_EXPORT".into()),
        content_path: Some("/host/coordinator/derived/private.sqlite".into()),
        derivation_depth: 2,
        content_sha256: Some("deadbeef".into()),
        ancestry_hashes: vec!["ancestor-secret".into()],
    }
}

fn artifact(case_id: &str, source_id: &str) -> ArtifactRecord {
    ArtifactRecord {
        id: "artifact-original".into(),
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        file_id: Some("file-original".into()),
        artifact_type: "web.cookie".into(),
        title: "session cookie".into(),
        value: "COOKIE_EVIDENCE_VALUE".into(),
        source: "Users/alice/Browser/Cookies.sqlite".into(),
        timestamp: Some("2026-01-02T00:00:00Z".into()),
        domain: Some("example.test".into()),
        details: json!({
            "category": "data",
            "sensitivity": "secret",
            "attributes": {
                "name": "session",
                "value": "COOKIE_EVIDENCE_VALUE",
                "secret_fields": ["value"]
            },
            "contentPath": "/host/private/content"
        }),
        parser_id: "org.martyrdom.browser.chromium".into(),
        parser_version: "1.0.0".into(),
        provenance: json!({
            "sourcePath": "Users/alice/Browser/Cookies.sqlite",
            "canonicalPath": "/host/evidence/original/Cookies.sqlite"
        }),
    }
}

fn secret_artifact(
    case_id: &str,
    source_id: &str,
    id: &str,
    artifact_type: &str,
    attributes: Value,
) -> ArtifactRecord {
    ArtifactRecord {
        id: id.into(),
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        file_id: Some("file-original".into()),
        artifact_type: artifact_type.into(),
        title: "safe sensitive artifact".into(),
        value: "safe sensitive artifact".into(),
        source: "Users/alice/Browser/Cookies.sqlite".into(),
        timestamp: None,
        domain: None,
        details: json!({
            "category": "data",
            "sensitivity": "secret",
            "attributes": attributes,
        }),
        parser_id: "test.secret-artifacts".into(),
        parser_version: "1.0.0".into(),
        provenance: json!({"sourcePath":"synthetic"}),
    }
}

fn fixture_state() -> (tempfile::TempDir, AppState, String) {
    let temp = tempdir().unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
    let timestamp = "2026-01-01T00:00:00.000Z".to_owned();
    let case = CaseRecord {
        id: "case-original".into(),
        name: "Portable source case".into(),
        number: "P-1".into(),
        examiner: "Examiner".into(),
        description: "Portable fixture".into(),
        created_at: timestamp.clone(),
        updated_at: timestamp.clone(),
        status: "open".into(),
        data_source_count: 1,
    };
    state.control.create_case(&case).unwrap();
    let source = DataSourceRecord {
        id: "source-original".into(),
        case_id: case.id.clone(),
        name: "Browser evidence".into(),
        path: "/HOST/SECRET/evidence".into(),
        canonical_path: "/canonical/HOST/SECRET/evidence".into(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: 1,
        artifact_count: 5,
        technique_ids: vec!["org.martyrdom.browser.chromium".into()],
        error: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    };
    state.control.create_source(&source).unwrap();
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: case.id.clone(),
            source_id: source.id.clone(),
            rows: vec![file(&case.id, &source.id)],
            batch_sequence: 1,
        })
        .unwrap();
    state
        .analytics
        .append_artifact_batch(&ArtifactBatch {
            case_id: case.id.clone(),
            source_id: source.id,
            rows: vec![
                artifact(&case.id, "source-original"),
                secret_artifact(
                    &case.id,
                    "source-original",
                    "firefox-login-secret",
                    "web.login",
                    json!({
                        "username":"FIREFOX-USERNAME-SENTINEL",
                        "password":"FIREFOX-PASSWORD-SENTINEL",
                        "unknown_fields":"FIREFOX-UNKNOWN-SENTINEL",
                        "secret_fields":["username","password","unknown_fields"]
                    }),
                ),
                secret_artifact(
                    &case.id,
                    "source-original",
                    "chromium-payment-secret",
                    "web.autofill",
                    json!({
                        "record_kind":"local_card",
                        "card_number":"CHROMIUM-CARD-SENTINEL",
                        "secret_fields":["card_number"]
                    }),
                ),
                secret_artifact(
                    &case.id,
                    "source-original",
                    "windows-system-secret",
                    "os.system_secret",
                    json!({
                        "credential_kind":"future-secret",
                        "secret_fields":["future_private_blob"],
                        "future_private_blob":"WINDOWS-DECLARED-SENTINEL",
                        "future_undeclared_blob":"WINDOWS-UNDECLARED-SENTINEL"
                    }),
                ),
                secret_artifact(
                    &case.id,
                    "source-original",
                    "electron-app-secret",
                    "app.credential",
                    json!({
                        "app":"signal",
                        "credential_kind":"session_token",
                        "state":"recovered",
                        "source_store":"config_json",
                        "secret_fields":["value"],
                        "value":"ELECTRON-APP-SENTINEL",
                        "future_undeclared_material":"ELECTRON-FUTURE-SENTINEL"
                    }),
                ),
            ],
            batch_sequence: 2,
            module_run_id: None,
            technique_id: None,
        })
        .unwrap();
    (temp, state, case.id)
}

async fn export(app: axum::Router, case_id: &str) -> (axum::http::HeaderMap, Vec<u8>) {
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/cases/{case_id}/export"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CONTENT_TYPE).unwrap(),
        PACKAGE_MEDIA_TYPE
    );
    assert!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("attachment; filename=\"martyrdom-case-")
    );
    assert!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with(".martyrdom-case\"")
    );
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (headers, bytes)
}

async fn import(app: axum::Router, bytes: Vec<u8>) -> (StatusCode, Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/cases/import")
                .header(header::CONTENT_TYPE, PACKAGE_MEDIA_TYPE)
                .body(Body::from(bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn portable_case_round_trips_twice_without_host_paths_and_keeps_artifact_evidence() {
    let (_temp, state, case_id) = fixture_state();
    let app = router(state.clone());
    let (_, bytes) = export(app.clone(), &case_id).await;
    let encoded = String::from_utf8(bytes.clone()).unwrap();
    assert!(!encoded.contains("/HOST/SECRET/evidence"));
    assert!(!encoded.contains("/canonical/HOST/SECRET"));
    assert!(!encoded.contains("/host/coordinator/derived"));
    assert!(!encoded.contains("FILE_PREVIEW_SECRET_MUST_NOT_EXPORT"));
    assert!(!encoded.contains("/host/private/content"));
    assert!(!encoded.contains("/host/evidence/original"));
    assert!(!encoded.contains("techniqueIds"));
    for sentinel in [
        "COOKIE_EVIDENCE_VALUE",
        "FIREFOX-USERNAME-SENTINEL",
        "FIREFOX-PASSWORD-SENTINEL",
        "FIREFOX-UNKNOWN-SENTINEL",
        "CHROMIUM-CARD-SENTINEL",
        "WINDOWS-DECLARED-SENTINEL",
        "WINDOWS-UNDECLARED-SENTINEL",
        "ELECTRON-APP-SENTINEL",
        "ELECTRON-FUTURE-SENTINEL",
    ] {
        assert!(
            !encoded.contains(sentinel),
            "portable export leaked {sentinel}"
        );
    }
    assert!(encoded.contains("[REDACTED]"));

    let package: PortableCasePackage = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(package.payload.summary.source_count, 1);
    assert_eq!(package.payload.summary.file_count, 1);
    assert_eq!(package.payload.summary.artifact_count, 5);
    assert_eq!(package.payload.provenance.secret_artifact_count, 5);
    assert!(
        package
            .payload
            .artifacts
            .iter()
            .all(|artifact| artifact.secret_fields_redacted)
    );

    let (status, first) = import(app.clone(), bytes.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["fileCount"], 1);
    assert_eq!(first["artifactCount"], 5);
    assert_eq!(first["sourceCount"], 1);
    assert_eq!(first["case"]["name"], "Portable source case (imported)");
    let first_id = first["case"]["id"].as_str().unwrap();
    assert_ne!(first_id, case_id);

    let imported_sources = state.control.list_sources(first_id).unwrap();
    assert_eq!(imported_sources.len(), 1);
    assert_eq!(imported_sources[0].status, "detached");
    assert!(imported_sources[0].path.starts_with("portable://detached/"));
    assert!(imported_sources[0].technique_ids.is_empty());
    let analysis_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/cases/{first_id}/data-sources/{}/analysis-runs",
                    imported_sources[0].id
                ))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"techniqueIds":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(analysis_response.status(), StatusCode::CONFLICT);
    let imported_audit = state.control.list_audit_events(first_id, 10).unwrap();
    assert_eq!(imported_audit[0].action, "case.imported");
    let original_audit = state.control.list_audit_events(&case_id, 10).unwrap();
    assert_eq!(original_audit[0].action, "case.exported");
    let imported_files = state
        .analytics
        .list_files(first_id, &FileQuery::default())
        .unwrap();
    assert_eq!(imported_files.total, 1);
    assert_ne!(imported_files.items[0].id, "file-original");
    assert!(imported_files.items[0].preview_text.is_none());
    assert!(imported_files.items[0].content_path.is_none());
    let imported_artifacts = state
        .analytics
        .list_artifacts(first_id, &ArtifactQuery::default())
        .unwrap();
    assert_eq!(imported_artifacts.total, 5);
    let imported_cookie = imported_artifacts
        .items
        .iter()
        .find(|artifact| artifact.artifact_type == "web.cookie")
        .unwrap();
    assert_eq!(imported_cookie.value, "[REDACTED]");
    assert_eq!(imported_cookie.details["attributes"]["value"], "[REDACTED]");
    assert!(imported_artifacts.items.iter().all(|artifact| {
        artifact.file_id.as_deref() == Some(imported_files.items[0].id.as_str())
    }));

    let (status, second) = import(app, bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_ne!(second["case"]["id"], first["case"]["id"]);
    assert_eq!(second["case"]["name"], "Portable source case (imported) 2");
}

#[tokio::test]
async fn portable_import_preserves_ordered_per_source_receipts_and_watermarks() {
    let (temp, state, case_id) = fixture_state();
    let original_source = state.control.list_sources(&case_id).unwrap().remove(0);
    let mut second = original_source.clone();
    second.id = "source-second".into();
    second.name = "Second evidence".into();
    second.created_at = "2026-01-02T00:00:00.000Z".into();
    second.updated_at = second.created_at.clone();
    second.path = "/HOST/SECRET/second".into();
    second.canonical_path = "/canonical/HOST/SECRET/second".into();
    second.file_count = 2;
    second.artifact_count = 0;
    state.control.create_source(&second).unwrap();
    let mut third = original_source;
    third.id = "source-empty".into();
    third.name = "Empty evidence".into();
    third.created_at = "2026-01-03T00:00:00.000Z".into();
    third.updated_at = third.created_at.clone();
    third.path = "/HOST/SECRET/empty".into();
    third.canonical_path = "/canonical/HOST/SECRET/empty".into();
    third.file_count = 0;
    third.artifact_count = 0;
    state.control.create_source(&third).unwrap();

    let mut second_files = vec![file(&case_id, &second.id), file(&case_id, &second.id)];
    for (index, row) in second_files.iter_mut().enumerate() {
        row.id = format!("file-second-{index}");
        row.name = format!("evidence-{index}.sqlite");
        row.path = format!("Users/bob/evidence-{index}.sqlite");
        row.artifact_count = 0;
    }
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: case_id.clone(),
            source_id: second.id,
            rows: second_files,
            batch_sequence: 3,
        })
        .unwrap();

    let app = router(state.clone());
    let (_, bytes) = export(app.clone(), &case_id).await;
    let package: PortableCasePackage = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(package.payload.summary.source_count, 3);
    assert_eq!(package.payload.summary.file_count, 3);
    assert_eq!(package.payload.summary.artifact_count, 5);
    let before = state.analytics.watermark();
    let (status, response) = import(app, bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    assert_eq!(response["sourceCount"], 3);
    assert_eq!(response["fileCount"], 3);
    assert_eq!(response["artifactCount"], 5);
    let imported_case_id = response["case"]["id"].as_str().unwrap();
    let imported_sources = state.control.list_sources(imported_case_id).unwrap();
    assert_eq!(imported_sources.len(), 3);
    assert_eq!(state.analytics.watermark(), before + 3);
    assert_eq!(
        state
            .analytics
            .list_files(imported_case_id, &FileQuery::default())
            .unwrap()
            .total,
        3
    );
    assert_eq!(
        state
            .analytics
            .list_artifacts(imported_case_id, &ArtifactQuery::default())
            .unwrap()
            .total,
        5
    );

    let connection = duckdb::Connection::open(temp.path().join("state/analytics.duckdb")).unwrap();
    let mut statement = connection
        .prepare(
            "SELECT watermark, data_source_id, record_kind, batch_sequence, row_count \
             FROM ingest_batches WHERE case_id=? ORDER BY watermark",
        )
        .unwrap();
    let receipts = statement
        .query_map([imported_case_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let source_id = |name: &str| {
        imported_sources
            .iter()
            .find(|source| source.name == name)
            .unwrap()
            .id
            .clone()
    };
    assert_eq!(
        receipts,
        vec![
            (
                before as i64 + 1,
                source_id("Browser evidence"),
                "files".into(),
                0,
                1
            ),
            (
                before as i64 + 2,
                source_id("Browser evidence"),
                "artifacts".into(),
                0,
                5
            ),
            (
                before as i64 + 3,
                source_id("Second evidence"),
                "files".into(),
                0,
                2
            ),
        ]
    );
    assert!(
        imported_sources
            .iter()
            .any(|source| source.name == "Empty evidence")
    );
}

#[tokio::test]
async fn portable_import_validates_deep_parent_chains_and_rejects_cycles_and_cross_source_parents()
{
    let (_temp, state, case_id) = fixture_state();
    let app = router(state.clone());
    let (_, bytes) = export(app.clone(), &case_id).await;
    let mut package: PortableCasePackage = serde_json::from_slice(&bytes).unwrap();
    let mut parent_id = package.payload.files[0].id.clone();
    for index in 0..4_096 {
        let mut file = package.payload.files[0].clone();
        file.id = format!("chain-{index:05}");
        file.parent_id = Some(parent_id);
        file.name = format!("chain-{index:05}.sqlite");
        file.path = format!("Users/alice/chain/chain-{index:05}.sqlite");
        file.artifact_count = 0;
        parent_id = file.id.clone();
        package.payload.files.push(file);
    }
    package.payload.sources[0].file_count = package.payload.files.len() as u64;
    package.payload.summary.file_count = package.payload.files.len() as u64;
    package.integrity.payload_sha256 = payload_digest(&package.payload).unwrap();
    let (status, imported) = import(app.clone(), serde_json::to_vec(&package).unwrap()).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["fileCount"], 4_097);
    let imported_case_id = imported["case"]["id"].as_str().unwrap();
    assert_eq!(
        state
            .analytics
            .list_files(imported_case_id, &FileQuery::default())
            .unwrap()
            .total,
        4_097
    );

    let mut cycle = package.clone();
    cycle.payload.files[0].parent_id = Some(parent_id);
    cycle.integrity.payload_sha256 = payload_digest(&cycle.payload).unwrap();
    let (status, body) = import(app.clone(), serde_json::to_vec(&cycle).unwrap()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("hierarchy contains a cycle")
    );

    let mut crossing = package;
    let mut extra_source = crossing.payload.sources[0].clone();
    extra_source.id = "source-crossing".into();
    extra_source.name = "Other evidence".into();
    extra_source.file_count = 1;
    extra_source.artifact_count = 0;
    crossing.payload.sources[0].file_count -= 1;
    crossing.payload.sources.push(extra_source);
    crossing.payload.summary.source_count += 1;
    crossing.payload.files.last_mut().unwrap().data_source_id = "source-crossing".into();
    crossing.integrity.payload_sha256 = payload_digest(&crossing.payload).unwrap();
    let (status, body) = import(app, serde_json::to_vec(&crossing).unwrap()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("parent crosses sources")
    );
}

#[tokio::test]
async fn portable_import_rejects_tampering_unknown_fields_and_hostile_references() {
    let (_temp, state, case_id) = fixture_state();
    let app = router(state);
    let (_, bytes) = export(app.clone(), &case_id).await;

    let mut tampered: Value = serde_json::from_slice(&bytes).unwrap();
    tampered["payload"]["case"]["name"] = json!("Tampered");
    let (status, body) = import(app.clone(), serde_json::to_vec(&tampered).unwrap()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body["error"].as_str().unwrap().contains("digest"));

    let mut unknown: Value = serde_json::from_slice(&bytes).unwrap();
    unknown["unexpected"] = json!(true);
    let (status, _) = import(app.clone(), serde_json::to_vec(&unknown).unwrap()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let mut hostile: PortableCasePackage = serde_json::from_slice(&bytes).unwrap();
    hostile.payload.sources[0].id = "../../hostile".into();
    hostile.integrity.payload_sha256 = payload_digest(&hostile.payload).unwrap();
    let (status, body) = import(app.clone(), serde_json::to_vec(&hostile).unwrap()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    let mut crossing: PortableCasePackage = serde_json::from_slice(&bytes).unwrap();
    crossing.payload.artifacts[0].file_id = Some("missing-file".into());
    crossing.integrity.payload_sha256 = payload_digest(&crossing.payload).unwrap();
    let (status, body) = import(app.clone(), serde_json::to_vec(&crossing).unwrap()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body["error"].as_str().unwrap().contains("file reference"));

    let (status, _) = import(app, br#"{"format":"wrong"}"#.to_vec()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn portable_import_enforces_the_raw_body_limit() {
    let (_temp, state, _) = fixture_state();
    let response = router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/cases/import")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(vec![b' '; MAX_PACKAGE_BYTES + 1]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
