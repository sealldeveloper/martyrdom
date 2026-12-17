use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config,
    control::now,
    models::{ArtifactBatch, ArtifactRecord, CaseRecord, DataSourceRecord},
    router,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;

fn source(case_id: &str, id: &str, path: &std::path::Path) -> DataSourceRecord {
    let timestamp = now();
    DataSourceRecord {
        id: id.into(),
        case_id: case_id.into(),
        name: id.into(),
        path: path.display().to_string(),
        canonical_path: path.display().to_string(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: 0,
        artifact_count: 0,
        technique_ids: vec![],
        error: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    }
}

fn artifact(id: &str, artifact_type: &str, details: Value) -> ArtifactRecord {
    ArtifactRecord {
        id: id.into(),
        case_id: "CASE".into(),
        data_source_id: "SOURCE".into(),
        file_id: None,
        artifact_type: artifact_type.into(),
        title: "Safe title".into(),
        value: "Safe summary".into(),
        source: "evidence".into(),
        timestamp: None,
        domain: None,
        details,
        parser_id: "test".into(),
        parser_version: "1".into(),
        provenance: json!({}),
    }
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

#[tokio::test]
async fn exact_secret_reveal_is_one_field_source_scoped_and_no_store() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
    let timestamp = now();
    state
        .control
        .create_case(&CaseRecord {
            id: "CASE".into(),
            name: "Secret API".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            status: "open".into(),
            created_at: timestamp.clone(),
            updated_at: timestamp,
            data_source_count: 0,
        })
        .unwrap();
    state
        .control
        .create_source(&source("CASE", "SOURCE", &evidence))
        .unwrap();
    state
        .control
        .create_source(&source("CASE", "OTHER", &evidence))
        .unwrap();
    state
        .analytics
        .append_artifact_batch(&ArtifactBatch {
            case_id: "CASE".into(),
            source_id: "SOURCE".into(),
            rows: vec![
                artifact(
                    "system-secret",
                    "os.system_secret",
                    json!({"attributes": {
                        "credential_kind": "machine-secret",
                        "future_material": "SYSTEM-SENTINEL"
                    }}),
                ),
                artifact(
                    "orphan-credential",
                    "os.account_credential",
                    json!({"attributes": {
                        "credential_kind": "cached-domain-credential",
                        "account_id": "",
                        "dcc2_hash": "ACCOUNT-SENTINEL"
                    }}),
                ),
            ],
            batch_sequence: 1,
            module_run_id: None,
            technique_id: None,
        })
        .unwrap();
    let app = router(state);

    let generic = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/cases/CASE/artifacts")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(generic.status(), StatusCode::OK);
    let generic = body_json(generic).await;
    let generic_text = serde_json::to_string(&generic).unwrap();
    assert!(!generic_text.contains("SYSTEM-SENTINEL"));
    assert!(!generic_text.contains("ACCOUNT-SENTINEL"));
    assert!(generic_text.contains("Safe summary"));

    let reveal = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/cases/CASE/data-sources/SOURCE/artifacts/system-secret/secrets/reveal")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"fieldPath":"future_material"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reveal.status(), StatusCode::OK);
    assert_eq!(
        reveal
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store, private"
    );
    let reveal = body_json(reveal).await;
    assert_eq!(
        reveal,
        json!({
            "artifactId": "system-secret",
            "dataSourceId": "SOURCE",
            "fieldPath": "/attributes/future_material",
            "value": "SYSTEM-SENTINEL"
        })
    );

    let orphan = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/cases/CASE/data-sources/SOURCE/artifacts/orphan-credential/secrets/reveal")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"fieldPath":"dcc2_hash"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(orphan.status(), StatusCode::OK);
    assert_eq!(body_json(orphan).await["value"], "ACCOUNT-SENTINEL");

    for (uri, field, expected) in [
        (
            "/cases/CASE/data-sources/OTHER/artifacts/system-secret/secrets/reveal",
            "future_material",
            StatusCode::NOT_FOUND,
        ),
        (
            "/cases/CASE/data-sources/SOURCE/artifacts/system-secret/secrets/reveal",
            "credential_kind",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"fieldPath": field}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}
