use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config,
    models::{ArtifactBatch, ArtifactRecord, CaseRecord, DataSourceRecord, FileBatch, FileRecord},
    router,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;

async fn request_json(app: &axum::Router, method: Method, uri: &str, body: Option<Value>) -> Value {
    let mut request = Request::builder().method(method.clone()).uri(uri);
    let body = match body {
        Some(value) => {
            request = request.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        status,
        if method == Method::POST {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        "{method} {uri}: {value}"
    );
    value
}

#[tokio::test]
async fn newly_created_empty_case_never_inherits_another_cases_evidence() {
    // All control and analytics databases live under this disposable directory.
    let temp = tempdir().unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
    let case_id = "synthetic-populated";
    let source_id = "synthetic-source";
    let timestamp = "2026-01-01T00:00:00.000Z".to_owned();
    state
        .control
        .create_case(&CaseRecord {
            id: case_id.into(),
            name: "Synthetic populated case".into(),
            number: "SYN-1".into(),
            examiner: "Regression test".into(),
            description: "Temporary synthetic evidence only".into(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
            status: "open".into(),
            data_source_count: 1,
        })
        .unwrap();
    state
        .control
        .create_source(&DataSourceRecord {
            id: source_id.into(),
            case_id: case_id.into(),
            name: "Synthetic source".into(),
            path: temp.path().join("evidence").display().to_string(),
            canonical_path: temp.path().join("evidence").display().to_string(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 2,
            technique_ids: vec![],
            error: None,
            created_at: timestamp.clone(),
            updated_at: timestamp,
        })
        .unwrap();
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: case_id.into(),
            source_id: source_id.into(),
            batch_sequence: 1,
            rows: vec![FileRecord {
                id: "synthetic-file".into(),
                case_id: case_id.into(),
                data_source_id: source_id.into(),
                parent_id: None,
                name: "History".into(),
                path: "Browser/Default/History".into(),
                extension: "".into(),
                mime_type: "application/vnd.sqlite3".into(),
                acquisition_mime_type: "application/vnd.sqlite3".into(),
                detected_mime_type: None,
                detected_mime_confidence: None,
                detected_mime_parser: None,
                detected_mime_version: None,
                size: Some(64),
                modified_at: None,
                created_at: None,
                accessed_at: None,
                hash: None,
                kind: "file".into(),
                allocation: "allocated".into(),
                artifact_count: 2,
                tags: vec![],
                owner: None,
                permissions: None,
                preview_text: None,
                content_path: None,
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: vec![],
            }],
        })
        .unwrap();
    let artifact = |id: &str, artifact_type: &str, details: Value| ArtifactRecord {
        id: id.into(),
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        file_id: Some("synthetic-file".into()),
        artifact_type: artifact_type.into(),
        title: "Synthetic evidence".into(),
        value: "synthetic.example.test".into(),
        source: "Browser/Default/History".into(),
        timestamp: None,
        domain: None,
        details,
        parser_id: "synthetic-regression".into(),
        parser_version: "1".into(),
        provenance: json!({"sourcePath": "Browser/Default/History"}),
    };
    state
        .analytics
        .append_artifact_batch(&ArtifactBatch {
            case_id: case_id.into(),
            source_id: source_id.into(),
            batch_sequence: 2,
            module_run_id: None,
            technique_id: None,
            rows: vec![
                artifact(
                    "synthetic-history",
                    "web.history",
                    json!({"attributes": {
                        "browser_family": "chromium", "browser_name": "Synthetic browser",
                        "profile_name": "Default", "profile_path": "Browser/Default"
                    }}),
                ),
                artifact(
                    "synthetic-mail",
                    "email.client",
                    json!({"attributes": {
                        "entity_id": "synthetic-mail-client", "client_id": "synthetic-mail-client",
                        "client_key": "synthetic-mail", "client_name": "Synthetic mail client"
                    }}),
                ),
            ],
        })
        .unwrap();
    let app = router(state);

    // Warm the populated-case endpoints before creating and reading the empty case.
    for (suffix, field, expected) in [
        ("data-sources", "", 1),
        ("files", "items", 1),
        ("artifacts", "items", 2),
        ("artifact-facets", "observed", 2),
        ("email-clients", "clients", 1),
        ("web-artifacts/tree", "profiles", 1),
    ] {
        let value = request_json(
            &app,
            Method::GET,
            &format!("/cases/{case_id}/{suffix}"),
            None,
        )
        .await;
        let rows = if field.is_empty() {
            &value
        } else {
            &value[field]
        };
        assert_eq!(
            rows.as_array().unwrap().len(),
            expected,
            "populated {suffix}: {value}"
        );
    }

    let created = request_json(
        &app,
        Method::POST,
        "/cases",
        Some(json!({
            "name": "Genuinely empty case", "number": "EMPTY-1", "examiner": "Regression test"
        })),
    )
    .await;
    let empty_id = created["id"].as_str().unwrap();
    assert_ne!(empty_id, case_id);
    assert_eq!(created["dataSourceCount"], 0);

    // Read twice, interleaving populated requests: neither first-load nor cached reads may leak.
    for _ in 0..2 {
        for suffix in ["data-sources", "jobs"] {
            let value = request_json(
                &app,
                Method::GET,
                &format!("/cases/{empty_id}/{suffix}"),
                None,
            )
            .await;
            assert_eq!(value, json!([]), "empty {suffix}");
        }
        for suffix in ["files", "artifacts"] {
            let value = request_json(
                &app,
                Method::GET,
                &format!("/cases/{empty_id}/{suffix}"),
                None,
            )
            .await;
            assert_eq!(value["items"], json!([]), "empty {suffix}");
            assert_eq!(value["total"], 0, "empty {suffix}");
        }
        let facets = request_json(
            &app,
            Method::GET,
            &format!("/cases/{empty_id}/artifact-facets"),
            None,
        )
        .await;
        assert_eq!(facets["observed"], json!([]));
        assert_eq!(facets["total"], "0");
        let mail = request_json(
            &app,
            Method::GET,
            &format!("/cases/{empty_id}/email-clients"),
            None,
        )
        .await;
        assert_eq!(mail["clients"], json!([]));
        for counter in [
            "clients",
            "profiles",
            "accounts",
            "identities",
            "folders",
            "messages",
            "attachments",
        ] {
            assert_eq!(mail["totals"][counter], "0", "mail {counter}");
        }
        assert_eq!(mail["truncated"], false);
        let web = request_json(
            &app,
            Method::GET,
            &format!("/cases/{empty_id}/web-artifacts/tree"),
            None,
        )
        .await;
        assert_eq!(web["profiles"], json!([]));
        let progress = request_json(
            &app,
            Method::GET,
            &format!("/cases/{empty_id}/analysis/progress"),
            None,
        )
        .await;
        assert_eq!(progress["connection"], "live");
        assert_eq!(progress["display"], "hidden");
        assert_eq!(progress["items"], json!([]));
        assert_eq!(progress["aggregate"]["progress"]["current"], "0");
        for counter in [
            "queued",
            "running",
            "complete",
            "skipped",
            "failed",
            "cancelled",
        ] {
            assert_eq!(
                progress["aggregate"]["counts"][counter], "0",
                "progress {counter}"
            );
        }
        let populated = request_json(
            &app,
            Method::GET,
            &format!("/cases/{case_id}/artifacts"),
            None,
        )
        .await;
        assert_eq!(
            populated["total"], 2,
            "reading an empty case must preserve existing evidence"
        );
    }
}
