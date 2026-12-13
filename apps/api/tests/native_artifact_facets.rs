//! HTTP/native facet parity against disposable, synthetic analytic rows only.
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use postmortem_api::{
    AppError, AppState, Config,
    models::{ArtifactBatch, ArtifactRecord, CaseRecord, DataSourceRecord},
    native::NativeCore,
    router,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;

fn request(app: &Router, uri: &str) -> (StatusCode, Value) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    })
}

fn case(case_id: &str) -> CaseRecord {
    CaseRecord {
        id: case_id.into(),
        name: case_id.into(),
        number: String::new(),
        examiner: String::new(),
        description: String::new(),
        status: "open".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
        data_source_count: 0,
    }
}

fn source(case_id: &str, source_id: &str) -> DataSourceRecord {
    DataSourceRecord {
        id: source_id.into(),
        case_id: case_id.into(),
        name: source_id.into(),
        path: "/synthetic/not-read".into(),
        canonical_path: "/synthetic/not-read".into(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: 0,
        artifact_count: 0,
        technique_ids: vec![],
        error: None,
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    }
}

fn artifact(case_id: &str, source_id: &str, id: &str, kind: &str) -> ArtifactRecord {
    ArtifactRecord {
        id: id.into(),
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        file_id: None,
        artifact_type: kind.into(),
        title: "Synthetic artifact".into(),
        value: "test-only".into(),
        source: "fixture".into(),
        timestamp: None,
        domain: None,
        details: json!({}),
        parser_id: "synthetic-fixture".into(),
        parser_version: "1".into(),
        provenance: json!({"synthetic": true}),
    }
}

#[test]
fn shared_facets_preserve_scope_labels_error_and_deletion_contract() {
    let temp = tempdir().unwrap();
    let catalog = temp.path().join("empty-catalog");
    std::fs::create_dir(&catalog).unwrap();
    let mut config = Config::for_data_dir(temp.path().join("workspace"));
    config.technique_root = Some(catalog);
    config.technique_dev_root = None;
    let state = AppState::bootstrap(config.clone()).unwrap();
    for id in ["case-a", "case-b"] {
        state.control.create_case(&case(id)).unwrap();
    }
    for (case_id, source_id) in [
        ("case-a", "source-a"),
        ("case-a", "source-b"),
        ("case-b", "source-c"),
    ] {
        state
            .control
            .create_source(&source(case_id, source_id))
            .unwrap();
    }
    for (case_id, source_id, types) in [
        (
            "case-a",
            "source-a",
            vec!["synthetic.alpha", "synthetic.beta", "synthetic.alpha"],
        ),
        ("case-a", "source-b", vec!["synthetic.beta"]),
        ("case-b", "source-c", vec!["synthetic.other"]),
    ] {
        state
            .analytics
            .append_artifact_batch(&ArtifactBatch {
                case_id: case_id.into(),
                source_id: source_id.into(),
                batch_sequence: 1,
                module_run_id: None,
                technique_id: None,
                rows: types
                    .iter()
                    .enumerate()
                    .map(|(index, kind)| {
                        artifact(case_id, source_id, &format!("{source_id}-{index}"), kind)
                    })
                    .collect(),
            })
            .unwrap();
    }
    let app = router(state.clone());
    let (status, global) = request(&app, "/cases/case-a/artifact-facets");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(global["schemaVersion"], "1");
    assert_eq!(global["total"], "4");
    assert_eq!(
        global["observed"],
        json!([
            {"type":"synthetic.alpha", "count":"2"},
            {"type":"synthetic.beta", "count":"2"}
        ])
    );
    assert_eq!(global["declared"].as_array().unwrap().len(), 2);
    assert_eq!(global["declared"][0]["label"], "Alpha");
    assert_eq!(global["declared"][1]["label"], "Beta");
    let (status, scoped) = request(&app, "/cases/case-a/artifact-facets?dataSourceId=source-a");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(scoped["total"], "3");
    assert_eq!(scoped["observed"][0]["count"], "2");
    assert_eq!(scoped["observed"][1]["count"], "1");
    let (status, blank_scope) = request(&app, "/cases/case-a/artifact-facets?dataSourceId=%20%20");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(blank_scope, global);
    assert_eq!(
        request(&app, "/cases/missing/artifact-facets").0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&app, "/cases/case-a/artifact-facets?dataSourceId=source-c").0,
        StatusCode::NOT_FOUND,
    );
    // Never bootstrap two owners for one exclusive workspace simultaneously.
    drop(app);
    drop(state);
    let native = NativeCore::bootstrap(config.clone()).unwrap();
    let native_global =
        serde_json::to_value(native.artifact_facets("case-a", None).unwrap()).unwrap();
    let native_scoped =
        serde_json::to_value(native.artifact_facets("case-a", Some("source-a")).unwrap()).unwrap();
    // A restarted analytics watermark is advisory. Compare stable facet fields
    // and validate the marker separately, not as a transaction/snapshot claim.
    for (native_result, http_result) in [(native_global, global), (native_scoped, scoped)] {
        assert!(
            native_result["watermark"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .is_ok()
        );
        for field in ["schemaVersion", "declared", "observed", "total"] {
            assert_eq!(native_result[field], http_result[field], "{field}");
        }
    }
    assert_eq!(
        native.artifact_facets("case-a", Some("  ")).unwrap().total,
        "4"
    );
    assert!(matches!(
        native.artifact_facets("missing", None),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        native.artifact_facets("case-a", Some("source-c")),
        Err(AppError::NotFound(_))
    ));
    let connection = Connection::open(&config.control_db).unwrap();
    connection
        .execute(
            "INSERT INTO deletion_intents VALUES('pending', 'case-a', 'source-a', 'intent')",
            [],
        )
        .unwrap();
    assert!(matches!(
        native.artifact_facets("case-a", Some("source-a")),
        Err(AppError::Conflict(_))
    ));
    assert!(matches!(
        native.artifact_facets("case-a", None),
        Err(AppError::Conflict(_))
    ));
    assert_eq!(
        native
            .artifact_facets("case-a", Some("source-b"))
            .unwrap()
            .total,
        "1"
    );
}
