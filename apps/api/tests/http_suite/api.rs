use std::time::Duration;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config,
    control::now,
    models::{ArtifactBatch, ArtifactRecord, CaseRecord, DataSourceRecord, FileBatch, FileRecord},
    router,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;

async fn json_response(app: axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn case_and_directory_ingest_round_trip() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("hello.txt"), b"forensic fixture").unwrap();
    std::fs::create_dir(evidence.join("nested")).unwrap();
    std::fs::write(
        evidence.join("nested").join("needle.txt"),
        b"path search fixture",
    )
    .unwrap();
    std::fs::write(evidence.join("workstation.iso"), b"image fixture").unwrap();
    std::fs::write(evidence.join("workstation.E01"), b"ewf fixture").unwrap();

    let state_dir = temp.path().join("state");
    let state = AppState::bootstrap(Config::for_data_dir(state_dir.clone())).unwrap();
    assert!(
        AppState::bootstrap(Config::for_data_dir(state_dir.clone())).is_err(),
        "a second daemon must not share the same workspace"
    );
    let mut conflicting = Config::for_data_dir(temp.path().join("other-state"));
    conflicting.control_db = state_dir.join("control.sqlite");
    conflicting.analytics_db = state_dir.join("analytics.duckdb");
    assert!(
        AppState::bootstrap(conflicting).is_err(),
        "database overrides must retain exclusive ownership across workspaces"
    );
    let app = router(state);

    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("host", "attacker.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let (status, techniques) = json_response(
        app.clone(),
        Request::builder()
            .uri("/techniques")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(techniques["techniques"].as_array().unwrap().len() >= 7);
    assert!(
        techniques["techniques"]
            .as_array()
            .unwrap()
            .iter()
            .any(|technique| {
                technique["id"] == "org.martyrdom.browser.chromium"
                    && technique["enabledByDefault"] == true
                    && technique["supportedSourceKinds"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|kind| kind == "directory")
            })
    );
    for id in [
        "org.martyrdom.browser.extensions",
        "org.martyrdom.browser.state",
        "org.martyrdom.recent-activity",
        "org.martyrdom.windows.accounts",
        "org.martyrdom.windows.prefetch",
        "org.martyrdom.windows.shell",
        "org.martyrdom.windows.event-logs",
        "org.martyrdom.windows.execution",
        "org.martyrdom.windows.usage",
        "org.martyrdom.windows.mft",
        "org.martyrdom.windows.usn",
        "org.martyrdom.windows.recycle-bin",
    ] {
        assert!(
            techniques["techniques"]
                .as_array()
                .unwrap()
                .iter()
                .any(|technique| technique["id"] == id && technique["enabledByDefault"] == true)
        );
    }
    for id in [
        "org.martyrdom.browser.cache",
        "org.martyrdom.browser.storage",
        "org.martyrdom.file.type",
        "org.martyrdom.hash.lookup",
    ] {
        assert!(
            techniques["techniques"]
                .as_array()
                .unwrap()
                .iter()
                .any(|technique| technique["id"] == id && technique["enabledByDefault"] == false)
        );
    }
    assert!(
        techniques["techniques"]
            .as_array()
            .unwrap()
            .iter()
            .any(|technique| {
                technique["id"] == "org.martyrdom.plaso"
                    && technique["enabledByDefault"] == false
                    && technique["supportedSourceKinds"] == json!(["disk-image"])
            })
    );

    let (status, health) = json_response(
        app.clone(),
        Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["analytics"], "duckdb");
    assert_eq!(health["service"], "martyrdom-api");

    let (status, browse_images) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!(
                "/filesystem/browse?mode=disk-image&path={}",
                evidence.display()
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        browse_images["currentPath"],
        evidence.canonicalize().unwrap().display().to_string()
    );
    assert!(
        browse_images["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["name"] == "workstation.iso" && entry["imageType"] == "ISO image")
    );
    assert!(
        browse_images["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["name"] == "nested" && entry["kind"] == "directory")
    );

    let (status, browse_directories) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!(
                "/filesystem/browse?mode=directory&path={}",
                evidence.display()
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(browse_directories["entries"].as_array().unwrap().len(), 1);
    assert_eq!(browse_directories["entries"][0]["name"], "nested");

    let (status, case) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"name":"Fixture","number":"PM-1","examiner":"Test"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = case["id"].as_str().unwrap();

    let (status, web_tree) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!("/cases/{case_id}/web-artifacts/tree"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(web_tree["profiles"], json!([]));

    let (status, _) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/cases/{case_id}/data-sources"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"name":"Unsafe workspace","path":state_dir,"kind":"directory"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, unknown_technique) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/cases/{case_id}/data-sources"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"name":"Evidence","path":evidence,"kind":"directory","techniqueIds":["missing.technique"]}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        unknown_technique["error"]
            .as_str()
            .unwrap()
            .contains("unknown technique")
    );

    let (status, source) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/cases/{case_id}/data-sources"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"name":"Evidence","path":evidence,"kind":"directory"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let selected = source["techniqueIds"].as_array().unwrap();
    assert!(selected.len() >= 9);
    for id in [
        "org.martyrdom.browser.chromium",
        "org.martyrdom.browser.firefox",
        "org.martyrdom.browser.safari",
        "org.martyrdom.recent-activity",
        "org.martyrdom.windows.accounts",
        "org.martyrdom.windows.prefetch",
        "org.martyrdom.windows.shell",
    ] {
        assert!(selected.iter().any(|value| value == id), "missing {id}");
    }
    let source_id = source["id"].as_str().unwrap();

    let mut complete = false;
    for _ in 0..100 {
        let (_, jobs) = json_response(
            app.clone(),
            Request::builder()
                .uri(format!("/cases/{case_id}/jobs"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        if jobs[0]["status"] == "complete" {
            complete = true;
            break;
        }
        if jobs[0]["status"] == "failed" {
            panic!("ingest failed: {jobs}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(complete, "ingest did not complete");

    let (status, jobs) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!("/cases/{case_id}/jobs"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(jobs.as_array().unwrap().len(), selected.len() + 1);
    assert_eq!(jobs[0]["status"], "complete");
    assert!(
        jobs.as_array().unwrap()[1..]
            .iter()
            .all(|job| job["status"] == "skipped")
    );

    let (status, runs) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/technique-runs"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(runs.as_array().unwrap().len(), selected.len());
    assert!(
        runs.as_array()
            .unwrap()
            .iter()
            .all(|run| run["status"] == "skipped")
    );

    let (status, files) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!("/cases/{case_id}/files?search=hello"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(files["items"][0]["name"], "hello.txt");
    let file_id = files["items"][0]["id"].as_str().unwrap();

    let (status, path_search) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!("/cases/{case_id}/files?search=nested%2Fneedle"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(path_search["total"], 1);
    assert_eq!(path_search["items"][0]["name"], "needle.txt");

    let (status, directories) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!("/cases/{case_id}/files?kind=directory"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(directories["total"], 2);

    let zero_range = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/cases/{case_id}/files/{file_id}/content?offset=0&length=0"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zero_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    let invalid_range = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/cases/{case_id}/files/{file_id}/content"))
                .header("range", "bytes=0-18446744073709551615")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/cases/{case_id}/files/{file_id}/content?offset=0&length=8"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"forensic");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let replacement = temp.path().join("replacement");
        std::fs::create_dir(&replacement).unwrap();
        std::fs::write(replacement.join("hello.txt"), b"outside root").unwrap();
        std::fs::rename(&evidence, temp.path().join("evidence-original")).unwrap();
        symlink(&replacement, &evidence).unwrap();
        let substituted_root = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/cases/{case_id}/files/{file_id}/content?offset=0&length=8"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(substituted_root.status(), StatusCode::CONFLICT);
    }
}

#[tokio::test]
async fn data_source_mode_is_terminally_skipped_without_file_scheduling() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("ordinary.bin"), b"ordinary file input").unwrap();
    let app = router(AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap());
    let (status, case) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases")
            .header("content-type", "application/json")
            .body(Body::from(json!({"name":"Data-source seam"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = case["id"].as_str().unwrap();
    let (status, source) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/cases/{case_id}/data-sources"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "path":evidence,
                    "kind":"directory",
                    "techniqueIds":["org.martyrdom.data-source.integrity"]
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let source_id = source["id"].as_str().unwrap();

    let mut terminal = false;
    for _ in 0..200 {
        let (_, runs) = json_response(
            app.clone(),
            Request::builder()
                .uri(format!(
                    "/cases/{case_id}/data-sources/{source_id}/technique-runs"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        if runs[0]["status"] == "skipped" {
            assert_eq!(runs[0]["processed"], 0);
            assert_eq!(runs[0]["artifactCount"], 0);
            assert!(
                runs[0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("not fed ordinary indexed files")
            );
            terminal = true;
            break;
        }
        if runs[0]["status"] == "failed" {
            panic!("data-source seam failed: {runs}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        terminal,
        "data-source technique did not reach safe terminal state"
    );

    let (_, artifacts) = json_response(
        app,
        Request::builder()
            .uri(format!("/cases/{case_id}/artifacts"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(artifacts["total"], 0);
}

#[tokio::test]
async fn file_hierarchy_routes_are_lazy_sorted_and_isolated() {
    let temp = tempdir().unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
    let timestamp = now();
    for (case_id, source_id) in [
        ("case-a", "source-a"),
        ("case-a", "source-b"),
        ("case-b", "source-c"),
    ] {
        if state.control.get_case(case_id).unwrap().is_none() {
            state
                .control
                .create_case(&CaseRecord {
                    id: case_id.into(),
                    name: case_id.into(),
                    number: String::new(),
                    examiner: String::new(),
                    description: String::new(),
                    created_at: timestamp.clone(),
                    updated_at: timestamp.clone(),
                    status: "open".into(),
                    data_source_count: 0,
                })
                .unwrap();
        }
        state
            .control
            .create_source(&DataSourceRecord {
                id: source_id.into(),
                case_id: case_id.into(),
                name: source_id.into(),
                path: temp.path().display().to_string(),
                canonical_path: temp.path().canonicalize().unwrap().display().to_string(),
                kind: "directory".into(),
                status: "ready".into(),
                file_count: 0,
                artifact_count: 0,
                technique_ids: vec![],
                error: None,
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
            })
            .unwrap();
    }

    let file = |case_id: &str,
                source_id: &str,
                id: &str,
                parent_id: Option<&str>,
                name: &str,
                kind: &str| FileRecord {
        id: id.into(),
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        parent_id: parent_id.map(str::to_owned),
        name: name.into(),
        path: name.into(),
        extension: String::new(),
        mime_type: if kind == "directory" {
            "inode/directory".into()
        } else {
            "application/octet-stream".into()
        },
        acquisition_mime_type: if kind == "directory" {
            "inode/directory".into()
        } else {
            "application/octet-stream".into()
        },
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: (kind != "directory").then_some(1),
        modified_at: None,
        created_at: None,
        accessed_at: None,
        hash: None,
        kind: kind.into(),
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
    };
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: "case-a".into(),
            source_id: "source-a".into(),
            batch_sequence: 1,
            rows: vec![
                file("case-a", "source-a", "root-file", None, "a-file", "file"),
                file("case-a", "source-a", "root-dir", None, "z-dir", "directory"),
                file(
                    "case-a",
                    "source-a",
                    "child",
                    Some("root-dir"),
                    "child.txt",
                    "file",
                ),
            ],
        })
        .unwrap();
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: "case-a".into(),
            source_id: "source-b".into(),
            batch_sequence: 1,
            rows: vec![file(
                "case-a",
                "source-b",
                "source-b-root",
                None,
                "other",
                "directory",
            )],
        })
        .unwrap();
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: "case-b".into(),
            source_id: "source-c".into(),
            batch_sequence: 1,
            rows: vec![file(
                "case-b",
                "source-c",
                "foreign-root",
                None,
                "foreign",
                "directory",
            )],
        })
        .unwrap();
    let app = router(state);

    let (status, first) = json_response(
        app.clone(),
        Request::builder()
            .uri("/cases/case-a/data-sources/source-a/files/root?limit=1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["total"], 2);
    assert_eq!(first["items"][0]["id"], "root-dir");
    let cursor = first["nextCursor"].as_str().unwrap();

    let (status, second) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!(
                "/cases/case-a/data-sources/source-a/files/root?limit=1&cursor={cursor}"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["page"], 2);
    assert_eq!(second["items"][0]["id"], "root-file");

    let (status, children) = json_response(
        app.clone(),
        Request::builder()
            .uri("/cases/case-a/files/root-dir/children")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(children["total"], 1);
    assert_eq!(children["items"][0]["id"], "child");

    for uri in [
        "/cases/case-a/data-sources/missing/files/root",
        "/cases/case-a/data-sources/source-c/files/root",
        "/cases/case-a/files/missing/children",
        "/cases/case-a/files/foreign-root/children",
    ] {
        let (status, _) = json_response(
            app.clone(),
            Request::builder().uri(uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }

    for uri in [
        "/cases/case-a/files/root-file/children",
        "/cases/case-a/files/root-dir/children?data_source_id=source-b",
    ] {
        let (status, _) = json_response(
            app.clone(),
            Request::builder().uri(uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri}");
    }
}

#[cfg(unix)]
fn chromium_fixture_script(script: impl AsRef<str>) -> String {
    let manifest: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../techniques/browser-chromium/technique.json"
    )))
    .unwrap();
    script.as_ref().replace(
        "__CHROMIUM_VERSION__",
        manifest["version"].as_str().unwrap(),
    )
}

#[cfg(unix)]
#[tokio::test]
async fn selected_directory_technique_runs_and_commits_normalized_artifacts() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let evidence = temp.path().join("profile");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("History"), b"synthetic history").unwrap();
    for index in 0..500 {
        std::fs::write(
            evidence.join(format!("unrelated-{index:03}.txt")),
            b"not a browser database",
        )
        .unwrap();
    }
    let technique_bin = temp.path().join("technique-bin");
    std::fs::create_dir(&technique_bin).unwrap();
    let worker = technique_bin.join("martyrdom-browser-chromium");
    std::fs::write(
        &worker,
        chromium_fixture_script(r##"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"start"'*)
      printf '%s\n' '{"type":"ready","plugin_version":"__CHROMIUM_VERSION__"}'
      ;;
    *'"type":"input"'*)
      input_id=$(printf '%s' "$line" | sed -n 's/.*"input_id":"\([^"]*\)".*/\1/p')
      printf '{"type":"artifact","input_id":"%s","artifact":{"type":"web.history","category":"data","timestamp":"2026-01-01T00:00:00Z","attributes":{"url":"https://example.test/path","title":"Fixture visit"},"provenance":{"source":"plugin-divergent","table":"visits","rowid":1,"parser":"org.martyrdom.browser.chromium","parser_version":"__CHROMIUM_VERSION__"},"sensitivity":"normal"}}\n' "$input_id"
      printf '{"type":"complete","input_id":"%s","stats":{"artifacts":1,"warnings":0}}\n' "$input_id"
      ;;
    *'"type":"finish"'*) exit 0 ;;
  esac
done
"##),
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&worker).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&worker, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(technique_bin);
    let app = router(AppState::bootstrap(config).unwrap());
    let (status, case) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases")
            .header("content-type", "application/json")
            .body(Body::from(json!({"name":"Technique fixture"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = case["id"].as_str().unwrap();

    let (status, source) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/cases/{case_id}/data-sources"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "path": evidence,
                    "kind": "directory",
                    "techniqueIds": []
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let source_id = source["id"].as_str().unwrap();

    let mut complete = false;
    for _ in 0..200 {
        let (_, jobs) = json_response(
            app.clone(),
            Request::builder()
                .uri(format!("/cases/{case_id}/jobs"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        if jobs[0]["status"] == "complete" {
            complete = true;
            break;
        }
        if jobs[0]["status"] == "failed" {
            panic!("ingest failed: {jobs}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(complete, "source ingest did not complete");

    let (status, empty_analysis) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/analysis-runs"
            ))
            .header("content-type", "application/json")
            .body(Body::from(json!({"techniqueIds":[]}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        empty_analysis["error"]
            .as_str()
            .unwrap()
            .contains("at least one")
    );

    let (status, analysis) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/analysis-runs"
            ))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"techniqueIds":["org.martyrdom.browser.chromium"]}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(analysis["job"]["status"], "queued");
    assert_eq!(analysis["techniqueRuns"].as_array().unwrap().len(), 1);
    assert_eq!(
        analysis["techniqueRuns"][0]["techniqueId"],
        "org.martyrdom.browser.chromium"
    );

    let analysis_job_id = analysis["job"]["id"].as_str().unwrap();
    let mut analysis_complete = false;
    for _ in 0..200 {
        let (_, jobs) = json_response(
            app.clone(),
            Request::builder()
                .uri(format!("/cases/{case_id}/jobs"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let job = jobs
            .as_array()
            .unwrap()
            .iter()
            .find(|job| job["id"] == analysis_job_id)
            .unwrap();
        if job["status"] == "complete" {
            analysis_complete = true;
            break;
        }
        if job["status"] == "failed" {
            panic!("analysis failed: {jobs}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(analysis_complete, "analysis did not complete");

    let (_, runs) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/technique-runs"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(runs[0]["status"], "complete");
    assert_eq!(runs[0]["artifactCount"], 1);
    assert_eq!(runs[0]["processed"], 1);

    let (status, artifacts) = json_response(
        app,
        Request::builder()
            .uri(format!("/cases/{case_id}/artifacts"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(artifacts["total"], 1);
    assert_eq!(artifacts["items"][0]["type"], "web.history");
    assert_eq!(artifacts["items"][0]["title"], "Fixture visit");
    assert_eq!(artifacts["items"][0]["domain"], "example.test");
    assert_eq!(artifacts["items"][0]["source"], "History");
    assert_eq!(
        artifacts["items"][0]["provenance"]["source"],
        "plugin-divergent"
    );
    assert_eq!(artifacts["items"][0]["provenance"]["sourcePath"], "History");
    assert_eq!(
        artifacts["items"][0]["parserId"],
        "org.martyrdom.browser.chromium"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn existing_disk_image_analysis_extracts_inputs_and_sqlite_companions() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let main_fixture = temp.path().join("History.fixture");
    let wal_fixture = temp.path().join("History-wal.fixture");
    std::fs::write(&main_fixture, b"synthetic image-backed history").unwrap();
    std::fs::write(&wal_fixture, b"synthetic wal").unwrap();
    let image = temp.path().join("evidence.img");
    std::fs::write(&image, b"synthetic image container").unwrap();

    let fake_icat = temp.path().join("fake-icat");
    std::fs::write(
        &fake_icat,
        format!(
            "#!/bin/sh\nlast=''\nfor arg in \"$@\"; do last=\"$arg\"; done\ncase \"$last\" in\n  99-128-4) exec /usr/bin/cat -- {} ;;\n  100-128-4) exec /usr/bin/cat -- {} ;;\n  *) echo 'unexpected inode' >&2; exit 4 ;;\nesac\n",
            main_fixture.display(),
            wal_fixture.display(),
        ),
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&fake_icat).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&fake_icat, permissions).unwrap();

    let technique_bin = temp.path().join("technique-bin");
    std::fs::create_dir(&technique_bin).unwrap();
    let worker = technique_bin.join("martyrdom-browser-chromium");
    std::fs::write(
        &worker,
        chromium_fixture_script(format!(
            r##"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"start"'*)
      printf '%s\n' '{{"type":"ready","plugin_version":"__CHROMIUM_VERSION__"}}'
      ;;
    *'"type":"input"'*)
      staged_path=$(printf '%s' "$line" | sed -n 's/.*"staged_path":"\([^"]*\)".*/\1/p')
      cmp -- "$staged_path" "{}" || exit 7
      case "$line" in *History-wal*) ;; *) exit 8 ;; esac
      input_id=$(printf '%s' "$line" | sed -n 's/.*"input_id":"\([^"]*\)".*/\1/p')
      printf '{{"type":"artifact","input_id":"%s","artifact":{{"type":"web.history","category":"data","timestamp":"2026-01-01T00:00:00Z","attributes":{{"url":"https://image.example.test/","title":"Image fixture visit"}},"provenance":{{"source":"History","table":"visits","rowid":1,"parser":"org.martyrdom.browser.chromium","parser_version":"__CHROMIUM_VERSION__"}},"sensitivity":"normal"}}}}\n' "$input_id"
      printf '{{"type":"complete","input_id":"%s","stats":{{"artifacts":1,"warnings":0}}}}\n' "$input_id"
      ;;
    *'"type":"finish"'*) exit 0 ;;
  esac
done
"##,
            main_fixture.display(),
        )),
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&worker).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&worker, permissions).unwrap();

    let state_dir = temp.path().join("state");
    let mut config = Config::for_data_dir(state_dir.clone());
    config.technique_bin_dir = Some(technique_bin);
    config.tsk_icat_program = Some(fake_icat);
    config.max_technique_stage_bytes = std::fs::metadata(&main_fixture).unwrap().len()
        + std::fs::metadata(&wal_fixture).unwrap().len()
        + 1;
    let state = AppState::bootstrap(config).unwrap();
    let timestamp = now();
    let case_id = "CASEIMAGE";
    let source_id = "SOURCEIMAGE";
    state
        .control
        .create_case(&CaseRecord {
            id: case_id.into(),
            name: "Image analysis fixture".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
            status: "open".into(),
            data_source_count: 0,
        })
        .unwrap();
    let source = DataSourceRecord {
        id: source_id.into(),
        case_id: case_id.into(),
        name: "evidence.img".into(),
        path: image.display().to_string(),
        canonical_path: image.canonicalize().unwrap().display().to_string(),
        kind: "disk-image".into(),
        status: "ready".into(),
        file_count: 4,
        artifact_count: 0,
        technique_ids: vec![],
        error: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    };
    state.control.create_source(&source).unwrap();
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: case_id.into(),
            source_id: source_id.into(),
            batch_sequence: 1,
            rows: vec![
                FileRecord {
                    id: format!("{source_id}:tsk:42"),
                    case_id: case_id.into(),
                    data_source_id: source_id.into(),
                    parent_id: None,
                    name: "History".into(),
                    path:
                        "Users/researcher/Library/Application Support/Google/Chrome/Default/History"
                            .into(),
                    extension: String::new(),
                    mime_type: "application/octet-stream".into(),
                    acquisition_mime_type: "application/octet-stream".into(),
                    detected_mime_type: None,
                    detected_mime_confidence: None,
                    detected_mime_parser: None,
                    detected_mime_version: None,
                    size: Some(std::fs::metadata(&main_fixture).unwrap().len()),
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
                },
                FileRecord {
                    id: format!("{source_id}:tsk:45"),
                    case_id: case_id.into(),
                    data_source_id: source_id.into(),
                    parent_id: None,
                    name: "History".into(),
                    path:
                        "Users/unreadable/Library/Application Support/Google/Chrome/Default/History"
                            .into(),
                    extension: String::new(),
                    mime_type: "application/octet-stream".into(),
                    acquisition_mime_type: "application/octet-stream".into(),
                    detected_mime_type: None,
                    detected_mime_confidence: None,
                    detected_mime_parser: None,
                    detected_mime_version: None,
                    size: Some(std::fs::metadata(&main_fixture).unwrap().len()),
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
                },
            ],
        })
        .unwrap();

    let workspace = state_dir
        .join("cases")
        .join(case_id)
        .join("sources")
        .join(source_id);
    std::fs::create_dir_all(&workspace).unwrap();
    let catalog = rusqlite::Connection::open(workspace.join("tsk.sqlite")).unwrap();
    catalog
        .execute_batch(&format!(
            "CREATE TABLE tsk_files (
                obj_id INTEGER PRIMARY KEY, fs_obj_id INTEGER, data_source_obj_id INTEGER,
                attr_type INTEGER, attr_id INTEGER, meta_addr INTEGER, type INTEGER,
                has_layout INTEGER, dir_type INTEGER, meta_type INTEGER,
                dir_flags INTEGER, meta_flags INTEGER, size INTEGER,
                name TEXT NOT NULL, parent_path TEXT
             );
             CREATE TABLE tsk_fs_info (obj_id INTEGER PRIMARY KEY, img_offset INTEGER);
             CREATE TABLE tsk_image_info (obj_id INTEGER PRIMARY KEY, ssize INTEGER);
             INSERT INTO tsk_fs_info VALUES(7,0);
             INSERT INTO tsk_image_info VALUES(1,512);
             INSERT INTO tsk_files VALUES(42,7,1,128,4,99,0,0,5,1,1,5,{},'History','/Users/researcher/Library/Application Support/Google/Chrome/Default/');
             INSERT INTO tsk_files VALUES(43,7,1,128,4,100,0,0,5,1,1,5,{},'History-wal','/Users/researcher/Library/Application Support/Google/Chrome/Default/');
             INSERT INTO tsk_files VALUES(44,7,1,128,4,101,0,0,5,1,1,5,1,'History-shm','/Users/researcher/Library/Application Support/Google/Chrome/Default/');
             INSERT INTO tsk_files VALUES(45,7,1,128,4,102,0,0,5,1,1,5,{},'History','/Users/unreadable/Library/Application Support/Google/Chrome/Default/');",
            std::fs::metadata(&main_fixture).unwrap().len(),
            std::fs::metadata(&wal_fixture).unwrap().len(),
            std::fs::metadata(&main_fixture).unwrap().len(),
        ))
        .unwrap();
    drop(catalog);

    let app = router(state);
    let (status, analysis) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/analysis-runs"
            ))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"techniqueIds":["org.martyrdom.browser.chromium"]}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let analysis_job_id = analysis["job"]["id"].as_str().unwrap();

    let mut terminal = false;
    for _ in 0..200 {
        let (_, jobs) = json_response(
            app.clone(),
            Request::builder()
                .uri(format!("/cases/{case_id}/jobs"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let job = jobs
            .as_array()
            .unwrap()
            .iter()
            .find(|job| job["id"] == analysis_job_id)
            .unwrap();
        if matches!(job["status"].as_str(), Some("complete" | "failed")) {
            assert_eq!(job["status"], "complete", "{jobs}");
            terminal = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(terminal, "disk image analysis did not finish");

    let (_, runs) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/technique-runs"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(runs[0]["status"], "complete", "{runs}");
    assert_eq!(runs[0]["processed"], 1);
    assert_eq!(runs[0]["artifactCount"], 1);
    assert!(runs[0]["warningCount"].as_u64().unwrap() >= 1);

    let (status, artifacts) = json_response(
        app,
        Request::builder()
            .uri(format!("/cases/{case_id}/artifacts"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(artifacts["total"], 1);
    assert_eq!(artifacts["items"][0]["title"], "Image fixture visit");
    assert_eq!(artifacts["items"][0]["domain"], "image.example.test");
    assert!(
        !workspace.join("techniques").exists()
            || std::fs::read_dir(workspace.join("techniques"))
                .unwrap()
                .next()
                .is_none(),
        "analysis staging directory should be cleaned"
    );
}

#[cfg(unix)]
#[cfg(unix)]
#[tokio::test]
async fn image_analysis_discovers_and_stages_exact_ntfs_usn_named_stream() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let journal_fixture = temp.path().join("journal.fixture");
    std::fs::write(&journal_fixture, b"synthetic exact usn stream bytes").unwrap();
    let image = temp.path().join("evidence.img");
    std::fs::write(&image, b"synthetic image container").unwrap();

    let fake_fls = temp.path().join("fake-fls");
    std::fs::write(
        &fake_fls,
        format!(
            "#!/bin/sh\nprintf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' 'r/r 35-128-3:' '$UsnJrnl:$J' '2020-01-01 00:00:00 (UTC)' '2020-01-01 00:00:00 (UTC)' '2020-01-01 00:00:00 (UTC)' '2020-01-01 00:00:00 (UTC)' '{}' '0' '0'\n",
            std::fs::metadata(&journal_fixture).unwrap().len()
        ),
    )
    .unwrap();
    let fake_icat = temp.path().join("fake-icat");
    std::fs::write(
        &fake_icat,
        format!(
            "#!/bin/sh\nlast=''\nfor arg in \"$@\"; do last=\"$arg\"; done\n[ \"$last\" = '35-128-3' ] || exit 4\nexec /usr/bin/cat -- {}\n",
            journal_fixture.display()
        ),
    )
    .unwrap();
    for program in [&fake_fls, &fake_icat] {
        let mut permissions = std::fs::metadata(program).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(program, permissions).unwrap();
    }

    let technique_bin = temp.path().join("technique-bin");
    std::fs::create_dir(&technique_bin).unwrap();
    let worker = technique_bin.join("martyrdom-windows-usn");
    std::fs::write(
        &worker,
        format!(
            r##"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"start"'*)
      printf '%s\n' '{{"type":"ready","plugin_version":"0.1.0"}}'
      ;;
    *'"type":"input"'*)
      staged_path=$(printf '%s' "$line" | sed -n 's/.*"staged_path":"\([^"]*\)".*/\1/p')
      cmp -- "$staged_path" "{}" || exit 7
      case "$staged_path" in */UsnJrnl-J.bin) ;; *) exit 8 ;; esac
      input_id=$(printf '%s' "$line" | sed -n 's/.*"input_id":"\([^"]*\)".*/\1/p')
      printf '{{"type":"artifact","input_id":"%s","artifact":{{"type":"fs.usn_record","category":"data","attributes":{{"name":"fixture.txt","sourcePath":"$Extend/$UsnJrnl:$J"}},"provenance":{{"source":"$UsnJrnl:$J","parser":"org.martyrdom.windows.usn","parser_version":"0.1.0"}},"sensitivity":"normal"}}}}\n' "$input_id"
      printf '{{"type":"complete","input_id":"%s","stats":{{"artifacts":1,"warnings":0}}}}\n' "$input_id"
      ;;
    *'"type":"finish"'*) exit 0 ;;
  esac
done
"##,
            journal_fixture.display()
        ),
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&worker).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&worker, permissions).unwrap();

    let state_dir = temp.path().join("state");
    let mut config = Config::for_data_dir(state_dir.clone());
    config.technique_bin_dir = Some(technique_bin);
    config.tsk_icat_program = Some(fake_icat);
    config.tsk_fls_program = Some(fake_fls);
    let state = AppState::bootstrap(config).unwrap();
    let timestamp = now();
    let case_id = "CASEUSN";
    let source_id = "SOURCEUSN";
    state
        .control
        .create_case(&CaseRecord {
            id: case_id.into(),
            name: "USN staging fixture".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
            status: "open".into(),
            data_source_count: 0,
        })
        .unwrap();
    let source = DataSourceRecord {
        id: source_id.into(),
        case_id: case_id.into(),
        name: "evidence.img".into(),
        path: image.display().to_string(),
        canonical_path: image.canonicalize().unwrap().display().to_string(),
        kind: "disk-image".into(),
        status: "ready".into(),
        file_count: 1,
        artifact_count: 0,
        technique_ids: vec![],
        error: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    };
    state.control.create_source(&source).unwrap();

    let workspace = state_dir
        .join("cases")
        .join(case_id)
        .join("sources")
        .join(source_id);
    std::fs::create_dir_all(&workspace).unwrap();
    let catalog = rusqlite::Connection::open(workspace.join("tsk.sqlite")).unwrap();
    catalog
        .execute_batch(
            "CREATE TABLE tsk_files (
                obj_id INTEGER PRIMARY KEY, fs_obj_id INTEGER, data_source_obj_id INTEGER,
                attr_type INTEGER, attr_id INTEGER, meta_addr INTEGER, type INTEGER,
                has_layout INTEGER, dir_type INTEGER, meta_type INTEGER,
                dir_flags INTEGER, meta_flags INTEGER, size INTEGER,
                name TEXT NOT NULL, parent_path TEXT
             );
             CREATE TABLE tsk_fs_info (obj_id INTEGER PRIMARY KEY, img_offset INTEGER, fs_type INTEGER);
             CREATE TABLE tsk_image_info (obj_id INTEGER PRIMARY KEY, ssize INTEGER);
             INSERT INTO tsk_fs_info VALUES(7,0,1);
             INSERT INTO tsk_image_info VALUES(1,512);
             INSERT INTO tsk_files VALUES(43,7,1,144,4,11,0,0,3,2,1,1,448,'$Extend','/');",
        )
        .unwrap();
    drop(catalog);

    let app = router(state);
    let (status, analysis) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/analysis-runs"
            ))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"techniqueIds":["org.martyrdom.windows.usn"]}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{analysis}");
    let analysis_job_id = analysis["job"]["id"].as_str().unwrap();
    let mut terminal = false;
    for _ in 0..200 {
        let (_, jobs) = json_response(
            app.clone(),
            Request::builder()
                .uri(format!("/cases/{case_id}/jobs"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let job = jobs
            .as_array()
            .unwrap()
            .iter()
            .find(|job| job["id"] == analysis_job_id)
            .unwrap();
        if matches!(job["status"].as_str(), Some("complete" | "failed")) {
            assert_eq!(job["status"], "complete", "{jobs}");
            terminal = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(terminal, "USN analysis did not finish");

    let (_, artifacts) = json_response(
        app,
        Request::builder()
            .uri(format!(
                "/cases/{case_id}/artifacts?data_source_id={source_id}&artifact_type=fs.usn_record"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(artifacts["total"], 1, "{artifacts}");
    assert_eq!(artifacts["items"][0]["type"], "fs.usn_record");
    assert_eq!(
        artifacts["items"][0]["provenance"]["sourceFileId"],
        "SOURCEUSN:ntfs-usn:7:35:128:3"
    );
    assert_eq!(
        artifacts["items"][0]["provenance"]["inputSourcePath"],
        "$Extend/$UsnJrnl:$J"
    );
    let catalog = rusqlite::Connection::open(workspace.join("tsk.sqlite")).unwrap();
    let cataloged: (i64, i64, i64, i64) = catalog
        .query_row(
            "SELECT meta_addr,attr_type,attr_id,size FROM martyrdom_ntfs_usn_streams",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        cataloged,
        (
            35,
            128,
            3,
            std::fs::metadata(journal_fixture).unwrap().len() as i64
        )
    );
}

#[tokio::test]
async fn derived_files_are_imported_visible_and_reingested_downstream() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("archive.zip"), b"archive").unwrap();
    let techniques = temp.path().join("techniques");
    let embedded = techniques.join("embedded");
    let downstream = techniques.join("downstream");
    std::fs::create_dir_all(&embedded).unwrap();
    std::fs::create_dir_all(&downstream).unwrap();
    std::fs::write(
        embedded.join("technique.json"),
        serde_json::to_vec(&json!({
            "protocol":"martyrdom.plugin/v1",
            "id":"org.martyrdom.embedded.extraction",
            "name":"Fake embedded",
            "version":"0.1.0",
            "license":"Apache-2.0",
            "executable":["fake-embedded"],
            "mode":"file",
            "selectors":[{"extension":"zip","caseSensitive":false,"maximumBytes":1048576}],
            "outputs":["file.embedded"],
            "network":false,
            "limits":{"memoryMb":64,"timeoutSeconds":30,"maxOutputMb":8}
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        downstream.join("technique.json"),
        serde_json::to_vec(&json!({
            "protocol":"martyrdom.plugin/v1",
            "id":"org.zzz.downstream",
            "name":"Fake downstream",
            "version":"1.0.0",
            "license":"Apache-2.0",
            "executable":["fake-downstream"],
            "mode":"file",
            "selectors":[{"extension":"txt","caseSensitive":false,"maximumBytes":1048576}],
            "outputs":["analysis.downstream"],
            "network":false,
            "limits":{"memoryMb":64,"timeoutSeconds":30,"maxOutputMb":8}
        }))
        .unwrap(),
    )
    .unwrap();
    let embedded_script = embedded.join("fake-embedded");
    std::fs::write(
        &embedded_script,
        r#"#!/usr/bin/python3
import hashlib,json,os,sys
out=None
for line in sys.stdin:
    msg=json.loads(line)
    if msg['type']=='start':
        out=msg['config']['outputDirectory']
        print(json.dumps({'type':'ready','plugin_version':'0.1.0'}),flush=True)
    elif msg['type']=='input':
        d=os.path.join(out,msg['input_id'])
        os.mkdir(d)
        nested=msg['metadata']['source_path']=='archive.zip'
        name='nested.zip' if nested else 'child.txt'
        data=b'nested archive' if nested else b'derived child'
        p=os.path.join(d,name)
        open(p,'wb').write(data)
        open(os.path.join(d,'unclaimed.tmp'),'wb').write(b'partial')
        art={'type':'file.embedded','category':'data','attributes':{'name':name},'provenance':{},'sensitivity':'private'}
        print(json.dumps({'type':'artifact','input_id':msg['input_id'],'artifact':art}),flush=True)
        print(json.dumps({'type':'derived_file','input_id':msg['input_id'],'path':p,'relative_path':'folder/'+name,'name':name,'relationship':'archive_member','parent_container':msg['metadata']['source_path'],'size':len(data),'sha256':hashlib.sha256(data).hexdigest()}),flush=True)
        print(json.dumps({'type':'complete','input_id':msg['input_id']}),flush=True)
    elif msg['type']=='finish': break
"#,
    )
    .unwrap();
    std::fs::set_permissions(&embedded_script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let downstream_script = downstream.join("fake-downstream");
    std::fs::write(
        &downstream_script,
        r#"#!/usr/bin/python3
import json,sys
for line in sys.stdin:
    msg=json.loads(line)
    if msg['type']=='start': print(json.dumps({'type':'ready','plugin_version':'1.0.0'}),flush=True)
    elif msg['type']=='input':
        art={'type':'analysis.downstream','category':'analysis','attributes':{'name':'downstream-hit'},'provenance':{},'sensitivity':'normal'}
        print(json.dumps({'type':'artifact','input_id':msg['input_id'],'artifact':art}),flush=True)
        print(json.dumps({'type':'complete','input_id':msg['input_id']}),flush=True)
    elif msg['type']=='finish': break
"#,
    )
    .unwrap();
    std::fs::set_permissions(&downstream_script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_dev_root = Some(techniques);
    let state = AppState::bootstrap(config).unwrap();
    let inspect = state.clone();
    let app = router(state);
    let (status, case) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases")
            .header("content-type", "application/json")
            .body(Body::from(json!({"name":"Derived"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = case["id"].as_str().unwrap().to_owned();
    let (status, source) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/cases/{case_id}/data-sources"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "name":"Evidence",
                    "path":evidence,
                    "kind":"directory",
                    "techniqueIds":["org.martyrdom.embedded.extraction","org.zzz.downstream"]
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{source}");
    let source_id = source["id"].as_str().unwrap().to_owned();
    for _ in 0..200 {
        let jobs = inspect.control.list_jobs(&case_id).unwrap();
        if jobs
            .iter()
            .any(|job| job.parent_job_id.is_none() && job.status == "complete")
        {
            break;
        }
        if jobs
            .iter()
            .any(|job| job.parent_job_id.is_none() && job.status == "failed")
        {
            panic!("derived ingest failed: {jobs:?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let derived = inspect
        .analytics
        .list_files(
            &case_id,
            &martyrdom_api::models::FileQuery {
                data_source_id: Some(source_id.clone()),
                allocation: Some("derived".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(derived.items.len(), 2);
    let nested = derived
        .items
        .iter()
        .find(|file| file.name == "nested.zip")
        .unwrap();
    let child = derived
        .items
        .iter()
        .find(|file| file.name == "child.txt")
        .unwrap();
    assert_eq!(nested.derivation_depth, 1);
    assert_eq!(child.derivation_depth, 2);
    assert_eq!(child.parent_id.as_deref(), Some(nested.id.as_str()));
    let artifacts = inspect
        .analytics
        .list_artifacts(
            &case_id,
            &martyrdom_api::models::ArtifactQuery {
                artifact_type: Some("analysis.downstream".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(artifacts.items.len(), 1);
    assert_eq!(
        artifacts.items[0].file_id.as_deref(),
        Some(child.id.as_str())
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/cases/{case_id}/files/{}/content?offset=0&length=64",
                    child.id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"derived child");
    let staging = temp
        .path()
        .join("state")
        .join("cases")
        .join(&case_id)
        .join("sources")
        .join(source_id)
        .join("techniques");
    assert!(
        !staging.exists() || std::fs::read_dir(staging).unwrap().next().is_none(),
        "claimed and unclaimed worker output must be removed after import"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn timed_out_derived_worker_is_cancelled_and_partial_output_is_removed() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("archive.zip"), b"archive").unwrap();
    let package = temp.path().join("techniques").join("embedded");
    std::fs::create_dir_all(&package).unwrap();
    std::fs::write(
        package.join("technique.json"),
        serde_json::to_vec(&json!({
            "protocol":"martyrdom.plugin/v1",
            "id":"org.martyrdom.embedded.extraction",
            "name":"Timeout embedded",
            "version":"0.1.0",
            "license":"Apache-2.0",
            "executable":["timeout-embedded"],
            "mode":"file",
            "selectors":[{"extension":"zip","caseSensitive":false}],
            "outputs":["file.embedded"],
            "network":false,
            "limits":{"memoryMb":64,"timeoutSeconds":1,"maxOutputMb":8}
        }))
        .unwrap(),
    )
    .unwrap();
    let worker = package.join("timeout-embedded");
    std::fs::write(
        &worker,
        r#"#!/usr/bin/python3
import json,os,sys,time
for line in sys.stdin:
    msg=json.loads(line)
    if msg['type']=='start':
        out=msg['config']['outputDirectory']
        print(json.dumps({'type':'ready','plugin_version':'0.1.0'}),flush=True)
    elif msg['type']=='input':
        open(os.path.join(out,'partial.tmp'),'wb').write(b'partial')
        time.sleep(10)
"#,
    )
    .unwrap();
    std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state_dir = temp.path().join("state");
    let mut config = Config::for_data_dir(state_dir.clone());
    config.technique_dev_root = Some(temp.path().join("techniques"));
    let state = AppState::bootstrap(config).unwrap();
    let inspect = state.clone();
    let app = router(state);
    let (_, case) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases")
            .header("content-type", "application/json")
            .body(Body::from(json!({"name":"Timeout"}).to_string()))
            .unwrap(),
    )
    .await;
    let case_id = case["id"].as_str().unwrap().to_owned();
    let (status, source) = json_response(
        app,
        Request::builder()
            .method("POST")
            .uri(format!("/cases/{case_id}/data-sources"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"path":evidence,"kind":"directory","techniqueIds":["org.martyrdom.embedded.extraction"]}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let source_id = source["id"].as_str().unwrap().to_owned();
    let mut failed = false;
    for _ in 0..150 {
        let jobs = inspect.control.list_jobs(&case_id).unwrap();
        if jobs.iter().any(|job| {
            job.technique_id.as_deref() == Some("org.martyrdom.embedded.extraction")
                && job.status == "failed"
        }) {
            failed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(failed, "timed-out worker did not fail its technique job");
    let staging = state_dir
        .join("cases")
        .join(case_id)
        .join("sources")
        .join(source_id)
        .join("techniques");
    assert!(
        !staging.exists() || std::fs::read_dir(staging).unwrap().next().is_none(),
        "partial output from a cancelled worker must be removed"
    );
}

#[tokio::test]
async fn windows_account_and_summary_routes_are_source_scoped_and_etagged() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("SAM"), b"fixture").unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
    let timestamp = now();
    let case = CaseRecord {
        id: "CASE-WINDOWS".into(),
        name: "Windows".into(),
        number: String::new(),
        examiner: String::new(),
        description: String::new(),
        created_at: timestamp.clone(),
        updated_at: timestamp.clone(),
        status: "open".into(),
        data_source_count: 1,
    };
    state.control.create_case(&case).unwrap();
    let source = DataSourceRecord {
        id: "SOURCE-WINDOWS".into(),
        case_id: case.id.clone(),
        name: "Windows image".into(),
        path: evidence.display().to_string(),
        canonical_path: evidence.canonicalize().unwrap().display().to_string(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: 1,
        artifact_count: 2,
        technique_ids: vec!["org.martyrdom.windows.accounts".into()],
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
            rows: vec![FileRecord {
                id: "sam-file".into(),
                case_id: case.id.clone(),
                data_source_id: source.id.clone(),
                parent_id: None,
                name: "SAM".into(),
                path: "Windows/System32/config/SAM".into(),
                extension: String::new(),
                mime_type: "application/octet-stream".into(),
                acquisition_mime_type: "application/octet-stream".into(),
                detected_mime_type: None,
                detected_mime_confidence: None,
                detected_mime_parser: None,
                detected_mime_version: None,
                size: Some(7),
                modified_at: None,
                created_at: None,
                accessed_at: None,
                hash: None,
                kind: "file".into(),
                allocation: "allocated".into(),
                artifact_count: 1,
                tags: vec![],
                owner: None,
                permissions: None,
                preview_text: None,
                content_path: None,
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: vec![],
            }],
            batch_sequence: 1,
        })
        .unwrap();
    let account_id = "windows:sid:S-1-5-21-1-1001";
    state
        .analytics
        .append_artifact_batch(&ArtifactBatch {
            case_id: case.id.clone(),
            source_id: source.id.clone(),
            rows: vec![
                ArtifactRecord {
                    id: "account-row".into(),
                    case_id: case.id.clone(),
                    data_source_id: source.id.clone(),
                    file_id: Some("sam-file".into()),
                    artifact_type: "os.account".into(),
                    title: "alice".into(),
                    value: "S-1-5-21-1-1001".into(),
                    source: "Windows/System32/config/SAM".into(),
                    timestamp: Some("2026-01-01T00:00:00Z".into()),
                    domain: None,
                    details: json!({"attributes":{"id":account_id,"account_type":"user","username":"alice","sid":"S-1-5-21-1-1001","rid":"1001"}}),
                    parser_id: "org.martyrdom.windows.accounts".into(),
                    parser_version: "0.1.0".into(),
                    provenance: json!({"source":"SAM","sourcePath":"Windows/System32/config/SAM","format":"windows-registry-hive","locator":"registry:SAM\\Domains\\Account\\Users\\000003E9 value Some(\"V\")","sourceObjectId":"9007199254740993"}),
                },
                ArtifactRecord {
                    id: "os-row".into(),
                    case_id: case.id.clone(),
                    data_source_id: source.id.clone(),
                    file_id: None,
                    artifact_type: "os.system_info".into(),
                    title: "Windows 11 Pro".into(),
                    value: "Windows 11 Pro · 24H2".into(),
                    source: "Windows/System32/config/SOFTWARE".into(),
                    timestamp: None,
                    domain: None,
                    details: json!({"attributes":{"platform":"windows","product_name":"Windows 11 Pro","display_version":"24H2","hostname":"WORKSTATION"}}),
                    parser_id: "org.martyrdom.recent-activity".into(),
                    parser_version: "0.1.0".into(),
                    provenance: json!({}),
                },
            ],
            batch_sequence: 2,
            module_run_id: None,
            technique_id: None,
        })
        .unwrap();
    let app = router(state);
    let (status, accounts) = json_response(
        app.clone(),
        Request::builder()
            .uri(format!(
                "/cases/{}/accounts?data_source_id={}&search=alice",
                case.id, source.id
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(accounts["total"], 1);
    assert_eq!(accounts["items"][0]["id"], account_id);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/cases/{}/data-sources/{}/summary?facet_limit=12",
                    case.id, source.id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let etag = response.headers().get("etag").unwrap().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let summary: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(summary["accounts"]["total"], "1");
    assert_eq!(
        summary["operatingSystems"]["items"][0]["productName"],
        "Windows 11 Pro"
    );
    assert!(summary["recentActivity"]["items"][0]["navigation"]["filter"].is_object());

    let response = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/cases/{}/data-sources/{}/summary?facet_limit=12",
                    case.id, source.id
                ))
                .header("if-none-match", etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn analysis_job_actions_are_scoped_idempotent_and_replay_only_safe_plans() {
    use martyrdom_api::models::{AnalysisPlanRecord, JobRecord, ModuleRunRecord};

    let temp = tempdir().unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
    let timestamp = now();
    for id in ["case", "other-case"] {
        state
            .control
            .create_case(&CaseRecord {
                id: id.into(),
                name: id.into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
                status: "open".into(),
                data_source_count: 0,
            })
            .unwrap();
    }
    let source = DataSourceRecord {
        id: "source".into(),
        case_id: "case".into(),
        name: "Evidence".into(),
        path: temp.path().join("evidence").display().to_string(),
        canonical_path: temp.path().join("evidence").display().to_string(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: 0,
        artifact_count: 0,
        technique_ids: Vec::new(),
        error: None,
        created_at: timestamp.clone(),
        updated_at: timestamp.clone(),
    };
    std::fs::create_dir_all(&source.path).unwrap();
    state.control.create_source(&source).unwrap();
    let technique = state
        .techniques
        .summaries()
        .into_iter()
        .find(|technique| technique.id == "org.martyrdom.file.type")
        .unwrap();
    let parent = JobRecord {
        id: "analysis-parent".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        technique_id: None,
        technique_version: None,
        parent_job_id: None,
        status: "failed".into(),
        phase: "failed".into(),
        processed: 0,
        total: Some(1),
        warning_count: 0,
        message: "failed".into(),
        error: Some("fixture".into()),
        created_at: timestamp.clone(),
        started_at: Some(timestamp.clone()),
        completed_at: Some(timestamp.clone()),
        elapsed_ms: 0,
    };
    let child = JobRecord {
        id: "analysis-child".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        technique_id: Some(technique.id.clone()),
        technique_version: Some(technique.version.clone()),
        parent_job_id: Some(parent.id.clone()),
        status: "failed".into(),
        phase: "failed".into(),
        processed: 0,
        total: Some(1),
        warning_count: 0,
        message: "failed".into(),
        error: Some("fixture".into()),
        created_at: timestamp.clone(),
        started_at: Some(timestamp.clone()),
        completed_at: Some(timestamp.clone()),
        elapsed_ms: 0,
    };
    let run = ModuleRunRecord {
        id: "analysis-run".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        job_id: child.id.clone(),
        technique_id: technique.id.clone(),
        technique_version: technique.version.clone(),
        status: "failed".into(),
        processed: 0,
        artifact_count: 0,
        warning_count: 0,
        message: "failed".into(),
        error: Some("fixture".into()),
        created_at: timestamp.clone(),
        started_at: Some(timestamp.clone()),
        completed_at: Some(timestamp.clone()),
        elapsed_ms: 0,
    };
    state
        .control
        .create_analysis_plan(
            &parent,
            std::slice::from_ref(&child),
            std::slice::from_ref(&run),
            &AnalysisPlanRecord {
                job_id: parent.id.clone(),
                case_id: "case".into(),
                data_source_id: "source".into(),
                technique_ids: vec![technique.id.clone()],
                technique_versions: std::collections::BTreeMap::from([(
                    technique.id.clone(),
                    technique.version.clone(),
                )]),
                firefox_decrypt_logins: true,
                chromium_decrypt_secrets: true,
                chromium_platform: "auto".into(),
                electron_decrypt_secrets: true,
                electron_platform: "auto".into(),
                zoom_decrypt: false,
                replayable: true,
                replay_block_reason: None,
                created_at: timestamp.clone(),
            },
        )
        .unwrap();
    let app = router(state.clone());

    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/cases/case/data-sources/source/jobs/analysis-parent/cancel")
                .header("host", "attacker.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let (status, terminal_cancel) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases/case/data-sources/source/jobs/analysis-parent/cancel")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{terminal_cancel}");
    assert_eq!(terminal_cancel["job"]["status"], "failed");

    let (status, wrong_case) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases/other-case/data-sources/source/jobs/analysis-child/retry")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{wrong_case}");

    let (status, retried) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases/case/data-sources/source/jobs/analysis-child/retry")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{retried}");
    assert_ne!(retried["job"]["id"], parent.id);
    assert_eq!(retried["techniqueRuns"].as_array().unwrap().len(), 1);
    assert_eq!(retried["techniqueRuns"][0]["techniqueId"], technique.id);

    let ingest = JobRecord {
        id: "ingest-job".into(),
        status: "failed".into(),
        ..parent.clone()
    };
    state.control.create_job(&ingest).unwrap();
    let (status, no_plan) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases/case/data-sources/source/jobs/ingest-job/retry")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{no_plan}");

    let blocked_parent = JobRecord {
        id: "blocked-parent".into(),
        ..parent.clone()
    };
    let blocked_child = JobRecord {
        id: "blocked-child".into(),
        parent_job_id: Some(blocked_parent.id.clone()),
        ..child.clone()
    };
    let blocked_run = ModuleRunRecord {
        id: "blocked-run".into(),
        job_id: blocked_child.id.clone(),
        ..run
    };
    state
        .control
        .create_analysis_plan(
            &blocked_parent,
            &[blocked_child],
            &[blocked_run],
            &AnalysisPlanRecord {
                job_id: blocked_parent.id.clone(),
                case_id: "case".into(),
                data_source_id: "source".into(),
                technique_ids: vec![technique.id.clone()],
                technique_versions: std::collections::BTreeMap::from([(
                    technique.id,
                    technique.version,
                )]),
                firefox_decrypt_logins: true,
                chromium_decrypt_secrets: true,
                chromium_platform: "auto".into(),
                electron_decrypt_secrets: true,
                electron_platform: "auto".into(),
                zoom_decrypt: false,
                replayable: false,
                replay_block_reason: Some("ephemeral secret was not persisted".into()),
                created_at: timestamp,
            },
        )
        .unwrap();
    let (status, blocked) = json_response(
        app,
        Request::builder()
            .method("POST")
            .uri("/cases/case/data-sources/source/jobs/blocked-parent/retry")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked}");
    assert!(
        blocked["error"]
            .as_str()
            .unwrap()
            .contains("ephemeral secret")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn active_analysis_cancellation_kills_worker_and_cleans_staging() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("slow.txt"), b"cancel me").unwrap();
    let package = temp.path().join("techniques").join("slow");
    std::fs::create_dir_all(&package).unwrap();
    std::fs::write(
        package.join("technique.json"),
        serde_json::to_vec(&json!({
            "protocol":"martyrdom.plugin/v1",
            "id":"org.zzz.cancel-slow",
            "name":"Slow cancellation fixture",
            "version":"1.0.0",
            "license":"Apache-2.0",
            "executable":["slow-worker"],
            "mode":"file",
            "selectors":[{"extension":"txt","caseSensitive":false,"maximumBytes":1048576}],
            "outputs":["analysis.cancel_fixture"],
            "network":false,
            "limits":{"memoryMb":64,"timeoutSeconds":60,"maxOutputMb":8}
        }))
        .unwrap(),
    )
    .unwrap();
    let marker = temp.path().join("worker-started");
    let marker_literal = serde_json::to_string(&marker.display().to_string()).unwrap();
    let script = format!(
        "#!/usr/bin/python3\nimport json,sys,time\nmarker={marker_literal}\nfor line in sys.stdin:\n msg=json.loads(line)\n if msg['type']=='start': print(json.dumps({{'type':'ready','plugin_version':'1.0.0'}}),flush=True)\n elif msg['type']=='input':\n  open(marker,'w').write('started')\n  time.sleep(30)\n  print(json.dumps({{'type':'complete','input_id':msg['input_id']}}),flush=True)\n elif msg['type']=='finish': break\n"
    );
    let worker = package.join("slow-worker");
    std::fs::write(&worker, script).unwrap();
    std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_dev_root = Some(temp.path().join("techniques"));
    let state = AppState::bootstrap(config).unwrap();
    let inspect = state.clone();
    let app = router(state);
    let (status, case) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri("/cases")
            .header("content-type", "application/json")
            .body(Body::from(json!({"name":"Cancellation"}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = case["id"].as_str().unwrap().to_owned();
    let (status, source) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!("/cases/{case_id}/data-sources"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"name":"Evidence","path":evidence,"kind":"directory","techniqueIds":[]})
                    .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{source}");
    let source_id = source["id"].as_str().unwrap().to_owned();
    for _ in 0..200 {
        if inspect
            .control
            .get_source(&case_id, &source_id)
            .unwrap()
            .is_some_and(|source| source.status == "ready")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        inspect
            .control
            .get_source(&case_id, &source_id)
            .unwrap()
            .unwrap()
            .status,
        "ready"
    );

    let (status, analysis) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/analysis-runs"
            ))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"techniqueIds":["org.zzz.cancel-slow"]}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{analysis}");
    let job_id = analysis["job"]["id"].as_str().unwrap().to_owned();
    for _ in 0..200 {
        if marker.is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(marker.is_file(), "slow worker did not start");

    let (status, cancelled) = json_response(
        app.clone(),
        Request::builder()
            .method("POST")
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/jobs/{job_id}/cancel"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{cancelled}");
    let mut terminal = None;
    for _ in 0..200 {
        terminal = inspect
            .control
            .get_job(&case_id, &source_id, &job_id)
            .unwrap();
        if terminal
            .as_ref()
            .is_some_and(|job| job.status == "cancelled")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(terminal.unwrap().status, "cancelled");
    let staging = temp
        .path()
        .join("state/cases")
        .join(&case_id)
        .join("sources")
        .join(&source_id)
        .join("techniques");
    assert!(
        !staging.exists() || std::fs::read_dir(staging).unwrap().next().is_none(),
        "cancelled analysis staging must be removed"
    );

    let (status, again) = json_response(
        app,
        Request::builder()
            .method("POST")
            .uri(format!(
                "/cases/{case_id}/data-sources/{source_id}/jobs/{job_id}/cancel"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["job"]["status"], "cancelled");
}
