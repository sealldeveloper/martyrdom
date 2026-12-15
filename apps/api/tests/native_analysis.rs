//! Disposable parity checks: native and HTTP share admission, plan and action commands.
use std::time::{Duration, Instant};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config, NativeCore,
    models::{CreateAnalysisRun, CreateCase, CreateDataSource},
    router,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;

fn request(technique_ids: &[&str]) -> CreateAnalysisRun {
    serde_json::from_value(json!({"techniqueIds": technique_ids})).unwrap()
}

#[test]
fn native_analysis_starts_with_persisted_plan_and_scoped_actions() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("fixture.txt"), b"disposable analysis fixture").unwrap();
    let state_dir = temp.path().join("state");
    let core = NativeCore::bootstrap(Config::for_data_dir(state_dir.clone())).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "Native analysis fixture".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();
    let source = core
        .create_source(
            &case.id,
            CreateDataSource {
                name: None,
                path: evidence.display().to_string(),
                kind: "directory".into(),
                technique_ids: Some(vec![]),
            },
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if core
            .list_sources(&case.id)
            .unwrap()
            .iter()
            .any(|s| s.id == source.id && s.status == "ready")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "fixture source did not become ready"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
    let bad_secret: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds": ["org.martyrdom.file.type"], "firefoxPrimaryPassword": "must not persist",
    }))
    .unwrap();
    assert!(
        core.start_analysis(&case.id, &source.id, bad_secret)
            .is_err()
    );
    let bad_chromium_secret: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds": ["org.martyrdom.file.type"],
        "chromiumSafeStoragePassword": "must not persist",
    }))
    .unwrap();
    assert!(!format!("{bad_chromium_secret:?}").contains("must not persist"));
    assert!(
        core.start_analysis(&case.id, &source.id, bad_chromium_secret)
            .is_err()
    );
    let bad_electron_secret: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds": ["org.martyrdom.file.type"],
        "electronSafeStoragePassword": "must not persist either",
    }))
    .unwrap();
    assert!(!format!("{bad_electron_secret:?}").contains("must not persist either"));
    assert!(
        core.start_analysis(&case.id, &source.id, bad_electron_secret)
            .is_err()
    );
    for invalid in [
        json!({
            "techniqueIds": ["org.martyrdom.file.type"],
            "chromiumPlatform": "linux",
        }),
        json!({
            "techniqueIds": ["org.martyrdom.browser.chromium"],
            "chromiumPlatform": "plan9",
        }),
        json!({
            "techniqueIds": ["org.martyrdom.browser.chromium"],
            "chromiumDecryptSecrets": false,
            "chromiumPlatform": "windows",
        }),
        json!({
            "techniqueIds": ["org.martyrdom.file.type"],
            "electronDecryptSecrets": false,
        }),
        json!({
            "techniqueIds": ["org.martyrdom.chat.electron-secrets"],
            "electronPlatform": "plan9",
        }),
        json!({
            "techniqueIds": ["org.martyrdom.chat.electron-secrets"],
            "electronDecryptSecrets": false,
            "electronPlatform": "windows",
        }),
        json!({
            "techniqueIds": ["org.martyrdom.chat.electron-secrets"],
            "electronPlatform": "windows",
            "electronSafeStoragePassword": "wrong-platform-secret",
        }),
        json!({
            "techniqueIds": ["org.martyrdom.chat.electron-secrets"],
            "electronPlatform": "linux",
            "electronMasterKeyHex": "1111111111111111111111111111111111111111111111111111111111111111",
        }),
    ] {
        let request: CreateAnalysisRun = serde_json::from_value(invalid).unwrap();
        assert!(core.start_analysis(&case.id, &source.id, request).is_err());
    }
    let browser_secret = "BROWSER-SECRET-MUST-REMAIN-EPHEMERAL";
    let browser_run = core
        .start_analysis(
            &case.id,
            &source.id,
            serde_json::from_value(json!({
                "techniqueIds": ["org.martyrdom.browser.chromium"],
                "chromiumPlatform": "linux",
                "chromiumSafeStoragePassword": browser_secret,
            }))
            .unwrap(),
        )
        .unwrap();
    let connection = Connection::open(state_dir.join("control.sqlite")).unwrap();
    let (platform, replayable, reason): (String, i64, Option<String>) = connection
        .query_row(
            "SELECT chromium_platform,replayable,replay_block_reason FROM analysis_plans WHERE job_id=?",
            [&browser_run.job.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(platform, "linux");
    assert_eq!(replayable, 0);
    assert!(!reason.unwrap().contains(browser_secret));
    let persisted_plan: String = connection
        .query_row(
            "SELECT technique_ids_json || technique_versions_json || chromium_platform || COALESCE(replay_block_reason,'') FROM analysis_plans WHERE job_id=?",
            [&browser_run.job.id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!persisted_plan.contains(browser_secret));
    let persisted_events = connection
        .prepare("SELECT payload_json FROM event_journal WHERE case_id=?")
        .unwrap()
        .query_map([&case.id], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n");
    assert!(!persisted_events.contains(browser_secret));
    drop(connection);

    let electron_secret = "ELECTRON-SECRET-MUST-REMAIN-EPHEMERAL";
    let electron_run = core
        .start_analysis(
            &case.id,
            &source.id,
            serde_json::from_value(json!({
                "techniqueIds": ["org.martyrdom.chat.electron-secrets"],
                "electronPlatform": "macos",
                "electronSafeStoragePassword": electron_secret,
            }))
            .unwrap(),
        )
        .unwrap();
    let connection = Connection::open(state_dir.join("control.sqlite")).unwrap();
    let (decrypt, platform, replayable, reason): (i64, String, i64, Option<String>) = connection
        .query_row(
            "SELECT electron_decrypt_secrets,electron_platform,replayable,replay_block_reason FROM analysis_plans WHERE job_id=?",
            [&electron_run.job.id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(decrypt, 1);
    assert_eq!(platform, "macos");
    assert_eq!(replayable, 0);
    assert!(!reason.unwrap().contains(electron_secret));
    let persisted: String = connection
        .query_row(
            "SELECT technique_ids_json || technique_versions_json || electron_platform || COALESCE(replay_block_reason,'') FROM analysis_plans WHERE job_id=?",
            [&electron_run.job.id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!persisted.contains(electron_secret));
    drop(connection);

    assert!(
        core.start_analysis(&case.id, &source.id, request(&[]))
            .is_err()
    );
    assert!(
        core.start_analysis("wrong", &source.id, request(&["org.martyrdom.file.type"]))
            .is_err()
    );
    let started = core
        .start_analysis(&case.id, &source.id, request(&["org.martyrdom.file.type"]))
        .unwrap();
    assert_eq!(started.job.parent_job_id, None);
    assert_eq!(started.technique_runs.len(), 1);
    let children = core.list_jobs(&case.id).unwrap();
    assert!(children.iter().any(
        |child| child.parent_job_id.as_deref() == Some(&started.job.id)
            && child.id == started.technique_runs[0].job_id
    ));
    assert!(
        core.cancel_analysis_job("wrong", &source.id, &started.job.id)
            .is_err()
    );
    // The cancellation request may race a fast disposable worker. Both accepted
    // cancellation and terminal-idempotent results are valid, but neither may
    // redirect a request to a different source or an ingest job.
    let cancellation = core
        .cancel_analysis_job(&case.id, &source.id, &started.job.id)
        .unwrap();
    assert_eq!(cancellation.job.id, started.job.id);
    assert!(
        core.cancel_analysis_job(&case.id, "wrong-source", &started.job.id)
            .is_err()
    );
    loop {
        let job = core
            .list_jobs(&case.id)
            .unwrap()
            .into_iter()
            .find(|j| j.id == started.job.id)
            .unwrap();
        if matches!(
            job.status.as_str(),
            "complete" | "failed" | "skipped" | "cancelled"
        ) {
            assert_eq!(
                core.cancel_analysis_job(&case.id, &source.id, &job.id)
                    .unwrap()
                    .job
                    .status,
                job.status
            );
            if matches!(job.status.as_str(), "failed" | "skipped" | "cancelled") {
                let retried = core
                    .retry_analysis_job(&case.id, &source.id, &started.technique_runs[0].job_id)
                    .unwrap();
                assert_ne!(retried.job.id, started.job.id);
                assert_eq!(retried.technique_runs.len(), 1);
            } else {
                assert!(
                    core.retry_analysis_job(&case.id, &source.id, &job.id)
                        .is_err()
                );
            }
            break;
        }
        assert!(Instant::now() < deadline, "analysis did not terminate");
        std::thread::sleep(Duration::from_millis(30));
    }
}

async fn http_json(app: axum::Router, uri: String, body: Value) -> (StatusCode, Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let value: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
            .unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn zoom_native_analysis_is_explicit_and_secret_free_in_persisted_plan() {
    use martyrdom_api::{control::now, models::{CaseRecord, DataSourceRecord}};
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(evidence.join("fixture.txt"), b"unrelated fixture").unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
    let timestamp = now();
    state.control.create_case(&CaseRecord {
        id: "zoom-case".into(), name: "Zoom analysis fixture".into(),
        number: String::new(), examiner: String::new(), description: String::new(),
        created_at: timestamp.clone(), updated_at: timestamp.clone(), status: "open".into(),
        data_source_count: 0,
    }).unwrap();
    state.control.create_source(&DataSourceRecord {
        id: "zoom-source".into(), case_id: "zoom-case".into(), name: "Evidence".into(),
        path: evidence.display().to_string(), canonical_path: evidence.display().to_string(),
        kind: "directory".into(), status: "ready".into(), file_count: 1, artifact_count: 0,
        technique_ids: vec![], error: None, created_at: timestamp.clone(), updated_at: timestamp,
    }).unwrap();
    let url = "/cases/zoom-case/data-sources/zoom-source/analysis-runs".to_string();
    let id = "org.martyrdom.chat.zoom-native-db";
    let app = router(state.clone());
    for rejected in [
        json!({"techniqueIds":[id], "zoomDecrypt":true}),
        json!({"techniqueIds":[id], "analysisSecrets":[{"techniqueId":id,"slot":"password","kind":"password","value":"unused"}]}),
        json!({"techniqueIds":[id], "zoomDecrypt":true,"analysisSecrets":[{"techniqueId":id,"slot":"passphrase","kind":"password","value":"wrong"}]}),
        json!({"techniqueIds":[id], "zoomDecrypt":true,"analysisSecrets":[{"techniqueId":id,"slot":"prekeyHex","kind":"rawKeyHex","value":"ABCD"}]}),
        json!({"techniqueIds":["org.martyrdom.file.type"], "zoomDecrypt":true}),
    ] {
        let (status, invalid) = http_json(app.clone(), url.clone(), rejected).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    }
    let (status, inventory) = http_json(app.clone(), url.clone(), json!({"techniqueIds":[id]})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{inventory}");
    let inventory_job = inventory["job"]["id"].as_str().unwrap();
    let inventory_plan = state.control.get_analysis_plan("zoom-case", "zoom-source", inventory_job).unwrap().unwrap();
    assert!(!inventory_plan.zoom_decrypt);
    assert!(inventory_plan.replayable);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let job = state.control.get_job("zoom-case", "zoom-source", inventory_job).unwrap().unwrap();
        if matches!(job.status.as_str(), "complete" | "failed" | "skipped" | "cancelled") { break; }
        assert!(tokio::time::Instant::now() < deadline, "Zoom inventory did not terminate");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (status, direct) = http_json(app, url,
        json!({"techniqueIds":[id], "zoomDecrypt":true,
            "analysisSecrets":[{"techniqueId":id,"slot":"passphrase","kind":"password","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}),
    ).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{direct}");
    let direct_job = direct["job"]["id"].as_str().unwrap();
    let direct_plan = state.control.get_analysis_plan("zoom-case", "zoom-source", direct_job).unwrap().unwrap();
    assert!(direct_plan.zoom_decrypt);
    assert!(!direct_plan.replayable);
    assert!(!serde_json::to_string(&direct_plan).unwrap().contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let job = state.control.get_job("zoom-case", "zoom-source", direct_job).unwrap().unwrap();
        if matches!(job.status.as_str(), "complete" | "failed" | "skipped" | "cancelled") { break; }
        assert!(tokio::time::Instant::now() < deadline, "Zoom direct-key run did not terminate");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn http_analysis_uses_same_validation_and_plan_shape() {
    async fn wait_for_terminal(state: &AppState, job_id: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let job = state
                .control
                .get_job("case", "source", job_id)
                .unwrap()
                .unwrap();
            if matches!(
                job.status.as_str(),
                "complete" | "failed" | "skipped" | "cancelled"
            ) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "analysis job {job_id} did not terminate"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    use martyrdom_api::{
        control::now,
        models::{CaseRecord, DataSourceRecord},
    };
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(
        evidence.join("fixture.txt"),
        b"disposable HTTP analysis fixture",
    )
    .unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
    let timestamp = now();
    state
        .control
        .create_case(&CaseRecord {
            id: "case".into(),
            name: "HTTP analysis fixture".into(),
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
            id: "source".into(),
            case_id: "case".into(),
            name: "Evidence".into(),
            path: evidence.display().to_string(),
            canonical_path: evidence.display().to_string(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: timestamp.clone(),
            updated_at: timestamp,
        })
        .unwrap();
    let app = router(state.clone());
    let run_url = "/cases/case/data-sources/source/analysis-runs".to_string();
    let (status, invalid) =
        http_json(app.clone(), run_url.clone(), json!({"techniqueIds":[]})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    assert_eq!(invalid["code"], "invalid_request");
    let (status, invalid) = http_json(
        app.clone(),
        run_url.clone(),
        json!({
            "techniqueIds":["org.martyrdom.file.type"], "firefoxPrimaryPassword":"not allowed",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    assert_eq!(invalid["code"], "invalid_request");
    let (status, invalid) = http_json(
        app.clone(),
        run_url.clone(),
        json!({
            "techniqueIds":["org.martyrdom.browser.chromium"],
            "chromiumMasterKeyHex":"not-a-32-byte-key",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    let (status, invalid) = http_json(
        app.clone(),
        run_url.clone(),
        json!({
            "techniqueIds":["org.martyrdom.file.type"],
            "chromiumDecryptSecrets":true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    let (status, invalid) = http_json(
        app.clone(),
        run_url.clone(),
        json!({
            "techniqueIds":["org.martyrdom.browser.chromium"],
            "chromiumDecryptSecrets":true,
            "chromiumPlatform":"windows",
            "chromiumSafeStoragePassword":"platform-mismatch-secret",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    assert!(!invalid.to_string().contains("platform-mismatch-secret"));
    let (status, invalid) = http_json(
        app.clone(),
        run_url.clone(),
        json!({
            "techniqueIds":["org.martyrdom.browser.chromium"],
            "chromiumDecryptSecrets":true,
            "chromiumPlatform":"linux",
            "chromiumMasterKeyHex":"0000000000000000000000000000000000000000000000000000000000000000",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    let (status, defaults_off) = http_json(
        app.clone(),
        run_url.clone(),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"]}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{defaults_off}");
    let defaults_off_job = defaults_off["job"]["id"].as_str().unwrap();
    let defaults_off_plan = state
        .control
        .get_analysis_plan("case", "source", defaults_off_job)
        .unwrap()
        .unwrap();
    assert!(!defaults_off_plan.chromium_decrypt_secrets);
    wait_for_terminal(&state, defaults_off_job).await;
    let (status, firefox_defaults_off) = http_json(
        app.clone(),
        "/cases/case/data-sources/source/analysis-runs".into(),
        json!({"techniqueIds":["org.martyrdom.browser.firefox"]}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{firefox_defaults_off}");
    let firefox_job = firefox_defaults_off["job"]["id"].as_str().unwrap();
    let firefox_plan = state
        .control
        .get_analysis_plan("case", "source", firefox_job)
        .unwrap()
        .unwrap();
    assert!(!firefox_plan.firefox_decrypt_logins);
    wait_for_terminal(&state, firefox_job).await;
    let (status, started) = http_json(
        app.clone(),
        run_url,
        json!({"techniqueIds":["org.martyrdom.file.type"]}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{started}");
    let job_id = started["job"]["id"].as_str().unwrap();
    assert_eq!(started["techniqueRuns"].as_array().unwrap().len(), 1);
    let plan = state
        .control
        .get_analysis_plan("case", "source", job_id)
        .unwrap()
        .unwrap();
    assert!(plan.replayable);
    assert_eq!(plan.technique_ids, vec!["org.martyrdom.file.type"]);
    wait_for_terminal(&state, job_id).await;
    let (status, secret_run) = http_json(
        app.clone(),
        "/cases/case/data-sources/source/analysis-runs".into(),
        json!({
            "techniqueIds": ["org.martyrdom.browser.firefox"],
            "firefoxPrimaryPassword": "disposable-private-secret",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{secret_run}");
    let secret_job = secret_run["job"]["id"].as_str().unwrap();
    let secret_plan = state
        .control
        .get_analysis_plan("case", "source", secret_job)
        .unwrap()
        .unwrap();
    assert!(!secret_plan.replayable);
    assert!(
        !serde_json::to_string(&secret_plan)
            .unwrap()
            .contains("disposable-private-secret")
    );
    wait_for_terminal(&state, secret_job).await;
    let (status, chromium_run) = http_json(
        app.clone(),
        "/cases/case/data-sources/source/analysis-runs".into(),
        json!({
            "techniqueIds": ["org.martyrdom.browser.chromium"],
            "chromiumSafeStoragePassword": "disposable-chromium-secret",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{chromium_run}");
    let chromium_job = chromium_run["job"]["id"].as_str().unwrap();
    let chromium_plan = state
        .control
        .get_analysis_plan("case", "source", chromium_job)
        .unwrap()
        .unwrap();
    assert!(chromium_plan.chromium_decrypt_secrets);
    assert!(!chromium_plan.replayable);
    assert!(
        !serde_json::to_string(&chromium_plan)
            .unwrap()
            .contains("disposable-chromium-secret")
    );
    let (status, wrong) = http_json(
        app.clone(),
        "/cases/case/data-sources/other/jobs/unknown/cancel".into(),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{wrong}");
    let (status, cancelled) = http_json(
        app,
        format!("/cases/case/data-sources/source/jobs/{job_id}/cancel"),
        json!({}),
    )
    .await;
    assert!(
        status == StatusCode::ACCEPTED || status == StatusCode::OK,
        "{cancelled}"
    );
    assert_eq!(cancelled["job"]["id"], job_id);
}
