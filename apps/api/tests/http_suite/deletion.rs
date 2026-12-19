//! All state, evidence sentinels and HTTP calls are disposable/in-process.
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config,
    control::now,
    deletion::DeleteScope,
    models::{
        ArtifactBatch, ArtifactRecord, CaseRecord, DataSourceRecord, FileBatch, FileRecord,
        JobRecord, ModuleRunRecord,
    },
    router,
};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};
use tempfile::TempDir;
use tower::ServiceExt;

async fn request(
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
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    if status == StatusCode::NO_CONTENT {
        assert!(bytes.is_empty());
    }
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
struct Fixture {
    temp: TempDir,
    config: Config,
    state: AppState,
    originals: Vec<PathBuf>,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let config = Config::for_data_dir(temp.path().join("state"));
        let state = AppState::bootstrap(config.clone()).unwrap();
        assert!(
            state.deletion.capable(),
            "Linux openat2 cleanup support required"
        );
        for id in ["CASEA", "CASEB"] {
            state
                .control
                .create_case(&CaseRecord {
                    id: id.into(),
                    name: format!("Synthetic {id}"),
                    number: String::new(),
                    examiner: String::new(),
                    description: String::new(),
                    created_at: now(),
                    updated_at: now(),
                    status: "open".into(),
                    data_source_count: 0,
                })
                .unwrap();
        }
        let mut originals = vec![];
        for (case, source) in [
            ("CASEA", "SOURCEA"),
            ("CASEA", "SOURCEB"),
            ("CASEB", "SOURCEC"),
        ] {
            let evidence = temp.path().join(format!("original-{source}"));
            std::fs::create_dir(&evidence).unwrap();
            let original = evidence.join("original.txt");
            std::fs::write(&original, b"ORIGINAL EVIDENCE SENTINEL").unwrap();
            originals.push(original);
            let record = DataSourceRecord {
                id: source.into(),
                case_id: case.into(),
                name: format!("Synthetic {source}"),
                path: evidence.to_string_lossy().into(),
                canonical_path: evidence.canonicalize().unwrap().to_string_lossy().into(),
                kind: "directory".into(),
                status: "ready".into(),
                file_count: 1,
                artifact_count: 1,
                technique_ids: vec![],
                error: None,
                created_at: now(),
                updated_at: now(),
            };
            let job = job(case, source, "complete");
            let mut technique_job = job.clone();
            technique_job.id = format!("TECH-JOB-{source}");
            technique_job.parent_job_id = Some(job.id.clone());
            technique_job.technique_id = Some("fixture.parser".into());
            technique_job.technique_version = Some("1".into());
            let run = ModuleRunRecord {
                id: format!("RUN-{source}"),
                case_id: case.into(),
                data_source_id: source.into(),
                job_id: technique_job.id.clone(),
                technique_id: "fixture.parser".into(),
                technique_version: "1".into(),
                status: "complete".into(),
                processed: 1,
                artifact_count: 1,
                warning_count: 0,
                message: String::new(),
                error: None,
                created_at: now(),
                started_at: Some(now()),
                completed_at: Some(now()),
                elapsed_ms: 0,
            };
            state
                .control
                .create_source_with_plan(
                    &record,
                    &job,
                    std::slice::from_ref(&technique_job),
                    std::slice::from_ref(&run),
                )
                .unwrap();
            let file:FileRecord=serde_json::from_value(json!({"id":format!("FILE-{source}"),"caseId":case,"dataSourceId":source,"parentId":null,"name":"original.txt","path":"original.txt","extension":"txt","mimeType":"text/plain","acquisitionMimeType":"text/plain","detectedMimeType":null,"detectedMimeConfidence":null,"detectedMimeParser":null,"detectedMimeVersion":null,"size":26,"modifiedAt":null,"createdAt":null,"accessedAt":null,"hash":null,"kind":"file","allocation":"allocated","artifactCount":1,"tags":[],"owner":null,"permissions":null,"previewText":null})).unwrap();
            let commit = state
                .analytics
                .append_file_batch_for_job(
                    &FileBatch {
                        case_id: case.into(),
                        source_id: source.into(),
                        rows: vec![file],
                        batch_sequence: 1,
                    },
                    &job.id,
                )
                .unwrap();
            state
                .control
                .apply_file_batch_receipt(commit.receipt.as_ref().unwrap(), &job)
                .unwrap();
            let artifact = ArtifactRecord {
                id: format!("ART-{source}"),
                case_id: case.into(),
                data_source_id: source.into(),
                file_id: Some(format!("FILE-{source}")),
                artifact_type: "os.system_info".into(),
                title: "Synthetic record".into(),
                value: source.into(),
                source: "original.txt".into(),
                timestamp: None,
                domain: None,
                details: json!({"attributes":{"platform":"linux"}}),
                parser_id: "fixture.parser".into(),
                parser_version: "1".into(),
                provenance: json!({"moduleRunId":run.id,"sourceFileId":format!("FILE-{source}")}),
            };
            state
                .analytics
                .append_artifact_batch(&ArtifactBatch {
                    case_id: case.into(),
                    source_id: source.into(),
                    rows: vec![artifact],
                    batch_sequence: 2,
                    module_run_id: Some(run.id.clone()),
                    technique_id: Some("fixture.parser".into()),
                })
                .unwrap();
            state
                .analytics
                .promote_artifact_run(case, source, "fixture.parser", "1", &run.id)
                .unwrap();
            let owned = config
                .data_dir
                .join(format!("cases/{case}/sources/{source}/derived"));
            std::fs::create_dir_all(&owned).unwrap();
            std::fs::write(owned.join("generated.bin"), b"APP OWNED").unwrap();
            state
                .events
                .publish(case, "source.updated", &record)
                .unwrap();
            state.events.publish(case, "job.updated", &job).unwrap();
            state
                .events
                .publish(case, "technique.updated", &run)
                .unwrap();
            for kind in ["file.updated", "artifact.updated"] {
                state
                    .events
                    .publish(
                        case,
                        kind,
                        &json!({"id":format!("row-{source}"),"dataSourceId":source}),
                    )
                    .unwrap();
            }
            state
                .events
                .publish(
                    case,
                    "case.notice",
                    &json!({"jobId":job.id,"message":"Synthetic scoped notice"}),
                )
                .unwrap();
        }
        state.events.dispatch_outbox(1000).unwrap();
        Self {
            temp,
            config,
            state,
            originals,
        }
    }
    fn owned(&self, case: &str, source: &str) -> PathBuf {
        self.config
            .data_dir
            .join(format!("cases/{case}/sources/{source}"))
    }
    fn originals_intact(&self) {
        for path in &self.originals {
            assert_eq!(std::fs::read(path).unwrap(), b"ORIGINAL EVIDENCE SENTINEL");
        }
    }
}
fn job(case: &str, source: &str, status: &str) -> JobRecord {
    JobRecord {
        id: format!("JOB-{source}"),
        case_id: case.into(),
        data_source_id: source.into(),
        technique_id: None,
        technique_version: None,
        parent_job_id: None,
        status: status.into(),
        phase: status.into(),
        processed: 1,
        total: Some(1),
        warning_count: 0,
        message: String::new(),
        error: None,
        created_at: now(),
        started_at: Some(now()),
        completed_at: Some(now()),
        elapsed_ms: 0,
    }
}

#[tokio::test]
async fn source_delete_cleans_both_stores_owned_tree_receipts_and_replay_without_sibling_loss() {
    let fixture = Fixture::new();
    let before = fixture.state.analytics.watermark();
    let mut queued = fixture.state.events.subscribe();
    fixture
        .state
        .events
        .publish(
            "CASEA",
            "source.updated",
            &json!({"id":"SOURCEA","caseId":"CASEA","name":"Queued old source"}),
        )
        .unwrap();
    let sql = rusqlite::Connection::open(&fixture.config.control_db).unwrap();
    sql.execute("UPDATE outbox_events SET status='leased',lease_owner='stale-test',lease_until_ms=9999999999999 WHERE run_id='JOB-SOURCEA'",[]).unwrap();
    drop(sql);
    assert_eq!(
        request(
            &fixture.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(
        fixture
            .state
            .control
            .get_source("CASEA", "SOURCEA")
            .unwrap()
            .is_none()
    );
    assert!(!fixture.owned("CASEA", "SOURCEA").exists());
    assert!(fixture.state.analytics.watermark() > before);
    assert_eq!(
        fixture
            .state
            .analytics
            .current_artifact_count("CASEA", "SOURCEA")
            .unwrap(),
        0
    );
    assert!(
        fixture
            .state
            .analytics
            .get_file("CASEA", "FILE-SOURCEA")
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .state
            .analytics
            .get_artifact("CASEA", "ART-SOURCEA")
            .unwrap()
            .is_none()
    );
    for (case, source) in [("CASEA", "SOURCEB"), ("CASEB", "SOURCEC")] {
        assert!(
            fixture
                .state
                .control
                .get_source(case, source)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            fixture
                .state
                .analytics
                .current_artifact_count(case, source)
                .unwrap(),
            1
        );
        assert!(fixture.owned(case, source).is_dir());
    }
    let mut barrier = false;
    while let Ok(published) = queued.try_recv() {
        if published.event.event_type == "source.deleted" {
            barrier = true;
            assert_eq!(published.event.payload, json!({"dataSourceId":"SOURCEA"}));
        } else {
            assert!(
                !fixture
                    .state
                    .deletion
                    .event_visible(&published.case_id, &published.event)
                    .unwrap()
            );
        }
    }
    assert!(barrier);
    let backlog = fixture.state.events.backlog("CASEA", 0, 1000).unwrap();
    assert!(backlog.iter().any(|e| e.event_type == "source.deleted"));
    assert!(backlog.iter().all(|e|e.event_type=="source.deleted"||!e.payload.to_string().contains("SOURCEA")));
    assert!(
        backlog
            .iter()
            .any(|e| e.payload.to_string().contains("SOURCEB"))
    );
    fixture.state.events.dispatch_outbox(1000).unwrap();
    let sql = rusqlite::Connection::open(&fixture.config.control_db).unwrap();
    for table in ["analytics_commits", "ingest_checkpoints"] {
        let n: i64 = sql
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM {table} WHERE case_id='CASEA' AND source_id='SOURCEA'"
                ),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
    }
    let n: i64 = sql
        .query_row(
            "SELECT COUNT(*) FROM outbox_events WHERE run_id='JOB-SOURCEA'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0);
    drop(sql);
    fixture.originals_intact();
    assert_eq!(
        request(
            &fixture.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // An old producer's already queued/public event must also be invisible,
    // including when a new stream replays from zero after deletion completed.
    let late = fixture
        .state
        .events
        .publish(
            "CASEA",
            "source.updated",
            &json!({"id":"SOURCEA","name":"Late ghost"}),
        )
        .unwrap();
    assert!(
        !fixture
            .state
            .deletion
            .event_visible("CASEA", &late)
            .unwrap()
    );
    // Real SSE backlog composition (not a collector that can hang forever).
    let response = router(fixture.state.clone())
        .oneshot(
            Request::builder()
                .uri("/cases/CASEA/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let mut reached = false;
    for _ in 0..100 {
        let frame = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let bytes = frame.into_data().unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        if text.contains("source.deleted") {
            reached = true;
            break;
        }
        assert!(!text.contains("SOURCEA"));
    }
    assert!(reached);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), body.frame())
            .await
            .is_err()
    );
    drop(body);
    let Fixture {
        temp,
        config,
        state,
        originals,
    } = fixture;
    let floor = state.analytics.watermark();
    drop(state);
    let restarted = AppState::bootstrap(config).unwrap();
    assert!(restarted.analytics.watermark() >= floor);
    assert!(
        restarted
            .control
            .get_source("CASEA", "SOURCEA")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        restarted
            .analytics
            .current_artifact_count("CASEA", "SOURCEA")
            .unwrap(),
        0
    );
    for path in originals {
        assert!(path.exists());
    }
    drop(restarted);
    drop(temp);
}
#[tokio::test]
async fn case_delete_is_scoped_and_keeps_originals_and_other_case_with_404_repeats() {
    let f = Fixture::new();
    let stream = router(f.state.clone())
        .oneshot(
            Request::builder()
                .uri("/cases/CASEA/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        request(&f.state, Method::DELETE, "/cases/CASEA", None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let bytes = tokio::time::timeout(Duration::from_secs(2), stream.into_body().collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("case.deleted"));
    assert!(!text.contains("source.updated"));
    assert!(f.state.control.get_case("CASEA").unwrap().is_none());
    assert!(f.state.control.get_case("CASEB").unwrap().is_some());
    assert!(!f.config.data_dir.join("cases/CASEA").exists());
    assert!(f.owned("CASEB", "SOURCEC").exists());
    assert_eq!(
        f.state
            .analytics
            .current_artifact_count("CASEB", "SOURCEC")
            .unwrap(),
        1
    );
    f.originals_intact();
    assert_eq!(
        request(&f.state, Method::DELETE, "/cases/CASEA", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&f.state, Method::GET, "/cases/CASEA/events", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
#[tokio::test]
async fn missing_wrong_scope_force_body_and_active_work_never_mutate() {
    let f = Fixture::new();
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEC",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&f.state, Method::DELETE, "/cases/UNKNOWN", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&f.state, Method::DELETE, "/cases/CASEA?force=true", None)
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA",
            Some(json!({"force":true}))
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    f.state
        .control
        .update_job(&job("CASEA", "SOURCEA", "queued"))
        .unwrap();
    assert_eq!(
        request(&f.state, Method::DELETE, "/cases/CASEA", None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        f.state
            .control
            .get_job("CASEA", "SOURCEA", "JOB-SOURCEA")
            .unwrap()
            .unwrap()
            .status,
        "queued"
    );
    assert!(!f.state.deletion.pending("CASEA", Some("SOURCEA")).unwrap());
    f.state
        .control
        .update_job(&job("CASEA", "SOURCEA", "complete"))
        .unwrap();
    let lease = f
        .state
        .deletion
        .activity
        .track("CASEA", Some("SOURCEA"))
        .unwrap();
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    drop(lease);
    assert!(f.owned("CASEA", "SOURCEA").exists());
    f.originals_intact();
}
#[tokio::test]
async fn symlink_and_any_registered_evidence_overlap_refuse_before_intent() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    let owned = f.owned("CASEA", "SOURCEA");
    std::fs::rename(&owned, owned.with_extension("saved")).unwrap();
    symlink(f.originals[0].parent().unwrap(), &owned).unwrap();
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert!(!f.state.deletion.pending("CASEA", Some("SOURCEA")).unwrap());
    std::fs::remove_file(&owned).unwrap();
    std::fs::rename(owned.with_extension("saved"), &owned).unwrap();
    let mut other = f
        .state
        .control
        .get_source("CASEB", "SOURCEC")
        .unwrap()
        .unwrap();
    other.canonical_path = owned.join("derived").to_string_lossy().into();
    f.state.control.update_source(&other).unwrap();
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert!(!f.state.deletion.pending("CASEA", Some("SOURCEA")).unwrap());
    assert!(owned.exists());
    f.originals_intact();
}
#[tokio::test]
async fn pending_deletion_keeps_manager_identity_but_blocks_evidence_and_new_admission() {
    let f = Fixture::new();
    let sql = rusqlite::Connection::open(&f.config.control_db).unwrap();
    sql.execute(
        "INSERT INTO deletion_intents VALUES('INTENT','CASEA','SOURCEA','intent')",
        [],
    )
    .unwrap();
    drop(sql);
    for path in [
        "/cases/CASEA/files?data_source_id=SOURCEA",
        "/cases/CASEA/artifacts?data_source_id=SOURCEA",
        "/cases/CASEA/data-sources/SOURCEA/summary",
    ] {
        assert_eq!(
            request(&f.state, Method::GET, path, None).await.0,
            StatusCode::CONFLICT
        );
    }
    assert_eq!(
        request(&f.state, Method::GET, "/cases/CASEA/data-sources", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        request(&f.state, Method::GET, "/cases/CASEA", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &f.state,
            Method::POST,
            "/cases/CASEA/data-sources/SOURCEA/analysis-runs",
            Some(json!({"techniqueIds":[]}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &f.state,
            Method::GET,
            "/cases/CASEA/files?data_source_id=SOURCEB",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    f.originals_intact();
}
#[tokio::test]
async fn admission_and_delete_are_serialized_before_worker_quiescence_check() {
    let f = Fixture::new();
    let gate = f.state.deletion.admission.clone().lock_owned().await;
    let state = f.state.clone();
    let deletion = tokio::spawn(async move {
        request(
            &state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None,
        )
        .await
        .0
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(!deletion.is_finished());
    // Simulate admission registering queued work before releasing its gate.
    let work = f
        .state
        .deletion
        .activity
        .track("CASEA", Some("SOURCEA"))
        .unwrap();
    drop(gate);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), deletion)
            .await
            .unwrap()
            .unwrap(),
        StatusCode::CONFLICT
    );
    drop(work);
    assert!(f.owned("CASEA", "SOURCEA").exists());
    f.originals_intact();
}
#[tokio::test]
async fn interrupted_intent_analytics_and_workspace_phases_recover_before_startup_replay() {
    for phase in ["intent", "analytics", "workspace"] {
        let f = Fixture::new();
        let scope = DeleteScope::source("CASEA".into(), "SOURCEA".into());
        let sql = rusqlite::Connection::open(&f.config.control_db).unwrap();
        sql.execute(
            "INSERT INTO deletion_intents VALUES('CRASH','CASEA','SOURCEA',?)",
            [phase],
        )
        .unwrap();
        drop(sql);
        if phase != "intent" {
            f.state.analytics.delete_scope(&scope).unwrap();
        }
        if phase == "workspace" {
            std::fs::remove_dir_all(f.owned("CASEA", "SOURCEA")).unwrap();
        }
        assert_eq!(
            request(
                &f.state,
                Method::GET,
                "/cases/CASEA/artifacts?data_source_id=SOURCEA",
                None
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        let Fixture {
            temp,
            config,
            state,
            originals,
        } = f;
        let floor = state.analytics.watermark();
        drop(state);
        let restarted = AppState::bootstrap(config.clone()).unwrap();
        assert!(restarted.analytics.watermark() >= floor);
        assert!(
            !restarted
                .deletion
                .pending("CASEA", Some("SOURCEA"))
                .unwrap()
        );
        assert!(
            restarted
                .control
                .get_source("CASEA", "SOURCEA")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            restarted
                .analytics
                .current_artifact_count("CASEA", "SOURCEA")
                .unwrap(),
            0
        );
        assert!(!config.data_dir.join("cases/CASEA/sources/SOURCEA").exists());
        assert_eq!(
            restarted
                .analytics
                .current_artifact_count("CASEA", "SOURCEB")
                .unwrap(),
            1
        );
        assert_eq!(
            request(
                &restarted,
                Method::DELETE,
                "/cases/CASEA/data-sources/SOURCEA",
                None
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        for path in originals {
            assert_eq!(std::fs::read(path).unwrap(), b"ORIGINAL EVIDENCE SENTINEL");
        }
        drop(restarted);
        drop(temp);
    }
}
#[tokio::test]
async fn final_sqlite_failure_rolls_back_outbox_and_refuses_unsafe_startup_until_recovery() {
    let f = Fixture::new();
    let sql = rusqlite::Connection::open(&f.config.control_db).unwrap();
    sql.execute_batch("CREATE TRIGGER synthetic_delete_failure BEFORE DELETE ON data_sources WHEN OLD.id='SOURCEA' BEGIN SELECT RAISE(ABORT,'synthetic cleanup fault'); END;").unwrap();
    drop(sql);
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert!(
        f.state
            .control
            .get_source("CASEA", "SOURCEA")
            .unwrap()
            .is_some()
    );
    assert!(f.state.deletion.pending("CASEA", Some("SOURCEA")).unwrap());
    assert!(!f.owned("CASEA", "SOURCEA").exists());
    let sql = rusqlite::Connection::open(&f.config.control_db).unwrap();
    let commits: i64 = sql
        .query_row(
            "SELECT COUNT(*) FROM analytics_commits WHERE source_id='SOURCEA'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(commits, 1);
    sql.execute(
        "UPDATE outbox_events SET status='pending' WHERE run_id='JOB-SOURCEA'",
        [],
    )
    .unwrap();
    drop(sql);
    let Fixture {
        temp,
        config,
        state,
        originals,
    } = f;
    drop(state);
    assert!(AppState::bootstrap(config.clone()).is_err());
    let sql = rusqlite::Connection::open(&config.control_db).unwrap();
    let pending: String = sql
        .query_row(
            "SELECT status FROM outbox_events WHERE run_id='JOB-SOURCEA'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending, "pending");
    sql.execute_batch("DROP TRIGGER synthetic_delete_failure")
        .unwrap();
    drop(sql);
    let restarted = AppState::bootstrap(config).unwrap();
    assert!(
        restarted
            .control
            .get_source("CASEA", "SOURCEA")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        restarted
            .analytics
            .current_artifact_count("CASEA", "SOURCEB")
            .unwrap(),
        1
    );
    for path in originals {
        assert!(path.exists());
    }
    drop(restarted);
    drop(temp);
}
#[tokio::test]
async fn aborting_delete_caller_does_not_release_preintent_cleanup_fences() {
    let f = Fixture::new();
    let sql = rusqlite::Connection::open(&f.config.control_db).unwrap();
    sql.execute_batch("BEGIN IMMEDIATE").unwrap();
    let state = f.state.clone();
    let request = tokio::spawn(async move {
        request(
            &state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None,
        )
        .await
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if f.state.deletion.admission.clone().try_lock_owned().is_err() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let intents: i64 = sql
        .query_row("SELECT COUNT(*) FROM deletion_intents", [], |r| r.get(0))
        .unwrap();
    assert_eq!(intents, 0);
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert!(f.state.deletion.admission.clone().try_lock_owned().is_err());
    assert!(
        f.state
            .deletion
            .activity
            .track("CASEA", Some("SOURCEA"))
            .is_err()
    );
    assert!(f.owned("CASEA", "SOURCEA").exists());
    sql.execute_batch("ROLLBACK").unwrap();
    drop(sql);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if f.state.deletion.admission.clone().try_lock_owned().is_ok() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        f.state
            .control
            .get_source("CASEA", "SOURCEA")
            .unwrap()
            .is_none()
    );
    assert!(!f.owned("CASEA", "SOURCEA").exists());
    f.originals_intact();
}
#[tokio::test]
async fn deleting_highest_watermarks_then_appending_and_restarting_never_regresses_cursor_floor() {
    let f = Fixture::new();
    let old = f.state.analytics.watermark();
    assert_eq!(
        request(&f.state, Method::DELETE, "/cases/CASEB", None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let floor = f.state.analytics.watermark();
    assert!(floor > old);
    let mut file = f
        .state
        .analytics
        .get_file("CASEA", "FILE-SOURCEA")
        .unwrap()
        .unwrap();
    file.id = "AFTER-DELETE".into();
    file.name = "after-delete.txt".into();
    file.path = "after-delete.txt".into();
    let commit = f
        .state
        .analytics
        .append_file_batch_for_job(
            &FileBatch {
                case_id: "CASEA".into(),
                source_id: "SOURCEA".into(),
                rows: vec![file],
                batch_sequence: 2,
            },
            "JOB-SOURCEA",
        )
        .unwrap();
    assert!(commit.watermark > floor);
    let job = job("CASEA", "SOURCEA", "complete");
    f.state
        .control
        .apply_file_batch_receipt(commit.receipt.as_ref().unwrap(), &job)
        .unwrap();
    let mut previous = commit.watermark;
    let artifact = ArtifactRecord {
        id: "AFTER-ART".into(),
        case_id: "CASEA".into(),
        data_source_id: "SOURCEA".into(),
        file_id: Some("AFTER-DELETE".into()),
        artifact_type: "os.system_info".into(),
        title: "Synthetic".into(),
        value: String::new(),
        source: String::new(),
        timestamp: None,
        domain: None,
        details: json!({}),
        parser_id: "fixture.after".into(),
        parser_version: "1".into(),
        provenance: json!({"moduleRunId":"RUN-AFTER"}),
    };
    let appended = f
        .state
        .analytics
        .append_artifact_batch(&ArtifactBatch {
            case_id: "CASEA".into(),
            source_id: "SOURCEA".into(),
            rows: vec![artifact],
            batch_sequence: 1,
            module_run_id: Some("RUN-AFTER".into()),
            technique_id: Some("fixture.after".into()),
        })
        .unwrap();
    assert!(appended.watermark > previous);
    previous = appended.watermark;
    f.state
        .analytics
        .promote_artifact_run("CASEA", "SOURCEA", "fixture.after", "1", "RUN-AFTER")
        .unwrap();
    assert!(f.state.analytics.watermark() > previous);
    previous = f.state.analytics.watermark();
    let mut derived = f
        .state
        .analytics
        .get_file("CASEA", "AFTER-DELETE")
        .unwrap()
        .unwrap();
    derived.id = "DERIVED-AFTER".into();
    derived.parent_id = Some("AFTER-DELETE".into());
    derived.path = "derived-after.txt".into();
    let derived_commit = f
        .state
        .analytics
        .import_derived_batch(&martyrdom_api::models::DerivedFileBatch {
            case_id: "CASEA".into(),
            source_id: "SOURCEA".into(),
            files: vec![derived],
            relationships: vec![martyrdom_api::models::DerivedRelationshipRecord {
                id: "REL-AFTER".into(),
                case_id: "CASEA".into(),
                data_source_id: "SOURCEA".into(),
                parent_file_id: "AFTER-DELETE".into(),
                child_file_id: "DERIVED-AFTER".into(),
                relationship: "derived".into(),
                original_name: "derived-after.txt".into(),
                relative_path: "derived-after.txt".into(),
                parser_id: "fixture.after".into(),
                parser_version: "1".into(),
                module_run_id: "RUN-AFTER".into(),
                worker_run_id: "WORKER-AFTER".into(),
                input_id: "INPUT-AFTER".into(),
                source_offset: None,
                source_length: None,
                metadata: json!({}),
            }],
        })
        .unwrap();
    assert!(derived_commit.watermark > previous);
    let Fixture {
        temp,
        config,
        state,
        originals,
    } = f;
    let last = state.analytics.watermark();
    drop(state);
    let restarted = AppState::bootstrap(config).unwrap();
    assert!(restarted.analytics.watermark() >= last);
    assert!(
        restarted
            .analytics
            .get_file("CASEA", "AFTER-DELETE")
            .unwrap()
            .is_some()
    );
    for path in originals {
        assert!(path.exists());
    }
    drop(restarted);
    drop(temp);
}

#[tokio::test]
async fn aborted_real_portable_import_retains_admission_through_both_store_commits() {
    let f = Fixture::new();
    let response = router(f.state.clone())
        .oneshot(
            Request::builder()
                .uri("/cases/CASEA/export")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let sql = rusqlite::Connection::open(&f.config.control_db).unwrap();
    sql.execute_batch("BEGIN IMMEDIATE").unwrap();
    let state = f.state.clone();
    let caller = tokio::spawn(async move {
        router(state)
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/cases/import")
                    .header("content-type", "application/json")
                    .body(Body::from(bytes))
                    .unwrap(),
            )
            .await
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while f.state.deletion.admission.clone().try_lock_owned().is_ok() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::task::yield_now().await;
    }
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert!(f.state.deletion.admission.clone().try_lock_owned().is_err());
    sql.execute_batch("COMMIT").unwrap();
    drop(sql);
    tokio::time::timeout(Duration::from_secs(10), async {
        while f.state.deletion.admission.clone().try_lock_owned().is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let cases = f.state.control.list_cases().unwrap();
    assert_eq!(cases.len(), 3);
    let imported = cases
        .iter()
        .find(|case| case.id != "CASEA" && case.id != "CASEB")
        .unwrap();
    let snapshot = f
        .state
        .analytics
        .portable_analytics_snapshot(&imported.id)
        .unwrap();
    assert_eq!(snapshot.files.len(), 2);
    assert_eq!(snapshot.artifacts.len(), 2);
    assert_eq!(f.state.control.list_sources(&imported.id).unwrap().len(), 2);
    f.originals_intact();
}

#[tokio::test]
async fn detached_portable_metadata_can_be_deleted_without_resolving_display_paths() {
    let f = Fixture::new();
    let mut source = f
        .state
        .control
        .get_source("CASEA", "SOURCEA")
        .unwrap()
        .unwrap();
    source.canonical_path = "portable://detached/SOURCEA".into();
    source.path = "/must/not/be/opened/or/deleted".into();
    f.state.control.update_source(&source).unwrap();
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    f.originals_intact();
}

#[tokio::test]
async fn leaf_symlinks_are_unlinked_without_following_original_evidence() {
    let f = Fixture::new();
    std::os::unix::fs::symlink(
        &f.originals[0],
        f.owned("CASEA", "SOURCEA").join("derived/leaf-link"),
    )
    .unwrap();
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    f.originals_intact();
}

#[tokio::test]
async fn cross_source_file_parent_reference_refuses_before_intent() {
    let f = Fixture::new();
    let mut sibling = f
        .state
        .analytics
        .get_file("CASEA", "FILE-SOURCEB")
        .unwrap()
        .unwrap();
    sibling.id = "CROSS-SOURCE".into();
    sibling.parent_id = Some("FILE-SOURCEA".into());
    f.state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: "CASEA".into(),
            source_id: "SOURCEB".into(),
            rows: vec![sibling],
            batch_sequence: 99,
        })
        .unwrap();
    assert_eq!(
        request(
            &f.state,
            Method::DELETE,
            "/cases/CASEA/data-sources/SOURCEA",
            None
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert!(!f.state.deletion.pending("CASEA", Some("SOURCEA")).unwrap());
    assert!(f.owned("CASEA", "SOURCEA").exists());
    f.originals_intact();
}

#[tokio::test]
async fn health_capabilities_are_explicit_and_old_health_deserializes_disabled() {
    let f = Fixture::new();
    let (status, value) = request(&f.state, Method::GET, "/health", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        value["capabilities"],
        json!({"deleteCases":true,"deleteDataSources":true})
    );
    let old: martyrdom_api::models::HealthResponse = serde_json::from_value(
        json!({"status":"ok","service":"old","version":"1","analytics":"duckdb"}),
    )
    .unwrap();
    assert!(!old.capabilities.delete_cases && !old.capabilities.delete_data_sources);
}
