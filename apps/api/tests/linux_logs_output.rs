#![cfg(unix)]

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{AppState, Config, router};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::{Duration, Instant},
};
use tempfile::{TempDir, tempdir};
use tower::ServiceExt;

const TECHNIQUE: &str = "org.martyrdom.linux.logs";
const ARTIFACT_PAGE_SIZE: usize = 10;

async fn request(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(value) => {
            request = request.header("content-type", "application/json");
            Body::from(value.to_string())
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
    (status, serde_json::from_slice(&bytes).unwrap())
}

struct Fixture {
    _temp: TempDir,
    app: axum::Router,
    state: AppState,
    case_id: String,
    source_id: String,
    settings: PathBuf,
    started: PathBuf,
    metrics: PathBuf,
}

impl Fixture {
    async fn new(output_mb: u64) -> Self {
        let temp = tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        std::fs::create_dir(&evidence).unwrap();
        std::fs::write(evidence.join("syslog"), b"temporary synthetic input\n").unwrap();
        let technique_dir = temp.path().join("techniques/linux-logs");
        std::fs::create_dir_all(&technique_dir).unwrap();
        std::fs::write(technique_dir.join("technique.json"), json!({
            "protocol":"martyrdom.plugin/v1", "id":TECHNIQUE, "name":"Synthetic offline log output", "version":"1.0.0",
            "license":"Apache-2.0", "executable":["synthetic-log-worker"], "mode":"file",
            "selectors":[{"basename":"syslog", "caseSensitive":false, "maximumBytes":1048576}],
            "outputs":["os.system_log_event"], "network":false,
            "limits":{"memoryMb":128,"timeoutSeconds":120,"maxOutputMb":output_mb}
        }).to_string()).unwrap();
        let settings = temp.path().join("settings.json");
        let started = temp.path().join("started");
        let metrics = temp.path().join("metrics.json");
        let script = format!(
            r#"#!/usr/bin/python3
import json,os,select,sys,time
owner={owner}
settings={settings}
started={started}
metrics={metrics}
inputs=[]
written=0
def emit(frame):
    global written
    line=json.dumps(frame,separators=(',',':'))+'\n'
    written+=len(line.encode('utf-8'))
    sys.stdout.write(line)
    sys.stdout.flush()
for line in sys.stdin:
    command=json.loads(line)
    if command['type']=='start': emit({{'type':'ready','plugin_version':'1.0.0'}})
    elif command['type']=='input': inputs.append(command['input_id'])
    elif command['type']=='finish':
        config=json.load(open(settings))
        if config['mode']=='eof-sleep':
            for input_id in inputs: emit({{'type':'complete','input_id':input_id}})
            os.close(1);os.close(2)
            open(started,'w').write('stdout closed')
            time.sleep(10)
            break
        if config['mode'] in ('inherited-pipes','escaped-pipes'):
            pid=os.fork()
            if pid==0:
                if config['mode']=='escaped-pipes': os.setsid()
                ownerfd=os.pidfd_open(owner)
                monitor=select.poll();monitor.register(ownerfd,select.POLLIN)
                open(started+'.tmp','w').write(str(os.getpid()))
                os.replace(started+'.tmp',started)
                while not os.path.exists(started+'.stop'):
                    if monitor.poll(5): break
                os._exit(0)
            while not os.path.exists(started+'.ack'): time.sleep(.001)
            sys.stdout.write('not-json\n');sys.stdout.flush();break
        open(started,'w').write('started')
        if config['mode']=='malformed':
            sys.stdout.write('not-json\n');sys.stdout.flush();break
        if config['mode']=='oversized':
            sys.stdout.write('x'*(4*1024*1024+1)+'\n');sys.stdout.flush();break
        count=config['count']
        for input_id in inputs:
            for i in range(count):
                artifact={{'type':'os.system_log_event','category':'data','attributes':{{'name':'synthetic-event-'+str(i),'sequence':i,'message':'x'*config['padding']}},'provenance':{{'source':'/var/log/syslog','parser':'synthetic-offline-log','parser_version':'1.0.0','locator':'line:'+str(i+1),'byteOffset':i*32,'byteLength':32}},'sensitivity':'normal'}}
                emit({{'type':'artifact','input_id':input_id,'artifact':artifact}})
                if config['mode']=='cancel': time.sleep(.001)
            emit({{'type':'complete','input_id':input_id,'stats':{{'artifacts':count,'records_seen':count}}}})
        json.dump({{'bytes':written}},open(metrics,'w'))
        break
"#,
            owner = std::process::id(),
            settings = serde_json::to_string(&settings).unwrap(),
            started = serde_json::to_string(&started).unwrap(),
            metrics = serde_json::to_string(&metrics).unwrap()
        );
        let worker = technique_dir.join("synthetic-log-worker");
        std::fs::write(&worker, script).unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut config = Config::for_data_dir(temp.path().join("state"));
        config.technique_dev_root = Some(temp.path().join("techniques"));
        // Force byte-bound flushing rather than relying on the row threshold.
        config.ingest_batch_rows = 100_000;
        let state = AppState::bootstrap(config).unwrap();
        let app = router(state.clone());
        let (status, case) = request(
            &app,
            Method::POST,
            "/cases",
            Some(json!({"name":"Local synthetic output regression"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let case_id = case["id"].as_str().unwrap().to_owned();
        let (status, source) = request(
            &app,
            Method::POST,
            &format!("/cases/{case_id}/data-sources"),
            Some(json!({"path":evidence,"kind":"directory","techniqueIds":[]})),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let source_id = source["id"].as_str().unwrap().to_owned();
        let fixture = Self {
            _temp: temp,
            app,
            state,
            case_id,
            source_id,
            settings,
            started,
            metrics,
        };
        assert_eq!(
            fixture
                .wait_job(source["jobId"].as_str().unwrap_or(""))
                .await["status"],
            "complete"
        );
        fixture
    }

    async fn wait_job(&self, job_id: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            let (status, jobs) = request(
                &self.app,
                Method::GET,
                &format!("/cases/{}/jobs", self.case_id),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let job = jobs
                .as_array()
                .unwrap()
                .iter()
                .find(|job| job_id.is_empty() || job["id"] == job_id);
            if let Some(job) = job {
                if matches!(
                    job["status"].as_str(),
                    Some("complete" | "failed" | "cancelled")
                ) {
                    return job.clone();
                }
            }
            assert!(
                Instant::now() < deadline,
                "temporary worker failed to terminate: {job_id}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn start(&self, mode: &str, count: usize, padding: usize) -> String {
        let _ = std::fs::remove_file(&self.started);
        std::fs::write(
            &self.settings,
            json!({"mode":mode,"count":count,"padding":padding}).to_string(),
        )
        .unwrap();
        let (status, analysis) = request(
            &self.app,
            Method::POST,
            &format!(
                "/cases/{}/data-sources/{}/analysis-runs",
                self.case_id, self.source_id
            ),
            Some(json!({"techniqueIds":[TECHNIQUE]})),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{analysis}");
        analysis["job"]["id"].as_str().unwrap().to_owned()
    }

    async fn artifacts(&self, page: usize, cursor: Option<&str>) -> Value {
        let mut uri = format!(
            "/cases/{}/artifacts?page={page}&limit={ARTIFACT_PAGE_SIZE}&page_size={ARTIFACT_PAGE_SIZE}",
            self.case_id
        );
        if let Some(cursor) = cursor {
            // Analytics cursors use URL_SAFE_NO_PAD base64 and bind the query/page.
            assert!(
                cursor
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            );
            uri.push_str("&cursor=");
            uri.push_str(cursor);
        }
        let (status, value) = request(&self.app, Method::GET, &uri, None).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "artifact page {page} returned an error: {value}"
        );
        value
    }
}

#[tokio::test]
async fn declared_output_above_64_mib_preserves_every_record_and_final_provenance() {
    let fixture = Fixture::new(128).await;
    let count = 384;
    let padding = 180_000;
    let job_id = fixture.start("emit", count, padding).await;
    let job = fixture.wait_job(&job_id).await;
    assert_eq!(job["status"], "complete", "{job}");
    let metrics: Value = serde_json::from_slice(&std::fs::read(&fixture.metrics).unwrap()).unwrap();
    assert!(metrics["bytes"].as_u64().unwrap() > 64 * 1024 * 1024);
    let events = fixture
        .state
        .control
        .events_after(&fixture.case_id, 0, 1_000)
        .unwrap();
    let batches: Vec<_> = events
        .iter()
        .filter(|event| {
            event.event_type == "ingest.batchCommitted"
                && event.payload["kind"] == "artifacts"
                && event.payload["currentSet"] != true
        })
        .collect();
    assert!(
        batches.len() > 1,
        "byte budget must flush before the 100000-row threshold"
    );
    assert_eq!(
        batches
            .iter()
            .map(|event| event.payload["rows"].as_u64().unwrap())
            .sum::<u64>(),
        count as u64
    );
    let mut sequences = HashSet::new();
    let mut final_seen = false;
    let mut cursor: Option<String> = None;
    for page in 1..=count.div_ceil(ARTIFACT_PAGE_SIZE) {
        let rows = fixture.artifacts(page, cursor.as_deref()).await;
        assert_eq!(rows["total"], count);
        assert!(rows["items"].as_array().unwrap().len() <= ARTIFACT_PAGE_SIZE);
        for row in rows["items"].as_array().unwrap() {
            let sequence = row["details"]["attributes"]["sequence"].as_u64().unwrap() as usize;
            assert!(sequences.insert(sequence));
            assert_eq!(
                row["details"]["attributes"]["message"]
                    .as_str()
                    .unwrap()
                    .len(),
                padding
            );
            assert_eq!(
                row["provenance"]["locator"],
                format!("line:{}", sequence + 1)
            );
            assert_eq!(row["provenance"]["byteOffset"], sequence * 32);
            assert_eq!(row["provenance"]["inputSourcePath"], "syslog");
            assert!(row["provenance"]["sourceFileId"].is_string());
            final_seen |= sequence == count - 1;
        }
        cursor = rows["nextCursor"].as_str().map(str::to_owned);
        if page < count.div_ceil(ARTIFACT_PAGE_SIZE) {
            assert!(
                cursor.is_some(),
                "cursor ended before all records were verified"
            );
        }
    }
    assert!(cursor.is_none(), "final page must exhaust the snapshot");
    assert_eq!(sequences.len(), count);
    assert!(final_seen);
}

#[tokio::test]
async fn declared_small_output_failure_preserves_prior_current_evidence() {
    let fixture = Fixture::new(16).await;
    let first = fixture.start("emit", 1, 128).await;
    assert_eq!(fixture.wait_job(&first).await["status"], "complete");
    let before = fixture.artifacts(1, None).await;
    let original_id = before["items"][0]["id"].clone();
    let second = fixture.start("emit", 200, 180_000).await;
    let failure = fixture.wait_job(&second).await;
    assert_eq!(failure["status"], "failed", "{failure}");
    let failed_run = fixture
        .state
        .control
        .list_module_runs(&fixture.case_id, &fixture.source_id)
        .unwrap()
        .into_iter()
        .find(|run| run.status == "failed")
        .unwrap();
    assert!(
        failed_run
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("coordinator output limit")
    );
    let staged = fixture
        .state
        .control
        .events_after(&fixture.case_id, 0, 1_000)
        .unwrap();
    assert!(
        staged
            .iter()
            .any(|event| event.event_type == "ingest.batchCommitted"
                && event.payload["moduleRunId"] == failed_run.id
                && event.payload["kind"] == "artifacts"
                && event.payload["currentSet"] != true),
        "test must exercise committed non-current batches before failure"
    );
    let after = fixture.artifacts(1, None).await;
    assert_eq!(after["total"], 1);
    assert_eq!(after["items"][0]["id"], original_id);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn worker_lifecycle_eof_cancel_and_inherited_pipes_do_not_pin_cleanup() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    struct OwnedDescendant {
        handle: Option<OwnedFd>,
        marker: PathBuf,
    }
    impl OwnedDescendant {
        fn open(pid: u32, marker: PathBuf) -> std::io::Result<Self> {
            let mut retained = Self {
                handle: None,
                marker,
            };
            // The worker cannot emit its fatal frame until we acknowledge this
            // retained identity, and the descendant stays alive until stopped.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            retained.handle = Some(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) });
            Ok(retained)
        }
        fn exited(&self) -> bool {
            let mut fd = libc::pollfd {
                fd: self.handle.as_ref().unwrap().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            unsafe { libc::poll(&mut fd, 1, 0) > 0 && fd.revents & libc::POLLIN != 0 }
        }
    }
    impl Drop for OwnedDescendant {
        fn drop(&mut self) {
            // Safe fallback on pidfd-open failure: only our fixture consumes
            // these private control files. Never signal a saved numeric PID.
            let _ = std::fs::write(self.marker.with_extension("stop"), b"stop");
            let _ = std::fs::write(self.marker.with_extension("ack"), b"release");
            if let Some(handle) = &self.handle {
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        handle.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    );
                }
                let mut fd = libc::pollfd {
                    fd: handle.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                unsafe {
                    libc::poll(&mut fd, 1, 1_000);
                }
            }
        }
    }
    for mode in ["eof-sleep", "inherited-pipes", "escaped-pipes"] {
        let fixture = Fixture::new(128).await;
        let job_id = fixture.start(mode, 0, 0).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fixture.started.exists() {
            assert!(Instant::now() < deadline, "{mode} fixture failed to start");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let descendant = if mode == "eof-sleep" {
            None
        } else {
            let retained = OwnedDescendant::open(
                std::fs::read_to_string(&fixture.started)
                    .unwrap()
                    .parse()
                    .unwrap(),
                fixture.started.clone(),
            )
            .unwrap();
            std::fs::write(fixture.started.with_extension("ack"), b"retained").unwrap();
            Some(retained)
        };
        if mode == "eof-sleep" {
            // Ensure stdout EOF reaches the exit-wait path before cancellation.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let (status, _) = request(
                &fixture.app,
                Method::POST,
                &format!(
                    "/cases/{}/data-sources/{}/jobs/{job_id}/cancel",
                    fixture.case_id, fixture.source_id
                ),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED);
        }
        let job = tokio::time::timeout(Duration::from_secs(3), fixture.wait_job(&job_id))
            .await
            .unwrap_or_else(|_| panic!("{mode} pinned worker wait/pipe joins"));
        assert_eq!(
            job["status"],
            if mode == "eof-sleep" {
                "cancelled"
            } else {
                "failed"
            },
            "{job}"
        );
        assert_eq!(fixture.artifacts(1, None).await["total"], 0);
        if mode == "inherited-pipes" {
            let deadline = Instant::now() + Duration::from_secs(1);
            while !descendant.as_ref().unwrap().exited() {
                assert!(
                    Instant::now() < deadline,
                    "owned process-group descendant remained running"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        drop(descendant); // Escaped child intentionally survives group kill; never leak it from the test.
    }
}

#[tokio::test]
async fn malformed_oversized_and_cancelled_streams_terminate_without_promotion() {
    for mode in ["malformed", "oversized", "cancel"] {
        let fixture = Fixture::new(128).await;
        let job_id = fixture.start(mode, 100_000, 128).await;
        if mode == "cancel" {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !fixture.started.exists() {
                assert!(Instant::now() < deadline, "worker did not start");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let (status, _) = request(
                &fixture.app,
                Method::POST,
                &format!(
                    "/cases/{}/data-sources/{}/jobs/{job_id}/cancel",
                    fixture.case_id, fixture.source_id
                ),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED);
        }
        let job = tokio::time::timeout(Duration::from_secs(15), fixture.wait_job(&job_id))
            .await
            .expect("failure/cancellation hung with bounded protocol backpressure");
        assert_eq!(
            job["status"],
            if mode == "cancel" {
                "cancelled"
            } else {
                "failed"
            },
            "{job}"
        );
        if mode != "cancel" {
            let failed_run = fixture
                .state
                .control
                .list_module_runs(&fixture.case_id, &fixture.source_id)
                .unwrap()
                .into_iter()
                .find(|run| run.status == "failed")
                .unwrap();
            let reason = failed_run.error.as_deref().unwrap_or_default();
            assert!(
                reason.contains(if mode == "malformed" {
                    "invalid JSON"
                } else {
                    "protocol frame larger"
                }),
                "{reason}"
            );
        }
        assert_eq!(fixture.artifacts(1, None).await["total"], 0);
    }
}
