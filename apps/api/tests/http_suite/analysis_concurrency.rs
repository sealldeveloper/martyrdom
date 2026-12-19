//! Finite scheduler regressions using disposable, barrier-controlled processes.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config,
    control::now,
    deletion::DeleteScope,
    models::{CaseRecord, DataSourceRecord, FileBatch, FileRecord, JobRecord},
    router,
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tempfile::{TempDir, tempdir};
use tower::ServiceExt;

const HASH: &str = "org.martyrdom.hash.lookup";
const HEAVY: &str = "org.martyrdom.test.heavy";
const TARGET: &str = "org.martyrdom.test.target";
const TYPE: &str = "org.martyrdom.file.type";
const PRODUCER: &str = "org.martyrdom.embedded.extraction";
const MIME: &str = "org.martyrdom.test.mime-late";
const MIXED: &str = "org.martyrdom.test.mixed-late";
const MIME_OLD: &str = "org.martyrdom.test.mime-old";
const MIXED_OLD: &str = "org.martyrdom.test.mixed-old";

struct Fixture {
    state: AppState,
    base: PathBuf,
    originals: Vec<PathBuf>,
    _temp: TempDir,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::write(self.base.join("release-all"), b"release");
        if let Ok(jobs) = self.state.control.list_jobs("CASE") {
            for job in jobs.iter().filter(|job| job.parent_job_id.is_none()) {
                self.state.ingest.request_analysis_cancel(&job.id);
            }
        }
    }
}

fn executable(path: &Path, source: &str) {
    fs::write(path, source).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn install(
    root: &Path,
    bins: &Path,
    base: &Path,
    id: &str,
    role: &str,
    selectors: Value,
    heavy: bool,
) {
    let package = root.join(role);
    fs::create_dir_all(&package).unwrap();
    let program = format!("scheduler-{role}");
    let output = if role == "type" {
        "file.type".into()
    } else {
        format!("test.{role}")
    };
    fs::write(package.join("technique.json"), serde_json::to_vec(&json!({
        "protocol":"martyrdom.plugin/v1","id":id,"name":role,"version":"0.1.0","license":"Apache-2.0",
        "executable":[program],"mode":"file","selectors":selectors,"outputs":[output],"network":false,
        "limits":{"memoryMb":64,"timeoutSeconds":30,"maxOutputMb":64}
    })).unwrap()).unwrap();
    executable(
        &bins.join(program),
        &(format!(
            "#!/usr/bin/python3\nfrom pathlib import Path\nBASE=Path({})\nROLE={}\nHEAVY={}\nOUTPUT={}\n",
            json!(base.display().to_string()),
            json!(role),
            if heavy { "True" } else { "False" },
            json!(output)
        ) + r#"
import fcntl, hashlib, json, os, sys, time
run_id = None
active = False
source = None
inputs = 0
config = {}

def event(kind, **values):
    with (BASE/'ledger.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with (BASE/'events.jsonl').open('a') as output:
            output.write(json.dumps(dict(event=kind, role=ROLE, heavy=HEAVY, source=source,
                                         run_id=run_id, pid=os.getpid(), **values))+'\n')

def emit(frame):
    print(json.dumps(frame), flush=True)

def barrier():
    if not (BASE/('block-'+ROLE)).exists(): return
    deadline = time.monotonic()+20
    while not (BASE/'release-all').exists() and not (BASE/('release-'+ROLE)).exists() and not (BASE/('release-'+run_id)).exists():
        if time.monotonic() > deadline: raise RuntimeError('synthetic process barrier timed out')
        time.sleep(0.005)

for line in sys.stdin:
    frame=json.loads(line)
    if frame['type']=='start':
        run_id=frame['run_id']; config=frame.get('config',{})
        emit(dict(type='ready',plugin_version='0.1.0'))
    elif frame['type']=='input':
        inputs += 1
        path=Path(frame['staged_path'])
        parts=path.parts
        source=parts[parts.index('sources')+1] if 'sources' in parts else 'SOURCE0'
        if not active:
            active=True
            event('start')
        metadata=frame['metadata']
        event('input',input_id=frame['input_id'],source_path=metadata['source_path'],logical_size=metadata['size'],
              size=path.stat().st_size,companions=[Path(p).stat().st_size for p in frame.get('companions',[])])
        if ROLE=='z-target' and (BASE/'exit-target').exists():
            sys.exit(17)
        if ROLE=='hash' and (BASE/'reject-tail').exists() and (BASE/'first-batch-done').exists() and inputs in (1, 4):
            emit(dict(type='error',input_id=frame['input_id'],code='UNSUPPORTED_INPUT',message='unsupported input',recoverable=True))
            continue
        if ROLE=='hash' and (BASE/'mixed-rejections').exists() and metadata['source_path'] in ('Archive.bin','file-0003.bin'):
            emit(dict(type='error',input_id=frame['input_id'],code='UNSUPPORTED_INPUT',message='unsupported input',recoverable=True))
            continue
        if ROLE=='z-target' and (BASE/'reject-input').exists():
            emit(dict(type='error',input_id=frame['input_id'],code='UNSUPPORTED_INPUT',message='unsupported input',recoverable=True))
            continue
        if ROLE=='z-target' and (BASE/'unscoped-error').exists():
            emit(dict(type='error',code='UNSUPPORTED_INPUT',message='no input specified',recoverable=True))
            continue
        if ROLE=='z-target' and (BASE/'empty-target').exists():
            emit(dict(type='complete',input_id=frame['input_id'],stats={}))
            continue
        attrs=dict(title=ROLE+':'+metadata['source_path'],source_path=metadata['source_path'],generation=(BASE/'generation').read_text())
        if ROLE=='type':
            detected=(BASE/'type-mime').read_text() if (BASE/'type-mime').exists() else 'application/x-concurrency'
            attrs.update(mime_type=detected,confidence_score=100,confidence='high',method='signature',
                         file_size=metadata['size'],bytes_examined=path.stat().st_size)
        emit(dict(type='artifact',input_id=frame['input_id'],artifact=dict(type=OUTPUT,category='data',attributes=attrs,provenance={},sensitivity='normal')))
        barrier()
        if ROLE=='z-target' and (BASE/'fail-target').exists():
            emit(dict(type='error',message='controlled fatal target',recoverable=False))
            sys.exit(9)
        if ROLE=='producer':
            data=b'late signature-only child'
            child=Path(config['outputDirectory'])/'Known.db'
            child.write_bytes(data)
            emit(dict(type='derived_file',input_id=frame['input_id'],path=str(child),relative_path='Known.db',name='Known.db',
                      relationship='archive_member',size=len(data),sha256=hashlib.sha256(data).hexdigest()))
        emit(dict(type='complete',input_id=frame['input_id'],stats={}))
    elif frame['type']=='finish':
        if ROLE=='hash' and (BASE/'reject-tail').exists(): (BASE/'first-batch-done').touch()
        if active: event('end',inputs=inputs)
        break
"#),
    );
}

fn fixture(sources: usize, files: usize, kind: &str) -> Fixture {
    fixture_with_batch_limit(sources, files, kind, 10000)
}

fn fixture_with_batch_limit(sources: usize, files: usize, kind: &str, limit: usize) -> Fixture {
    fixture_with_slots(sources, files, kind, limit, Some(2))
}

fn fixture_with_slots(
    sources: usize,
    files: usize,
    kind: &str,
    limit: usize,
    slots: Option<usize>,
) -> Fixture {
    let temp = tempdir().unwrap();
    let base = temp.path().join("barriers");
    let packages = temp.path().join("techniques");
    let bins = temp.path().join("bin");
    for path in [&base, &packages, &bins] {
        fs::create_dir_all(path).unwrap();
    }
    fs::write(base.join("generation"), b"old").unwrap();
    for (id, role, selectors, heavy) in [
        (HASH, "hash", json!([{"pathContains":"/"}]), true),
        (HEAVY, "b-heavy", json!([{"pathContains":"/"}]), true),
        (TARGET, "z-target", json!([{"basename":"Known.db"}]), false),
        (TYPE, "type", json!([{"pathContains":"/"}]), true),
        (
            PRODUCER,
            "producer",
            json!([{"basename":"Archive.bin"}]),
            true,
        ),
        (
            MIME,
            "mime",
            json!([{"mimeType":"application/x-concurrency"}]),
            true,
        ),
        (
            MIXED,
            "mixed",
            json!([{"basename":"Known.db"},{"mimeType":"application/x-concurrency"}]),
            true,
        ),
        (
            MIME_OLD,
            "mime-old",
            json!([{"mimeType":"application/x-old"}]),
            true,
        ),
        (
            MIXED_OLD,
            "mixed-old",
            json!([{"basename":"Known.db"},{"mimeType":"application/x-old"}]),
            true,
        ),
    ] {
        install(&packages, &bins, &base, id, role, selectors, heavy);
    }
    let fake_icat = bins.join("synthetic-icat");
    executable(
        &fake_icat,
        &format!(
            "#!/usr/bin/python3\nfrom pathlib import Path\nimport json,sys,time\nbase=Path({})\nif (base/'block-icat').exists():\n (base/'icat-started').write_text('started')\n while not (base/'release-all').exists(): time.sleep(0.005)\nsys.stdout.buffer.write(b'x')\n",
            json!(base.display().to_string())
        ),
    );
    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.analysis_worker_slots = slots.and_then(std::num::NonZeroUsize::new);
    config.technique_dev_root = Some(packages);
    config.technique_bin_dir = Some(bins);
    config.tsk_icat_program = Some(fake_icat);
    config.max_technique_inputs = limit;
    config.max_technique_stage_bytes = 512 * 1024 * 1024;
    config.ingest_batch_rows = if files > 256 { 64 } else { 1 };
    let state = AppState::bootstrap(config).unwrap();
    let timestamp = now();
    state
        .control
        .create_case(&CaseRecord {
            id: "CASE".into(),
            name: "Synthetic concurrency".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            status: "open".into(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
            data_source_count: 0,
        })
        .unwrap();
    let mut originals = Vec::new();
    for index in 0..sources {
        let id = format!("SOURCE{index}");
        let evidence = temp.path().join(if kind == "directory" {
            format!("evidence-{index}")
        } else {
            format!("evidence-{index}.img")
        });
        if kind == "directory" {
            fs::create_dir(&evidence).unwrap();
        } else {
            fs::write(&evidence, b"synthetic container").unwrap();
        }
        originals.push(evidence.clone());
        let source = DataSourceRecord {
            id: id.clone(),
            case_id: "CASE".into(),
            name: id.clone(),
            path: evidence.display().to_string(),
            canonical_path: evidence.canonicalize().unwrap().display().to_string(),
            kind: kind.into(),
            status: "ready".into(),
            file_count: files as u64,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
        };
        state.control.create_source(&source).unwrap();
        let workspace = state.config.data_dir.join("cases/CASE/sources").join(&id);
        fs::create_dir_all(&workspace).unwrap();
        let catalog = rusqlite::Connection::open(workspace.join("tsk.sqlite")).unwrap();
        catalog.execute_batch("CREATE TABLE tsk_files(obj_id INTEGER PRIMARY KEY,fs_obj_id INTEGER,data_source_obj_id INTEGER,attr_type INTEGER,attr_id INTEGER,meta_addr INTEGER,type INTEGER,has_layout INTEGER,dir_type INTEGER,meta_type INTEGER,dir_flags INTEGER,meta_flags INTEGER,size INTEGER,name TEXT NOT NULL,parent_path TEXT NOT NULL); CREATE TABLE tsk_fs_info(obj_id INTEGER PRIMARY KEY,img_offset INTEGER); CREATE TABLE tsk_image_info(obj_id INTEGER PRIMARY KEY,ssize INTEGER); INSERT INTO tsk_fs_info VALUES(7,0); INSERT INTO tsk_image_info VALUES(1,512);").unwrap();
        let mut rows = Vec::new();
        for file_index in 0..files {
            let name = match file_index {
                0 => "Known.db".into(),
                1 => "Archive.bin".into(),
                _ => format!("file-{file_index:04}.bin"),
            };
            if kind == "directory" {
                fs::write(evidence.join(&name), b"x").unwrap();
            }
            let object = 42 + file_index;
            catalog
                .execute(
                    "INSERT INTO tsk_files VALUES(?1,7,1,128,4,?2,0,0,5,1,1,1,1,?3,'/')",
                    rusqlite::params![object as i64, (99 + file_index) as i64, &name],
                )
                .unwrap();
            rows.push(FileRecord {
                id: if kind == "directory" {
                    format!("{id}-file-{file_index}")
                } else {
                    format!("{id}:tsk:{object}")
                },
                case_id: "CASE".into(),
                data_source_id: id.clone(),
                parent_id: None,
                name: name.clone(),
                path: name,
                extension: String::new(),
                mime_type: "application/octet-stream".into(),
                acquisition_mime_type: "application/octet-stream".into(),
                detected_mime_type: None,
                detected_mime_confidence: None,
                detected_mime_parser: None,
                detected_mime_version: None,
                size: Some(1),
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
                ancestry_hashes: vec![],
            });
        }
        state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: "CASE".into(),
                source_id: id,
                batch_sequence: 1,
                rows,
            })
            .unwrap();
    }
    Fixture {
        state,
        base,
        originals,
        _temp: temp,
    }
}

fn events(f: &Fixture) -> Vec<Value> {
    fs::read_to_string(f.base.join("events.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}
#[track_caller]
fn wait(mut condition: impl FnMut() -> bool) -> impl std::future::Future<Output = ()> {
    let caller = std::panic::Location::caller();
    async move {
        let deadline = Instant::now() + Duration::from_secs(40);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "synthetic scheduler barrier timed out at {caller}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

async fn wait_jobs(f: &Fixture, description: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(40);
    while !condition() {
        if Instant::now() >= deadline {
            let jobs = f
                .state
                .control
                .list_jobs("CASE")
                .unwrap_or_default()
                .into_iter()
                .take(24)
                .map(|job| {
                    format!(
                        "{}:{} {}/{} {}/{:?} {}",
                        job.data_source_id,
                        job.id,
                        job.status,
                        job.phase,
                        job.processed,
                        job.total,
                        job.message.chars().take(180).collect::<String>()
                    )
                })
                .collect::<Vec<_>>();
            let recent = events(f).into_iter().rev().take(12).collect::<Vec<_>>();
            panic!(
                "{description}; bounded jobs={jobs:?}; recent synthetic process events={recent:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
async fn start(f: &Fixture, source: usize, ids: &[&str]) -> Value {
    let response = router(f.state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/cases/CASE/data-sources/SOURCE{source}/analysis-runs"
                ))
                .header("content-type", "application/json")
                .body(Body::from(json!({"techniqueIds":ids}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    body
}
fn job(f: &Fixture, source: usize, id: &str) -> JobRecord {
    f.state
        .control
        .get_job("CASE", &format!("SOURCE{source}"), id)
        .unwrap()
        .unwrap()
}
async fn terminal(f: &Fixture, source: usize, run: &Value) -> JobRecord {
    let id = run["job"]["id"].as_str().unwrap();
    wait_jobs(f, &format!("parent {id} must become terminal"), || {
        matches!(
            job(f, source, id).status.as_str(),
            "complete" | "failed" | "cancelled" | "skipped"
        )
    })
    .await;
    job(f, source, id)
}
fn child<'a>(run: &'a Value, id: &str) -> &'a Value {
    run["techniqueRuns"]
        .as_array()
        .unwrap()
        .iter()
        .find(|child| child["techniqueId"] == id)
        .unwrap()
}
struct PromotedArtifact {
    id: String,
    details: Value,
}

// Scheduler publication barriers refer to durable promotion, not interactive
// live rows. The live browsing contract is covered by live_artifacts.rs.
fn visible(f: &Fixture, kind: &str) -> Vec<PromotedArtifact> {
    let connection = duckdb::Connection::open(&f.state.config.analytics_db).unwrap();
    let mut statement = connection.prepare(
        "SELECT id,details_json FROM main.artifacts WHERE case_id='CASE' AND artifact_type=? AND is_current ORDER BY id LIMIT 500",
    ).unwrap();
    statement
        .query_map([kind], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .map(|row| {
            let (id, details) = row.unwrap();
            PromotedArtifact {
                id,
                details: serde_json::from_str(&details).unwrap(),
            }
        })
        .collect()
}
// Interactive reads deliberately overlay live runs. Promotion assertions must
// inspect the durable table, not mistake staged/live rows for a current set.
fn durable_artifact_count(f: &Fixture, kind: &str) -> i64 {
    duckdb::Connection::open(&f.state.config.analytics_db)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM main.artifacts WHERE case_id='CASE' AND artifact_type=? AND is_current",
            [kind],
            |row| row.get(0),
        )
        .unwrap()
}

fn assert_bounds(f: &Fixture, expected_peak: usize) {
    let mut active = HashSet::new();
    let mut heavy = HashSet::new();
    let mut peak = 0;
    for event in events(f) {
        let key = event["run_id"].as_str().unwrap().to_string();
        let source = event["source"].as_str().unwrap().to_string();
        match event["event"].as_str().unwrap() {
            "start" => {
                assert!(active.insert(key.clone()));
                if event["heavy"] == true {
                    assert!(heavy.insert(source), "same-source heavy overlap: {event}");
                }
                peak = peak.max(active.len());
                assert!(active.len() <= 2, "global worker bound exceeded");
            }
            "end" => {
                assert!(active.remove(&key));
                if event["heavy"] == true {
                    assert!(heavy.remove(&source));
                }
            }
            _ => {}
        }
    }
    assert_eq!(peak, expected_peak);
    assert!(active.is_empty());
    assert!(heavy.is_empty());
}

#[tokio::test]
async fn generic_small_reader_overlaps_hash_without_heavy_head_of_line_blocking() {
    for kind in ["directory", "disk-image"] {
        let f = fixture(1, 2, kind);
        if kind == "directory" {
            fs::write(f.originals[0].join("Known.db-wal"), b"exact sidecar").unwrap();
        }
        fs::write(f.base.join("block-hash"), b"block").unwrap();
        fs::write(f.base.join("block-z-target"), b"block").unwrap();
        let run = start(&f, 0, &[HASH, HEAVY, TARGET]).await;
        wait_jobs(
            &f,
            &format!("{kind}: generic target and hash must actually overlap"),
            || {
                events(&f)
                    .iter()
                    .any(|event| event["role"] == "hash" && event["event"] == "start")
                    && events(&f)
                        .iter()
                        .any(|event| event["role"] == "z-target" && event["event"] == "start")
            },
        )
        .await;
        fs::write(f.base.join("release-z-target"), b"release").unwrap();
        wait_jobs(
            &f,
            &format!("{kind}: generic target must promote while hash is still blocked"),
            || visible(&f, "test.z-target").len() == 1,
        )
        .await;
        let recorded = events(&f);
        assert!(
            recorded
                .iter()
                .any(|event| event["role"] == "z-target" && event["event"] == "end")
        );
        assert!(
            !recorded
                .iter()
                .any(|event| event["role"] == "hash" && event["event"] == "end")
        );
        assert!(
            !recorded
                .iter()
                .any(|event| event["role"] == "b-heavy" && event["event"] == "start")
        );
        if kind == "directory" {
            assert_eq!(
                recorded
                    .iter()
                    .find(|event| event["role"] == "z-target" && event["event"] == "input")
                    .unwrap()["companions"],
                json!([13])
            );
        }
        assert_eq!(
            job(&f, 0, child(&run, TARGET)["jobId"].as_str().unwrap()).status,
            "complete"
        );
        fs::write(f.base.join("release-hash"), b"release").unwrap();
        assert_eq!(terminal(&f, 0, &run).await.status, "complete");
        assert_bounds(&f, 2);
    }
}

#[tokio::test]
async fn one_available_global_slot_obeys_cyclic_order_across_heavy_and_light_lanes() {
    let f = fixture(2, 2, "directory");
    fs::write(f.base.join("block-hash"), b"block").unwrap();
    fs::write(f.base.join("block-b-heavy"), b"block").unwrap();
    let first = start(&f, 0, &[HASH]).await;
    wait(|| {
        events(&f)
            .iter()
            .any(|event| event["role"] == "hash" && event["event"] == "start")
    })
    .await;
    let second = start(&f, 1, &[HEAVY, TARGET]).await;
    // Parent zero holds one global slot. An unconditional heavy-first frontier
    // would let parent one's blocked heavy consume the other slot forever.
    wait(|| visible(&f, "test.z-target").len() == 1).await;
    wait(|| {
        events(&f)
            .iter()
            .any(|event| event["role"] == "b-heavy" && event["event"] == "start")
    })
    .await;
    let recorded = events(&f);
    let target_end = recorded
        .iter()
        .position(|event| event["role"] == "z-target" && event["event"] == "end")
        .unwrap();
    let heavy_start = recorded
        .iter()
        .position(|event| event["role"] == "b-heavy" && event["event"] == "start")
        .unwrap();
    assert!(target_end < heavy_start);
    assert!(
        !recorded
            .iter()
            .any(|event| event["role"] == "hash" && event["event"] == "end")
    );
    fs::write(f.base.join("release-all"), b"release").unwrap();
    assert_eq!(terminal(&f, 0, &first).await.status, "complete");
    assert_eq!(terminal(&f, 1, &second).await.status, "complete");
    assert_bounds(&f, 2);
}

#[tokio::test]
async fn global_two_slots_are_shared_between_analysis_parents() {
    let f = fixture(2, 2, "directory");
    for role in ["hash", "z-target"] {
        fs::write(f.base.join(format!("block-{role}")), b"block").unwrap();
    }
    let first = start(&f, 0, &[HASH, TARGET]).await;
    wait(|| {
        events(&f)
            .iter()
            .filter(|event| event["event"] == "start")
            .count()
            == 2
    })
    .await;
    let second = start(&f, 1, &[HASH, TARGET]).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        events(&f)
            .iter()
            .filter(|event| event["event"] == "start")
            .count(),
        2
    );
    assert!(
        events(&f)
            .iter()
            .filter(|event| event["event"] == "start")
            .all(|event| event["source"] == "SOURCE0")
    );
    fs::write(f.base.join("release-all"), b"release").unwrap();
    assert_eq!(terminal(&f, 0, &first).await.status, "complete");
    assert_eq!(terminal(&f, 1, &second).await.status, "complete");
    assert_bounds(&f, 2);
    assert_eq!(
        events(&f)
            .iter()
            .filter(|event| event["event"] == "start")
            .count(),
        4
    );
}

#[tokio::test]
async fn distinct_parents_cannot_run_heavy_batches_on_the_same_source_together() {
    let f = fixture(1, 2, "directory");
    fs::write(f.base.join("block-hash"), b"block").unwrap();
    fs::write(f.base.join("block-b-heavy"), b"block").unwrap();
    let first = start(&f, 0, &[HASH]).await;
    wait(|| events(&f).iter().any(|event| event["event"] == "start")).await;
    // Different plans are intentional: equivalent active plans are rejected
    // by admission before the execution governor is involved.
    let second = start(&f, 0, &[HEAVY, TARGET]).await;
    wait(|| visible(&f, "test.z-target").len() == 1).await;
    assert_eq!(
        events(&f)
            .iter()
            .filter(|event| event["event"] == "start" && event["heavy"] == true)
            .count(),
        1
    );
    assert!(
        !events(&f)
            .iter()
            .any(|event| event["role"] == "b-heavy" && event["event"] == "start")
    );
    let first_protocol = events(&f)
        .into_iter()
        .find(|event| event["role"] == "hash" && event["event"] == "start")
        .unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(f.base.join(format!("release-{first_protocol}")), b"release").unwrap();
    wait(|| {
        events(&f)
            .iter()
            .filter(|event| event["event"] == "start" && event["heavy"] == true)
            .count()
            == 2
    })
    .await;
    fs::write(f.base.join("release-all"), b"release").unwrap();
    assert_eq!(terminal(&f, 0, &first).await.status, "complete");
    assert_eq!(terminal(&f, 0, &second).await.status, "complete");
    assert_bounds(&f, 2);
}

#[tokio::test]
async fn batch_boundaries_rotate_techniques_without_dropping_or_replaying_inputs() {
    let f = fixture(1, 300, "directory");
    let run = start(&f, 0, &[HASH, HEAVY]).await;
    assert_eq!(terminal(&f, 0, &run).await.status, "complete");
    let recorded = events(&f);
    let starts = recorded
        .iter()
        .filter(|event| event["event"] == "start")
        .map(|event| event["role"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(starts, ["hash", "b-heavy", "hash", "b-heavy"]);
    for role in ["hash", "b-heavy"] {
        let inputs = recorded
            .iter()
            .filter(|event| event["role"] == role && event["event"] == "input")
            .collect::<Vec<_>>();
        assert_eq!(inputs.len(), 300);
        assert_eq!(
            inputs
                .iter()
                .map(|event| event["source_path"].as_str().unwrap())
                .collect::<HashSet<_>>()
                .len(),
            300
        );
        let batches = recorded
            .iter()
            .filter(|event| event["role"] == role && event["event"] == "end")
            .collect::<Vec<_>>();
        assert_eq!(
            batches
                .iter()
                .map(|event| event["inputs"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            [256, 44]
        );
    }
    assert_bounds(&f, 1);
}

#[tokio::test]
async fn producer_and_classifier_closure_promotes_target_before_unrelated_hash_finishes() {
    for kind in ["directory", "disk-image"] {
        let f = fixture(1, 2, kind);
        fs::write(f.base.join("block-hash"), b"block").unwrap();
        fs::write(f.base.join("block-z-target"), b"block").unwrap();
        let run = start(&f, 0, &[TYPE, PRODUCER, HASH, TARGET, MIME, MIXED]).await;
        wait_jobs(
            &f,
            &format!("{kind}: hash starts only after producer/classifier closure"),
            || {
                events(&f)
                    .iter()
                    .any(|event| event["role"] == "hash" && event["event"] == "start")
            },
        )
        .await;
        assert_eq!(durable_artifact_count(&f, "test.z-target"), 0);
        fs::write(f.base.join("release-z-target"), b"release").unwrap();
        wait_jobs(
            &f,
            &format!("{kind}: original+late child target promote before unrelated hash completes"),
            || durable_artifact_count(&f, "test.z-target") == 2,
        )
        .await;
        assert!(
            !events(&f)
                .iter()
                .any(|event| event["role"] == "hash" && event["event"] == "end")
        );
        let target = child(&run, TARGET);
        assert_eq!(
            job(&f, 0, target["jobId"].as_str().unwrap()).status,
            "complete"
        );
        let target_id = target["id"].as_str().unwrap();
        assert_eq!(
            f.state
                .control
                .events_after("CASE", 0, 5000)
                .unwrap()
                .iter()
                .filter(|event| event.payload["moduleRunId"] == target_id
                    && event.payload["currentSet"] == true)
                .count(),
            1
        );
        fs::write(f.base.join("release-hash"), b"release").unwrap();
        assert_eq!(terminal(&f, 0, &run).await.status, "complete");
        let recorded = events(&f);
        for role in ["type", "mime", "mixed"] {
            let inputs = recorded
                .iter()
                .filter(|event| event["role"] == role && event["event"] == "input")
                .collect::<Vec<_>>();
            assert_eq!(
                inputs.len(),
                3,
                "{kind} {role} must include the late signature-MIME child"
            );
            assert_eq!(
                inputs
                    .iter()
                    .filter(|event| event["source_path"]
                        .as_str()
                        .unwrap()
                        .starts_with("$Derived/"))
                    .count(),
                1
            );
            assert_eq!(
                inputs
                    .iter()
                    .map(|event| event["input_id"].as_str().unwrap())
                    .collect::<HashSet<_>>()
                    .len(),
                3
            );
        }
        let inputs = recorded
            .iter()
            .filter(|event| event["role"] == "z-target" && event["event"] == "input")
            .collect::<Vec<_>>();
        assert_eq!(inputs.len(), 2);
        assert_ne!(inputs[0]["run_id"], inputs[1]["run_id"]);
        assert_eq!(
            inputs[1]["logical_size"],
            b"late signature-only child".len()
        );
        assert_eq!(job(&f, 0, target["jobId"].as_str().unwrap()).total, Some(2));
        assert_eq!(
            f.state
                .control
                .events_after("CASE", 0, 5000)
                .unwrap()
                .iter()
                .filter(|event| event.payload["moduleRunId"] == target_id
                    && event.payload["currentSet"] == true)
                .count(),
            1
        );
        assert_bounds(&f, 2);
    }
}

#[tokio::test]
async fn reclassification_drops_stale_mime_matches_and_refreshes_the_entire_mixed_or_matcher() {
    for kind in ["directory", "disk-image"] {
        let f = fixture(1, 2, kind);
        fs::write(f.base.join("type-mime"), b"application/x-old").unwrap();
        let prior = start(&f, 0, &[TYPE]).await;
        assert_eq!(terminal(&f, 0, &prior).await.status, "complete");
        let file_id = if kind == "directory" {
            "SOURCE0-file-1"
        } else {
            "SOURCE0:tsk:43"
        };
        assert_eq!(
            f.state
                .analytics
                .get_file("CASE", file_id)
                .unwrap()
                .unwrap()
                .detected_mime_type
                .as_deref(),
            Some("application/x-old")
        );
        fs::write(f.base.join("events.jsonl"), b"").unwrap();
        fs::write(f.base.join("type-mime"), b"application/x-new").unwrap();
        let run = start(&f, 0, &[TYPE, MIME_OLD, MIXED_OLD]).await;
        let parent = terminal(&f, 0, &run).await;
        assert_eq!(parent.status, "complete");
        assert!(
            parent.message.contains("processed 3 inputs"),
            "{}",
            parent.message
        );
        let pure = job(&f, 0, child(&run, MIME_OLD)["jobId"].as_str().unwrap());
        assert_eq!(pure.status, "skipped");
        assert_eq!(pure.processed, 0);
        assert_eq!(pure.total, Some(0));
        assert!(!events(&f).iter().any(|event| event["role"] == "mime-old"));
        let mixed = job(&f, 0, child(&run, MIXED_OLD)["jobId"].as_str().unwrap());
        assert_eq!(mixed.status, "complete");
        assert_eq!(mixed.processed, 1);
        assert_eq!(mixed.total, Some(1));
        let inputs = events(&f)
            .into_iter()
            .filter(|event| event["role"] == "mixed-old" && event["event"] == "input")
            .collect::<Vec<_>>();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0]["source_path"], "Known.db");
        assert_eq!(
            f.state
                .analytics
                .get_file("CASE", file_id)
                .unwrap()
                .unwrap()
                .detected_mime_type
                .as_deref(),
            Some("application/x-new")
        );
        assert!(visible(&f, "test.mime-old").is_empty());
        assert_eq!(visible(&f, "test.mixed-old").len(), 1);
        assert_bounds(&f, 1);
    }
}

#[tokio::test]
async fn same_source_parent_summaries_merge_own_derived_deltas_and_preserve_newer_source_metadata()
{
    for hash_first in [false, true] {
        let f = fixture(1, 2, "directory");
        fs::write(f.base.join("block-z-target"), b"block").unwrap();
        fs::write(f.base.join("block-hash"), b"block").unwrap();
        let first = start(&f, 0, &[PRODUCER, TARGET]).await;
        wait(|| {
            events(&f)
                .iter()
                .any(|event| event["role"] == "producer" && event["event"] == "end")
        })
        .await;
        let second = start(&f, 0, &[PRODUCER, HASH]).await;
        wait(|| {
            events(&f)
                .iter()
                .any(|event| event["role"] == "hash" && event["event"] == "start")
        })
        .await;
        assert_eq!(
            events(&f)
                .iter()
                .filter(|event| event["role"] == "producer" && event["event"] == "end")
                .count(),
            2
        );
        let mut updated = f
            .state
            .control
            .get_source("CASE", "SOURCE0")
            .unwrap()
            .unwrap();
        assert_eq!(
            updated.file_count, 2,
            "both parents were admitted before either summary delta was applied"
        );
        assert_eq!(
            job(&f, 0, first["job"]["id"].as_str().unwrap()).status,
            "running"
        );
        assert_eq!(
            job(&f, 0, second["job"]["id"].as_str().unwrap()).status,
            "running"
        );
        updated.name = "Edited while both parents were running".into();
        updated.error = Some("Newer metadata must not be overwritten by an admission clone".into());
        updated.technique_ids.push(MIXED.into());
        f.state.control.update_source(&updated).unwrap();
        if hash_first {
            fs::write(f.base.join("release-hash"), b"release").unwrap();
            assert_eq!(terminal(&f, 0, &second).await.status, "complete");
            assert!(
                !events(&f)
                    .iter()
                    .any(|event| event["role"] == "z-target" && event["event"] == "end")
            );
            fs::write(f.base.join("release-z-target"), b"release").unwrap();
            assert_eq!(terminal(&f, 0, &first).await.status, "complete");
        } else {
            fs::write(f.base.join("release-z-target"), b"release").unwrap();
            assert_eq!(terminal(&f, 0, &first).await.status, "complete");
            assert!(
                !events(&f)
                    .iter()
                    .any(|event| event["role"] == "hash" && event["event"] == "end")
            );
            fs::write(f.base.join("release-hash"), b"release").unwrap();
            assert_eq!(terminal(&f, 0, &second).await.status, "complete");
        }
        let source = f
            .state
            .control
            .get_source("CASE", "SOURCE0")
            .unwrap()
            .unwrap();
        assert_eq!(
            source.file_count, 4,
            "each parent owns one distinct verified derived delta"
        );
        assert_eq!(source.name, updated.name);
        assert_eq!(source.error, updated.error);
        assert_eq!(source.canonical_path, updated.canonical_path);
        assert_eq!(source.status, "ready");
        assert_eq!(
            source
                .technique_ids
                .iter()
                .map(String::as_str)
                .collect::<HashSet<_>>(),
            HashSet::from([PRODUCER, TARGET, HASH, MIXED])
        );
        assert_eq!(source.technique_ids.len(), 4);
        assert_eq!(
            source.artifact_count,
            f.state
                .analytics
                .current_artifact_count("CASE", "SOURCE0")
                .unwrap()
        );
        let summaries = f
            .state
            .control
            .events_after("CASE", 0, 5000)
            .unwrap()
            .into_iter()
            .filter(|event| {
                event.event_type == "source.updated" && event.payload["id"] == "SOURCE0"
            })
            .collect::<Vec<_>>();
        assert_eq!(
            summaries
                .iter()
                .map(|event| event.payload["fileCount"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            [3, 4]
        );
        assert!(
            summaries
                .iter()
                .all(|event| event.payload["name"] == updated.name)
        );
        assert_bounds(&f, 2);
    }
}

#[tokio::test]
async fn classifier_checkpoint_projects_mime_without_finalizing_or_promoting_before_late_children()
{
    for kind in ["directory", "disk-image"] {
        let f = fixture(1, 2, kind);
        fs::write(f.base.join("block-producer"), b"block").unwrap();
        let run = start(&f, 0, &[TYPE, PRODUCER, MIME, MIXED]).await;
        wait_jobs(
            &f,
            &format!("{kind}: producer must start after initial classifier checkpoint"),
            || {
                events(&f)
                    .iter()
                    .any(|event| event["role"] == "producer" && event["event"] == "start")
            },
        )
        .await;
        let type_job = child(&run, TYPE)["jobId"].as_str().unwrap();
        wait_jobs(
            &f,
            &format!("{kind}: classifier stays nonterminal while producer can add children"),
            || job(&f, 0, type_job).phase == "waiting-upstream",
        )
        .await;
        let checkpoint = job(&f, 0, type_job);
        assert_eq!(checkpoint.status, "running");
        assert_eq!(checkpoint.processed, 2);
        assert!(checkpoint.completed_at.is_none());
        let type_id = child(&run, TYPE)["id"].as_str().unwrap();
        let module = f
            .state
            .control
            .list_module_runs("CASE", "SOURCE0")
            .unwrap()
            .into_iter()
            .find(|module| module.id == type_id)
            .unwrap();
        assert_eq!(module.status, "running");
        assert!(module.completed_at.is_none());
        assert_eq!(durable_artifact_count(&f, "file.type"), 0);
        assert_eq!(
            f.state
                .control
                .events_after("CASE", 0, 5000)
                .unwrap()
                .iter()
                .filter(|event| event.payload["moduleRunId"] == type_id
                    && event.payload["currentSet"] == true)
                .count(),
            0
        );
        assert!(
            !events(&f)
                .iter()
                .any(|event| matches!(event["role"].as_str(), Some("mime" | "mixed")))
        );
        let file_id = if kind == "directory" {
            "SOURCE0-file-0"
        } else {
            "SOURCE0:tsk:42"
        };
        let file = f
            .state
            .analytics
            .get_file("CASE", file_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            file.detected_mime_type.as_deref(),
            Some("application/x-concurrency")
        );
        fs::write(f.base.join("release-producer"), b"release").unwrap();
        let parent = terminal(&f, 0, &run).await;
        assert_eq!(parent.status, "complete");
        assert!(
            parent.message.contains("processed 10 inputs"),
            "{}",
            parent.message
        );
        for (id, role) in [(TYPE, "type"), (MIME, "mime"), (MIXED, "mixed")] {
            let complete = job(&f, 0, child(&run, id)["jobId"].as_str().unwrap());
            assert_eq!(complete.status, "complete");
            assert_eq!(complete.processed, 3);
            let recorded = events(&f);
            let inputs = recorded
                .iter()
                .filter(|event| event["role"] == role && event["event"] == "input")
                .collect::<Vec<_>>();
            assert_eq!(inputs.len(), 3);
            assert_eq!(
                inputs
                    .iter()
                    .filter(|event| event["source_path"]
                        .as_str()
                        .unwrap()
                        .starts_with("$Derived/"))
                    .count(),
                1
            );
            assert_eq!(
                inputs
                    .iter()
                    .map(|event| event["input_id"].as_str().unwrap())
                    .collect::<HashSet<_>>()
                    .len(),
                3
            );
            assert_eq!(
                f.state
                    .control
                    .events_after("CASE", 0, 5000)
                    .unwrap()
                    .iter()
                    .filter(
                        |event| event.payload["moduleRunId"] == child(&run, id)["id"]
                            && event.payload["currentSet"] == true
                    )
                    .count(),
                1
            );
        }
        let type_batches = events(&f)
            .into_iter()
            .filter(|event| event["role"] == "type" && event["event"] == "end")
            .collect::<Vec<_>>();
        assert_eq!(type_batches.len(), 2);
        assert_ne!(type_batches[0]["run_id"], type_batches[1]["run_id"]);
    }
}

#[tokio::test]
async fn abrupt_exit_does_not_stop_sibling_or_subsequent_empty_run() {
    let f = fixture(1, 2, "directory");
    fs::write(f.base.join("exit-target"), b"exit").unwrap();
    let failed = start(&f, 0, &[HASH, TARGET]).await;
    assert_eq!(terminal(&f, 0, &failed).await.status, "failed");
    let stopped = job(&f, 0, child(&failed, TARGET)["jobId"].as_str().unwrap());
    assert_eq!(stopped.status, "failed");
    assert!(stopped.error.is_some());
    assert!(visible(&f, "test.z-target").is_empty());
    assert_eq!(
        job(&f, 0, child(&failed, HASH)["jobId"].as_str().unwrap()).status,
        "complete"
    );
    fs::remove_file(f.base.join("exit-target")).unwrap();
    fs::write(f.base.join("empty-target"), b"empty").unwrap();
    let empty = start(&f, 0, &[TARGET]).await;
    assert_eq!(terminal(&f, 0, &empty).await.status, "complete");
    let successful = job(&f, 0, child(&empty, TARGET)["jobId"].as_str().unwrap());
    assert_eq!(successful.status, "complete");
    assert!(successful.processed > 0 && successful.error.is_none());
    assert!(visible(&f, "test.z-target").is_empty());
}

#[tokio::test]
async fn disk_retry_accounts_for_rejections_in_final_batch() {
    let f = fixture_with_batch_limit(1, 38, "disk-image", 32);
    fs::write(f.base.join("reject-tail"), b"mixed").unwrap();
    let plan = start(&f, 0, &[HASH]).await;
    assert_eq!(terminal(&f, 0, &plan).await.status, "complete");
    let batches: Vec<_> = events(&f)
        .iter()
        .filter(|e| e["role"] == "hash" && e["event"] == "end")
        .map(|e| e["inputs"].as_u64().unwrap())
        .collect();
    assert_eq!(batches, [32, 6]);
    let worker = job(&f, 0, child(&plan, HASH)["jobId"].as_str().unwrap());
    assert_eq!(
        (worker.processed, worker.total, worker.warning_count),
        (38, Some(38), 2)
    );
    assert_eq!(visible(&f, "test.hash").len(), 36);
}

#[tokio::test]
async fn two_rejections_preserve_four_successful_inputs() {
    for kind in ["directory", "disk-image"] {
        let f = fixture(1, 6, kind);
        fs::write(f.base.join("mixed-rejections"), b"mixed").unwrap();
        let plan = start(&f, 0, &[HASH]).await;
        assert_eq!(terminal(&f, 0, &plan).await.status, "complete", "{kind}");
        let worker = job(&f, 0, child(&plan, HASH)["jobId"].as_str().unwrap());
        assert_eq!(worker.processed, 6, "{kind}");
        assert_eq!(worker.warning_count, 2, "{kind}");
        assert_eq!(visible(&f, "test.hash").len(), 4, "{kind}");
    }
}

#[tokio::test]
async fn rejected_inputs_are_accounted_for_without_a_second_complete_frame() {
    let f = fixture(1, 2, "directory");
    fs::write(f.base.join("reject-input"), b"reject").unwrap();
    let plan = start(&f, 0, &[TARGET]).await;
    assert_eq!(terminal(&f, 0, &plan).await.status, "complete");
    let worker = job(&f, 0, child(&plan, TARGET)["jobId"].as_str().unwrap());
    assert_eq!(worker.status, "skipped");
    assert_eq!(worker.phase, "inputs-rejected");
    assert!(worker.processed > 0);
    assert_eq!(worker.total, Some(worker.processed));
    assert!(worker.warning_count >= worker.processed);
    assert!(visible(&f, "test.z-target").is_empty());
}

#[tokio::test]
async fn unscoped_warning_cannot_cover_a_missing_input_response() {
    let f = fixture(1, 2, "directory");
    fs::write(f.base.join("unscoped-error"), b"missing id").unwrap();
    let plan = start(&f, 0, &[HASH, TARGET]).await;
    assert_eq!(terminal(&f, 0, &plan).await.status, "failed");
    let worker = job(&f, 0, child(&plan, TARGET)["jobId"].as_str().unwrap());
    assert_eq!(worker.status, "failed");
    assert_eq!(worker.processed, 0);
    assert!(
        worker
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("completing 0 of 1 inputs")
    );
    assert!(visible(&f, "test.z-target").is_empty());
    assert_eq!(
        job(&f, 0, child(&plan, HASH)["jobId"].as_str().unwrap()).status,
        "complete"
    );
}

#[tokio::test]
async fn rejected_retry_does_not_clear_previous_findings() {
    let f = fixture(1, 2, "directory");
    let first = start(&f, 0, &[TARGET]).await;
    assert_eq!(terminal(&f, 0, &first).await.status, "complete");
    let before = visible(&f, "test.z-target");
    assert_eq!(before.len(), 1);
    fs::write(f.base.join("reject-input"), b"reject").unwrap();
    let retry = start(&f, 0, &[TARGET]).await;
    assert_eq!(terminal(&f, 0, &retry).await.status, "complete");
    let after = visible(&f, "test.z-target");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, before[0].id);

    // A genuinely successful zero-result parse must still become current.
    fs::remove_file(f.base.join("reject-input")).unwrap();
    fs::write(f.base.join("empty-target"), b"empty").unwrap();
    let empty = start(&f, 0, &[TARGET]).await;
    assert_eq!(terminal(&f, 0, &empty).await.status, "complete");
    let worker = job(&f, 0, child(&empty, TARGET)["jobId"].as_str().unwrap());
    assert_eq!(worker.status, "complete");
    assert_eq!(worker.warning_count, 0);
    assert!(visible(&f, "test.z-target").is_empty());
}

#[tokio::test]
async fn fatal_consumer_isolated_from_hash_retains_prior_current_set() {
    let f = fixture(1, 2, "directory");
    let prior = start(&f, 0, &[TARGET]).await;
    assert_eq!(terminal(&f, 0, &prior).await.status, "complete");
    fs::write(f.base.join("generation"), b"new").unwrap();
    fs::write(f.base.join("fail-target"), b"fatal").unwrap();
    fs::write(f.base.join("block-hash"), b"block").unwrap();
    let run = start(&f, 0, &[HASH, TARGET]).await;
    wait(|| job(&f, 0, child(&run, TARGET)["jobId"].as_str().unwrap()).status == "failed").await;
    assert_eq!(visible(&f, "test.z-target").len(), 1);
    assert_eq!(
        visible(&f, "test.z-target")[0].details["attributes"]["generation"],
        "old"
    );
    fs::write(f.base.join("release-hash"), b"release").unwrap();
    assert_eq!(terminal(&f, 0, &run).await.status, "failed");
    assert_eq!(
        job(&f, 0, child(&run, HASH)["jobId"].as_str().unwrap()).status,
        "complete"
    );
    assert_eq!(
        events(&f)
            .iter()
            .filter(|event| event["role"] == "z-target" && event["event"] == "start")
            .count(),
        2
    );
    assert_eq!(
        f.state
            .control
            .events_after("CASE", 0, 5000)
            .unwrap()
            .iter()
            .filter(
                |event| event.payload["moduleRunId"] == child(&run, TARGET)["id"]
                    && event.payload["currentSet"] == true
            )
            .count(),
        0
    );
}

fn process_alive(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

#[tokio::test]
async fn cancellation_drains_inflight_protocol_and_leaves_queued_work_unstarted_before_deletion() {
    let f = fixture(1, 2, "directory");
    for role in ["hash", "z-target"] {
        fs::write(f.base.join(format!("block-{role}")), b"block").unwrap();
    }
    let run = start(&f, 0, &[HASH, HEAVY, TARGET]).await;
    wait(|| {
        events(&f)
            .iter()
            .filter(|event| event["event"] == "start")
            .count()
            == 2
    })
    .await;
    let scope = DeleteScope::source("CASE".into(), "SOURCE0".into());
    assert!(
        f.state
            .deletion
            .clone()
            .delete(scope.clone(), f.state.events.clone())
            .await
            .is_err()
    );
    let pids = events(&f)
        .iter()
        .filter(|event| event["event"] == "start")
        .map(|event| event["pid"].as_i64().unwrap() as i32)
        .collect::<Vec<_>>();
    assert!(
        f.state
            .ingest
            .request_analysis_cancel(run["job"]["id"].as_str().unwrap())
    );
    assert_eq!(terminal(&f, 0, &run).await.status, "cancelled");
    assert!(
        pids.iter().all(|pid| !process_alive(*pid)),
        "parent terminal preceded owned worker reaping"
    );
    assert!(!events(&f).iter().any(|event| event["role"] == "b-heavy"));
    assert!(visible(&f, "test.z-target").is_empty());
    // The outer blocking closure owns the work lease until all task joins.
    wait(|| !pids.iter().any(|pid| process_alive(*pid))).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match f
            .state
            .deletion
            .clone()
            .delete(scope.clone(), f.state.events.clone())
            .await
        {
            Ok(()) => break,
            Err(error) => {
                assert!(
                    error.to_string().contains("active or queued work"),
                    "{error}"
                );
                assert!(
                    Instant::now() < deadline,
                    "drained work lease was not released"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
    assert_eq!(fs::read(f.originals[0].join("Known.db")).unwrap(), b"x");
}

#[tokio::test]
async fn cancellation_during_image_staging_waits_for_reader_drain_and_never_starts_a_worker() {
    let f = fixture(1, 2, "disk-image");
    fs::write(f.base.join("block-icat"), b"block").unwrap();
    let run = start(&f, 0, &[TYPE, TARGET]).await;
    wait_jobs(
        &f,
        "image staging reader must reach its controlled pre-worker barrier",
        || f.base.join("icat-started").exists(),
    )
    .await;
    let scope = DeleteScope::source("CASE".into(), "SOURCE0".into());
    assert!(
        f.state
            .deletion
            .clone()
            .delete(scope.clone(), f.state.events.clone())
            .await
            .is_err()
    );
    assert!(
        f.state
            .ingest
            .request_analysis_cancel(run["job"]["id"].as_str().unwrap())
    );
    assert!(!matches!(
        job(&f, 0, run["job"]["id"].as_str().unwrap())
            .status
            .as_str(),
        "complete" | "cancelled"
    ));
    assert!(
        f.state
            .deletion
            .clone()
            .delete(scope, f.state.events.clone())
            .await
            .is_err()
    );
    fs::write(f.base.join("release-all"), b"release").unwrap();
    assert_eq!(terminal(&f, 0, &run).await.status, "cancelled");
    assert!(!events(&f).iter().any(|event| event["event"] == "start"));
    assert_eq!(fs::read(&f.originals[0]).unwrap(), b"synthetic container");
}

#[tokio::test]
async fn ready_parent_gets_a_turn_before_a_busy_parent_repeats_its_next_batch() {
    let f = fixture(2, 300, "directory");
    fs::write(f.base.join("block-hash"), b"block").unwrap();
    let first = start(&f, 0, &[HASH, HEAVY]).await;
    wait(|| {
        events(&f).iter().any(|event| {
            event["source"] == "SOURCE0" && event["role"] == "hash" && event["event"] == "start"
        })
    })
    .await;
    let second = start(&f, 1, &[HASH, TARGET]).await;
    wait(|| {
        events(&f)
            .iter()
            .filter(|event| event["role"] == "hash" && event["event"] == "start")
            .count()
            == 2
    })
    .await;
    let protocol = events(&f)
        .into_iter()
        .find(|event| {
            event["source"] == "SOURCE0" && event["role"] == "hash" && event["event"] == "start"
        })
        .unwrap()["run_id"]
        .as_str()
        .unwrap()
        .to_string();
    fs::write(f.base.join(format!("release-{protocol}")), b"release").unwrap();
    wait(|| {
        events(&f).iter().any(|event| {
            event["source"] == "SOURCE1" && event["role"] == "z-target" && event["event"] == "end"
        })
    })
    .await;
    let recorded = events(&f);
    let target_end = recorded
        .iter()
        .position(|event| {
            event["source"] == "SOURCE1" && event["role"] == "z-target" && event["event"] == "end"
        })
        .unwrap();
    if let Some(next_hash) = recorded.iter().position(|event| {
        event["source"] == "SOURCE0"
            && event["role"] == "hash"
            && event["event"] == "start"
            && event["run_id"] != protocol
    }) {
        assert!(
            target_end < next_hash,
            "ready parent starved behind another parent's next hash batch"
        );
    }
    fs::write(f.base.join("release-all"), b"release").unwrap();
    assert_eq!(terminal(&f, 0, &first).await.status, "complete");
    assert_eq!(terminal(&f, 1, &second).await.status, "complete");
    assert_bounds(&f, 2);
    let recorded = events(&f);
    for source in ["SOURCE0", "SOURCE1"] {
        assert_eq!(
            recorded
                .iter()
                .filter(|event| event["source"] == source
                    && event["role"] == "hash"
                    && event["event"] == "input")
                .count(),
            300
        );
    }
}

#[tokio::test]
async fn single_technique_cancel_cancels_only_selected_child_while_siblings_complete() {
    let f = fixture(1, 2, "directory");
    fs::write(f.base.join("block-hash"), b"block").unwrap();
    let run = start(&f, 0, &[HASH, HEAVY, TARGET]).await;
    wait(|| {
        events(&f)
            .iter()
            .any(|event| event["role"] == "hash" && event["event"] == "start")
    })
    .await;
    let heavy_job_id = child(&run, HEAVY)["jobId"].as_str().unwrap().to_owned();
    assert!(f.state.ingest.request_technique_cancel(&heavy_job_id));
    wait_jobs(&f, "cancelled child reaches terminal state", || {
        job(&f, 0, &heavy_job_id).status == "cancelled"
    })
    .await;
    fs::write(f.base.join("release-all"), b"release").unwrap();
    let parent = terminal(&f, 0, &run).await;
    assert_eq!(parent.status, "complete");
    assert_eq!(job(&f, 0, &heavy_job_id).status, "cancelled");
    assert_eq!(
        job(&f, 0, child(&run, HASH)["jobId"].as_str().unwrap()).status,
        "complete"
    );
    assert_eq!(
        job(&f, 0, child(&run, TARGET)["jobId"].as_str().unwrap()).status,
        "complete"
    );
    assert!(
        !events(&f)
            .iter()
            .any(|event| event["role"] == "b-heavy" && event["event"] == "start")
    );
}

#[tokio::test]
async fn deferred_technique_runs_after_non_deferred_siblings() {
    let f = fixture(1, 300, "directory");
    fs::write(f.base.join("block-hash"), b"block").unwrap();
    let run = start(&f, 0, &[HASH, HEAVY]).await;
    wait(|| {
        events(&f)
            .iter()
            .any(|event| event["role"] == "hash" && event["event"] == "start")
    })
    .await;
    let hash_job_id = child(&run, HASH)["jobId"].as_str().unwrap().to_owned();
    assert!(f.state.ingest.defer_technique(&hash_job_id));
    fs::write(f.base.join("release-all"), b"release").unwrap();
    assert_eq!(terminal(&f, 0, &run).await.status, "complete");
    let recorded = events(&f);
    let starts: Vec<&str> = recorded
        .iter()
        .filter(|event| event["event"] == "start")
        .map(|event| event["role"].as_str().unwrap())
        .collect();
    // Without deferral, hash and b-heavy alternate [hash, b-heavy, hash, b-heavy].
    // With hash deferred after its first batch, BOTH b-heavy batches run before hash's second batch.
    assert_eq!(starts, ["hash", "b-heavy", "b-heavy", "hash"]);
}

#[tokio::test]
async fn production_streaming_defers_running_technique_and_resumes_remaining_inputs() {
    let f = fixture_with_slots(1, 300, "directory", 10_000, None);
    fs::write(f.base.join("block-hash"), b"block").unwrap();
    let run = start(&f, 0, &[HASH, HEAVY]).await;
    wait(|| {
        events(&f)
            .iter()
            .any(|event| event["role"] == "hash" && event["event"] == "start")
    })
    .await;
    let hash_job_id = child(&run, HASH)["jobId"].as_str().unwrap().to_owned();
    assert!(f.state.ingest.defer_technique(&hash_job_id));
    // Even while hash is still blocked on its first file, deferring must
    // immediately unblock fan-out so b-heavy receives all 300 inputs!
    wait(|| {
        events(&f)
            .iter()
            .filter(|event| event["role"] == "b-heavy" && event["event"] == "input")
            .count()
            == 300
    })
    .await;
    let hash_inputs_while_blocked = events(&f)
        .iter()
        .filter(|event| event["role"] == "hash" && event["event"] == "input")
        .count();
    assert!(
        hash_inputs_while_blocked < 300,
        "deferred hash should have yielded before consuming all inputs ({hash_inputs_while_blocked})"
    );
    fs::write(f.base.join("release-all"), b"release").unwrap();
    assert_eq!(terminal(&f, 0, &run).await.status, "complete");

    let jobs = f.state.control.list_jobs("CASE").unwrap();
    let hash_job = jobs.iter().find(|j| j.id == hash_job_id).unwrap();
    assert_eq!(hash_job.status, "complete");
    assert_eq!(hash_job.processed, 300);
    assert_eq!(hash_job.total, Some(300));

    let heavy_job_id = child(&run, HEAVY)["jobId"].as_str().unwrap().to_owned();
    let heavy_job = jobs.iter().find(|j| j.id == heavy_job_id).unwrap();
    assert_eq!(heavy_job.status, "complete");
    assert_eq!(heavy_job.processed, 300);
}
