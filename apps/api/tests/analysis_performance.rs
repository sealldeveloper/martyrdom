//! Disposable process-protocol regressions. No original evidence or external service is used.
#![cfg(all(unix, feature = "http"))]

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{
    AppState, Config,
    control::now,
    models::{ArtifactQuery, CaseRecord, DataSourceRecord, FileBatch, FileRecord, JobRecord},
    router,
};
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use tower::ServiceExt;

const KNOWN: &str = "org.martyrdom.test.known";
const MIME: &str = "org.martyrdom.test.mime";
const MIXED: &str = "org.martyrdom.test.mixed";
const TYPE: &str = "org.martyrdom.file.type";
const PRODUCER: &str = "org.martyrdom.embedded.extraction";
const VAULT: &str = "org.martyrdom.password.vault-inventory";

struct Seed {
    name: String,
    size: u64,
    derived: bool,
}

impl Seed {
    fn small(name: &str) -> Self {
        Self {
            name: name.into(),
            size: 1,
            derived: false,
        }
    }
}

struct Fixture {
    state: AppState,
    source: DataSourceRecord,
    base: PathBuf,
    log: PathBuf,
    _temp: TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // A failed assertion must not leave a disposable blocked worker behind.
        let _ = fs::write(self.base.join("release-type"), b"release");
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

fn worker(
    root: &Path,
    bins: &Path,
    base: &Path,
    id: &str,
    role: &str,
    selectors: Value,
    outputs: Value,
) {
    let package = root.join(role);
    fs::create_dir_all(&package).unwrap();
    let program = format!("fixture-{role}");
    fs::write(
        package.join("technique.json"),
        serde_json::to_vec(&json!({
            "protocol":"martyrdom.plugin/v1", "id":id, "name":role, "version":"0.1.0",
            "license":"Apache-2.0", "executable":[program], "mode":"file",
            "selectors":selectors, "outputs":outputs, "network":false,
            "limits":{"memoryMb":64,"timeoutSeconds":30,"maxOutputMb":64},
        }))
        .unwrap(),
    )
    .unwrap();
    let header = format!(
        "#!/usr/bin/python3\nfrom pathlib import Path\nBASE = Path({})\nROLE = {}\n",
        json!(base.display().to_string()),
        json!(role),
    );
    executable(
        &bins.join(program),
        &(header
            + r#"
import hashlib, json, sys, time
run_id = None
config = {}
inputs = 0
total_bytes = 0

def record(event, **values):
    with (BASE / 'events.jsonl').open('a') as output:
        output.write(json.dumps(dict(role=ROLE, event=event, run_id=run_id, **values)) + '\n')

def emit(frame):
    print(json.dumps(frame), flush=True)

def artifact(input_id, kind, attributes):
    emit(dict(type='artifact', input_id=input_id, artifact=dict(
        type=kind, category='data', attributes=attributes, provenance={}, sensitivity='normal')))

for line in sys.stdin:
    message = json.loads(line)
    if message['type'] == 'start':
        run_id = message['run_id']
        config = message.get('config', {})
        if ROLE.startswith('chat-'):
            assert config['maxInputBytes'] == 33554432
        record('start')
        if ROLE == 'type' and (BASE / 'block-type').exists():
            deadline = time.monotonic() + 20
            while not (BASE / 'release-type').exists():
                if time.monotonic() >= deadline:
                    raise RuntimeError('disposable type barrier timed out')
                time.sleep(0.01)
        emit(dict(type='ready', plugin_version='0.1.0'))
    elif message['type'] == 'input':
        inputs += 1
        metadata = message.get('metadata', {})
        path = metadata['source_path']
        staged = Path(message['staged_path'])
        size = staged.stat().st_size
        total_bytes += size
        if ROLE.startswith('chat-'):
            assert inputs <= 16
            assert total_bytes <= 33554432
            assert message.get('companions', []) == []
        materialization = metadata.get('materialization')
        if materialization is not None:
            assert materialization == dict(kind='prefix', offset=0, length=size, logical_size=metadata['size'])
            cap = 65536 if ROLE == 'vault' else 1048576
            assert size == min(metadata['size'], cap)
            assert message.get('companions', []) == []
        record('input', input_id=message['input_id'], source_path=path, size=size,
               logical_size=metadata['size'], materialization=materialization,
               companions=len(message.get('companions', [])))
        if ROLE == 'known' and not path.startswith('$Derived/') and (BASE / 'fail-known-original').exists():
            emit(dict(type='error', message='synthetic early failure', recoverable=False))
            sys.exit(7)
        if ROLE == 'known' and path.startswith('$Derived/') and (BASE / 'fail-known-derived').exists():
            emit(dict(type='error', message='synthetic delta failure', recoverable=False))
            sys.exit(7)
        if ROLE == 'producer':
            child_name = 'Other.bin' if (BASE / 'unmatched-child').exists() else 'Known.txt'
            output = Path(config['outputDirectory']) / child_name
            data = b'late derived fixture'
            output.write_bytes(data)
            emit(dict(type='derived_file', input_id=message['input_id'], path=str(output),
                      relative_path=child_name, name=child_name, relationship='archive_member',
                      size=len(data), sha256=hashlib.sha256(data).hexdigest()))
        elif ROLE == 'type':
            artifact(message['input_id'], 'file.type', dict(
                mime_type='application/x-performance', confidence_score=100,
                confidence='high', method='signature', file_size=metadata['size'],
                bytes_examined=size, title='Synthetic type'))
        else:
            generation = (BASE / 'generation').read_text()
            kind = 'security.password_store' if ROLE == 'vault' else 'test.' + ROLE
            artifact(message['input_id'], kind, dict(title=generation + ':' + path,
                     generation=generation, source_path=path, file_size=metadata['size']))
        emit(dict(type='complete', input_id=message['input_id'], stats={}))
    elif message['type'] == 'finish':
        record('finish', inputs=inputs, bytes=total_bytes)
        break
"#),
    );
}

fn fixture(kind: &str, seeds: Vec<Seed>, stage_bytes: u64, input_limit: usize) -> Fixture {
    let temp = tempdir().unwrap();
    let base = temp.path().join("coordination");
    let roots = temp.path().join("techniques");
    let bins = temp.path().join("bin");
    fs::create_dir_all(&base).unwrap();
    fs::create_dir_all(&roots).unwrap();
    fs::create_dir_all(&bins).unwrap();
    fs::write(base.join("generation"), b"old").unwrap();
    for (id, role, selectors, outputs) in [
        (
            KNOWN,
            "known",
            json!([{"basename":"Known.txt"}]),
            json!(["test.known"]),
        ),
        (
            MIME,
            "mime",
            json!([{"mimeType":"application/x-performance"}]),
            json!(["test.mime"]),
        ),
        (
            MIXED,
            "mixed",
            json!([{"basename":"Known.txt"},{"mimeType":"application/x-performance"}]),
            json!(["test.mixed"]),
        ),
        (
            TYPE,
            "type",
            json!([{"pathContains":"/"}]),
            json!(["file.type"]),
        ),
        (
            PRODUCER,
            "producer",
            json!([{"basename":"Archive.bin"}]),
            json!(["test.container"]),
        ),
        (
            VAULT,
            "vault",
            json!([{"basename":"SOFTWARE"}]),
            json!(["security.password_store"]),
        ),
    ] {
        worker(&roots, &bins, &base, id, role, selectors, outputs);
    }
    for name in ["slack", "signal", "telegram", "discord", "teams"] {
        worker(
            &roots,
            &bins,
            &base,
            &format!("org.martyrdom.chat.{name}"),
            &format!("chat-{name}"),
            json!([{"pathContains":"/","maximumBytes":32*1024*1024}]),
            json!([format!("test.chat-{name}")]),
        );
    }
    let fake_icat = bins.join("fixture-icat");
    let sizes = seeds
        .iter()
        .enumerate()
        .filter(|(_, seed)| !seed.derived)
        .map(|(index, seed)| {
            (
                (99 + index).to_string() + "-128-4",
                seed.size.min(1024 * 1024),
            )
        })
        .chain([("1090-128-4".into(), 7), ("1091-128-4".into(), 7)])
        .collect::<std::collections::BTreeMap<_, _>>();
    executable(
        &fake_icat,
        &format!(
            "#!/usr/bin/python3\nimport json, sys, time\nfrom pathlib import Path\nbase=Path({})\nsizes={}\naddress=sys.argv[-1]\nwith (base/'events.jsonl').open('a') as output:\n output.write(json.dumps(dict(role='icat',event='input',address=address))+'\\n')\nif (base/'slow-icat').exists(): time.sleep(0.03)\nsys.stdout.buffer.write(b'x'*sizes[address])\nsys.stdout.buffer.flush()\n",
            json!(base.display().to_string()),
            serde_json::to_string(&sizes).unwrap(),
        ),
    );
    let state_dir = temp.path().join("state");
    let mut config = Config::for_data_dir(state_dir.clone());
    config.analysis_worker_slots = std::num::NonZeroUsize::new(2);
    config.technique_dev_root = Some(roots);
    config.technique_bin_dir = Some(bins);
    config.tsk_icat_program = Some(fake_icat);
    config.max_technique_inputs = input_limit;
    config.max_technique_stage_bytes = stage_bytes;
    let state = AppState::bootstrap(config).unwrap();
    let timestamp = now();
    state
        .control
        .create_case(&CaseRecord {
            id: "CASE".into(),
            name: "Disposable performance fixture".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            status: "open".into(),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
            data_source_count: 0,
        })
        .unwrap();
    let evidence = temp.path().join(if kind == "directory" {
        "evidence"
    } else {
        "evidence.img"
    });
    if kind == "directory" {
        fs::create_dir(&evidence).unwrap();
    } else {
        fs::write(&evidence, b"synthetic image container").unwrap();
    }
    let source = DataSourceRecord {
        id: "SOURCE".into(),
        case_id: "CASE".into(),
        name: "Synthetic".into(),
        path: evidence.display().to_string(),
        canonical_path: evidence.canonicalize().unwrap().display().to_string(),
        kind: kind.into(),
        status: "ready".into(),
        file_count: seeds.len() as u64,
        artifact_count: 0,
        technique_ids: vec![],
        error: None,
        created_at: timestamp.clone(),
        updated_at: timestamp,
    };
    state.control.create_source(&source).unwrap();
    let workspace = state_dir.join("cases/CASE/sources/SOURCE");
    fs::create_dir_all(&workspace).unwrap();
    let catalog = rusqlite::Connection::open(workspace.join("tsk.sqlite")).unwrap();
    catalog
        .execute_batch(
            "CREATE TABLE tsk_files(
            obj_id INTEGER PRIMARY KEY,fs_obj_id INTEGER,data_source_obj_id INTEGER,
            attr_type INTEGER,attr_id INTEGER,meta_addr INTEGER,type INTEGER,has_layout INTEGER,
            dir_type INTEGER,meta_type INTEGER,dir_flags INTEGER,meta_flags INTEGER,size INTEGER,
            name TEXT NOT NULL,parent_path TEXT NOT NULL);
         CREATE TABLE tsk_fs_info(obj_id INTEGER PRIMARY KEY,img_offset INTEGER);
         CREATE TABLE tsk_image_info(obj_id INTEGER PRIMARY KEY,ssize INTEGER);
         INSERT INTO tsk_fs_info VALUES(7,0);
         INSERT INTO tsk_image_info VALUES(1,512);",
        )
        .unwrap();
    let mut rows = Vec::new();
    for (index, seed) in seeds.iter().enumerate() {
        let object_id = 42 + index;
        let mut file = FileRecord {
            id: if kind == "disk-image" {
                format!("SOURCE:tsk:{object_id}")
            } else {
                format!("file-{index}")
            },
            case_id: "CASE".into(),
            data_source_id: "SOURCE".into(),
            parent_id: None,
            name: Path::new(&seed.name)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            path: seed.name.clone(),
            extension: String::new(),
            mime_type: "application/octet-stream".into(),
            acquisition_mime_type: "application/octet-stream".into(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: Some(seed.size),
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
        };
        if seed.derived {
            let content = workspace
                .join("derived")
                .join(format!("seed-{index}"))
                .join(&seed.name);
            fs::create_dir_all(content.parent().unwrap()).unwrap();
            let output = fs::File::create(&content).unwrap();
            output.set_len(seed.size).unwrap();
            fs::set_permissions(&content, fs::Permissions::from_mode(0o400)).unwrap();
            file.content_path = Some(content.display().to_string());
            file.allocation = "derived".into();
            file.derivation_depth = 1;
        } else if kind == "directory" {
            let file = evidence.join(&seed.name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            if seed.size > 1024 * 1024 {
                fs::File::create(file).unwrap().set_len(seed.size).unwrap();
            } else {
                fs::write(file, vec![b'x'; seed.size as usize]).unwrap();
            }
        }
        catalog
            .execute(
                "INSERT INTO tsk_files VALUES(?1,7,1,128,4,?2,0,0,5,1,1,1,?3,?4,'/')",
                rusqlite::params![
                    object_id as i64,
                    (99 + index) as i64,
                    seed.size as i64,
                    seed.name
                ],
            )
            .unwrap();
        rows.push(file);
    }
    // These unindexed sidecars would be read by the old universal staging path.
    if kind == "directory" {
        fs::write(evidence.join("History-wal"), b"sidecar").unwrap();
        fs::write(evidence.join("SOFTWARE.LOG1"), b"sidecar").unwrap();
    }
    catalog
        .execute_batch(
            "INSERT INTO tsk_files VALUES(900,7,1,128,4,1090,0,0,5,1,1,1,7,'History-wal','/');
         INSERT INTO tsk_files VALUES(901,7,1,128,4,1091,0,0,5,1,1,1,7,'SOFTWARE.LOG1','/');",
        )
        .unwrap();
    drop(catalog);
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: "CASE".into(),
            source_id: "SOURCE".into(),
            batch_sequence: 1,
            rows,
        })
        .unwrap();
    Fixture {
        state,
        source,
        log: base.join("events.jsonl"),
        base,
        _temp: temp,
    }
}

fn events(fixture: &Fixture) -> Vec<Value> {
    fs::read_to_string(&fixture.log)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

async fn start(fixture: &Fixture, ids: &[&str]) -> Value {
    let response = router(fixture.state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/cases/CASE/data-sources/SOURCE/analysis-runs")
                .header("content-type", "application/json")
                .body(Body::from(json!({"techniqueIds":ids}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let value: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(status, StatusCode::ACCEPTED, "{value}");
    value
}

async fn wait_for(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(40);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "disposable analysis condition timed out"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn terminal(fixture: &Fixture, id: &str) -> JobRecord {
    wait_for(|| {
        fixture
            .state
            .control
            .get_job("CASE", "SOURCE", id)
            .unwrap()
            .is_some_and(|job| {
                matches!(
                    job.status.as_str(),
                    "complete" | "failed" | "cancelled" | "skipped"
                )
            })
    })
    .await;
    fixture
        .state
        .control
        .get_job("CASE", "SOURCE", id)
        .unwrap()
        .unwrap()
}

fn selected_run(
    fixture: &Fixture,
    parent: &Value,
    technique_id: &str,
) -> martyrdom_api::models::ModuleRunRecord {
    let id = parent["techniqueRuns"]
        .as_array()
        .unwrap()
        .iter()
        .find(|run| run["techniqueId"] == technique_id)
        .unwrap()["id"]
        .as_str()
        .unwrap();
    fixture
        .state
        .control
        .list_module_runs("CASE", "SOURCE")
        .unwrap()
        .into_iter()
        .find(|run| run.id == id)
        .unwrap()
}

fn known_run(fixture: &Fixture, parent: &Value) -> martyrdom_api::models::ModuleRunRecord {
    selected_run(fixture, parent, KNOWN)
}

fn visible_known(fixture: &Fixture) -> Vec<martyrdom_api::models::ArtifactRecord> {
    let query: ArtifactQuery = serde_json::from_value(json!({})).unwrap();
    fixture
        .state
        .analytics
        .list_artifacts("CASE", &query)
        .unwrap()
        .items
        .into_iter()
        .filter(|artifact| artifact.artifact_type == "test.known")
        .collect()
}

fn assert_visible_generation(fixture: &Fixture, expected: usize, generation: &str) {
    // These assertions fence durable current-set promotion. Interactive reads
    // intentionally show live staged rows before that promotion completes.
    let connection = duckdb::Connection::open(&fixture.state.config.analytics_db).unwrap();
    let mut statement = connection.prepare(
        "SELECT details_json FROM main.artifacts WHERE case_id='CASE' AND artifact_type='test.known' AND is_current",
    ).unwrap();
    let artifacts = statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|row| serde_json::from_str::<Value>(&row.unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), expected);
    assert!(
        artifacts
            .iter()
            .all(|artifact| artifact["attributes"]["generation"] == generation)
    );
}

async fn prior_known(fixture: &Fixture) {
    prior_known_count(fixture, 1).await;
}

async fn prior_known_count(fixture: &Fixture, count: usize) {
    let prior = start(fixture, &[KNOWN]).await;
    assert_eq!(
        terminal(fixture, prior["job"]["id"].as_str().unwrap())
            .await
            .status,
        "complete"
    );
    assert_visible_generation(fixture, count, "old");
    fs::write(&fixture.log, b"").unwrap();
    fs::write(fixture.base.join("generation"), b"new").unwrap();
    fs::write(fixture.base.join("block-type"), b"block").unwrap();
}

#[tokio::test]
async fn targeted_originals_run_before_type_and_late_children_promote_once() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("Archive.bin"), Seed::small("Known.txt")],
        1024 * 1024,
        1000,
    );
    prior_known(&fixture).await;
    let run = start(&fixture, &[KNOWN, TYPE, PRODUCER, MIME]).await;
    wait_for(|| {
        events(&fixture)
            .iter()
            .any(|event| event["role"] == "type" && event["event"] == "start")
    })
    .await;
    // Both execution lanes may start together. Keep the classifier blocked
    // until the early batch has completed its own nonterminal checkpoint.
    wait_for(|| {
        let known = known_run(&fixture, &run);
        fixture
            .state
            .control
            .get_job("CASE", "SOURCE", &known.job_id)
            .unwrap()
            .unwrap()
            .phase
            == "waiting-upstream"
    })
    .await;
    let known = known_run(&fixture, &run);
    assert_eq!(known.status, "running");
    assert_eq!(known.processed, 1);
    assert_eq!(known.artifact_count, 1);
    let job = fixture
        .state
        .control
        .get_job("CASE", "SOURCE", &known.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(job.phase, "waiting-upstream");
    assert!(known.completed_at.is_none());
    assert_visible_generation(&fixture, 1, "old");
    assert_eq!(
        fixture
            .state
            .control
            .events_after("CASE", 0, 5000)
            .unwrap()
            .iter()
            .filter(|event| event.payload["moduleRunId"] == known.id
                && event.payload["currentSet"] == true)
            .count(),
        0
    );
    assert!(!events(&fixture).iter().any(|event| event["role"] == "mime"));
    fs::write(fixture.base.join("release-type"), b"release").unwrap();
    let parent = terminal(&fixture, run["job"]["id"].as_str().unwrap()).await;
    assert_eq!(parent.status, "complete", "{}", parent.message);
    // Same input units as before: type(child) AND MIME(child) are new work,
    // not a duplicate of either original-file count.
    assert!(
        parent.message.contains("processed 9 inputs"),
        "{}",
        parent.message
    );
    assert_eq!(selected_run(&fixture, &run, TYPE).processed, 3);
    assert_eq!(selected_run(&fixture, &run, PRODUCER).processed, 1);
    assert_eq!(selected_run(&fixture, &run, MIME).processed, 3);
    for role in ["type", "mime"] {
        let recorded = events(&fixture);
        let inputs = recorded
            .iter()
            .filter(|event| event["role"] == role && event["event"] == "input")
            .collect::<Vec<_>>();
        assert_eq!(inputs.len(), 3);
        assert_eq!(
            inputs
                .iter()
                .map(|input| input["input_id"].as_str().unwrap())
                .collect::<std::collections::HashSet<_>>()
                .len(),
            3
        );
        assert_eq!(
            inputs
                .iter()
                .filter(|input| input["source_path"]
                    .as_str()
                    .unwrap()
                    .starts_with("$Derived/"))
                .count(),
            1
        );
    }
    let type_id = selected_run(&fixture, &run, TYPE).id;
    assert_eq!(
        fixture
            .state
            .control
            .events_after("CASE", 0, 5000)
            .unwrap()
            .iter()
            .filter(|event| event.payload["moduleRunId"] == type_id
                && event.payload["currentSet"] == true)
            .count(),
        1
    );
    let known = known_run(&fixture, &run);
    assert_eq!((known.processed, known.artifact_count), (2, 2));
    assert_eq!(known.status, "complete");
    let artifacts = visible_known(&fixture);
    assert_eq!(artifacts.len(), 2);
    assert!(
        artifacts
            .iter()
            .all(|artifact| artifact.details["attributes"]["generation"] == "new")
    );
    let inputs = events(&fixture)
        .into_iter()
        .filter(|event| event["role"] == "known" && event["event"] == "input")
        .collect::<Vec<_>>();
    assert_eq!(inputs.len(), 2);
    assert_ne!(inputs[0]["input_id"], inputs[1]["input_id"]);
    assert!(
        inputs[0]["run_id"]
            .as_str()
            .unwrap()
            .ends_with("batch-000000")
    );
    assert!(
        inputs[1]["run_id"]
            .as_str()
            .unwrap()
            .ends_with("batch-000001")
    );
    assert!(
        inputs[1]["source_path"]
            .as_str()
            .unwrap()
            .starts_with("$Derived/")
    );
    assert_eq!(inputs[1]["logical_size"], b"late derived fixture".len());
    let promotions = fixture
        .state
        .control
        .events_after("CASE", 0, 5000)
        .unwrap()
        .into_iter()
        .filter(|event| {
            event.payload["moduleRunId"] == known.id && event.payload["currentSet"] == true
        })
        .count();
    assert_eq!(promotions, 1);
    assert_eq!(
        fixture
            .state
            .control
            .get_source("CASE", "SOURCE")
            .unwrap()
            .unwrap()
            .status,
        "ready"
    );
}

#[tokio::test]
async fn without_producers_targeted_results_finish_before_type_and_are_not_repeated() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("Known.txt")],
        1024 * 1024,
        1000,
    );
    prior_known(&fixture).await;
    let run = start(&fixture, &[KNOWN, TYPE, MIME]).await;
    wait_for(|| {
        events(&fixture)
            .iter()
            .any(|event| event["role"] == "type" && event["event"] == "start")
    })
    .await;
    wait_for(|| known_run(&fixture, &run).status == "complete").await;
    assert_eq!(known_run(&fixture, &run).status, "complete");
    assert_visible_generation(&fixture, 1, "new");
    fs::write(fixture.base.join("release-type"), b"release").unwrap();
    assert_eq!(
        terminal(&fixture, run["job"]["id"].as_str().unwrap())
            .await
            .status,
        "complete"
    );
    assert_eq!(
        events(&fixture)
            .iter()
            .filter(|event| event["role"] == "known" && event["event"] == "input")
            .count(),
        1
    );
    assert_eq!(
        events(&fixture)
            .iter()
            .filter(|event| event["role"] == "mime" && event["event"] == "input")
            .count(),
        1
    );
}

#[tokio::test]
async fn wholly_unstageable_inputs_skip_without_replacing_the_previous_current_set() {
    for kind in ["directory", "disk-image"] {
        let fixture = fixture(kind, vec![Seed::small("Known.txt")], 1024 * 1024, 1000);
        prior_known(&fixture).await;
        if kind == "directory" {
            fs::remove_file(Path::new(&fixture.source.canonical_path).join("Known.txt")).unwrap();
        } else {
            let catalog = fixture
                .state
                .config
                .data_dir
                .join("cases/CASE/sources/SOURCE/tsk.sqlite");
            rusqlite::Connection::open(catalog)
                .unwrap()
                .execute("UPDATE tsk_files SET size=2 WHERE obj_id=42", [])
                .unwrap();
        }
        let run = start(&fixture, &[KNOWN]).await;
        terminal(&fixture, run["job"]["id"].as_str().unwrap()).await;
        let known = known_run(&fixture, &run);
        assert_eq!(known.status, "skipped", "{kind}");
        assert_eq!((known.processed, known.artifact_count), (0, 0));
        assert!(known.warning_count > 0);
        assert!(
            known.message.contains("omitted 1 selected inputs"),
            "{}",
            known.message
        );
        assert_visible_generation(&fixture, 1, "old");
        assert!(
            !events(&fixture)
                .iter()
                .any(|event| event["role"] == "known")
        );
        assert_eq!(
            fixture
                .state
                .control
                .events_after("CASE", 0, 5000)
                .unwrap()
                .iter()
                .filter(|event| event.payload["moduleRunId"] == known.id
                    && event.payload["currentSet"] == true)
                .count(),
            0
        );
    }
}

#[tokio::test]
async fn partial_staging_reports_omitted_inputs_and_only_counts_successful_worker_batches() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("one/Known.txt"), Seed::small("two/Known.txt")],
        1024 * 1024,
        1,
    );
    prior_known_count(&fixture, 2).await;
    fs::write(
        Path::new(&fixture.source.canonical_path).join("two/Known.txt"),
        b"changed-size",
    )
    .unwrap();
    let run = start(&fixture, &[KNOWN]).await;
    assert_eq!(
        terminal(&fixture, run["job"]["id"].as_str().unwrap())
            .await
            .status,
        "complete"
    );
    let known = known_run(&fixture, &run);
    assert_eq!(known.status, "complete");
    assert_eq!((known.processed, known.artifact_count), (1, 1));
    assert!(known.warning_count > 0);
    assert!(
        known.message.contains("1 successful worker batches"),
        "{}",
        known.message
    );
    assert!(
        known.message.contains("omitted 1 selected inputs"),
        "{}",
        known.message
    );
    let job = fixture
        .state
        .control
        .get_job("CASE", "SOURCE", &known.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(job.total, Some(2));
    assert_visible_generation(&fixture, 1, "new");
    assert_eq!(
        events(&fixture)
            .iter()
            .filter(|event| event["role"] == "known" && event["event"] == "start")
            .count(),
        1
    );
}

#[tokio::test]
async fn deferred_unstageable_inputs_remain_pending_and_retry_once_without_duplicate_totals() {
    for early_success in [false, true] {
        let mut seeds = vec![Seed::small("Archive.bin"), Seed::small("retry/Known.txt")];
        if early_success {
            seeds.push(Seed::small("ready/Known.txt"));
        }
        let fixture = fixture("directory", seeds, 1024 * 1024, 1000);
        prior_known_count(&fixture, if early_success { 2 } else { 1 }).await;
        let retry = Path::new(&fixture.source.canonical_path).join("retry/Known.txt");
        if early_success {
            fs::write(&retry, b"changed-size").unwrap();
        } else {
            fs::remove_file(&retry).unwrap();
        }
        let run = start(&fixture, &[KNOWN, TYPE, PRODUCER]).await;
        wait_for(|| {
            events(&fixture)
                .iter()
                .any(|event| event["role"] == "type" && event["event"] == "start")
        })
        .await;
        wait_for(|| {
            let known = known_run(&fixture, &run);
            fixture
                .state
                .control
                .get_job("CASE", "SOURCE", &known.job_id)
                .unwrap()
                .unwrap()
                .phase
                == "waiting-upstream"
        })
        .await;
        let known = known_run(&fixture, &run);
        assert_eq!(known.status, "running");
        assert_eq!(known.processed, u64::from(early_success));
        let job = fixture
            .state
            .control
            .get_job("CASE", "SOURCE", &known.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(job.phase, "waiting-upstream");
        assert_visible_generation(&fixture, if early_success { 2 } else { 1 }, "old");
        fs::write(&retry, b"x").unwrap();
        fs::write(fixture.base.join("release-type"), b"release").unwrap();
        let parent = terminal(&fixture, run["job"]["id"].as_str().unwrap()).await;
        assert_eq!(parent.status, "complete", "{}", parent.message);
        assert!(
            parent.message.contains(if early_success {
                "processed 7 inputs"
            } else {
                "processed 5 inputs"
            }),
            "{}",
            parent.message
        );
        assert_eq!(
            selected_run(&fixture, &run, TYPE).processed,
            if early_success { 3 } else { 2 }
        );
        assert_eq!(selected_run(&fixture, &run, PRODUCER).processed, 1);
        let classified = events(&fixture)
            .into_iter()
            .filter(|event| event["role"] == "type" && event["event"] == "input")
            .collect::<Vec<_>>();
        assert_eq!(
            classified
                .iter()
                .filter(|input| input["source_path"]
                    .as_str()
                    .unwrap()
                    .starts_with("$Derived/"))
                .count(),
            1
        );
        assert_eq!(
            classified
                .iter()
                .map(|input| input["input_id"].as_str().unwrap())
                .collect::<std::collections::HashSet<_>>()
                .len(),
            classified.len()
        );
        let known = known_run(&fixture, &run);
        let expected = if early_success { 3 } else { 2 };
        assert_eq!(known.status, "complete");
        assert_eq!(known.processed, expected);
        assert_eq!(known.artifact_count, expected);
        assert!(
            known.message.contains("omitted 0 selected inputs"),
            "{}",
            known.message
        );
        let job = fixture
            .state
            .control
            .get_job("CASE", "SOURCE", &known.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(job.total, Some(expected));
        assert_visible_generation(&fixture, expected as usize, "new");
        let recorded = events(&fixture);
        let inputs = recorded
            .iter()
            .filter(|event| event["role"] == "known" && event["event"] == "input")
            .collect::<Vec<_>>();
        assert_eq!(inputs.len(), expected as usize);
        assert_eq!(
            inputs
                .iter()
                .filter(|input| input["source_path"] == "retry/Known.txt")
                .count(),
            1
        );
        if early_success {
            assert_eq!(
                inputs
                    .iter()
                    .filter(|input| input["source_path"] == "ready/Known.txt")
                    .count(),
                1
            );
        } else {
            // The empty early staging attempt consumed ordinal zero, but did
            // not become a successful worker or suppress the final retry.
            assert!(
                inputs
                    .iter()
                    .all(|input| input["run_id"].as_str().unwrap().ends_with("batch-000001"))
            );
        }
        assert_eq!(
            fixture
                .state
                .control
                .events_after("CASE", 0, 5000)
                .unwrap()
                .iter()
                .filter(|event| event.payload["moduleRunId"] == known.id
                    && event.payload["currentSet"] == true)
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn deferred_zero_success_remains_skipped_and_preserves_previous_artifacts() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("Archive.bin"), Seed::small("Known.txt")],
        1024 * 1024,
        1000,
    );
    prior_known(&fixture).await;
    fs::remove_file(Path::new(&fixture.source.canonical_path).join("Known.txt")).unwrap();
    fs::write(fixture.base.join("unmatched-child"), b"other child").unwrap();
    let run = start(&fixture, &[KNOWN, TYPE, PRODUCER]).await;
    wait_for(|| {
        events(&fixture)
            .iter()
            .any(|event| event["role"] == "type" && event["event"] == "start")
    })
    .await;
    wait_for(|| {
        let known = known_run(&fixture, &run);
        fixture
            .state
            .control
            .get_job("CASE", "SOURCE", &known.job_id)
            .unwrap()
            .unwrap()
            .phase
            == "waiting-upstream"
    })
    .await;
    let known = known_run(&fixture, &run);
    assert_eq!(known.status, "running");
    assert_eq!(known.processed, 0);
    assert_visible_generation(&fixture, 1, "old");
    fs::write(fixture.base.join("release-type"), b"release").unwrap();
    terminal(&fixture, run["job"]["id"].as_str().unwrap()).await;
    let known = known_run(&fixture, &run);
    assert_eq!(known.status, "skipped");
    assert_eq!((known.processed, known.artifact_count), (0, 0));
    assert!(
        known.message.contains("omitted 1 selected inputs"),
        "{}",
        known.message
    );
    let job = fixture
        .state
        .control
        .get_job("CASE", "SOURCE", &known.job_id)
        .unwrap()
        .unwrap();
    assert_eq!(job.total, Some(1));
    assert_visible_generation(&fixture, 1, "old");
    assert!(
        !events(&fixture)
            .iter()
            .any(|event| event["role"] == "known")
    );
    assert_eq!(
        fixture
            .state
            .control
            .events_after("CASE", 0, 5000)
            .unwrap()
            .iter()
            .filter(|event| event.payload["moduleRunId"] == known.id
                && event.payload["currentSet"] == true)
            .count(),
        0
    );
}

#[tokio::test]
async fn oversized_early_lane_is_deferred_without_truncating_matching_inputs() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("one/Known.txt"), Seed::small("two/Known.txt")],
        1024 * 1024,
        1,
    );
    fs::write(fixture.base.join("block-type"), b"block").unwrap();
    let run = start(&fixture, &[KNOWN, TYPE]).await;
    wait_for(|| {
        events(&fixture)
            .iter()
            .any(|event| event["role"] == "type" && event["event"] == "start")
    })
    .await;
    assert_eq!(known_run(&fixture, &run).status, "queued");
    assert!(
        !events(&fixture)
            .iter()
            .any(|event| event["role"] == "known")
    );
    fs::write(fixture.base.join("release-type"), b"release").unwrap();
    assert_eq!(
        terminal(&fixture, run["job"]["id"].as_str().unwrap())
            .await
            .status,
        "complete"
    );
    assert_eq!(known_run(&fixture, &run).processed, 2);
    assert_eq!(
        events(&fixture)
            .iter()
            .filter(|event| event["role"] == "known" && event["event"] == "input")
            .count(),
        2
    );
}

#[tokio::test]
async fn mixed_path_or_mime_selectors_wait_for_projection_without_losing_mime_only_matches() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("Known.txt"), Seed::small("unrelated.bin")],
        1024 * 1024,
        1000,
    );
    fs::write(fixture.base.join("block-type"), b"block").unwrap();
    let run = start(&fixture, &[MIXED, TYPE]).await;
    wait_for(|| {
        events(&fixture)
            .iter()
            .any(|event| event["role"] == "type" && event["event"] == "start")
    })
    .await;
    assert!(
        !events(&fixture)
            .iter()
            .any(|event| event["role"] == "mixed")
    );
    fs::write(fixture.base.join("release-type"), b"release").unwrap();
    assert_eq!(
        terminal(&fixture, run["job"]["id"].as_str().unwrap())
            .await
            .status,
        "complete"
    );
    let inputs = events(&fixture)
        .into_iter()
        .filter(|event| event["role"] == "mixed" && event["event"] == "input")
        .collect::<Vec<_>>();
    assert_eq!(inputs.len(), 2);
    assert!(
        inputs
            .iter()
            .any(|input| input["source_path"] == "unrelated.bin")
    );
}

#[tokio::test]
async fn failed_late_delta_retains_previous_current_artifacts_and_never_retries() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("Archive.bin"), Seed::small("Known.txt")],
        1024 * 1024,
        1000,
    );
    prior_known(&fixture).await;
    fs::write(fixture.base.join("fail-known-derived"), b"fail").unwrap();
    let run = start(&fixture, &[KNOWN, TYPE, PRODUCER]).await;
    wait_for(|| {
        events(&fixture)
            .iter()
            .any(|event| event["role"] == "type" && event["event"] == "start")
    })
    .await;
    fs::write(fixture.base.join("release-type"), b"release").unwrap();
    assert_eq!(
        terminal(&fixture, run["job"]["id"].as_str().unwrap())
            .await
            .status,
        "failed"
    );
    assert_eq!(known_run(&fixture, &run).status, "failed");
    assert_visible_generation(&fixture, 1, "old");
    assert_eq!(
        events(&fixture)
            .iter()
            .filter(|event| event["role"] == "known" && event["event"] == "input")
            .count(),
        2
    );
    assert_eq!(
        fixture
            .state
            .control
            .get_source("CASE", "SOURCE")
            .unwrap()
            .unwrap()
            .status,
        "ready"
    );
}

#[tokio::test]
async fn failed_early_run_is_never_retried_or_promoted_after_derived_production() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("Archive.bin"), Seed::small("Known.txt")],
        1024 * 1024,
        1000,
    );
    prior_known(&fixture).await;
    fs::write(fixture.base.join("fail-known-original"), b"fail").unwrap();
    let run = start(&fixture, &[KNOWN, TYPE, PRODUCER]).await;
    wait_for(|| {
        events(&fixture)
            .iter()
            .any(|event| event["role"] == "type" && event["event"] == "start")
    })
    .await;
    wait_for(|| known_run(&fixture, &run).status == "failed").await;
    assert_eq!(known_run(&fixture, &run).status, "failed");
    fs::write(fixture.base.join("release-type"), b"release").unwrap();
    assert_eq!(
        terminal(&fixture, run["job"]["id"].as_str().unwrap())
            .await
            .status,
        "failed"
    );
    assert_eq!(known_run(&fixture, &run).status, "failed");
    assert_eq!(
        events(&fixture)
            .iter()
            .filter(|event| event["role"] == "known" && event["event"] == "input")
            .count(),
        1
    );
    let artifacts = visible_known(&fixture);
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].details["attributes"]["generation"], "old");
}

#[tokio::test]
async fn cancellation_while_waiting_upstream_retains_previous_current_artifacts() {
    let fixture = fixture(
        "directory",
        vec![Seed::small("Archive.bin"), Seed::small("Known.txt")],
        1024 * 1024,
        1000,
    );
    prior_known(&fixture).await;
    let run = start(&fixture, &[KNOWN, TYPE, PRODUCER]).await;
    wait_for(|| {
        events(&fixture)
            .iter()
            .any(|event| event["role"] == "type" && event["event"] == "start")
    })
    .await;
    wait_for(|| {
        let known = known_run(&fixture, &run);
        fixture
            .state
            .control
            .get_job("CASE", "SOURCE", &known.job_id)
            .unwrap()
            .unwrap()
            .phase
            == "waiting-upstream"
    })
    .await;
    let parent_id = run["job"]["id"].as_str().unwrap();
    assert!(fixture.state.ingest.request_analysis_cancel(parent_id));
    assert_eq!(terminal(&fixture, parent_id).await.status, "cancelled");
    assert_eq!(known_run(&fixture, &run).status, "cancelled");
    assert_visible_generation(&fixture, 1, "old");
    let source = fixture
        .state
        .control
        .get_source("CASE", "SOURCE")
        .unwrap()
        .unwrap();
    assert_eq!(source.status, "ready");
    assert_eq!(source.canonical_path, fixture.source.canonical_path);
}

#[tokio::test]
async fn image_prefixes_preserve_logical_sizes_skip_companions_and_bound_derived_reads() {
    let logical_size = 8 * 1024 * 1024 * 1024_u64;
    let fixture = fixture(
        "disk-image",
        vec![
            Seed {
                name: "History".into(),
                size: logical_size,
                derived: false,
            },
            Seed {
                name: "SOFTWARE".into(),
                size: logical_size,
                derived: false,
            },
            Seed {
                name: "owned.bin".into(),
                size: logical_size,
                derived: true,
            },
        ],
        1024 * 1024,
        10000,
    );
    let run = start(&fixture, &[TYPE]).await;
    let parent = terminal(&fixture, run["job"]["id"].as_str().unwrap()).await;
    assert_eq!(parent.status, "complete", "{}", parent.message);
    let inputs = events(&fixture)
        .into_iter()
        .filter(|event| event["role"] == "type" && event["event"] == "input")
        .collect::<Vec<_>>();
    assert_eq!(inputs.len(), 3);
    for input in &inputs {
        assert_eq!(input["logical_size"], logical_size);
        assert_eq!(input["size"], 1024 * 1024);
        assert_eq!(input["companions"], 0);
        assert_eq!(
            input["materialization"],
            json!({"kind":"prefix","offset":0,"length":1024*1024,"logical_size":logical_size})
        );
    }
    assert_eq!(
        events(&fixture)
            .iter()
            .filter(|event| event["role"] == "icat")
            .count(),
        2
    );
    let query: ArtifactQuery = serde_json::from_value(json!({})).unwrap();
    let artifacts = fixture
        .state
        .analytics
        .list_artifacts("CASE", &query)
        .unwrap();
    assert_eq!(artifacts.total, 3);
    assert!(
        artifacts
            .items
            .iter()
            .all(|artifact| artifact.details["attributes"]["file_size"] == logical_size)
    );

    let vault = start(&fixture, &[VAULT]).await;
    assert_eq!(
        terminal(&fixture, vault["job"]["id"].as_str().unwrap())
            .await
            .status,
        "complete"
    );
    let vault_inputs = events(&fixture)
        .into_iter()
        .filter(|event| event["role"] == "vault" && event["event"] == "input")
        .collect::<Vec<_>>();
    assert_eq!(vault_inputs.len(), 1);
    assert_eq!(vault_inputs[0]["size"], 64 * 1024);
    assert_eq!(vault_inputs[0]["logical_size"], logical_size);
    assert_eq!(vault_inputs[0]["companions"], 0);
}

#[tokio::test]
async fn sparse_directory_originals_and_owned_backings_use_exact_prefixes_without_geometry_changes()
{
    let logical_size = 2 * 1024 * 1024 * 1024_u64 + 17;
    let fixture = fixture(
        "directory",
        vec![
            Seed {
                name: "SOFTWARE".into(),
                size: logical_size,
                derived: false,
            },
            Seed {
                name: "owned.bin".into(),
                size: logical_size,
                derived: true,
            },
        ],
        1024 * 1024,
        10000,
    );
    let original = Path::new(&fixture.source.canonical_path).join("SOFTWARE");
    let before = fs::metadata(&original).unwrap();
    let geometry = |metadata: &fs::Metadata| {
        (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
        )
    };
    for (id, role, length, count) in [
        (TYPE, "type", 1024 * 1024, 2),
        (VAULT, "vault", 64 * 1024, 1),
    ] {
        let run = start(&fixture, &[id]).await;
        let parent = terminal(&fixture, run["job"]["id"].as_str().unwrap()).await;
        assert_eq!(parent.status, "complete", "{}", parent.message);
        let inputs = events(&fixture)
            .into_iter()
            .filter(|event| event["role"] == role && event["event"] == "input")
            .collect::<Vec<_>>();
        assert_eq!(inputs.len(), count);
        for input in inputs {
            assert_eq!(input["size"], length);
            assert_eq!(input["logical_size"], logical_size);
            assert_eq!(input["companions"], 0);
            assert_eq!(
                input["materialization"],
                json!({"kind":"prefix","offset":0,"length":length,"logical_size":logical_size})
            );
        }
    }
    assert_eq!(
        geometry(&fs::metadata(&original).unwrap()),
        geometry(&before)
    );
    assert_eq!(
        fixture
            .state
            .analytics
            .get_file("CASE", "file-0")
            .unwrap()
            .unwrap()
            .size,
        Some(logical_size)
    );
    assert_eq!(
        fixture
            .state
            .analytics
            .get_file("CASE", "file-1")
            .unwrap()
            .unwrap()
            .size,
        Some(logical_size)
    );
    assert!(!events(&fixture).iter().any(|event| event["role"] == "icat"));
    let source = fixture
        .state
        .control
        .get_source("CASE", "SOURCE")
        .unwrap()
        .unwrap();
    assert_eq!(source.canonical_path, fixture.source.canonical_path);
    assert_eq!(source.file_count, 2);
}

#[tokio::test]
async fn directory_prefix_materialization_rejects_changed_full_geometry_and_keeps_prior_results() {
    for (id, role) in [(TYPE, "type"), (VAULT, "vault")] {
        let fixture = fixture(
            "directory",
            vec![Seed::small("SOFTWARE")],
            1024 * 1024,
            1000,
        );
        let prior = start(&fixture, &[id]).await;
        assert_eq!(
            terminal(&fixture, prior["job"]["id"].as_str().unwrap())
                .await
                .status,
            "complete"
        );
        fs::write(
            Path::new(&fixture.source.canonical_path).join("SOFTWARE"),
            b"changed geometry",
        )
        .unwrap();
        let run = start(&fixture, &[id]).await;
        terminal(&fixture, run["job"]["id"].as_str().unwrap()).await;
        let run_id = run["techniqueRuns"][0]["id"].as_str().unwrap();
        let runs = fixture
            .state
            .control
            .list_module_runs("CASE", "SOURCE")
            .unwrap();
        let current = runs.iter().find(|module| module.id == run_id).unwrap();
        assert_eq!(current.status, "skipped");
        assert_eq!((current.processed, current.artifact_count), (0, 0));
        assert!(current.message.contains("omitted 1 selected inputs"));
        assert_eq!(
            events(&fixture)
                .iter()
                .filter(|event| event["role"] == role && event["event"] == "input")
                .count(),
            1
        );
        let query: ArtifactQuery = serde_json::from_value(json!({})).unwrap();
        let visible = fixture
            .state
            .analytics
            .list_artifacts("CASE", &query)
            .unwrap();
        assert_eq!(visible.total, 1);
        assert_eq!(
            visible.items[0].provenance["moduleRunId"],
            prior["techniqueRuns"][0]["id"]
        );
        assert!(!events(&fixture).iter().any(|event| event["role"] == "icat"));
    }
}

#[tokio::test]
async fn image_type_batches_start_at_256_inputs_without_dropping_the_remainder() {
    let seeds = (0..257)
        .map(|index| Seed::small(&format!("file-{index:03}.bin")))
        .collect();
    let fixture = fixture("disk-image", seeds, 1024 * 1024, 10000);
    let run = start(&fixture, &[TYPE]).await;
    assert_eq!(
        terminal(&fixture, run["job"]["id"].as_str().unwrap())
            .await
            .status,
        "complete"
    );
    let batches = events(&fixture)
        .into_iter()
        .filter(|event| event["role"] == "type" && event["event"] == "finish")
        .collect::<Vec<_>>();
    assert_eq!(batches.len(), 2);
    assert_eq!(batches[0]["inputs"], 256);
    assert_eq!(batches[1]["inputs"], 1);
    let run_id = run["techniqueRuns"][0]["id"].as_str().unwrap();
    let runs = fixture
        .state
        .control
        .list_module_runs("CASE", "SOURCE")
        .unwrap();
    assert_eq!(
        runs.iter().find(|run| run.id == run_id).unwrap().processed,
        257
    );
}

#[tokio::test]
async fn exact_chat_modules_split_directory_and_image_inputs_without_companion_reads() {
    for kind in ["directory", "disk-image"] {
        let mut seeds = vec![Seed::small("History"), Seed::small("SOFTWARE")];
        seeds.extend((2..17).map(|index| Seed::small(&format!("file-{index:03}.bin"))));
        let fixture = fixture(kind, seeds, 64 * 1024 * 1024, 1000);
        for name in ["slack", "signal", "telegram", "discord", "teams"] {
            let id = format!("org.martyrdom.chat.{name}");
            let role = format!("chat-{name}");
            let run = start(&fixture, &[&id]).await;
            let parent = terminal(&fixture, run["job"]["id"].as_str().unwrap()).await;
            assert_eq!(parent.status, "complete", "{kind} {id}: {}", parent.message);
            let recorded = events(&fixture);
            let inputs = recorded
                .iter()
                .filter(|event| event["role"] == role && event["event"] == "input")
                .collect::<Vec<_>>();
            assert_eq!(inputs.len(), 17, "{kind} {id}");
            assert!(inputs.iter().all(|input| input["companions"] == 0));
            let batches = recorded
                .iter()
                .filter(|event| event["role"] == role && event["event"] == "finish")
                .collect::<Vec<_>>();
            assert_eq!(batches.len(), 2, "{kind} {id}");
            assert_eq!(batches[0]["inputs"], 16);
            assert_eq!(batches[1]["inputs"], 1);
            assert!(!recorded.iter().any(|event| {
                event["role"] == "icat"
                    && matches!(event["address"].as_str(), Some("1090-128-4" | "1091-128-4"))
            }));
        }
    }
}

#[tokio::test]
async fn staging_progress_and_per_input_cancellation_do_not_claim_parsed_inputs() {
    let seeds = (0..257)
        .map(|index| Seed::small(&format!("file-{index:03}.bin")))
        .collect();
    let fixture = fixture("disk-image", seeds, 1024 * 1024, 10000);
    fs::write(fixture.base.join("slow-icat"), b"slow").unwrap();
    let run = start(&fixture, &[TYPE]).await;
    let child = run["techniqueRuns"][0]["jobId"].as_str().unwrap();
    wait_for(|| {
        fixture
            .state
            .control
            .get_job("CASE", "SOURCE", child)
            .unwrap()
            .is_some_and(|job| job.phase == "staging" && job.message.contains("examined"))
    })
    .await;
    let job = fixture
        .state
        .control
        .get_job("CASE", "SOURCE", child)
        .unwrap()
        .unwrap();
    assert_eq!(job.processed, 0);
    assert!(job.message.contains("not yet parsed"));
    let parent_id = run["job"]["id"].as_str().unwrap();
    assert!(fixture.state.ingest.request_analysis_cancel(parent_id));
    assert_eq!(terminal(&fixture, parent_id).await.status, "cancelled");
    assert!(
        events(&fixture)
            .iter()
            .filter(|event| event["role"] == "icat")
            .count()
            < 257
    );
    assert!(!events(&fixture).iter().any(|event| event["role"] == "type"));
}
