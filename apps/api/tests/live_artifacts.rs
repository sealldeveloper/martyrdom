//! Real coordinator, disposable directory source and gated protocol worker only.
#![cfg(all(unix, feature = "http"))]

use std::{collections::HashSet, fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{AppState, Config, router};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::time::{sleep, timeout};
use tower::ServiceExt;

const TECHNIQUE: &str = "org.martyrdom.test.live";

fn coordinator(root: &Path) -> Router {
    let techniques = root.join("techniques");
    let package = techniques.join("live");
    let bin = root.join("bin");
    fs::create_dir_all(&package).unwrap();
    fs::create_dir(&bin).unwrap();
    fs::write(
        package.join("technique.json"),
        json!({
            "protocol":"martyrdom.plugin/v1", "id":TECHNIQUE, "name":"Live fixture",
            "version":"0.1.0", "license":"Apache-2.0", "executable":["fixture-live"],
            "mode":"file", "selectors":[{"basename":"seed.txt"}], "outputs":["test.live"],
            "network":false, "limits":{"memoryMb":64,"timeoutSeconds":60,"maxOutputMb":16}
        })
        .to_string(),
    )
    .unwrap();
    let worker = bin.join("fixture-live");
    fs::write(
        &worker,
        r#"#!/usr/bin/python3
import json, sys, time
from pathlib import Path
root = Path(__file__).resolve().parent.parent

def emit(**frame):
    print(json.dumps(frame), flush=True)

for line in sys.stdin:
    message = json.loads(line)
    if message['type'] == 'start':
        emit(type='ready', plugin_version='0.1.0')
    elif message['type'] == 'input':
        for i in range(417):
            if i == 300:
                (root / 'paused').touch()
                deadline = time.monotonic() + 40
                while (root / 'hold').exists():
                    if time.monotonic() >= deadline:
                        raise RuntimeError('gate timed out')
                    time.sleep(0.01)
            emit(type='artifact', input_id=message['input_id'], artifact=dict(
                type='test.live', category='data', sensitivity='normal', provenance={},
                attributes=dict(title='Synthetic row %d' % i, ordinal=i)))
        emit(type='complete', input_id=message['input_id'], stats={})
    elif message['type'] == 'finish':
        break
"#,
    )
    .unwrap();
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = Config::for_data_dir(root.join("state"));
    config.technique_dev_root = Some(techniques);
    config.technique_bin_dir = Some(bin);
    // Three full commits before the gate; another full batch and a partial tail after.
    config.ingest_batch_rows = 100;
    router(AppState::bootstrap(config).unwrap())
}

async fn request(app: &Router, uri: &str, body: Option<Value>, expected: StatusCode) -> Value {
    let req = Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(uri)
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        expected,
        "{uri}: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

async fn get(app: &Router, uri: &str) -> Value {
    request(app, uri, None, StatusCode::OK).await
}

fn check_results(page: &Value, facets: &Value, count: usize) -> HashSet<String> {
    assert_eq!(page["total"], count);
    assert!(page["nextCursor"].is_null());
    let rows = page["items"].as_array().unwrap();
    assert_eq!(rows.len(), count);
    let mut ids = HashSet::new();
    let mut ordinals = Vec::new();
    for row in rows {
        assert_eq!(row["type"], "test.live");
        assert!(
            ids.insert(row["id"].as_str().unwrap().to_owned()),
            "duplicate artifact ID"
        );
        ordinals.push(row["details"]["attributes"]["ordinal"].as_u64().unwrap());
    }
    ordinals.sort_unstable();
    assert_eq!(ordinals, (0..count as u64).collect::<Vec<_>>());
    assert_eq!(facets["total"], count.to_string());
    assert_eq!(
        facets["observed"],
        json!([{"type":"test.live", "count":count.to_string()}])
    );
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_batches_are_visible_before_technique_completion_without_final_duplicates() {
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let evidence = root.join("evidence");
    fs::create_dir(&evidence).unwrap();
    fs::write(evidence.join("seed.txt"), b"synthetic input").unwrap();
    // TempDir cleanup also removes the hold on assertion failure.
    let hold = root.join("hold");
    fs::write(&hold, b"").unwrap();
    let app = coordinator(&root);
    let case = request(
        &app,
        "/cases",
        Some(json!({"name":"Synthetic live results"})),
        StatusCode::CREATED,
    )
    .await;
    let base = format!("/cases/{}", case["id"].as_str().unwrap());
    let source = request(&app, &format!("{base}/data-sources"), Some(json!({
        "name":"Synthetic directory", "kind":"directory", "path":evidence, "techniqueIds":[TECHNIQUE]
    })), StatusCode::ACCEPTED).await;
    let id = source["id"].as_str().unwrap();
    let runs = format!("{base}/data-sources/{id}/technique-runs");
    let listing = format!("{base}/artifacts?data_source_id={id}&limit=500");
    let facets = format!("{base}/artifact-facets?dataSourceId={id}");

    let live_ids = timeout(Duration::from_secs(30), async {
        while !root.join("paused").exists() {
            sleep(Duration::from_millis(25)).await;
        }
        // Flushing stdout does not imply the coordinator has consumed all frames.
        loop {
            let page = get(&app, &listing).await;
            let counts = get(&app, &facets).await;
            if page["total"] == 300 && counts["total"] == "300" {
                let ids = check_results(&page, &counts, 300);
                let active = get(&app, &runs).await;
                assert_eq!(active.as_array().unwrap().len(), 1);
                assert_eq!(active[0]["techniqueId"], TECHNIQUE);
                assert_eq!(active[0]["status"], "running");
                return ids;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("300 artifacts and matching facets must be visible while gated");

    fs::remove_file(hold).unwrap();
    timeout(Duration::from_secs(30), async {
        loop {
            let finished = get(&app, &runs).await;
            let jobs = get(&app, &format!("{base}/jobs")).await;
            let jobs = jobs.as_array().unwrap();
            if finished[0]["status"] == "complete"
                && jobs.len() == 2
                && jobs.iter().all(|job| job["status"] == "complete")
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("source and technique must complete after release");
    let final_ids = check_results(&get(&app, &listing).await, &get(&app, &facets).await, 417);
    assert!(
        live_ids.is_subset(&final_ids),
        "completion replaced live artifact IDs"
    );
}
