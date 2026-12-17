//! Disposable indexed browser-profile fixture for native GUI acceptance.
//!
//! Usage: cargo run --offline --no-default-features --example seed_native_web_tree -- /absolute/empty/workspace
//! The synthetic records are NOT original evidence and must never be used to
//! validate a content reader, acquisition, or real browser parser.
use std::{env, error::Error, io, path::PathBuf};

use martyrdom_api::{
    AppState, Config,
    models::{
        ArtifactBatch, ArtifactQuery, ArtifactRecord, CaseRecord, DataSourceRecord, FileBatch,
        FileQuery, FileRecord,
    },
};
use serde_json::json;

const DATE: &str = "2026-01-01T00:00:00Z";
const CASE: &str = "native-web-tree-fixture";
const SOURCE_A: &str = "native-browser-source-a";
const SOURCE_B: &str = "native-browser-source-b";
const DEFAULT: &str = "Users/Alice/AppData/Local/Google/Chrome/User Data/Default";
const PROFILE_TWO: &str = "Users/Alice/AppData/Local/Google/Chrome/User Data/Profile 2";

fn source(id: &str, label: &str, files: u64, artifacts: u64) -> DataSourceRecord {
    DataSourceRecord {
        id: id.into(),
        case_id: CASE.into(),
        name: label.into(),
        path: "synthetic://indexed-browser-fixture-not-original-evidence".into(),
        canonical_path: "synthetic://indexed-browser-fixture-not-original-evidence".into(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: files,
        artifact_count: artifacts,
        technique_ids: vec![],
        error: None,
        created_at: DATE.into(),
        updated_at: DATE.into(),
    }
}

fn file(id: &str, source_id: &str, path: &str) -> FileRecord {
    let name = path.rsplit('/').next().unwrap_or(path);
    FileRecord {
        id: id.into(),
        case_id: CASE.into(),
        data_source_id: source_id.into(),
        parent_id: None,
        name: name.into(),
        path: path.into(),
        extension: String::new(),
        mime_type: "application/octet-stream".into(),
        acquisition_mime_type: "application/octet-stream".into(),
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: Some(8),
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
    }
}

fn artifact(id: &str, source_id: &str, kind: &str, path: &str) -> ArtifactRecord {
    ArtifactRecord {
        id: id.into(),
        case_id: CASE.into(),
        data_source_id: source_id.into(),
        file_id: None,
        artifact_type: kind.into(),
        title: id.into(),
        value: "synthetic indexed browser record".into(),
        source: path.into(),
        timestamp: Some(DATE.into()),
        domain: None,
        details: json!({"attributes": {"source_path": path}}),
        parser_id: "synthetic.browser.fixture".into(),
        parser_version: "0.1.0".into(),
        provenance: json!({"sourcePath": path}),
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args_os().collect();
    let verify_only = arguments.len() == 3 && arguments[1].to_str() == Some("--check");
    let workspace = arguments
        .last()
        .map(PathBuf::from)
        .ok_or("provide exactly one absolute, empty disposable workspace path")?;
    if !(arguments.len() == 2 || verify_only) || !workspace.is_absolute() {
        return Err("provide exactly one absolute, empty disposable workspace path".into());
    }
    if verify_only {
        if !workspace.is_dir() {
            return Err("fixture verification requires an existing disposable workspace".into());
        }
        let state = AppState::bootstrap(Config::for_data_dir(workspace))?;
        verify_workspace(&state)?;
        println!("Verified synthetic indexed browser profiles in {CASE}");
        return Ok(());
    }
    if workspace.exists() && (!workspace.is_dir() || workspace.read_dir()?.next().is_some()) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "workspace is not empty").into());
    }

    let state = AppState::bootstrap(Config::for_data_dir(workspace))?;
    state.control.create_case(&CaseRecord {
        id: CASE.into(),
        name: "Synthetic indexed browser profiles".into(),
        number: String::new(),
        examiner: String::new(),
        description: "Disposable browser tree projection; not original evidence".into(),
        status: "open".into(),
        created_at: DATE.into(),
        updated_at: DATE.into(),
        data_source_count: 2,
    })?;
    state
        .control
        .create_source(&source(SOURCE_A, "Alice browser source", 3, 3))?;
    state
        .control
        .create_source(&source(SOURCE_B, "Bob browser source", 1, 1))?;

    for (source_id, files, artifacts) in [
        (
            SOURCE_A,
            vec![
                file(
                    "alice-default-history",
                    SOURCE_A,
                    &format!("{DEFAULT}/History"),
                ),
                file(
                    "alice-default-bookmarks",
                    SOURCE_A,
                    &format!("{DEFAULT}/Bookmarks"),
                ),
                file(
                    "alice-profile-two-history",
                    SOURCE_A,
                    &format!("{PROFILE_TWO}/History"),
                ),
            ],
            vec![
                artifact(
                    "alice-history-one",
                    SOURCE_A,
                    "web.history",
                    &format!("{DEFAULT}/History"),
                ),
                artifact(
                    "alice-history-two",
                    SOURCE_A,
                    "web.history",
                    &format!("{DEFAULT}/History"),
                ),
                artifact(
                    "alice-bookmark",
                    SOURCE_A,
                    "web.bookmark",
                    &format!("{DEFAULT}/Bookmarks"),
                ),
            ],
        ),
        (
            SOURCE_B,
            vec![file(
                "bob-default-history",
                SOURCE_B,
                &format!("{DEFAULT}/History"),
            )],
            vec![artifact(
                "bob-history",
                SOURCE_B,
                "web.history",
                &format!("{DEFAULT}/History"),
            )],
        ),
    ] {
        let mut files = files;
        let mut artifacts = artifacts;
        if env::var_os("MARTYRDOM_FIXTURE_INVESTIGATION").is_some() {
            for (n, a) in artifacts.iter_mut().enumerate() {
                a.file_id = Some(files[n].id.clone());
                files[n].hash = Some("ac".repeat(32));
                if source_id == SOURCE_A && n < 2 {
                    a.artifact_type = "chat.message".into();
                    a.title = format!("Fixture message {}", n + 1);
                    a.details = json!({"attributes":{"conversation_id":"sample-thread", "platform":"demo", "sender_id":"synthetic-alice", "text": if n == 0 {"Meet at noon"} else {"Bring the map"}}});
                } else {
                    a.artifact_type = "image.perceptual_hash".into();
                    a.title = format!("Image {source_id}");
                    a.details = json!({"attributes":{"algorithm":"triangle-gray-dct32-v1","phash":if n == 0 {"123456789abcdef0"} else {"123456789abcdef1"},"ahash":"ffaa00ff00ff00ff","dhash":"1111222233334444"}});
                }
            }
        } else if env::var_os("MARTYRDOM_FIXTURE_LINKS").is_some() {
            for (n, a) in artifacts.iter_mut().enumerate() {
                a.artifact_type = "web.download".into();
                a.parser_id = if source_id == SOURCE_B { "synthetic.future" } else { ["chromium", "firefox", "safari"][n] }.into();
                a.details = json!({"attributes":{"url":"https://example.test/demo", "target_path":files[n].path, "url_chain":["https://example.test/start","https://example.test/demo"]}});
                files[n].hash = Some("ab".repeat(32));
            }
        }
        state.analytics.append_file_batch(&FileBatch {
            case_id: CASE.into(),
            source_id: source_id.into(),
            rows: files,
            batch_sequence: 1,
        })?;
        state.analytics.append_artifact_batch(&ArtifactBatch {
            case_id: CASE.into(),
            source_id: source_id.into(),
            rows: artifacts,
            batch_sequence: 2,
            module_run_id: None,
            technique_id: None,
        })?;
    }

    // Assert the projection and the exact queries used by the browser's two
    // distinct navigation routes before offering this workspace to the GUI.
    if env::var_os("MARTYRDOM_FIXTURE_LINKS").is_none()
        && env::var_os("MARTYRDOM_FIXTURE_INVESTIGATION").is_none()
    {
        verify_workspace(&state)?;
    }
    drop(state);
    println!(
        "Seeded synthetic indexed browser profiles in {CASE}, sources {SOURCE_A} and {SOURCE_B}"
    );
    Ok(())
}

fn verify_workspace(state: &AppState) -> Result<(), Box<dyn Error>> {
    let sources = state.control.list_sources(CASE)?;
    if sources.len() != 2
        || !sources.iter().any(|source| {
            source.id == SOURCE_A && source.file_count == 3 && source.artifact_count == 3
        })
        || !sources.iter().any(|source| {
            source.id == SOURCE_B && source.file_count == 1 && source.artifact_count == 1
        })
    {
        return Err("browser fixture source index changed".into());
    }
    let tree = state.analytics.web_artifact_tree(CASE, &sources)?;
    let alice_default = tree
        .profiles
        .iter()
        .find(|profile| profile.data_source_id == SOURCE_A && profile.profile_path == DEFAULT)
        .ok_or("Alice's Default profile was not projected")?;
    if alice_default.artifact_count != 3 || alice_default.evidence_count != 2 {
        return Err("unexpected Alice Default profile counts".into());
    }
    if !tree
        .profiles
        .iter()
        .any(|profile| profile.data_source_id == SOURCE_A && profile.profile_path == PROFILE_TWO)
        || !tree
            .profiles
            .iter()
            .any(|profile| profile.data_source_id == SOURCE_B && profile.profile_path == DEFAULT)
    {
        return Err("source/profile separation was not projected".into());
    }
    let history = state.analytics.list_artifacts(
        CASE,
        &ArtifactQuery {
            data_source_id: Some(SOURCE_A.into()),
            artifact_type: Some("web.history".into()),
            profile_path: Some(DEFAULT.into()),
            ..Default::default()
        },
    )?;
    let evidence = state.analytics.list_files(
        CASE,
        &FileQuery {
            data_source_id: Some(SOURCE_A.into()),
            path_prefix: Some(DEFAULT.into()),
            web_category: Some("history".into()),
            ..Default::default()
        },
    )?;
    if history.total != 2 || evidence.total != 1 {
        return Err("browser navigation queries did not match projected counts".into());
    }
    Ok(())
}
