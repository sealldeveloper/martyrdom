//! Seed disposable *indexed* account evidence for the native GUI's X11 test.
//!
//! Usage: cargo run --offline --no-default-features --example seed_native_accounts -- [--secrets] /absolute/empty/workspace
//! Never point this at an existing workspace: this fixture must not be confused
//! with an acquisition or with evidence that can be re-read from original bytes.
use std::{env, error::Error, io, path::PathBuf};

use postmortem_api::{
    AppState, Config,
    models::{
        ArtifactBatch, ArtifactQuery, ArtifactRecord, CaseRecord, DataSourceRecord, FileBatch,
        FileRecord,
    },
};
use serde_json::json;

const DATE: &str = "2026-01-01T00:00:00Z";
const CASE: &str = "native-account-fixture";
const ALICE_SOURCE: &str = "native-account-source-a";
const BOB_SOURCE: &str = "native-account-source-b";

fn source(id: &str, name: &str, include_secret_uat: bool) -> DataSourceRecord {
    DataSourceRecord {
        id: id.into(),
        case_id: CASE.into(),
        name: name.into(),
        path: "synthetic://indexed-fixture-not-original-evidence".into(),
        canonical_path: "synthetic://indexed-fixture-not-original-evidence".into(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: u64::from(id == ALICE_SOURCE),
        artifact_count: if id == ALICE_SOURCE {
            if include_secret_uat { 6 } else { 3 }
        } else {
            1
        },
        technique_ids: vec!["org.postmortem.windows.accounts".into()],
        error: None,
        created_at: DATE.into(),
        updated_at: DATE.into(),
    }
}

fn account(source: &str, name: &str, id: &str) -> ArtifactRecord {
    ArtifactRecord {
        id: format!("{source}-{name}-artifact"),
        case_id: CASE.into(),
        data_source_id: source.into(),
        file_id: (source == ALICE_SOURCE && name == "alice").then(|| "sam-fixture-file".into()),
        artifact_type: "os.account".into(),
        title: name.into(),
        value: id.into(),
        source: "Windows/System32/config/SAM".into(),
        timestamp: Some(DATE.into()),
        domain: None,
        details: json!({"attributes": {
            "id": id,
            "sid": match name {
                "alice" => "S-1-5-21-1111111111-2222222222-3333333333-1001",
                "alex" => "S-1-5-21-1111111111-2222222222-3333333333-1002",
                "bob" => "S-1-5-21-4444444444-5555555555-6666666666-1001",
                _ => "S-1-0-0",
            },
            "username": name, "account_type": "user",
            "rid": 9_007_199_254_740_993_u64,
            "status": "active", "enabled": true
        }}),
        parser_id: "org.postmortem.windows.accounts".into(),
        parser_version: "0.1.0".into(),
        provenance: json!({
            "source": "SAM", "sourcePath": "Windows/System32/config/SAM",
            "format": "windows-registry-hive",
            "locator": "registry:SAM\\Domains\\Account\\Users\\000003E9 value Some(\"V\")",
            "sourceObjectId": "9007199254740993"
        }),
    }
}

fn credential(source: &str, account_id: &str, sid: &str) -> ArtifactRecord {
    ArtifactRecord {
        id: format!("{source}-alice-credential"),
        case_id: CASE.into(),
        data_source_id: source.into(),
        file_id: Some("sam-fixture-file".into()),
        artifact_type: "os.account_credential".into(),
        title: "Windows NT hash · recovered".into(),
        value: "windows_nt_hash · recovered".into(),
        source: "Windows/System32/config/SAM".into(),
        timestamp: Some(DATE.into()),
        domain: None,
        details: json!({
            "sensitivity":"secret",
            "attributes": {
                "account_id": account_id,
                "account_sid": sid,
                "username":"alice",
                "credential_kind":"windows_nt_hash",
                "state":"recovered",
                "method":"synthetic-gui-fixture",
                "nt_hash":"NTFIELDCANARY",
                "lm_hash":"LMFIELDCANARY",
                "secret_fields":["nt_hash", "lm_hash"]
            }
        }),
        parser_id: "org.postmortem.windows.account-secrets".into(),
        parser_version: "0.1.0".into(),
        provenance: json!({
            "source":"SAM", "sourcePath":"Windows/System32/config/SAM",
            "format":"windows-registry-hive",
            "locator":"registry:SAM\\Domains\\Account\\Users\\000003E9 value Some(\"V\")",
            "sourceObjectId":"9007199254740994"
        }),
    }
}

fn missing_credential() -> ArtifactRecord {
    ArtifactRecord {
        id: "native-account-source-a-alex-credential-missing".into(),
        case_id: CASE.into(),
        data_source_id: ALICE_SOURCE.into(),
        file_id: Some("sam-fixture-file".into()),
        artifact_type: "os.account_credential".into(),
        title: "Windows credential · unavailable".into(),
        value: "windows_nt_hash · not recovered".into(),
        source: "Windows/System32/config/SAM".into(),
        timestamp: Some(DATE.into()),
        domain: None,
        details: json!({
            "sensitivity":"secret",
            "attributes": {
                "account_id": "windows:sid:S-1-5-21-1111111111-2222222222-3333333333-1002",
                "account_sid": "S-1-5-21-1111111111-2222222222-3333333333-1002",
                "username":"alex",
                "credential_kind":"windows_nt_hash",
                "state":"not_recovered",
                "method":"synthetic-gui-fixture",
                "secret_fields":[]
            }
        }),
        parser_id: "org.postmortem.windows.account-secrets".into(),
        parser_version: "0.1.0".into(),
        provenance: json!({
            "source":"SAM", "sourcePath":"Windows/System32/config/SAM",
            "format":"windows-registry-hive",
            "locator":"fixture:missing-secret"
        }),
    }
}

fn system_secret() -> ArtifactRecord {
    ArtifactRecord {
        id: "native-system-secret".into(),
        case_id: CASE.into(),
        data_source_id: ALICE_SOURCE.into(),
        file_id: Some("sam-fixture-file".into()),
        artifact_type: "os.system_secret".into(),
        title: "Synthetic machine secret".into(),
        value: "machine-secret · recovered".into(),
        source: "Windows/System32/config/SECURITY".into(),
        timestamp: Some(DATE.into()),
        domain: None,
        details: json!({
            "sensitivity": "secret",
            "attributes": {
                "credential_kind": "machine-secret",
                "state": "recovered",
                "algorithm": "AES",
                "value": "SYSTEMFIELDCANARY",
                "secret_fields": ["value"]
            }
        }),
        parser_id: "org.postmortem.windows.account-secrets".into(),
        parser_version: "0.1.0".into(),
        provenance: json!({
            "source": "SECURITY",
            "sourcePath": "Windows/System32/config/SECURITY",
            "format": "windows-registry-hive",
            "locator": "registry:SECURITY\\Policy\\Secrets\\Synthetic\\CurrVal"
        }),
    }
}

fn app_credential() -> ArtifactRecord {
    ArtifactRecord {
        id: "native-app-credential".into(),
        case_id: CASE.into(),
        data_source_id: ALICE_SOURCE.into(),
        file_id: None,
        artifact_type: "app.credential".into(),
        title: "Synthetic Signal session".into(),
        value: "session-token · recovered".into(),
        source: "Signal/Local Storage/leveldb/000001.ldb".into(),
        timestamp: Some(DATE.into()),
        domain: None,
        details: json!({
            "sensitivity": "secret",
            "attributes": {
                "app": "signal",
                "credential_kind": "session-token",
                "state": "recovered",
                "source_store": "leveldb",
                "account_label": "Synthetic profile",
                "value": "APPFIELDCANARY",
                "oversized_value": "X".repeat(1_048_577),
                "secret_fields": ["value", "oversized_value"]
            }
        }),
        parser_id: "org.postmortem.chat.electron-secrets".into(),
        parser_version: "0.1.0".into(),
        provenance: json!({
            "source": "LevelDB",
            "sourcePath": "Signal/Local Storage/leveldb/000001.ldb",
            "format": "chromium-leveldb",
            "locator": "fixture:record:1"
        }),
    }
}

fn sam_file() -> FileRecord {
    FileRecord {
        id: "sam-fixture-file".into(),
        case_id: CASE.into(),
        data_source_id: ALICE_SOURCE.into(),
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
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args_os().collect();
    let option = arguments.get(1).and_then(|value| value.to_str());
    let verify_only = matches!(option, Some("--check" | "--check-secrets"));
    let include_secret_uat = matches!(option, Some("--secrets" | "--check-secrets"));
    let workspace = arguments
        .last()
        .map(PathBuf::from)
        .ok_or("provide one absolute, empty disposable workspace path")?;
    let valid = arguments.len() == 2
        || arguments.len() == 3
            && matches!(option, Some("--secrets" | "--check" | "--check-secrets"));
    if !valid || !workspace.is_absolute() {
        return Err("provide one absolute disposable workspace path, optionally after --secrets, --check, or --check-secrets".into());
    }
    if verify_only {
        if !workspace.is_dir() {
            return Err("fixture verification requires an existing disposable workspace".into());
        }
        let state = AppState::bootstrap(Config::for_data_dir(workspace))?;
        verify_workspace(&state, include_secret_uat)?;
        println!("Verified synthetic indexed accounts in {CASE}");
        return Ok(());
    }
    if workspace.exists() && (!workspace.is_dir() || workspace.read_dir()?.next().is_some()) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "workspace is not empty").into());
    }
    let state = AppState::bootstrap(Config::for_data_dir(workspace))?;
    state.control.create_case(&CaseRecord {
        id: CASE.into(),
        name: "Synthetic indexed OS accounts".into(),
        number: String::new(),
        examiner: String::new(),
        description: "Disposable account projection fixture; not original evidence".into(),
        status: "open".into(),
        created_at: DATE.into(),
        updated_at: DATE.into(),
        data_source_count: 2,
    })?;
    state
        .control
        .create_source(&source(
            ALICE_SOURCE,
            "Alice fixture source",
            include_secret_uat,
        ))?;
    state
        .control
        .create_source(&source(
            BOB_SOURCE,
            "Bob fixture source",
            include_secret_uat,
        ))?;
    state.analytics.append_file_batch(&FileBatch {
        case_id: CASE.into(),
        source_id: ALICE_SOURCE.into(),
        rows: vec![sam_file()],
        batch_sequence: 1,
    })?;
    for (source, users) in [
        (
            ALICE_SOURCE,
            vec![("alice", "account-alice"), ("alex", "account-alex")],
        ),
        (BOB_SOURCE, vec![("bob", "account-bob")]),
    ] {
        let mut rows = users
            .into_iter()
            .map(|(name, id)| account(source, name, id))
            .collect::<Vec<_>>();
        if source == ALICE_SOURCE {
            rows.push(credential(
                source,
                "windows:sid:S-1-5-21-1111111111-2222222222-3333333333-1001",
                "S-1-5-21-1111111111-2222222222-3333333333-1001",
            ));
            if include_secret_uat {
                rows.push(missing_credential());
                rows.push(system_secret());
                rows.push(app_credential());
            }
        }
        state.analytics.append_artifact_batch(&ArtifactBatch {
            case_id: CASE.into(),
            source_id: source.into(),
            rows,
            batch_sequence: 2,
            module_run_id: None,
            technique_id: None,
        })?;
    }
    verify_workspace(&state, include_secret_uat)?;
    // Drop the coordinator before the desktop opens its exclusive workspace.
    drop(state);
    println!(
        "Seeded synthetic indexed accounts in case {CASE} across sources {ALICE_SOURCE} and {BOB_SOURCE}"
    );
    Ok(())
}

fn verify_workspace(state: &AppState, include_secret_uat: bool) -> Result<(), Box<dyn Error>> {
    let case = state
        .control
        .get_case(CASE)?
        .ok_or("synthetic case is missing")?;
    if case.name != "Synthetic indexed OS accounts" {
        return Err("synthetic case identity changed".into());
    }
    let sources = state.control.list_sources(CASE)?;
    if sources.len() != 2
        || !sources.iter().any(|source| {
            source.id == ALICE_SOURCE
                && source.artifact_count == if include_secret_uat { 6 } else { 3 }
        })
        || !sources
            .iter()
            .any(|source| source.id == BOB_SOURCE && source.artifact_count == 1)
    {
        return Err("account fixture source index changed".into());
    }
    let sam = state
        .analytics
        .get_file(CASE, "sam-fixture-file")?
        .ok_or("SAM fixture file is missing")?;
    if sam.data_source_id != ALICE_SOURCE {
        return Err("SAM fixture file changed source".into());
    }
    for (source_id, expected) in [(ALICE_SOURCE, 2), (BOB_SOURCE, 1)] {
        let page = state.analytics.list_artifacts(
            CASE,
            &ArtifactQuery {
                data_source_id: Some(source_id.into()),
                artifact_type: Some("os.account".into()),
                ..Default::default()
            },
        )?;
        if page.total != expected || page.items.iter().any(|row| row.data_source_id != source_id) {
            return Err("account fixture indexed artifact scope changed".into());
        }
    }
    let credentials = state.analytics.list_artifacts(
        CASE,
        &ArtifactQuery {
            data_source_id: Some(ALICE_SOURCE.into()),
            artifact_type: Some("os.account_credential".into()),
            ..Default::default()
        },
    )?;
    if credentials.total != if include_secret_uat { 2 } else { 1 }
        || credentials.items.iter().any(|row| {
            row.details["attributes"].get("nt_hash").is_some()
                && row.details["attributes"]["nt_hash"] != "[REDACTED]"
        })
    {
        return Err("credential fixture generic redaction changed".into());
    }
    let credential = state
        .analytics
        .get_account_credential(
            CASE,
            &sources,
            "windows:sid:S-1-5-21-1111111111-2222222222-3333333333-1001",
            &format!("{ALICE_SOURCE}-alice-credential"),
            Some(ALICE_SOURCE),
        )?
        .ok_or("credential fixture exact reveal is missing")?;
    if credential.secrets.len() != 2
        || credential.secrets[0].name != "lm_hash"
        || credential.secrets[0].value.expose() != &json!("LMFIELDCANARY")
        || credential.secrets[1].name != "nt_hash"
        || credential.secrets[1].value.expose() != &json!("NTFIELDCANARY")
    {
        return Err("credential fixture exact reveal changed".into());
    }
    if include_secret_uat {
        for (artifact_id, field, expected) in [
            ("native-system-secret", "value", json!("SYSTEMFIELDCANARY")),
            ("native-app-credential", "value", json!("APPFIELDCANARY")),
        ] {
            let reveal = state
                .analytics
                .reveal_artifact_secret(CASE, ALICE_SOURCE, artifact_id, field)?
                .ok_or("generic fixture exact reveal is missing")?;
            if reveal.value.expose() != &expected {
                return Err("generic fixture exact reveal changed".into());
            }
        }
        if state
            .analytics
            .reveal_artifact_secret(
                CASE,
                ALICE_SOURCE,
                "native-app-credential",
                "oversized_value",
            )
            .is_ok()
        {
            return Err("oversized fixture reveal unexpectedly succeeded".into());
        }
    }
    let secret_rows = state.analytics.list_artifacts(
        CASE,
        &ArtifactQuery {
            data_source_id: Some(ALICE_SOURCE.into()),
            ..Default::default()
        },
    )?;
    let serialized = serde_json::to_string(&secret_rows.items)?;
    if serialized.contains("NTFIELDCANARY")
        || serialized.contains("LMFIELDCANARY")
        || serialized.contains("SYSTEMFIELDCANARY")
        || serialized.contains("APPFIELDCANARY")
    {
        return Err("generic fixture redaction changed".into());
    }
    Ok(())
}
