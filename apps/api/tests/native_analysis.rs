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

fn wait_for_native_terminal(core: &NativeCore, case_id: &str, job_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let job = core
            .list_jobs(case_id)
            .unwrap()
            .into_iter()
            .find(|job| job.id == job_id)
            .unwrap_or_else(|| panic!("analysis job {job_id} disappeared"));
        if matches!(
            job.status.as_str(),
            "complete" | "failed" | "skipped" | "cancelled"
        ) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "analysis job {job_id} did not terminate"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn durable_case_text(connection: &Connection, case_id: &str) -> String {
    let queries = [
        "SELECT technique_ids_json || technique_versions_json || chromium_platform || electron_platform || COALESCE(replay_block_reason,'') FROM analysis_plans WHERE case_id=?",
        "SELECT COALESCE(message,'') || COALESCE(error,'') FROM jobs WHERE case_id=?",
        "SELECT COALESCE(message,'') || COALESCE(error,'') FROM module_runs WHERE case_id=?",
        "SELECT payload_json FROM event_journal WHERE case_id=?",
        "SELECT details_json FROM audit_events WHERE case_id=?",
    ];
    queries
        .into_iter()
        .flat_map(|query| {
            connection
                .prepare(query)
                .unwrap()
                .query_map([case_id], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n")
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
                bitlocker_unlock: None,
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
        json!({
            "techniqueIds": ["org.martyrdom.browser.chromium"],
            "chromiumPlatform": "macos",
            "chromiumUseRecoveredKeychainSecret": true,
        }),
        json!({
            "techniqueIds": ["org.martyrdom.browser.chromium", "org.martyrdom.macos.keychain"],
            "chromiumPlatform": "macos",
            "chromiumUseRecoveredKeychainSecret": true,
        }),
        json!({
            "techniqueIds": ["org.martyrdom.browser.chromium", "org.martyrdom.macos.keychain"],
            "chromiumPlatform": "macos",
            "chromiumDecryptSecrets": false,
            "chromiumUseRecoveredKeychainSecret": true,
            "analysisSecrets": [{"techniqueId":"org.martyrdom.macos.keychain","slot":"password","kind":"password","value":"unlock"}],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.browser.chromium", "org.martyrdom.macos.keychain"],
            "chromiumPlatform": "macos",
            "chromiumUseRecoveredKeychainSecret": true,
            "chromiumSafeStoragePassword": "conflict",
            "analysisSecrets": [{"techniqueId":"org.martyrdom.macos.keychain","slot":"password","kind":"password","value":"unlock"}],
        }),
    ] {
        let request: CreateAnalysisRun = serde_json::from_value(invalid).unwrap();
        assert!(core.start_analysis(&case.id, &source.id, request).is_err());
    }
    let handoff_unlock = "KEYCHAIN-UNLOCK-MUST-REMAIN-EPHEMERAL";
    let handoff_run = core.start_analysis(
        &case.id,
        &source.id,
        serde_json::from_value(json!({
            "techniqueIds": ["org.martyrdom.browser.chromium", "org.martyrdom.macos.keychain"],
            "chromiumPlatform": "macos",
            "chromiumUseRecoveredKeychainSecret": true,
            "analysisSecrets": [{"techniqueId":"org.martyrdom.macos.keychain","slot":"password","kind":"password","value":handoff_unlock}],
        })).unwrap(),
    ).unwrap();
    wait_for_native_terminal(&core, &case.id, &handoff_run.job.id);
    let connection = Connection::open(state_dir.join("control.sqlite")).unwrap();
    let (replayable, plan): (i64, String) = connection.query_row(
        "SELECT replayable, technique_ids_json || technique_versions_json || COALESCE(replay_block_reason,'') FROM analysis_plans WHERE job_id=?",
        [&handoff_run.job.id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(replayable, 0);
    assert!(!plan.contains(handoff_unlock));
    assert!(!plan.contains("chromiumUseRecoveredKeychainSecret"));
    drop(connection);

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
    wait_for_native_terminal(&core, &case.id, &browser_run.job.id);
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
    wait_for_native_terminal(&core, &case.id, &electron_run.job.id);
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
    let durable_text = durable_case_text(&connection, &case.id);
    for sentinel in [handoff_unlock, browser_secret, electron_secret] {
        assert!(!durable_text.contains(sentinel));
    }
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

#[test]
fn generic_analysis_secrets_are_validated_and_never_persisted() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(
        evidence.join("ciphertext.enc"),
        b"disposable ciphertext fixture",
    )
    .unwrap();
    let state_dir = temp.path().join("state");
    let core = NativeCore::bootstrap(Config::for_data_dir(state_dir.clone())).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "Generic analysis secret validation".into(),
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
                bitlocker_unlock: None,
            },
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if core
            .list_sources(&case.id)
            .unwrap()
            .iter()
            .any(|item| item.id == source.id && item.status == "ready")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "fixture source did not become ready"
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    let secret = |slot: &str, kind: &str, value: &str| {
        json!({
            "techniqueId": "org.martyrdom.crypto.aes-recovery",
            "slot": slot,
            "kind": kind,
            "value": value,
        })
    };
    let invalid_requests = [
        json!({
            "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
            "analysisSecrets": [],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
            "analysisSecrets": [secret("keyHex", "rawKeyHex", &"11".repeat(16))],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.windows.dpapi-masterkeys"],
            "analysisSecrets": [],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
            "analysisSecrets": [
                secret("keyHex", "rawKeyHex", &"11".repeat(16)),
                secret("keyHex", "rawKeyHex", &"22".repeat(16)),
                secret("ivHex", "rawKeyHex", &"33".repeat(16)),
            ],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
            "analysisSecrets": [secret("keyHex", "password", &"11".repeat(16))],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
            "analysisSecrets": [secret("keyHex", "rawKeyHex", "not-hex")],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
            "analysisSecrets": [secret("keyHex", "rawKeyHex", &"11".repeat(15))],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.file.type"],
            "analysisSecrets": [secret("keyHex", "rawKeyHex", &"11".repeat(16))],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
            "analysisSecrets": [secret("unknown", "rawKeyHex", &"11".repeat(16))],
        }),
        json!({
            "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
            "analysisSecrets": [
                secret("keyHex", "rawKeyHex", &"11".repeat(16)),
                secret("ivHex", "rawKeyHex", &"22".repeat(15)),
            ],
        }),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"analysisSecrets":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"linuxKeyringPassword","kind":"rawKeyHex","value":"wrong-kind"}]}),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"windows","analysisSecrets":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"prekeyHex","kind":"password","value":"42".repeat(20)}]}),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"windows","analysisSecrets":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"prekeyHex","kind":"rawKeyHex","value":"42".repeat(19)}]}),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"linux","analysisSecrets":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"prekeyHex","kind":"rawKeyHex","value":"42".repeat(20)}]}),
        json!({"techniqueIds":["org.martyrdom.chat.electron-secrets"],"electronPlatform":"macos","analysisSecrets":[{"techniqueId":"org.martyrdom.chat.electron-secrets","slot":"prekeyHex","kind":"rawKeyHex","value":"42".repeat(20)}]}),
        json!({"techniqueIds":["org.martyrdom.file.type"],"zoomDecrypt":true}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"password","kind":"password","value":"must-not-persist"}]}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":false,"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"passphrase","kind":"password","value":"A".repeat(43)+"="}]}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"passphrase","kind":"password","value":"not-base64"}]}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"prekeyHex","kind":"rawKeyHex","value":"42".repeat(19)}]}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"ntHashHex","kind":"rawKeyHex","value":"42".repeat(16)}]}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"systemMachineKeyHex","kind":"rawKeyHex","value":"42".repeat(20)}]}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"systemUserKeyHex","kind":"rawKeyHex","value":"42".repeat(20)}]}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"password","kind":"password","value":"must-not-persist"},{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"prekeyHex","kind":"rawKeyHex","value":"42".repeat(20)}]}),
        json!({"techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,"analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"passphrase","kind":"password","value":"A".repeat(43)+"="},{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"password","kind":"password","value":"must-not-persist"}]}),
        json!({"techniqueIds":["org.martyrdom.windows.efs-recovery"],"analysisSecrets":[]}),
        json!({"techniqueIds":["org.martyrdom.windows.efs-recovery"],"analysisSecrets":[{"techniqueId":"org.martyrdom.windows.efs-recovery","slot":"privateKeyPkcs8Pem","kind":"text","value":"X".repeat(65_537)}]}),
        json!({"techniqueIds":["org.martyrdom.macos.keychain"],"analysisSecrets":[{"techniqueId":"org.martyrdom.macos.keychain","slot":"password","kind":"password","value":"one"},{"techniqueId":"org.martyrdom.macos.keychain","slot":"masterKeyHex","kind":"rawKeyHex","value":"11".repeat(24)}]}),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"macos","analysisSecretReferences":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"wrong","artifactId":"artifact","fieldPath":"/attributes/secret"}]}),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"auto","analysisSecretReferences":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"safeStoragePassword","artifactId":"artifact","fieldPath":"/attributes/secret"}]}),
        json!({"techniqueIds":["org.martyrdom.file.type"],"chromiumPlatform":"macos","analysisSecretReferences":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"safeStoragePassword","artifactId":"artifact","fieldPath":"/attributes/secret"}]}),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"macos","chromiumSafeStoragePassword":"direct","analysisSecretReferences":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"safeStoragePassword","artifactId":"artifact","fieldPath":"/attributes/secret"}]}),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"macos","analysisSecretReferences":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"safeStoragePassword","artifactId":"one","fieldPath":"/attributes/secret"},{"techniqueId":"org.martyrdom.browser.chromium","slot":"safeStoragePassword","artifactId":"two","fieldPath":"/attributes/secret"}]}),
        json!({"techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"macos","analysisSecretReferences":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"safeStoragePassword","artifactId":"one","fieldPath":"/attributes/secret"},{"techniqueId":"org.martyrdom.chat.electron-secrets","slot":"safeStoragePassword","artifactId":"two","fieldPath":"/attributes/secret"},{"techniqueId":"org.martyrdom.browser.chromium","slot":"safeStoragePassword","artifactId":"three","fieldPath":"/attributes/secret"}]}),
    ];
    for invalid in invalid_requests {
        let request: CreateAnalysisRun = serde_json::from_value(invalid).unwrap();
        assert!(
            core.start_analysis(&case.id, &source.id, request).is_err(),
            "invalid generic analysis secret request was admitted"
        );
    }

    let too_many_secrets: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds":["org.martyrdom.crypto.aes-recovery"],
        "analysisSecrets": (0..49).map(|_| secret("keyHex", "rawKeyHex", &"11".repeat(16))).collect::<Vec<_>>()
    })).unwrap();
    assert!(core.start_analysis(&case.id, &source.id, too_many_secrets)
        .unwrap_err().to_string().contains("at most 48 entries"));

    let keychain_inventory: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds":["org.martyrdom.macos.keychain"],"analysisSecrets":[]
    }))
    .unwrap();
    assert!(
        core.start_analysis(&case.id, &source.id, keychain_inventory)
            .is_ok()
    );
    let zoom_inventory: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds":["org.martyrdom.chat.zoom-native-db"]
    })).unwrap();
    let zoom_inventory_started = core.start_analysis(&case.id, &source.id, zoom_inventory).unwrap();
    wait_for_native_terminal(&core, &case.id, &zoom_inventory_started.job.id);
    let zoom_passphrase_sentinel = format!("{}=", "A".repeat(43));
    let zoom_recovery: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,
        "analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"passphrase","kind":"password","value":zoom_passphrase_sentinel}]
    })).unwrap();
    assert!(!format!("{zoom_recovery:?}").contains(&zoom_passphrase_sentinel));
    let zoom_recovery_started = core.start_analysis(&case.id, &source.id, zoom_recovery).unwrap();
    wait_for_native_terminal(&core, &case.id, &zoom_recovery_started.job.id);
    let zoom_prekey_sentinel = "2C".repeat(20);
    let zoom_prekey: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds":["org.martyrdom.chat.zoom-native-db"],"zoomDecrypt":true,
        "analysisSecrets":[{"techniqueId":"org.martyrdom.chat.zoom-native-db","slot":"prekeyHex","kind":"rawKeyHex","value":zoom_prekey_sentinel}]
    })).unwrap();
    let zoom_prekey_started = core.start_analysis(&case.id, &source.id, zoom_prekey).unwrap();
    let keyring_sentinel = "linux-keyring-secret-sentinel";
    let keyring: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds":["org.martyrdom.browser.chromium"],"chromiumPlatform":"linux",
        "analysisSecrets":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"linuxKeyringPassword","kind":"password","value":keyring_sentinel}]
    })).unwrap();
    let keyring_started = core.start_analysis(&case.id, &source.id, keyring).unwrap();
    wait_for_native_terminal(&core, &case.id, &keyring_started.job.id);
    let chromium_dpapi_sentinel = "42".repeat(20);
    let chromium_dpapi: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds":["org.martyrdom.browser.chromium"],
        "chromiumPlatform":"windows",
        "analysisSecrets":[{"techniqueId":"org.martyrdom.browser.chromium","slot":"prekeyHex","kind":"rawKeyHex","value":chromium_dpapi_sentinel}]
    })).unwrap();
    let chromium_dpapi_started = core
        .start_analysis(&case.id, &source.id, chromium_dpapi)
        .unwrap();
    let pem_sentinel =
        "-----BEGIN PRIVATE KEY-----\nEFS-PEM-SECRET-SENTINEL\n-----END PRIVATE KEY-----";
    let efs: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds":["org.martyrdom.windows.efs-recovery"],
        "analysisSecrets":[{"techniqueId":"org.martyrdom.windows.efs-recovery","slot":"privateKeyPkcs8Pem","kind":"text","value":pem_sentinel}]
    })).unwrap();
    let efs_started = core.start_analysis(&case.id, &source.id, efs).unwrap();

    let key_sentinel = "A1".repeat(16);
    let iv_sentinel = "B2".repeat(16);
    let valid: CreateAnalysisRun = serde_json::from_value(json!({
        "techniqueIds": ["org.martyrdom.crypto.aes-recovery"],
        "analysisSecrets": [
            secret("keyHex", "rawKeyHex", &key_sentinel),
            secret("ivHex", "rawKeyHex", &iv_sentinel),
        ],
    }))
    .unwrap();
    assert!(!format!("{valid:?}").contains(&key_sentinel));
    assert!(!format!("{valid:?}").contains(&iv_sentinel));
    let started = core.start_analysis(&case.id, &source.id, valid).unwrap();
    for job_id in [
        &chromium_dpapi_started.job.id,
        &efs_started.job.id,
        &started.job.id,
    ] {
        wait_for_native_terminal(&core, &case.id, job_id);
    }
    let connection = Connection::open(state_dir.join("control.sqlite")).unwrap();
    for job_id in [
        &keyring_started.job.id,
        &chromium_dpapi_started.job.id,
        &efs_started.job.id,
        &zoom_recovery_started.job.id,
        &zoom_prekey_started.job.id,
    ] {
        let replayable: i64 = connection
            .query_row(
                "SELECT replayable FROM analysis_plans WHERE job_id=?",
                [job_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(replayable, 0);
    }
    let (replayable, reason): (i64, Option<String>) = connection
        .query_row(
            "SELECT replayable,replay_block_reason FROM analysis_plans WHERE job_id=?",
            [&started.job.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(replayable, 0);
    let reason = reason.unwrap();
    assert!(!reason.contains(&key_sentinel));
    assert!(!reason.contains(&iv_sentinel));
    let zoom_inventory_decrypt: i64 = connection.query_row(
        "SELECT zoom_decrypt FROM analysis_plans WHERE job_id=?",
        [&zoom_inventory_started.job.id], |row| row.get(0)
    ).unwrap();
    let zoom_recovery_decrypt: i64 = connection.query_row(
        "SELECT zoom_decrypt FROM analysis_plans WHERE job_id=?",
        [&zoom_recovery_started.job.id], |row| row.get(0)
    ).unwrap();
    assert_eq!(zoom_inventory_decrypt, 0);
    assert_eq!(zoom_recovery_decrypt, 1);
    let durable_text = durable_case_text(&connection, &case.id);
    assert!(!durable_text.contains(&zoom_passphrase_sentinel));
    assert!(!durable_text.contains(&zoom_prekey_sentinel));
    assert!(!durable_text.contains(&key_sentinel));
    assert!(!durable_text.contains(&iv_sentinel));
    assert!(!durable_text.contains(keyring_sentinel));
    assert!(!durable_text.contains(&chromium_dpapi_sentinel));
    assert!(!durable_text.contains(pem_sentinel));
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
        models::{ArtifactBatch, ArtifactRecord, CaseRecord, DataSourceRecord},
    };
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    std::fs::write(
        evidence.join("fixture.txt"),
        b"disposable HTTP analysis fixture",
    )
    .unwrap();
    let state_dir = temp.path().join("state");
    let state = AppState::bootstrap(Config::for_data_dir(state_dir.clone())).unwrap();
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
    state
        .analytics
        .append_artifact_batch(&ArtifactBatch {
            case_id: "case".into(),
            source_id: "source".into(),
            rows: vec![ArtifactRecord {
                id: "keychain-safe-storage".into(),
                case_id: "case".into(),
                data_source_id: "source".into(),
                file_id: None,
                artifact_type: "os.keychain_item".into(),
                title: "Chrome Safe Storage".into(),
                value: String::new(),
                source: "synthetic fixture".into(),
                timestamp: None,
                domain: None,
                details: json!({"attributes": {
                    "itemClass": "generic-password",
                    "service": "Chrome Safe Storage",
                    "decryption_state": "decrypted",
                    "decryption_method": "legacy_keychain_3des_cbc",
                    "decryption_authenticated": false,
                    "secretEncoding": "utf8",
                    "secret_fields": ["secret"],
                    "secret": "REFERENCE-SECRET-SENTINEL"
                }}),
                parser_id: "org.martyrdom.macos.keychain".into(),
                parser_version: "1".into(),
                provenance: json!({
                    "parser": "org.martyrdom.macos.keychain",
                    "locator": "table=legacy-genp;rowid=1"
                }),
            }],
            batch_sequence: 1,
            module_run_id: None,
            technique_id: None,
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
    wait_for_terminal(&state, secret_job).await;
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
    wait_for_terminal(&state, chromium_job).await;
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
    let (status, referenced_run) = http_json(
        app.clone(),
        "/cases/case/data-sources/source/analysis-runs".into(),
        json!({
            "techniqueIds":["org.martyrdom.browser.chromium"],
            "chromiumPlatform":"macos",
            "analysisSecretReferences":[{
                "techniqueId":"org.martyrdom.browser.chromium",
                "slot":"safeStoragePassword",
                "artifactId":"keychain-safe-storage",
                "fieldPath":"/attributes/secret"
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{referenced_run}");
    let referenced_job = referenced_run["job"]["id"].as_str().unwrap();
    wait_for_terminal(&state, referenced_job).await;
    let referenced_plan = state
        .control
        .get_analysis_plan("case", "source", referenced_job)
        .unwrap()
        .unwrap();
    assert!(referenced_plan.chromium_decrypt_secrets);
    assert!(!referenced_plan.replayable);
    let persisted_plan = serde_json::to_string(&referenced_plan).unwrap();
    assert!(!persisted_plan.contains("keychain-safe-storage"));
    assert!(!persisted_plan.contains("REFERENCE-SECRET-SENTINEL"));
    let connection = Connection::open(state_dir.join("control.sqlite")).unwrap();
    let durable_text = durable_case_text(&connection, "case");
    for sentinel in [
        "disposable-private-secret",
        "disposable-chromium-secret",
        "REFERENCE-SECRET-SENTINEL",
    ] {
        assert!(!durable_text.contains(sentinel));
    }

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

#[test]
fn bitlocker_source_unlock_rejects_non_image_without_persisting_secret_or_selector() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    std::fs::create_dir(&evidence).unwrap();
    let state_dir = temp.path().join("state");
    let core = NativeCore::bootstrap(Config::for_data_dir(state_dir.clone())).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "BitLocker admission boundary".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();
    let password = "000000-000000-000000-000000-000000-000000-000000-000000";
    let selector = "volume:secret-selector-fixture";
    let input: CreateDataSource = serde_json::from_value(json!({
        "path": evidence,
        "kind": "directory",
        "techniqueIds": [],
        "bitlockerUnlock": {
            "volumeObjectId": selector,
            "recoveryPassword": password
        }
    }))
    .unwrap();
    assert!(core.create_source(&case.id, input).is_err());
    assert!(core.list_sources(&case.id).unwrap().is_empty());

    for entry in std::fs::read_dir(&state_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(path).unwrap();
            assert!(
                !bytes
                    .windows(password.len())
                    .any(|window| window == password.as_bytes())
            );
            assert!(
                !bytes
                    .windows(selector.len())
                    .any(|window| window == selector.as_bytes())
            );
        }
    }
}

#[tokio::test]
async fn http_bitlocker_probe_route_uses_shared_validation() {
    let temp = tempdir().unwrap();
    let app = router(AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap());
    let response = app
        .oneshot(
            Request::post("/data-sources/bitlocker/probe")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"path":"/definitely/missing.raw"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        String::from_utf8_lossy(&body)
    );
}
