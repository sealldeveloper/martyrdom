//! Real coordinator -> recovery worker -> derived promotion coverage.
//!
//! The tests are ignored in the default API suite because their recovery
//! executables are built by separate packages. Build the workers, then run:
//!
//! cargo build --manifest-path techniques/android-adb-backup-recovery/Cargo.toml
//! cargo build --manifest-path techniques/keepass-recovery/Cargo.toml
//! cargo build --manifest-path techniques/ios-backup-recovery/Cargo.toml
//! cargo build --manifest-path techniques/electron-chat-secrets/Cargo.toml
//! cargo build --manifest-path techniques/signal-artifacts/Cargo.toml
//! cargo build --manifest-path techniques/windows-wifi-recovery/Cargo.toml
//! cargo build --manifest-path techniques/windows-credential-recovery/Cargo.toml
//! cargo build --manifest-path techniques/browser-chromium/Cargo.toml
//! cargo build --manifest-path techniques/macos-keychain/Cargo.toml
//! cargo build --manifest-path techniques/windows-efs-recovery/Cargo.toml
//! cargo test --manifest-path apps/api/Cargo.toml --test recovery_worker_e2e -- --ignored

#[cfg(unix)]
mod unix {
    use martyrdom_api::{
        Config, NativeCore,
        models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource, FileQuery},
    };
    use rusqlite::Connection;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };

    const RECOVERY_ID: &str = "org.martyrdom.android.adb-backup-recovery";
    const CONSUMER_ID: &str = "org.martyrdom.test.android-tar-consumer";
    const PASSWORD: &str = "correct horse";
    const KEEPASS_ID: &str = "org.martyrdom.password.keepass-recovery";
    const KEEPASS_PASSWORD: &str = "demopass";
    const IOS_RECOVERY_ID: &str = "org.martyrdom.ios.backup-recovery";
    const IOS_PASSWORD: &str = "correct horse";
    const ELECTRON_ID: &str = "org.martyrdom.chat.electron-secrets";
    const SIGNAL_ID: &str = "org.martyrdom.chat.signal";
    const SIGNAL_PROFILE_KEY_HEX: &str =
        "3131313131313131313131313131313131313131313131313131313131313131";
    const SIGNAL_MESSAGE: &str = "martyrdom-signal-e2e-message";
    const ELECTRON_DPAPI_PASSWORD: &str = "ELECTRON-DPAPI-CANARY";
    const ELECTRON_GNOME_LOGIN_PASSWORD: &str = "ELECTRON-GNOME-KEYRING-CANARY";
    const ELECTRON_GNOME_SAFE_STORAGE_SECRET: &str = "electron-slack-safe-storage";
    const ELECTRON_KWALLET_LOGIN_PASSWORD: &str = "ELECTRON-KWALLET-CANARY";
    const ELECTRON_KWALLET_SAFE_STORAGE_SECRET: &str = "kwallet-slack-safe-storage";
    const WINDOWS_WIFI_ID: &str = "org.martyrdom.windows.wifi-recovery";
    const WINDOWS_CREDENTIAL_ID: &str = "org.martyrdom.windows.credential-recovery";
    const CHROMIUM_ID: &str = "org.martyrdom.browser.chromium";
    const DPAPI_PREKEY_HEX: &str = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";
    const CHROMIUM_DPAPI_PREKEY_HEX: &str = "4242424242424242424242424242424242424242";
    const CHROMIUM_PASSWORD: &str = "DPAPI-PROFILE-RECOVERY-CANARY";
    const CHROMIUM_KEYRING_PASSWORD: &str = "correct horse battery staple";
    const CHROMIUM_KEYRING_LOGIN_PASSWORD: &str = "GNOME-KEYRING-RECOVERY-CANARY";
    const CHROMIUM_KWALLET_LOGIN_PASSWORD: &str = "KWALLET-RECOVERY-CANARY";
    const MACOS_KEYCHAIN_HANDOFF_PASSWORD: &str = "MACOS-KEYCHAIN-HANDOFF-CANARY";
    const MACOS_KEYCHAIN_ID: &str = "org.martyrdom.macos.keychain";
    const MACOS_KEYCHAIN_PASSWORD: &str = "fixture-password";
    const MACOS_KEYCHAIN_SAFE_STORAGE_SECRET: &str = "safe-storage-secret";
    const MACOS_KEYCHAIN_INTERNET_SECRET: &str = "internet-secret";
    const WINDOWS_EFS_ID: &str = "org.martyrdom.windows.efs-recovery";
    const WIFI_PSK: &str = "CorrectHorseBatteryStaple";
    const VAULT_SECRET: &str = "V@ultP4ss!";
    const CREDENTIAL_MANAGER_SECRET: &str = "S3cr3t-P@ssw0rd!";

    fn repository_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap()
    }

    fn wait_for_source(core: &NativeCore, case_id: &str, source_id: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let source = core
                .list_sources(case_id)
                .unwrap()
                .into_iter()
                .find(|source| source.id == source_id)
                .expect("source disappeared");
            if source.status == "ready" {
                return;
            }
            assert_ne!(source.status, "failed", "{:?}", source.error);
            assert!(Instant::now() < deadline, "source catalog did not finish");
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    fn wait_for_analysis(core: &NativeCore, case_id: &str, parent_job_id: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let job = core
                .list_jobs(case_id)
                .unwrap()
                .into_iter()
                .find(|job| job.id == parent_job_id)
                .expect("analysis job disappeared");
            if !matches!(job.status.as_str(), "queued" | "running") {
                if job.status != "complete" {
                    let runs = core
                        .analysis_progress(case_id, None)
                        .map(|progress| {
                            progress
                                .runs
                                .into_iter()
                                .map(|run| {
                                    (
                                        run.technique_id,
                                        run.status,
                                        run.message,
                                        run.error,
                                        run.processed,
                                        run.artifact_count,
                                    )
                                })
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    panic!("{} {:?}; runs: {:?}", job.message, job.error, runs);
                }
                return;
            }
            assert!(Instant::now() < deadline, "analysis did not finish");
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    fn copy_tree(source: &Path, destination: &Path) {
        fs::create_dir_all(destination).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let source_path = entry.path();
            let destination_path = destination.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&source_path, &destination_path);
            } else {
                fs::copy(source_path, destination_path).unwrap();
            }
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn install_built_worker(bin: &Path, package: &str, executable: &str) {
        fs::create_dir_all(bin).unwrap();
        let source = repository_root()
            .join("techniques")
            .join(package)
            .join("target/debug")
            .join(executable);
        let destination = bin.join(executable);
        fs::copy(&source, &destination).unwrap_or_else(|error| {
            panic!(
                "copy separately built worker {} to isolated E2E bin: {error}",
                source.display()
            )
        });
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn install_downstream_consumer(root: &Path) {
        let package = root.join("android-tar-consumer");
        fs::create_dir_all(&package).unwrap();
        fs::write(
            package.join("technique.json"),
            serde_json::to_vec(&json!({
                "protocol": "martyrdom.plugin/v1",
                "id": CONSUMER_ID,
                "name": "Android TAR test consumer",
                "version": "1.0.0",
                "license": "Apache-2.0",
                "executable": ["android-tar-consumer"],
                "mode": "file",
                "selectors": [{"extension":"tar","caseSensitive":false,"maximumBytes":1048576}],
                "outputs": ["analysis.downstream"],
                "network": false,
                "limits": {"memoryMb":64,"timeoutSeconds":30,"maxOutputMb":8}
            }))
            .unwrap(),
        )
        .unwrap();
        let executable = package.join("android-tar-consumer");
        fs::write(
            &executable,
            r#"#!/usr/bin/python3
import json,sys
for line in sys.stdin:
    msg=json.loads(line)
    if msg['type']=='start':
        print(json.dumps({'type':'ready','plugin_version':'1.0.0'}),flush=True)
    elif msg['type']=='input':
        artifact={'type':'analysis.downstream','category':'analysis','attributes':{'name':'android-tar-observed'},'provenance':{},'sensitivity':'normal'}
        print(json.dumps({'type':'artifact','input_id':msg['input_id'],'artifact':artifact}),flush=True)
        print(json.dumps({'type':'complete','input_id':msg['input_id']}),flush=True)
    elif msg['type']=='finish':
        break
"#,
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn assert_secret_absent_from_durable_state(state_dir: &Path, case_id: &str, secret: &str) {
        let control = Connection::open(state_dir.join("control.sqlite")).unwrap();
        for query in [
            "SELECT technique_ids_json || technique_versions_json || COALESCE(replay_block_reason,'') FROM analysis_plans WHERE case_id=?",
            "SELECT COALESCE(message,'') || COALESCE(error,'') FROM jobs WHERE case_id=?",
            "SELECT COALESCE(message,'') || COALESCE(error,'') FROM module_runs WHERE case_id=?",
            "SELECT payload_json FROM event_journal WHERE case_id=?",
            "SELECT details_json FROM audit_events WHERE case_id=?",
        ] {
            let mut statement = control.prepare(query).unwrap();
            let values = statement
                .query_map([case_id], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(values.iter().all(|value| !value.contains(secret)));
        }
        drop(control);

        // This catches accidental persistence in table pages, journals, derived
        // metadata, or other coordinator-owned files, not only projected rows.
        fn scan(path: &Path, secret: &[u8]) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let metadata = fs::symlink_metadata(&path).unwrap();
                if metadata.is_dir() {
                    scan(&path, secret);
                } else if metadata.is_file() {
                    let bytes = fs::read(&path).unwrap();
                    assert!(
                        !bytes.windows(secret.len()).any(|window| window == secret),
                        "secret persisted in {}",
                        path.display()
                    );
                }
            }
        }
        scan(state_dir, secret.as_bytes());
    }

    #[test]
    #[ignore = "requires the separately built Android ADB backup recovery worker"]
    fn android_backup_password_recovery_promotes_tar_and_schedules_consumer() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir(&evidence).unwrap();
        fs::copy(
            repository_root()
                .join("techniques/android-adb-backup-recovery/tests/fixtures/aes-v5.ab"),
            evidence.join("device.ab"),
        )
        .unwrap();

        let test_catalog = temp.path().join("test-catalog");
        install_downstream_consumer(&test_catalog);
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_root = Some(test_catalog);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Android recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [RECOVERY_ID, CONSUMER_ID],
            "analysisSecrets": [{
                "techniqueId": RECOVERY_ID,
                "slot": "password",
                "kind": "password",
                "value": PASSWORD
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let recovery = progress
            .runs
            .iter()
            .find(|run| {
                run.job_id
                    == plan
                        .technique_runs
                        .iter()
                        .find(|run| run.technique_id == RECOVERY_ID)
                        .unwrap()
                        .job_id
            })
            .unwrap();
        assert_eq!(recovery.status, "complete", "{:?}", recovery.error);
        assert_eq!(recovery.processed, 1);
        assert_eq!(recovery.artifact_count, 1);
        let consumer = progress
            .runs
            .iter()
            .find(|run| {
                run.job_id
                    == plan
                        .technique_runs
                        .iter()
                        .find(|run| run.technique_id == CONSUMER_ID)
                        .unwrap()
                        .job_id
            })
            .unwrap();
        assert_eq!(consumer.status, "complete", "{:?}", consumer.error);
        assert_eq!(
            consumer.processed, 1,
            "derived TAR was not scheduled downstream"
        );
        assert_eq!(consumer.artifact_count, 1);

        let files = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(source.id.clone()),
                    page_size: Some(100),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        let parent = files
            .items
            .iter()
            .find(|file| file.name == "device.ab")
            .unwrap();
        let child = files
            .items
            .iter()
            .find(|file| file.allocation == "derived" && file.extension == "tar")
            .expect("verified derived TAR was not promoted");
        assert_eq!(child.parent_id.as_deref(), Some(parent.id.as_str()));
        assert_eq!(child.derivation_depth, 1);
        assert_eq!(
            fs::read(
                child
                    .content_path
                    .as_ref()
                    .expect("derived content backing")
            )
            .unwrap(),
            fs::read(
                repository_root()
                    .join("techniques/android-adb-backup-recovery/tests/fixtures/expected.tar")
            )
            .unwrap()
        );

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let relationship: (String, String, String) = analytics
            .query_row(
                "SELECT parent_file_id, child_file_id, relationship FROM derived_relationships WHERE case_id=? AND data_source_id=?",
                duckdb::params![case.id, source.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(relationship.0, parent.id);
        assert_eq!(relationship.1, child.id);
        assert_eq!(relationship.2, "android_backup_tar");
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, PASSWORD);
    }

    #[test]
    #[ignore = "requires the separately built KeePass recovery worker"]
    fn keepass_password_and_keyfile_recovery_stages_companion_and_promotes_entries() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir(&evidence).unwrap();
        let fixtures = repository_root().join("techniques/keepass-recovery/tests/fixtures");
        fs::copy(
            fixtures.join("kdbx4-password-keyfile.kdbx"),
            evidence.join("work.kdbx"),
        )
        .unwrap();
        fs::copy(
            fixtures.join("kdbx4-password-keyfile.keyx"),
            evidence.join("work.keyx"),
        )
        .unwrap();

        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable KeePass recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);
        let indexed = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(source.id.clone()),
                    page_size: Some(100),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        assert!(
            indexed.items.iter().any(|file| file.name == "work.kdbx"),
            "KeePass primary was not indexed: {:?}",
            indexed
                .items
                .iter()
                .map(|file| (&file.name, &file.path, &file.extension, &file.allocation))
                .collect::<Vec<_>>()
        );

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [KEEPASS_ID],
            "analysisSecrets": [{
                "techniqueId": KEEPASS_ID,
                "slot": "password",
                "kind": "password",
                "value": KEEPASS_PASSWORD
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| {
                run.job_id
                    == plan
                        .technique_runs
                        .iter()
                        .find(|run| run.technique_id == KEEPASS_ID)
                        .unwrap()
                        .job_id
            })
            .unwrap();
        assert_eq!(
            run.status,
            "complete",
            "message/error/completed; all runs: {:?} / {:?} / {:?}; {:?}",
            run.message,
            run.error,
            run.completed_at,
            progress
                .runs
                .iter()
                .map(|candidate| (
                    &candidate.technique_id,
                    &candidate.status,
                    &candidate.message,
                    &candidate.error,
                    candidate.processed,
                    candidate.artifact_count,
                ))
                .collect::<Vec<_>>()
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 1);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("password.vault_entry".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let entry = &artifacts.items[0];
        assert_eq!(entry.parser_id, KEEPASS_ID);
        assert_eq!(entry.details["attributes"]["state"], "recovered");
        assert_eq!(entry.details["attributes"]["authentication_verified"], true);
        assert_eq!(entry.details["attributes"]["title"], "[REDACTED]");
        assert_eq!(entry.details["attributes"]["username"], "[REDACTED]");
        assert_eq!(entry.details["attributes"]["password"], "[REDACTED]");
        assert_eq!(entry.details["attributes"]["url"], "[REDACTED]");
        assert_eq!(entry.details["attributes"]["notes"], "[REDACTED]");
        assert_eq!(entry.details["attributes"]["secret_fields_redacted"], true);
        assert_eq!(entry.title, "[REDACTED]");
        // Empty summary values contain no recovered material; any non-empty
        // summary derived from a classified field must be redacted.
        assert!(entry.value.is_empty() || entry.value == "[REDACTED]");

        drop(core);
        assert_secret_absent_from_durable_state(&state_dir, &case.id, KEEPASS_PASSWORD);
    }

    #[test]
    #[ignore = "requires the separately built iOS backup recovery worker"]
    fn ios_backup_password_recovery_promotes_tar_and_schedules_consumer() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        fs::create_dir(&evidence).unwrap();
        let fixtures = repository_root().join("apps/api/tests/fixtures/ios-backup");
        fs::copy(
            fixtures.join("synthetic-encrypted-finder.iosbackup.zip"),
            evidence.join("finder.iosbackup.zip"),
        )
        .unwrap();

        let test_catalog = temp.path().join("test-catalog");
        install_downstream_consumer(&test_catalog);
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_root = Some(test_catalog);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable iOS recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [IOS_RECOVERY_ID, CONSUMER_ID],
            "analysisSecrets": [{
                "techniqueId": IOS_RECOVERY_ID,
                "slot": "password",
                "kind": "password",
                "value": IOS_PASSWORD
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let recovery = progress
            .runs
            .iter()
            .find(|run| {
                run.job_id
                    == plan
                        .technique_runs
                        .iter()
                        .find(|run| run.technique_id == IOS_RECOVERY_ID)
                        .unwrap()
                        .job_id
            })
            .unwrap();
        assert_eq!(recovery.status, "complete", "{:?}", recovery.error);
        assert_eq!(recovery.processed, 1);
        assert_eq!(recovery.artifact_count, 1);
        let consumer = progress
            .runs
            .iter()
            .find(|run| {
                run.job_id
                    == plan
                        .technique_runs
                        .iter()
                        .find(|run| run.technique_id == CONSUMER_ID)
                        .unwrap()
                        .job_id
            })
            .unwrap();
        assert_eq!(consumer.status, "complete", "{:?}", consumer.error);
        assert_eq!(
            consumer.processed, 1,
            "derived TAR was not scheduled downstream"
        );
        assert_eq!(consumer.artifact_count, 1);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("file.decrypted".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        let recovered = artifacts
            .items
            .iter()
            .find(|artifact| artifact.parser_id == IOS_RECOVERY_ID)
            .expect("iOS recovery artifact was not promoted");
        assert_eq!(recovered.details["sensitivity"], "restricted");
        assert_eq!(recovered.details["attributes"]["recovered_files"], 1);
        assert_eq!(recovered.details["attributes"]["materialized"], true);

        let files = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(source.id.clone()),
                    page_size: Some(100),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        let parent = files
            .items
            .iter()
            .find(|file| file.name == "finder.iosbackup.zip")
            .unwrap();
        let child = files
            .items
            .iter()
            .find(|file| file.allocation == "derived" && file.extension == "tar")
            .expect("verified derived iOS TAR was not promoted");
        assert_eq!(child.parent_id.as_deref(), Some(parent.id.as_str()));
        assert_eq!(child.derivation_depth, 1);
        assert_eq!(
            fs::read(
                child
                    .content_path
                    .as_ref()
                    .expect("derived content backing")
            )
            .unwrap(),
            fs::read(fixtures.join("expected-decrypted-backup.tar")).unwrap()
        );

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let relationship: (String, String, String) = analytics
            .query_row(
                "SELECT parent_file_id, child_file_id, relationship FROM derived_relationships WHERE case_id=? AND data_source_id=? AND relationship='ios_logical_backup_tar'",
                duckdb::params![case.id, source.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(relationship.0, parent.id);
        assert_eq!(relationship.1, child.id);
        assert_eq!(relationship.2, "ios_logical_backup_tar");
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, IOS_PASSWORD);
    }

    #[test]
    #[ignore = "requires the separately built Windows Wi-Fi recovery worker"]
    fn windows_wifi_directory_recovery_stages_localsystem_masterkey_and_recovers_psk() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/windows-wifi-recovery"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "windows-wifi-recovery",
            "martyrdom-windows-wifi-recovery",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Windows Wi-Fi recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [WINDOWS_WIFI_ID],
            "analysisSecrets": [{
                "techniqueId": WINDOWS_WIFI_ID,
                "slot": "prekeyHex",
                "kind": "rawKeyHex",
                "value": DPAPI_PREKEY_HEX
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| run.technique_id == WINDOWS_WIFI_ID)
            .unwrap();
        assert_eq!(
            run.status,
            "complete",
            "message/error/processed/artifacts: {:?} / {:?} / {} / {}; all runs: {:?}",
            run.message,
            run.error,
            run.processed,
            run.artifact_count,
            progress
                .runs
                .iter()
                .map(|candidate| (
                    &candidate.technique_id,
                    &candidate.status,
                    &candidate.message,
                    &candidate.error,
                    candidate.processed,
                    candidate.artifact_count,
                ))
                .collect::<Vec<_>>()
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 1);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("network.wifi_secret".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, WINDOWS_WIFI_ID);
        assert_eq!(artifact.details["sensitivity"], "restricted");
        assert_eq!(artifact.details["attributes"]["ssid_name"], "Lab SSID");
        assert_eq!(artifact.details["attributes"]["password"], "[REDACTED]");
        assert_eq!(
            artifact.details["attributes"]["secret_fields_redacted"],
            true
        );

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='network.wifi_secret' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, WINDOWS_WIFI_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(details["attributes"]["password"], WIFI_PSK);
        assert_eq!(details["attributes"]["recovery_authenticated"], true);
        assert_eq!(
            details["attributes"]["masterkey_guid"],
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, DPAPI_PREKEY_HEX);
    }

    #[test]
    #[ignore = "requires the separately built Windows Credential recovery worker"]
    fn windows_vault_directory_recovery_stages_group_and_recovers_web_password() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/windows-credential-recovery"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "windows-credential-recovery",
            "martyrdom-windows-credential-recovery",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Windows Vault recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [WINDOWS_CREDENTIAL_ID],
            "analysisSecrets": [{
                "techniqueId": WINDOWS_CREDENTIAL_ID,
                "slot": "prekeyHex",
                "kind": "rawKeyHex",
                "value": DPAPI_PREKEY_HEX
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| run.technique_id == WINDOWS_CREDENTIAL_ID)
            .unwrap();
        assert_eq!(
            run.status,
            "complete",
            "message/error/processed/artifacts: {:?} / {:?} / {} / {}; all runs: {:?}",
            run.message,
            run.error,
            run.processed,
            run.artifact_count,
            progress
                .runs
                .iter()
                .map(|candidate| (
                    &candidate.technique_id,
                    &candidate.status,
                    &candidate.message,
                    &candidate.error,
                    candidate.processed,
                    candidate.artifact_count,
                ))
                .collect::<Vec<_>>()
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 1);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("os.account_credential".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, WINDOWS_CREDENTIAL_ID);
        assert_eq!(artifact.details["sensitivity"], "restricted");
        assert_eq!(
            artifact.details["attributes"]["credential_kind"],
            "windows_vault_web_password"
        );
        assert_eq!(
            artifact.details["attributes"]["target"],
            "https://portal.example.com"
        );
        assert_eq!(artifact.details["attributes"]["secret"], "[REDACTED]");
        assert_eq!(
            artifact.details["attributes"]["secret_fields_redacted"],
            true
        );

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='os.account_credential' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, WINDOWS_CREDENTIAL_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(details["attributes"]["secret"], VAULT_SECRET);
        assert_eq!(details["attributes"]["username"], "alice@example.com");
        assert_eq!(details["attributes"]["recovery_authenticated"], true);
        assert_eq!(
            details["attributes"]["masterkey_guid"],
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, DPAPI_PREKEY_HEX);
    }

    #[test]
    #[ignore = "requires the separately built Windows Credential recovery worker"]
    fn windows_credential_manager_directory_recovery_recovers_classic_credential() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/windows-credential-manager"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "windows-credential-recovery",
            "martyrdom-windows-credential-recovery",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Windows Credential Manager recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [WINDOWS_CREDENTIAL_ID],
            "analysisSecrets": [{
                "techniqueId": WINDOWS_CREDENTIAL_ID,
                "slot": "prekeyHex",
                "kind": "rawKeyHex",
                "value": DPAPI_PREKEY_HEX
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| run.technique_id == WINDOWS_CREDENTIAL_ID)
            .unwrap();
        assert_eq!(
            run.status, "complete",
            "message/error/processed/artifacts: {:?} / {:?} / {} / {}",
            run.message, run.error, run.processed, run.artifact_count
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 1);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("os.account_credential".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, WINDOWS_CREDENTIAL_ID);
        assert_eq!(artifact.details["sensitivity"], "restricted");
        assert_eq!(
            artifact.details["attributes"]["credential_kind"],
            "credential_manager"
        );
        assert_eq!(
            artifact.details["attributes"]["target"],
            "Domain:target=TERMSRV/fileserver01"
        );
        assert_eq!(artifact.details["attributes"]["username"], "CORP\\jdoe");
        assert_eq!(artifact.details["attributes"]["secret"], "[REDACTED]");

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='os.account_credential' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, WINDOWS_CREDENTIAL_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(details["attributes"]["secret"], CREDENTIAL_MANAGER_SECRET);
        assert_eq!(details["attributes"]["recovery_authenticated"], true);
        assert_eq!(
            details["attributes"]["masterkey_guid"],
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, DPAPI_PREKEY_HEX);
    }

    #[test]
    #[ignore = "requires the separately built Chromium worker"]
    fn chromium_directory_dpapi_handoff_recovers_login_without_persisting_prekey() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/chromium-dpapi"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "browser-chromium",
            "martyrdom-browser-chromium",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Chromium DPAPI recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [CHROMIUM_ID],
            "chromiumDecryptSecrets": true,
            "chromiumPlatform": "windows",
            "analysisSecrets": [{
                "techniqueId": CHROMIUM_ID,
                "slot": "prekeyHex",
                "kind": "rawKeyHex",
                "value": CHROMIUM_DPAPI_PREKEY_HEX
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| run.technique_id == CHROMIUM_ID)
            .unwrap();
        assert_eq!(
            run.status, "complete",
            "message/error/processed/artifacts: {:?} / {:?} / {} / {}",
            run.message, run.error, run.processed, run.artifact_count
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 1);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("web.login".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, CHROMIUM_ID);
        assert_eq!(artifact.details["sensitivity"], "highly_sensitive");
        assert_eq!(artifact.details["attributes"]["username"], "alice");
        assert_eq!(artifact.details["attributes"]["password"], "[REDACTED]");

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='web.login' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, CHROMIUM_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(details["attributes"]["password"], CHROMIUM_PASSWORD);
        assert_eq!(details["attributes"]["username"], "alice");
        assert_eq!(
            details["attributes"]["decryption_method"],
            "windows_aes256_gcm_examiner_key"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, CHROMIUM_DPAPI_PREKEY_HEX);
    }

    #[test]
    #[ignore = "requires the separately built Electron worker"]
    fn electron_directory_dpapi_handoff_recovers_login_without_persisting_prekey() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/electron-dpapi"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "electron-chat-secrets",
            "martyrdom-electron-chat-secrets",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Electron DPAPI recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [ELECTRON_ID],
            "electronDecryptSecrets": true,
            "electronPlatform": "windows",
            "analysisSecrets": [{
                "techniqueId": ELECTRON_ID,
                "slot": "prekeyHex",
                "kind": "rawKeyHex",
                "value": CHROMIUM_DPAPI_PREKEY_HEX
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("web.login".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, ELECTRON_ID);
        assert_eq!(
            artifact.details["attributes"]["origin_url"],
            "https://slack.invalid"
        );
        assert_eq!(artifact.details["attributes"]["username"], "alice");
        assert_eq!(artifact.details["attributes"]["password"], "[REDACTED]");

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='web.login' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, ELECTRON_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(details["attributes"]["password"], ELECTRON_DPAPI_PASSWORD);
        assert_eq!(
            details["attributes"]["decryption_method"],
            "windows_dpapi_local_state_aes256_gcm"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, CHROMIUM_DPAPI_PREKEY_HEX);
    }

    #[test]
    #[ignore = "requires the separately built macOS Keychain worker"]
    fn macos_keychain_directory_recovers_secrets_without_persisting_unlock_password() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/macos-keychain"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(&worker_bin, "macos-keychain", "martyrdom-macos-keychain");
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable macOS Keychain recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [MACOS_KEYCHAIN_ID],
            "analysisSecrets": [{
                "techniqueId": MACOS_KEYCHAIN_ID,
                "slot": "password",
                "kind": "password",
                "value": MACOS_KEYCHAIN_PASSWORD
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| run.technique_id == MACOS_KEYCHAIN_ID)
            .unwrap();
        assert_eq!(
            run.status, "complete",
            "message/error/processed/artifacts: {:?} / {:?} / {} / {}",
            run.message, run.error, run.processed, run.artifact_count
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 2);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("os.keychain_item".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 2);
        assert!(artifacts.items.iter().all(|artifact| {
            artifact.parser_id == MACOS_KEYCHAIN_ID
                && artifact.details["sensitivity"] == "highly_sensitive"
                && (artifact.details["attributes"]["secret"] == "[REDACTED]"
                    || artifact.details["attributes"]["secretBase64"] == "[REDACTED]")
        }));

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let mut statement = analytics
            .prepare(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='os.keychain_item' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE ORDER BY file_id,details_json",
            )
            .unwrap();
        let details = statement
            .query_map(
                duckdb::params![case.id, source.id, MACOS_KEYCHAIN_ID],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
            .map(|row| serde_json::from_str::<serde_json::Value>(&row.unwrap()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(details.len(), 2);
        assert!(details.iter().any(|details| {
            details["attributes"]["service"] == "Chrome Safe Storage"
                && details["attributes"]["account"] == "analyst"
                && details["attributes"]["secret"] == MACOS_KEYCHAIN_SAFE_STORAGE_SECRET
                && details["attributes"]["decryption_state"] == "decrypted"
        }));
        assert!(details.iter().any(|details| {
            details["attributes"]["server"] == "example.test"
                && details["attributes"]["account"] == "analyst"
                && details["attributes"]["protocolCode"] == "htps"
                && details["attributes"]["port"] == "443"
                && details["attributes"]["secret"] == MACOS_KEYCHAIN_INTERNET_SECRET
                && details["attributes"]["decryption_state"] == "decrypted"
        }));
        drop(statement);
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, MACOS_KEYCHAIN_PASSWORD);
    }

    #[test]
    #[ignore = "requires the separately built macOS Keychain and Chromium workers"]
    fn macos_keychain_same_run_handoff_recovers_chromium_login_without_desktop_reveal() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/macos-keychain-chromium"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(&worker_bin, "macos-keychain", "martyrdom-macos-keychain");
        install_built_worker(
            &worker_bin,
            "browser-chromium",
            "martyrdom-browser-chromium",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Keychain to Chromium handoff E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [CHROMIUM_ID, MACOS_KEYCHAIN_ID],
            "chromiumDecryptSecrets": true,
            "chromiumPlatform": "macos",
            "chromiumUseRecoveredKeychainSecret": true,
            "analysisSecrets": [{
                "techniqueId": MACOS_KEYCHAIN_ID,
                "slot": "password",
                "kind": "password",
                "value": MACOS_KEYCHAIN_PASSWORD
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        for technique_id in [MACOS_KEYCHAIN_ID, CHROMIUM_ID] {
            let run = progress
                .runs
                .iter()
                .find(|run| run.technique_id == technique_id)
                .unwrap();
            assert_eq!(
                run.status, "complete",
                "{technique_id}: {:?} / {:?}",
                run.message, run.error
            );
        }
        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("web.login".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, CHROMIUM_ID);
        assert_eq!(
            artifact.details["attributes"]["origin_url"],
            "https://handoff.example.invalid"
        );
        assert_eq!(artifact.details["attributes"]["username"], "alice-handoff");
        assert_eq!(artifact.details["attributes"]["password"], "[REDACTED]");

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='web.login' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, CHROMIUM_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(
            details["attributes"]["password"],
            MACOS_KEYCHAIN_HANDOFF_PASSWORD
        );
        assert_eq!(
            details["attributes"]["decryption_method"],
            "macos_safe_storage_aes128_cbc"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, MACOS_KEYCHAIN_PASSWORD);
        // The recovered Safe Storage value is intentionally retained as a restricted,
        // redacted Keychain evidence artifact. The same-run handoff must avoid GUI
        // reveal and request persistence, but must not erase that durable evidence.
    }

    fn electron_linux_keyring_recovery(
        fixture_name: &str,
        expected_password: &str,
        safe_storage_secret: &str,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root()
                .join("apps/api/tests/fixtures")
                .join(fixture_name),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "electron-chat-secrets",
            "martyrdom-electron-chat-secrets",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: format!("Disposable Electron Linux keyring recovery E2E ({fixture_name})"),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [ELECTRON_ID],
            "electronDecryptSecrets": true,
            "electronPlatform": "linux",
            "analysisSecrets": [{
                "techniqueId": ELECTRON_ID,
                "slot": "linuxKeyringPassword",
                "kind": "password",
                "value": CHROMIUM_KEYRING_PASSWORD
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| run.technique_id == ELECTRON_ID)
            .unwrap();
        assert_eq!(
            run.status, "complete",
            "message/error/processed/artifacts: {:?} / {:?} / {} / {}",
            run.message, run.error, run.processed, run.artifact_count
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 1);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("web.login".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, ELECTRON_ID);
        assert_eq!(artifact.details["sensitivity"], "secret");
        assert_eq!(artifact.details["attributes"]["origin_url"], "https://slack.invalid");
        assert_eq!(artifact.details["attributes"]["username"], "alice");
        assert_eq!(artifact.details["attributes"]["password"], "[REDACTED]");

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='web.login' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, ELECTRON_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(details["attributes"]["password"], expected_password);
        assert_eq!(details["attributes"]["username"], "alice");
        assert_eq!(
            details["attributes"]["decryption_method"],
            "linux_v11_keyring_secret_aes128_cbc"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(
            &state_dir,
            &case.id,
            CHROMIUM_KEYRING_PASSWORD,
        );
        assert_secret_absent_from_durable_state(&state_dir, &case.id, safe_storage_secret);
    }

    #[test]
    #[ignore = "requires the separately built Electron worker"]
    fn electron_directory_gnome_keyring_handoff_recovers_login_without_persisting_password() {
        electron_linux_keyring_recovery(
            "electron-linux-keyring",
            ELECTRON_GNOME_LOGIN_PASSWORD,
            ELECTRON_GNOME_SAFE_STORAGE_SECRET,
        );
    }

    #[test]
    #[ignore = "requires the separately built Electron worker"]
    fn electron_directory_kwallet_handoff_recovers_login_without_persisting_password() {
        electron_linux_keyring_recovery(
            "electron-linux-kwallet",
            ELECTRON_KWALLET_LOGIN_PASSWORD,
            ELECTRON_KWALLET_SAFE_STORAGE_SECRET,
        );
    }

    #[test]
    #[ignore = "requires the separately built Chromium worker"]
    fn chromium_directory_gnome_keyring_handoff_recovers_login_without_persisting_password() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/chromium-linux-keyring"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "browser-chromium",
            "martyrdom-browser-chromium",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Chromium GNOME keyring recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [CHROMIUM_ID],
            "chromiumDecryptSecrets": true,
            "chromiumPlatform": "linux",
            "analysisSecrets": [{
                "techniqueId": CHROMIUM_ID,
                "slot": "linuxKeyringPassword",
                "kind": "password",
                "value": CHROMIUM_KEYRING_PASSWORD
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| run.technique_id == CHROMIUM_ID)
            .unwrap();
        assert_eq!(
            run.status, "complete",
            "message/error: {:?} / {:?}",
            run.message, run.error
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 1);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("web.login".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, CHROMIUM_ID);
        assert_eq!(artifact.details["sensitivity"], "highly_sensitive");
        assert_eq!(artifact.details["attributes"]["username"], "alice-keyring");
        assert_eq!(artifact.details["attributes"]["password"], "[REDACTED]");

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='web.login' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, CHROMIUM_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(
            details["attributes"]["password"],
            CHROMIUM_KEYRING_LOGIN_PASSWORD
        );
        assert_eq!(details["attributes"]["username"], "alice-keyring");
        assert_eq!(
            details["attributes"]["decryption_method"],
            "linux_v11_keyring_secret_aes128_cbc"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, CHROMIUM_KEYRING_PASSWORD);
    }

    #[test]
    #[ignore = "requires the separately built Chromium worker"]
    fn chromium_directory_kwallet_handoff_recovers_login_without_persisting_password() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        copy_tree(
            &repository_root().join("apps/api/tests/fixtures/chromium-kwallet"),
            &evidence,
        );

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "browser-chromium",
            "martyrdom-browser-chromium",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Chromium KWallet recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [CHROMIUM_ID],
            "chromiumDecryptSecrets": true,
            "chromiumPlatform": "linux",
            "analysisSecrets": [{
                "techniqueId": CHROMIUM_ID,
                "slot": "linuxKeyringPassword",
                "kind": "password",
                "value": CHROMIUM_KEYRING_PASSWORD
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let artifacts = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("web.login".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        assert_eq!(artifacts.total, 1);
        let artifact = &artifacts.items[0];
        assert_eq!(artifact.parser_id, CHROMIUM_ID);
        assert_eq!(artifact.details["sensitivity"], "highly_sensitive");
        assert_eq!(artifact.details["attributes"]["username"], "alice-kwallet");
        assert_eq!(artifact.details["attributes"]["password"], "[REDACTED]");

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let details: String = analytics
            .query_row(
                "SELECT details_json FROM artifacts WHERE case_id=? AND data_source_id=? AND artifact_type='web.login' AND parser_id=? AND COALESCE(is_current,TRUE)=TRUE",
                duckdb::params![case.id, source.id, CHROMIUM_ID],
                |row| row.get(0),
            )
            .unwrap();
        let details: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(
            details["attributes"]["password"],
            CHROMIUM_KWALLET_LOGIN_PASSWORD
        );
        assert_eq!(details["attributes"]["username"], "alice-kwallet");
        assert_eq!(
            details["attributes"]["decryption_method"],
            "linux_v11_keyring_secret_aes128_cbc"
        );
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, CHROMIUM_KEYRING_PASSWORD);
    }

    #[test]
    #[ignore = "requires the separately built Windows EFS recovery worker and The Sleuth Kit"]
    fn windows_efs_image_recovery_promotes_exact_plaintext_without_persisting_private_key() {
        let temp = tempfile::tempdir().unwrap();
        let image = repository_root()
            .join("apps/api/tests/fixtures/windows-efs-image/synthetic-efs.ntfs.img");
        let payload = repository_root().join("apps/api/tests/fixtures/windows-efs-payload");
        let private_key = fs::read_to_string(payload.join("private-key.pkcs8.pem")).unwrap();
        let expected_plaintext = fs::read(payload.join("expected-plaintext.bin")).unwrap();

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "windows-efs-recovery",
            "martyrdom-windows-efs-recovery",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Windows EFS recovery E2E".into(),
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
                    path: image.display().to_string(),
                    kind: "disk-image".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [WINDOWS_EFS_ID],
            "analysisSecrets": [{
                "techniqueId": WINDOWS_EFS_ID,
                "slot": "privateKeyPkcs8Pem",
                "kind": "text",
                "value": private_key
            }]
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let run = progress
            .runs
            .iter()
            .find(|run| run.technique_id == WINDOWS_EFS_ID)
            .unwrap();
        assert_eq!(
            run.status, "complete",
            "message/error/processed/artifacts: {:?} / {:?} / {} / {}",
            run.message, run.error, run.processed, run.artifact_count
        );
        assert_eq!(run.processed, 1);
        assert_eq!(run.artifact_count, 1);

        let recovered_files = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("file.decrypted".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        let recovered = recovered_files
            .items
            .iter()
            .find(|artifact| artifact.parser_id == WINDOWS_EFS_ID)
            .expect("EFS worker did not emit a restricted decrypted-file artifact");
        assert_eq!(recovered.details["sensitivity"], "restricted");
        assert_eq!(recovered.details["attributes"]["logical_bytes"], 17);
        assert_eq!(
            recovered.details["attributes"]["plaintext_sha256"],
            "9b784816597c4032120c9dbfcd0837ce045c8c2500bf3d903e11ab923c715312"
        );

        let files = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(source.id.clone()),
                    page_size: Some(100),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        let parent = files
            .items
            .iter()
            .find(|file| file.name == "document.txt" && file.allocation != "derived")
            .expect("EFS source file was not indexed");
        let child = files
            .items
            .iter()
            .find(|file| {
                file.allocation == "derived"
                    && file.name == "document.txt"
                    && file.parent_id.as_deref() == Some(parent.id.as_str())
            })
            .expect("recovered EFS plaintext was not promoted");
        let plaintext = fs::read(
            child
                .content_path
                .as_ref()
                .expect("derived EFS plaintext content backing"),
        )
        .unwrap();
        assert_eq!(plaintext, expected_plaintext);

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let relationship: (String, String, String) = analytics
            .query_row(
                "SELECT parent_file_id, child_file_id, relationship FROM derived_relationships WHERE case_id=? AND data_source_id=? AND relationship='decrypted_copy'",
                duckdb::params![case.id, source.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(relationship.0, parent.id);
        assert_eq!(relationship.1, child.id);
        assert_eq!(relationship.2, "decrypted_copy");
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, &private_key);
    }

    #[test]
    #[ignore = "requires the separately built Electron secrets and Signal workers"]
    fn signal_sqlcipher_recovery_promotes_plaintext_and_schedules_signal_parser() {
        let temp = tempfile::tempdir().unwrap();
        let evidence = temp.path().join("evidence");
        let fixtures = repository_root().join("apps/api/tests/fixtures/signal-sqlcipher");
        copy_tree(&fixtures, &evidence);

        let worker_bin = temp.path().join("worker-bin");
        install_built_worker(
            &worker_bin,
            "electron-chat-secrets",
            "martyrdom-electron-chat-secrets",
        );
        install_built_worker(
            &worker_bin,
            "signal-artifacts",
            "martyrdom-signal-artifacts",
        );
        let state_dir = temp.path().join("state");
        let mut config = Config::for_data_dir(state_dir.clone());
        config.technique_bin_dir = Some(worker_bin);
        config.technique_dev_root = Some(repository_root().join("techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Disposable Signal SQLCipher recovery E2E".into(),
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
        wait_for_source(&core, &case.id, &source.id);

        let request: CreateAnalysisRun = serde_json::from_value(json!({
            "techniqueIds": [ELECTRON_ID, SIGNAL_ID],
            "electronDecryptSecrets": true,
            "electronPlatform": "windows",
            "electronMasterKeyHex": SIGNAL_PROFILE_KEY_HEX
        }))
        .unwrap();
        let plan = core.start_analysis(&case.id, &source.id, request).unwrap();
        wait_for_analysis(&core, &case.id, &plan.job.id);

        let progress = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let electron = progress
            .runs
            .iter()
            .find(|run| run.technique_id == ELECTRON_ID)
            .unwrap();
        assert_eq!(electron.status, "complete", "{:?}", electron.error);
        assert_eq!(electron.processed, 1);
        assert!(electron.artifact_count >= 2);
        let signal = progress
            .runs
            .iter()
            .find(|run| run.technique_id == SIGNAL_ID)
            .unwrap();
        assert_eq!(signal.status, "complete", "{:?}", signal.error);
        assert!(
            signal.processed >= 2,
            "the original encrypted database and promoted plaintext child should both be considered"
        );

        let recovered_files = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("file.decrypted".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        let recovered = recovered_files
            .items
            .iter()
            .find(|artifact| artifact.parser_id == ELECTRON_ID)
            .expect("Electron worker did not emit a restricted decrypted-file artifact");
        assert_eq!(recovered.details["sensitivity"], "restricted");
        assert_eq!(
            recovered.details["attributes"]["validation"],
            "sqlcipher_key_and_plaintext_quick_check"
        );

        let messages = core
            .list_artifacts(
                &case.id,
                ArtifactQuery {
                    data_source_id: Some(source.id.clone()),
                    artifact_type: Some("chat.message".into()),
                    ..ArtifactQuery::default()
                },
            )
            .unwrap();
        let message = messages
            .items
            .iter()
            .find(|artifact| artifact.details["attributes"]["body"] == SIGNAL_MESSAGE)
            .expect("promoted plaintext Signal database was not parsed downstream");
        assert_eq!(message.parser_id, SIGNAL_ID);

        let files = core
            .list_files(
                &case.id,
                FileQuery {
                    data_source_id: Some(source.id.clone()),
                    page_size: Some(100),
                    ..FileQuery::default()
                },
            )
            .unwrap();
        let parent = files
            .items
            .iter()
            .find(|file| file.name == "config.json")
            .expect("Signal config primary was not indexed");
        let child = files
            .items
            .iter()
            .find(|file| {
                file.allocation == "derived"
                    && file.name == "db.sqlite"
                    && file.parent_id.as_deref() == Some(parent.id.as_str())
            })
            .expect("verified plaintext Signal database was not promoted");
        let plaintext = fs::read(
            child
                .content_path
                .as_ref()
                .expect("derived Signal database content backing"),
        )
        .unwrap();
        assert!(plaintext.starts_with(b"SQLite format 3\0"));
        assert_eq!(plaintext.len(), 20_480);
        assert_eq!(
            sha256_hex(&plaintext),
            "8ba925e86f7a447fa13ac06d3a25311750980a598f4e46ae877efb0e5df89032"
        );

        drop(core);
        let analytics = duckdb::Connection::open(state_dir.join("analytics.duckdb")).unwrap();
        let relationship: (String, String, String) = analytics
            .query_row(
                "SELECT parent_file_id, child_file_id, relationship FROM derived_relationships WHERE case_id=? AND data_source_id=? AND relationship='decrypted_copy'",
                duckdb::params![case.id, source.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(relationship.0, parent.id);
        assert_eq!(relationship.1, child.id);
        assert_eq!(relationship.2, "decrypted_copy");
        drop(analytics);

        assert_secret_absent_from_durable_state(&state_dir, &case.id, SIGNAL_PROFILE_KEY_HEX);
    }
}
