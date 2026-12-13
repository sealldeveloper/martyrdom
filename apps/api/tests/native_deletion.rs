//! Native deletion exercises disposable case data; evidence originals are sentinels.
#![cfg(target_os = "linux")]

use std::path::PathBuf;

use postmortem_api::{
    AppError, Config,
    control::{ControlStore, SqliteControlStore, now},
    models::{CreateCase, DataSourceRecord, JobRecord},
    native::NativeCore,
};
use rusqlite::Connection;
use tempfile::{TempDir, tempdir};

struct Fixture {
    _temp: TempDir,
    config: Config,
    core: NativeCore,
    case_a: String,
    case_b: String,
    originals: Vec<PathBuf>,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempdir().unwrap();
        let config = Config::for_data_dir(temp.path().join("disposable-state"));
        let core = NativeCore::bootstrap(config.clone()).unwrap();
        assert!(core.deletion_capabilities().delete_cases);
        assert!(core.deletion_capabilities().delete_data_sources);
        let case_a = core
            .create_case(CreateCase {
                name: "Disposable case A".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap()
            .id;
        let case_b = core
            .create_case(CreateCase {
                name: "Disposable case B".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap()
            .id;
        let store = SqliteControlStore::new(&config.control_db);
        let mut originals = Vec::new();
        for (case_id, source_id) in [
            (&case_a, "source-a"),
            (&case_a, "source-b"),
            (&case_b, "source-c"),
        ] {
            let evidence = temp.path().join(format!("original-{source_id}"));
            std::fs::create_dir(&evidence).unwrap();
            let sentinel = evidence.join("original.txt");
            std::fs::write(&sentinel, b"ORIGINAL EVIDENCE SENTINEL").unwrap();
            originals.push(sentinel);
            store
                .create_source(&DataSourceRecord {
                    id: source_id.into(),
                    case_id: case_id.clone(),
                    name: source_id.into(),
                    path: evidence.to_string_lossy().into_owned(),
                    canonical_path: evidence
                        .canonicalize()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    kind: "directory".into(),
                    status: "ready".into(),
                    file_count: 0,
                    artifact_count: 0,
                    technique_ids: Vec::new(),
                    error: None,
                    created_at: now(),
                    updated_at: now(),
                })
                .unwrap();
            let owned = config
                .data_dir
                .join("cases")
                .join(case_id)
                .join("sources")
                .join(source_id)
                .join("derived");
            std::fs::create_dir_all(&owned).unwrap();
            std::fs::write(owned.join("generated.bin"), b"APPLICATION-OWNED").unwrap();
        }
        Self {
            _temp: temp,
            config,
            core,
            case_a,
            case_b,
            originals,
        }
    }

    fn owned_source(&self, case_id: &str, source_id: &str) -> PathBuf {
        self.config
            .data_dir
            .join("cases")
            .join(case_id)
            .join("sources")
            .join(source_id)
    }

    fn assert_originals_untouched(&self) {
        for original in &self.originals {
            assert_eq!(
                std::fs::read(original).unwrap(),
                b"ORIGINAL EVIDENCE SENTINEL"
            );
        }
    }
}

fn job(case_id: &str, source_id: &str, status: &str) -> JobRecord {
    JobRecord {
        id: format!("job-{source_id}"),
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        technique_id: None,
        technique_version: None,
        parent_job_id: None,
        status: status.into(),
        phase: status.into(),
        processed: 0,
        total: Some(1),
        warning_count: 0,
        message: String::new(),
        error: None,
        created_at: now(),
        started_at: None,
        completed_at: None,
    }
}

#[test]
fn native_scoped_source_and_case_deletion_preserves_originals_and_siblings() {
    let fixture = Fixture::new();
    let a = &fixture.case_a;
    let b = &fixture.case_b;
    assert!(matches!(
        fixture.core.delete_source(a, "source-c"),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        fixture.core.delete_source(a, "../source-a"),
        Err(AppError::BadRequest(_))
    ));
    assert!(fixture.owned_source(a, "source-a").exists());

    fixture.core.delete_source(a, "source-a").unwrap();
    assert_eq!(fixture.core.list_sources(a).unwrap().len(), 1);
    assert!(!fixture.owned_source(a, "source-a").exists());
    assert!(fixture.owned_source(a, "source-b").exists());
    assert!(fixture.owned_source(b, "source-c").exists());
    assert!(matches!(
        fixture.core.delete_source(a, "source-a"),
        Err(AppError::NotFound(_))
    ));
    let connection = Connection::open(&fixture.config.control_db).unwrap();
    let event_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM event_journal WHERE case_id=? AND event_type='source.deleted'",
            [a],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        event_count, 1,
        "source deletion keeps durable event journal"
    );

    fixture.core.delete_case(a).unwrap();
    assert!(matches!(
        fixture.core.get_case(a),
        Err(AppError::NotFound(_))
    ));
    assert!(fixture.core.get_case(b).is_ok());
    assert!(!fixture.config.data_dir.join("cases").join(a).exists());
    assert!(fixture.owned_source(b, "source-c").exists());
    fixture.assert_originals_untouched();
}

#[test]
fn busy_native_deletion_refuses_without_intent_or_owned_tree_mutation() {
    let fixture = Fixture::new();
    let store = SqliteControlStore::new(&fixture.config.control_db);
    store
        .create_job(&job(&fixture.case_a, "source-a", "queued"))
        .unwrap();
    assert!(matches!(
        fixture.core.delete_source(&fixture.case_a, "source-a"),
        Err(AppError::Conflict(_))
    ));
    assert!(matches!(
        fixture.core.delete_case(&fixture.case_a),
        Err(AppError::Conflict(_))
    ));
    let connection = Connection::open(&fixture.config.control_db).unwrap();
    let intents: i64 = connection
        .query_row("SELECT COUNT(*) FROM deletion_intents", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(intents, 0, "busy work must not create an intent");
    assert!(fixture.owned_source(&fixture.case_a, "source-a").exists());
    assert!(fixture.owned_source(&fixture.case_a, "source-b").exists());
    fixture.assert_originals_untouched();
}

#[test]
fn failed_final_native_phase_retains_intent_then_same_delete_recovers() {
    let fixture = Fixture::new();
    let connection = Connection::open(&fixture.config.control_db).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER synthetic_native_failure BEFORE DELETE ON data_sources \
             WHEN OLD.id='source-a' BEGIN SELECT RAISE(ABORT,'synthetic cleanup fault'); END;",
        )
        .unwrap();
    drop(connection);
    assert!(matches!(
        fixture.core.delete_source(&fixture.case_a, "source-a"),
        Err(AppError::Conflict(_))
    ));
    let connection = Connection::open(&fixture.config.control_db).unwrap();
    let phase: String = connection
        .query_row(
            "SELECT phase FROM deletion_intents WHERE case_id=? AND source_key='source-a'",
            [&fixture.case_a],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(phase, "workspace");
    assert!(!fixture.owned_source(&fixture.case_a, "source-a").exists());
    assert_eq!(fixture.core.list_sources(&fixture.case_a).unwrap().len(), 2);
    connection
        .execute_batch("DROP TRIGGER synthetic_native_failure")
        .unwrap();
    drop(connection);
    fixture
        .core
        .delete_source(&fixture.case_a, "source-a")
        .unwrap();
    assert_eq!(fixture.core.list_sources(&fixture.case_a).unwrap().len(), 1);
    assert!(fixture.owned_source(&fixture.case_a, "source-b").exists());
    fixture.assert_originals_untouched();
}
