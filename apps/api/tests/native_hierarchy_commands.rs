use postmortem_api::{
    AppError, AppState, Config,
    hierarchy::{file_children, source_file_roots, source_summary},
    models::{CaseRecord, DataSourceRecord, FileBatch, FileHierarchyQuery, FileRecord},
};
use postmortem_source_summary::SourceState;
use tempfile::{TempDir, tempdir};

fn file(case: &str, source: &str, id: &str, parent: Option<&str>, kind: &str) -> FileRecord {
    FileRecord {
        id: id.into(),
        case_id: case.into(),
        data_source_id: source.into(),
        parent_id: parent.map(str::to_owned),
        name: id.into(),
        path: id.into(),
        extension: String::new(),
        mime_type: "application/octet-stream".into(),
        acquisition_mime_type: "application/octet-stream".into(),
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: Some(42),
        modified_at: None,
        created_at: None,
        accessed_at: None,
        hash: None,
        kind: kind.into(),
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

fn fixture() -> (TempDir, AppState) {
    let temp = tempdir().unwrap();
    let state = AppState::bootstrap(Config::for_data_dir(temp.path().join("isolated"))).unwrap();
    for case_id in ["case-a", "case-b"] {
        state
            .control
            .create_case(&CaseRecord {
                id: case_id.into(),
                name: case_id.into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                status: "open".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
                data_source_count: 0,
            })
            .unwrap();
    }
    for (case_id, source_id) in [
        ("case-a", "source-a"),
        ("case-a", "source-b"),
        ("case-b", "source-c"),
    ] {
        state
            .control
            .create_source(&DataSourceRecord {
                id: source_id.into(),
                case_id: case_id.into(),
                name: source_id.into(),
                path: temp.path().display().to_string(),
                canonical_path: temp.path().display().to_string(),
                kind: "directory".into(),
                status: "ready".into(),
                file_count: 0,
                artifact_count: 0,
                technique_ids: vec![],
                error: None,
                created_at: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
            })
            .unwrap();
    }
    for (case_id, source_id, rows) in [
        (
            "case-a",
            "source-a",
            vec![
                file("case-a", "source-a", "directory", None, "directory"),
                file("case-a", "source-a", "other-dir", None, "directory"),
                file("case-a", "source-a", "root.txt", None, "file"),
                file("case-a", "source-a", "child.txt", Some("directory"), "file"),
            ],
        ),
        (
            "case-a",
            "source-b",
            vec![file("case-a", "source-b", "foreign-dir", None, "directory")],
        ),
        (
            "case-b",
            "source-c",
            vec![file(
                "case-b",
                "source-c",
                "other-case-dir",
                None,
                "directory",
            )],
        ),
    ] {
        state
            .analytics
            .append_file_batch(&FileBatch {
                case_id: case_id.into(),
                source_id: source_id.into(),
                rows,
                batch_sequence: 1,
            })
            .unwrap();
    }
    (temp, state)
}

#[test]
fn source_roots_and_children_are_scoped_and_cursor_paged() {
    let (_temp, state) = fixture();
    let first = source_file_roots(
        &state,
        "case-a",
        "source-a",
        FileHierarchyQuery {
            limit: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(first.total, 3);
    assert_eq!(first.page, 1);
    assert_eq!(first.items[0].id, "directory");
    let next = first.next_cursor.clone().expect("root has another page");
    let second = source_file_roots(
        &state,
        "case-a",
        "source-a",
        FileHierarchyQuery {
            cursor: Some(next.clone()),
            limit: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(second.page, 2);
    assert_eq!(second.items[0].id, "other-dir");
    assert!(matches!(
        source_file_roots(
            &state,
            "case-a",
            "source-b",
            FileHierarchyQuery {
                cursor: Some(next.clone()),
                ..Default::default()
            }
        ),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        source_file_roots(
            &state,
            "case-a",
            "source-a",
            FileHierarchyQuery {
                page: Some(2),
                ..Default::default()
            }
        ),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        source_file_roots(
            &state,
            "case-a",
            "source-a",
            FileHierarchyQuery {
                data_source_id: Some("source-b".into()),
                ..Default::default()
            }
        ),
        Err(AppError::BadRequest(_))
    ));
    let children = file_children(
        &state,
        "case-a",
        "source-a",
        "directory",
        FileHierarchyQuery::default(),
    )
    .unwrap();
    assert_eq!(children.total, 1);
    assert_eq!(children.items[0].id, "child.txt");
    assert!(matches!(
        file_children(
            &state,
            "case-a",
            "source-a",
            "directory",
            FileHierarchyQuery {
                cursor: Some(next),
                ..Default::default()
            }
        ),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        file_children(
            &state,
            "case-a",
            "source-a",
            "root.txt",
            FileHierarchyQuery::default()
        ),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        file_children(
            &state,
            "case-a",
            "source-a",
            "foreign-dir",
            FileHierarchyQuery::default()
        ),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        file_children(
            &state,
            "case-a",
            "source-a",
            "other-case-dir",
            FileHierarchyQuery::default()
        ),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        file_children(
            &state,
            "case-a",
            "source-a",
            "directory",
            FileHierarchyQuery {
                data_source_id: Some("source-b".into()),
                ..Default::default()
            }
        ),
        Err(AppError::BadRequest(_))
    ));
}

#[test]
fn summary_reuses_canonical_projection_and_missing_scopes_do_not_leak() {
    let (_temp, state) = fixture();
    let snapshot = source_summary(&state, "case-a", "source-a", None).unwrap();
    snapshot.validate().unwrap();
    assert_eq!(snapshot.identity.id, "source-a");
    assert_eq!(snapshot.identity.state, SourceState::Ready);
    assert_eq!(snapshot.counts.files.0, 2);
    assert_eq!(snapshot.counts.directories.0, 2);
    assert_eq!(snapshot.watermark.sequence.0, 1);
    assert_eq!(
        source_summary(&state, "case-a", "source-b", Some(1_u16))
            .unwrap()
            .counts
            .files
            .0,
        0
    );
    assert!(matches!(
        source_summary(&state, "case-b", "source-a", None),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        source_file_roots(&state, "case-a", "source-c", FileHierarchyQuery::default()),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        file_children(
            &state,
            "missing-case",
            "source-a",
            "directory",
            FileHierarchyQuery::default()
        ),
        Err(AppError::NotFound(_))
    ));
}

#[test]
fn pending_deletion_rejects_all_explorer_reads() {
    let (_temp, state) = fixture();
    let connection = rusqlite::Connection::open(&state.config.control_db).unwrap();
    connection
        .execute(
            "INSERT INTO deletion_intents VALUES('pending', 'case-a', 'source-a', 'intent')",
            [],
        )
        .unwrap();
    assert!(matches!(
        source_file_roots(&state, "case-a", "source-a", FileHierarchyQuery::default()),
        Err(AppError::Conflict(_))
    ));
    assert!(matches!(
        file_children(
            &state,
            "case-a",
            "source-a",
            "directory",
            FileHierarchyQuery::default()
        ),
        Err(AppError::Conflict(_))
    ));
    assert!(matches!(
        source_summary(&state, "case-a", "source-a", None),
        Err(AppError::Conflict(_))
    ));
    assert_eq!(
        source_file_roots(&state, "case-a", "source-b", FileHierarchyQuery::default())
            .unwrap()
            .total,
        1
    );
}
