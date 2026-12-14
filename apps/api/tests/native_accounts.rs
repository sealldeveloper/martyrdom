//! Disposable, synthetic account fixtures: native queries use the same
//! current-artifact projection as HTTP without starting an HTTP service.
use martyrdom_accounts::{
    AccountQuery, AssociationKind, AssociationQuery, AttributeQuery, AttributeValue, OpaqueCursor,
};
use martyrdom_api::{
    AppError, AppState, Config,
    models::{ArtifactBatch, ArtifactRecord, CaseRecord, DataSourceRecord, FileBatch, FileRecord},
    native::NativeCore,
};
use rusqlite::Connection;
use serde_json::json;
use tempfile::tempdir;

fn case(id: &str) -> CaseRecord {
    CaseRecord {
        id: id.into(),
        name: id.into(),
        number: String::new(),
        examiner: String::new(),
        description: String::new(),
        status: "open".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
        data_source_count: 0,
    }
}

fn source(case_id: &str, id: &str) -> DataSourceRecord {
    DataSourceRecord {
        id: id.into(),
        case_id: case_id.into(),
        name: id.into(),
        path: "/synthetic/not-read".into(),
        canonical_path: "/synthetic/not-read".into(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: 0,
        artifact_count: 0,
        technique_ids: vec!["org.martyrdom.windows.accounts".into()],
        error: None,
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    }
}

fn account_artifact(case_id: &str, source_id: &str, id: &str, login: &str) -> ArtifactRecord {
    ArtifactRecord {
        id: format!("{source_id}-{id}-row"),
        case_id: case_id.into(),
        data_source_id: source_id.into(),
        file_id: (source_id == "source-a" && id == "alice").then(|| "sam-file".into()),
        artifact_type: "os.account".into(),
        title: login.into(),
        value: id.into(),
        source: "Windows/System32/config/SAM".into(),
        timestamp: Some("2026-01-01T00:00:00Z".into()),
        domain: None,
        details: json!({"attributes": {
            "id": format!("account-{id}"), "username": login,
            "account_type": "user", "rid": 9_007_199_254_740_993_u64,
            "status": "active", "enabled": true,
        }}),
        parser_id: "org.martyrdom.windows.accounts".into(),
        parser_version: "0.1.0".into(),
        provenance: json!({
            "source": "SAM", "sourcePath": "Windows/System32/config/SAM",
            "format": "windows-registry-hive",
            "locator": "registry:SAM\\Domains\\Account\\Users\\000003E9 value Some(\"V\")",
            "sourceObjectId": "9007199254740993"
        }),
    }
}

fn file() -> FileRecord {
    FileRecord {
        id: "sam-file".into(),
        case_id: "case-a".into(),
        data_source_id: "source-a".into(),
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

fn attrs(account_id: &str, limit: u16) -> AttributeQuery {
    AttributeQuery {
        account_id: account_id.into(),
        cursor: None,
        limit,
    }
}

fn associations(account_id: &str, limit: u16) -> AssociationQuery {
    AssociationQuery {
        account_id: account_id.into(),
        kind: None,
        cursor: None,
        limit,
    }
}

#[test]
fn native_account_projection_is_scoped_paged_lossless_and_deletion_fenced() {
    let temp = tempdir().unwrap();
    let config = Config::for_data_dir(temp.path().join("workspace"));
    // Never open two owners of one exclusive workspace concurrently.
    let state = AppState::bootstrap(config.clone()).unwrap();
    for case_id in ["case-a", "case-b"] {
        state.control.create_case(&case(case_id)).unwrap();
    }
    for (case_id, source_id) in [
        ("case-a", "source-a"),
        ("case-a", "source-b"),
        ("case-b", "source-c"),
    ] {
        state
            .control
            .create_source(&source(case_id, source_id))
            .unwrap();
    }
    state
        .analytics
        .append_file_batch(&FileBatch {
            case_id: "case-a".into(),
            source_id: "source-a".into(),
            rows: vec![file()],
            batch_sequence: 1,
        })
        .unwrap();
    for (case_id, source_id, names) in [
        (
            "case-a",
            "source-a",
            vec![("alice", "alice"), ("alex", "alex")],
        ),
        ("case-a", "source-b", vec![("bob", "bob")]),
        ("case-b", "source-c", vec![("secret", "secret")]),
    ] {
        state
            .analytics
            .append_artifact_batch(&ArtifactBatch {
                case_id: case_id.into(),
                source_id: source_id.into(),
                rows: names
                    .into_iter()
                    .map(|(id, login)| account_artifact(case_id, source_id, id, login))
                    .collect(),
                batch_sequence: 2,
                module_run_id: None,
                technique_id: None,
            })
            .unwrap();
    }
    drop(state);

    let native = NativeCore::bootstrap(config.clone()).unwrap();
    let page = native
        .search_accounts(
            "case-a",
            Some("source-a"),
            AccountQuery {
                limit: 1,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(page.total, Some(2));
    assert_eq!(page.items.len(), 1);
    let cursor = page.next_cursor.clone().expect("bounded cursor");
    let next = native
        .search_accounts(
            "case-a",
            Some("source-a"),
            AccountQuery {
                cursor: Some(cursor.clone()),
                limit: 1,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(next.items.len(), 1);
    assert_eq!(next.total, Some(2));
    assert_ne!(page.items[0].id, next.items[0].id);
    assert!(next.next_cursor.is_none());
    assert_eq!(
        native
            .search_accounts(
                "case-a",
                Some("source-a"),
                AccountQuery {
                    limit: 0,
                    ..Default::default()
                }
            )
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        native
            .search_accounts(
                "case-a",
                Some("source-a"),
                AccountQuery {
                    limit: u16::MAX,
                    ..Default::default()
                }
            )
            .unwrap()
            .items
            .len(),
        2
    );
    assert!(matches!(
        native.search_accounts(
            "case-a",
            Some("source-b"),
            AccountQuery {
                cursor: Some(cursor),
                limit: 1,
                ..Default::default()
            },
        ),
        Err(AppError::BadRequest(_))
    ));
    assert_eq!(
        native
            .search_accounts(
                "case-a",
                None,
                AccountQuery {
                    search: " ali ".into(),
                    ..Default::default()
                },
            )
            .unwrap()
            .items[0]
            .id,
        "account-alice"
    );
    assert_eq!(
        native
            .search_accounts("case-a", None, AccountQuery::default())
            .unwrap()
            .total,
        Some(3)
    );
    assert_eq!(
        native
            .search_accounts("case-b", None, AccountQuery::default())
            .unwrap()
            .total,
        Some(1)
    );
    assert_eq!(
        native
            .search_accounts("case-a", Some("  "), AccountQuery::default())
            .unwrap()
            .total,
        Some(3)
    );
    let details = native
        .get_account("case-a", Some("source-a"), "account-alice")
        .unwrap()
        .unwrap();
    assert_eq!(details.summary.id, "account-alice");
    assert_eq!(details.created_at, Some(1_767_225_600));
    assert_eq!(details.instances.len(), 1);
    assert_eq!(details.instances[0].data_source.id, "source-a");
    assert_eq!(details.provenance.len(), 1);
    assert!(details.provenance[0].validate().is_ok());
    assert_eq!(
        details.provenance[0].source_object_id,
        Some(9_007_199_254_740_993)
    );
    assert!(
        native
            .get_account("case-a", Some("source-a"), "account-bob")
            .unwrap()
            .is_none()
    );
    let attributes = native
        .list_account_attributes("case-a", Some("source-a"), attrs("account-alice", 250))
        .unwrap();
    assert!(attributes.total.unwrap() >= 4);
    assert!(
        attributes
            .items
            .iter()
            .all(|item| item.provenance.validate().is_ok())
    );
    assert!(
        attributes
            .items
            .iter()
            .all(|item| item.data_source.as_ref().unwrap().id == "source-a")
    );
    assert!(attributes.items.iter().any(|item| {
        item.name == "rid" && item.value == AttributeValue::Signed(9_007_199_254_740_993)
    }));
    let attributes_page = native
        .list_account_attributes("case-a", Some("source-a"), attrs("account-alice", 1))
        .unwrap();
    assert_eq!(attributes_page.items.len(), 1);
    assert!(attributes_page.next_cursor.is_some());
    let mut other_account = attrs("account-alex", 1);
    other_account.cursor = attributes_page.next_cursor;
    assert!(matches!(
        native.list_account_attributes("case-a", Some("source-a"), other_account),
        Err(AppError::BadRequest(_))
    ));

    let artifacts = native
        .list_account_associations(
            "case-a",
            Some("source-a"),
            associations("account-alice", 250),
        )
        .unwrap();
    assert!(
        artifacts
            .items
            .iter()
            .any(|item| item.kind == AssociationKind::Artifact)
    );
    assert!(
        artifacts
            .items
            .iter()
            .any(|item| item.kind == AssociationKind::File)
    );
    assert!(
        artifacts
            .items
            .iter()
            .all(|item| item.provenance.validate().is_ok())
    );
    let mut files = associations("account-alice", 1);
    files.kind = Some(AssociationKind::File);
    let file_page = native
        .list_account_associations("case-a", Some("source-a"), files)
        .unwrap();
    assert_eq!(file_page.items.len(), 1);
    assert!(
        file_page
            .items
            .iter()
            .all(|item| item.kind == AssociationKind::File)
    );

    for case_id in ["missing-case"] {
        assert!(matches!(
            native.search_accounts(case_id, None, AccountQuery::default()),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            native.get_account(case_id, None, "account-alice"),
            Err(AppError::NotFound(_))
        ));
    }
    for source_id in ["missing-source", "source-c", " source-a "] {
        assert!(matches!(
            native.search_accounts("case-a", Some(source_id), AccountQuery::default()),
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            native.get_account("case-a", Some(source_id), "account-alice"),
            Err(AppError::NotFound(_))
        ));
    }
    assert!(matches!(
        native.list_account_attributes("case-a", Some("source-c"), attrs("account-alice", 50)),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        native.list_account_associations(
            "case-a",
            Some("source-c"),
            associations("account-alice", 50)
        ),
        Err(AppError::NotFound(_))
    ));
    assert!(
        native
            .get_account("case-a", None, "absent")
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        native.list_account_attributes("case-a", None, attrs("absent", 50)),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        native.list_account_associations("case-a", None, associations("absent", 50)),
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        native.search_accounts(
            "case-a",
            None,
            AccountQuery {
                search: "x".repeat(513),
                ..Default::default()
            },
        ),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        native.search_accounts(
            "case-a",
            None,
            AccountQuery {
                realm_id: Some("x\ny".into()),
                ..Default::default()
            },
        ),
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        native.search_accounts(
            "case-a",
            None,
            AccountQuery {
                cursor: Some(OpaqueCursor::new("bogus").unwrap()),
                ..Default::default()
            },
        ),
        Err(AppError::BadRequest(_))
    ));
    // Serde's transparent deserializer bypasses OpaqueCursor::new; the native
    // seam must still reject an empty cursor rather than treating it as page 1.
    let forged_empty: OpaqueCursor = serde_json::from_str("\"\"").unwrap();
    assert!(matches!(
        native.search_accounts(
            "case-a",
            None,
            AccountQuery {
                cursor: Some(forged_empty),
                ..Default::default()
            },
        ),
        Err(AppError::BadRequest(_))
    ));
    let connection = Connection::open(&config.control_db).unwrap();
    connection
        .execute(
            "INSERT INTO deletion_intents VALUES('pending', 'case-a', 'source-a', 'intent')",
            [],
        )
        .unwrap();
    for scope in [Some("source-a"), None] {
        assert!(matches!(
            native.search_accounts("case-a", scope, AccountQuery::default()),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            native.get_account("case-a", scope, "account-alice"),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            native.list_account_attributes("case-a", scope, attrs("account-alice", 1)),
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            native.list_account_associations("case-a", scope, associations("account-alice", 1)),
            Err(AppError::Conflict(_))
        ));
    }
    assert_eq!(
        native
            .search_accounts("case-a", Some("source-b"), AccountQuery::default())
            .unwrap()
            .total,
        Some(1)
    );
    assert!(
        native
            .get_account("case-a", Some("source-b"), "account-bob")
            .unwrap()
            .is_some()
    );
    assert!(
        native
            .list_account_attributes("case-a", Some("source-b"), attrs("account-bob", 1))
            .is_ok()
    );
    assert!(
        native
            .list_account_associations("case-a", Some("source-b"), associations("account-bob", 1))
            .is_ok()
    );
    assert_eq!(
        native
            .search_accounts("case-b", None, AccountQuery::default())
            .unwrap()
            .total,
        Some(1)
    );
}
