use std::{collections::BTreeMap, fs};

use chrono::{TimeZone, Utc};
use postmortem_correlation::{
    AssessmentUpdate, CaseRecord, CommonPropertyQuery, CorrelationError, DataSourceRecord,
    FileProperty, IngestBatch, IngestDisposition, KnownStatus, OccurrenceInput, PageRequest,
    PropertyInput, Repository, RepositoryConfig, RepositoryKey,
};
use tempfile::tempdir;

fn config() -> RepositoryConfig {
    RepositoryConfig::new(RepositoryKey::new([23; 32]))
}

fn register(repository: &Repository, case_id: &str, source_id: &str) {
    repository
        .register_case(&CaseRecord {
            case_id: case_id.into(),
            display_name: Some(format!("Private {case_id}")),
            created_at: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
        })
        .unwrap();
    repository
        .register_data_source(&DataSourceRecord {
            case_id: case_id.into(),
            data_source_id: source_id.into(),
            display_name: Some(format!("Private {source_id}")),
        })
        .unwrap();
}

fn domain_occurrence(domain: &str, item: &str) -> OccurrenceInput {
    OccurrenceInput {
        property: PropertyInput::Domain(domain.into()),
        external_item_id: item.into(),
        observed_at: None,
        path_hint: Some("Users/Alice/History".into()),
        context: BTreeMap::from([("private".into(), serde_json::json!("secret"))]),
    }
}

#[test]
fn cross_case_counts_frequency_and_common_query_are_correct() {
    let repository = Repository::in_memory(config()).unwrap();
    for (case_id, source_id, batch_id) in [
        ("case-a", "disk-a", "batch-a"),
        ("case-a", "disk-b", "batch-b"),
        ("case-b", "disk-c", "batch-c"),
    ] {
        register(&repository, case_id, source_id);
        repository
            .ingest(&IngestBatch {
                batch_id: batch_id.into(),
                case_id: case_id.into(),
                data_source_id: source_id.into(),
                occurrences: vec![domain_occurrence("Example.COM.", "history-1")],
            })
            .unwrap();
    }

    let summary = repository
        .lookup(&PropertyInput::Domain("example.com".into()))
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(summary.occurrence_count, 3);
    assert_eq!(summary.data_source_count, 3);
    assert_eq!(summary.case_count, 2);
    assert_eq!(summary.frequency_percent, 100.0);

    let common = repository
        .common_properties(
            &CommonPropertyQuery {
                property_types: vec![],
                minimum_data_sources: 2,
                maximum_frequency_percent: Some(100.0),
                required_case_id: Some("case-b".into()),
            },
            &PageRequest::default(),
        )
        .unwrap();
    assert_eq!(common.items.len(), 1);
    assert_eq!(
        common.items[0].property.property_id,
        summary.property.property_id
    );
}

#[test]
fn batches_are_semantically_idempotent_and_conflicts_are_rejected() {
    let repository = Repository::in_memory(config()).unwrap();
    register(&repository, "case", "disk");
    let batch = IngestBatch {
        batch_id: "stable-batch".into(),
        case_id: "case".into(),
        data_source_id: "disk".into(),
        occurrences: vec![domain_occurrence("Example.com", "item")],
    };
    let first = repository.ingest(&batch).unwrap();
    assert_eq!(first.disposition, IngestDisposition::Applied);
    assert_eq!(first.occurrences_inserted, 1);
    let replay = repository.ingest(&batch).unwrap();
    assert_eq!(replay.disposition, IngestDisposition::AlreadyApplied);
    assert_eq!(replay.occurrences_inserted, 1);

    let mut changed = batch;
    changed.occurrences[0].external_item_id = "different-item".into();
    assert!(matches!(
        repository.ingest(&changed),
        Err(CorrelationError::IdempotencyConflict { .. })
    ));
    assert_eq!(
        repository
            .lookup(&PropertyInput::Domain("example.com".into()))
            .unwrap()[0]
            .occurrence_count,
        1
    );
}

#[test]
fn file_inputs_expand_without_conflating_hash_namespaces() {
    let repository = Repository::in_memory(config()).unwrap();
    register(&repository, "case", "disk");
    let property = PropertyInput::File(FileProperty {
        md5: Some("a".repeat(32)),
        sha256: Some("b".repeat(64)),
        path: Some("Users/Alice/report.docx".into()),
        case_insensitive_path: true,
        ..FileProperty::default()
    });
    let outcome = repository
        .ingest(&IngestBatch {
            batch_id: "file-batch".into(),
            case_id: "case".into(),
            data_source_id: "disk".into(),
            occurrences: vec![OccurrenceInput {
                property: property.clone(),
                external_item_id: "file-42".into(),
                observed_at: None,
                path_hint: None,
                context: BTreeMap::new(),
            }],
        })
        .unwrap();
    assert_eq!(outcome.properties_touched, 3);
    assert_eq!(outcome.occurrences_inserted, 3);
    assert_eq!(repository.lookup(&property).unwrap().len(), 3);
}

#[test]
fn assessment_updates_are_versioned_and_counted() {
    let mut configuration = config();
    configuration.privacy.allow_comments = true;
    let repository = Repository::in_memory(configuration).unwrap();
    register(&repository, "case", "disk");
    repository
        .ingest(&IngestBatch {
            batch_id: "batch".into(),
            case_id: "case".into(),
            data_source_id: "disk".into(),
            occurrences: vec![domain_occurrence("malware.example", "item")],
        })
        .unwrap();
    let property_id = repository
        .lookup(&PropertyInput::Domain("malware.example".into()))
        .unwrap()[0]
        .property
        .property_id;
    let first = repository
        .set_assessment(
            property_id,
            &AssessmentUpdate {
                status: KnownStatus::Notable,
                score: 100,
                comment: Some("Confirmed by examiner".into()),
                provenance: "manual-tag:notable".into(),
                updated_by: "examiner-1".into(),
                expected_version: None,
            },
        )
        .unwrap();
    assert_eq!(first.version, 1);
    assert!(matches!(
        repository.set_assessment(
            property_id,
            &AssessmentUpdate {
                status: KnownStatus::Known,
                score: -100,
                comment: None,
                provenance: "hash-set:known".into(),
                updated_by: "examiner-2".into(),
                expected_version: None,
            }
        ),
        Err(CorrelationError::AssessmentConflict { .. })
    ));
    let second = repository
        .set_assessment(
            property_id,
            &AssessmentUpdate {
                status: KnownStatus::Known,
                score: -100,
                comment: None,
                provenance: "hash-set:known".into(),
                updated_by: "examiner-2".into(),
                expected_version: Some(1),
            },
        )
        .unwrap();
    assert_eq!(second.version, 2);
    let counts = repository.status_counts().unwrap();
    assert_eq!(counts.known_properties, 1);
    assert_eq!(counts.known_occurrences, 1);
    assert_eq!(counts.notable_properties, 0);
}

#[test]
fn occurrence_pagination_has_no_gaps_and_cursor_is_query_bound() {
    let repository = Repository::in_memory(config()).unwrap();
    register(&repository, "case", "disk");
    repository
        .ingest(&IngestBatch {
            batch_id: "batch".into(),
            case_id: "case".into(),
            data_source_id: "disk".into(),
            occurrences: (0..5)
                .map(|number| domain_occurrence("example.com", &format!("item-{number}")))
                .collect(),
        })
        .unwrap();
    let property_id = repository
        .lookup(&PropertyInput::Domain("example.com".into()))
        .unwrap()[0]
        .property
        .property_id;
    let first = repository
        .occurrences(
            property_id,
            &PageRequest {
                limit: 2,
                cursor: None,
            },
        )
        .unwrap();
    assert_eq!(first.items.len(), 2);
    let second = repository
        .occurrences(
            property_id,
            &PageRequest {
                limit: 2,
                cursor: first.next_cursor.clone(),
            },
        )
        .unwrap();
    let third = repository
        .occurrences(
            property_id,
            &PageRequest {
                limit: 2,
                cursor: second.next_cursor,
            },
        )
        .unwrap();
    assert_eq!(second.items.len(), 2);
    assert_eq!(third.items.len(), 1);
    assert!(third.next_cursor.is_none());
    assert!(
        repository
            .occurrences(
                property_id + 1,
                &PageRequest {
                    limit: 2,
                    cursor: first.next_cursor,
                }
            )
            .is_err()
    );
}

#[test]
fn conservative_defaults_do_not_persist_sensitive_plaintext_or_labels() {
    let directory = tempdir().unwrap();
    let database = directory.path().join("correlation.sqlite");
    {
        let repository = Repository::open(&database, config()).unwrap();
        register(&repository, "case", "disk");
        repository
            .ingest(&IngestBatch {
                batch_id: "batch".into(),
                case_id: "case".into(),
                data_source_id: "disk".into(),
                occurrences: vec![OccurrenceInput {
                    property: PropertyInput::Email("VeryPrivate.Person@Example.com".into()),
                    external_item_id: "item".into(),
                    observed_at: None,
                    path_hint: Some("Users/VeryPrivate/Mail".into()),
                    context: BTreeMap::from([(
                        "body".into(),
                        serde_json::json!("ultra-private-message"),
                    )]),
                }],
            })
            .unwrap();
    }
    let mut all_bytes = Vec::new();
    for entry in fs::read_dir(directory.path()).unwrap() {
        all_bytes.extend(fs::read(entry.unwrap().path()).unwrap());
    }
    let haystack = String::from_utf8_lossy(&all_bytes);
    assert!(!haystack.contains("VeryPrivate.Person@Example.com"));
    assert!(!haystack.contains("Users/VeryPrivate/Mail"));
    assert!(!haystack.contains("ultra-private-message"));
    assert!(!haystack.contains("Private case"));
    assert!(!haystack.contains("Private disk"));
}

#[test]
fn repository_key_and_policy_are_bound_to_existing_database() {
    let directory = tempdir().unwrap();
    let database = directory.path().join("correlation.sqlite");
    Repository::open(&database, config()).unwrap();
    assert!(matches!(
        Repository::open(
            &database,
            RepositoryConfig::new(RepositoryKey::new([24; 32]))
        ),
        Err(CorrelationError::RepositoryKeyMismatch)
    ));
    let mut changed_policy = config();
    changed_policy.privacy.retain_context = true;
    assert!(matches!(
        Repository::open(&database, changed_policy),
        Err(CorrelationError::RepositoryConfigurationMismatch)
    ));
}
