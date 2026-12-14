use std::{fs, path::Path};

use martyrdom_deleted_file_recovery::{
    AllocationState, DeletedRecord, DeletedStream, EntryKind, RecoveryError, SelectionPolicy,
    SelectionRequest, StreamIdentity, StreamKind, plan_recovery, plan_recovery_batch,
    verify_materialized_recovery,
};
use serde_json::json;
use tempfile::tempdir;

fn identity(name: Option<&str>, attribute_id: u16) -> StreamIdentity {
    StreamIdentity {
        name: name.map(str::to_owned),
        attribute_type: Some(128),
        attribute_id: Some(attribute_id),
    }
}

fn request(bytes: &[u8]) -> SelectionRequest {
    SelectionRequest {
        record: DeletedRecord {
            source_object_id: json!("file-row-42"),
            filesystem_id: "fs-ntfs-0".into(),
            filesystem_offset_sectors: 128,
            metadata_address: 40,
            metadata_sequence: Some(3),
            parent_metadata_address: Some(5),
            logical_path: "/Users/Ada/Documents/deleted.txt".into(),
            name: "deleted.txt".into(),
            allocation: AllocationState::Deleted,
            kind: EntryKind::RegularFile,
            logical_size: bytes.len() as u64,
            streams: vec![DeletedStream {
                kind: StreamKind::Data,
                identity: identity(None, 1),
                logical_size: bytes.len() as u64,
                resident: Some(false),
            }],
        },
        stream: None,
    }
}

#[test]
fn plans_one_exact_deleted_regular_file_stream() {
    let request = request(b"recovered bytes");
    let first = plan_recovery(&request, &SelectionPolicy::default()).unwrap();
    let second = plan_recovery(&request, &SelectionPolicy::default()).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.metadata_address, 40);
    assert_eq!(first.filesystem_offset_sectors, 128);
    assert_eq!(first.expected_size, 15);
    assert_eq!(first.relationship, "recovered_deleted_file");
    assert_eq!(first.candidate_digest.len(), 64);
    assert!(first.output_relative_path.ends_with("-deleted.txt"));
    assert_eq!(first.stream, identity(None, 1));
}

#[test]
fn rejects_allocated_directories_special_files_and_oversized_candidates() {
    let mut candidate = request(b"x");
    candidate.record.allocation = AllocationState::Allocated;
    assert!(matches!(
        plan_recovery(&candidate, &SelectionPolicy::default()),
        Err(RecoveryError::NotDeleted)
    ));

    candidate = request(b"x");
    candidate.record.kind = EntryKind::Directory;
    assert!(matches!(
        plan_recovery(&candidate, &SelectionPolicy::default()),
        Err(RecoveryError::UnsafeEntryKind(EntryKind::Directory))
    ));

    candidate = request(b"x");
    candidate.record.kind = EntryKind::Symlink;
    assert!(matches!(
        plan_recovery(&candidate, &SelectionPolicy::default()),
        Err(RecoveryError::UnsafeEntryKind(EntryKind::Symlink))
    ));

    candidate = request(b"xx");
    let policy = SelectionPolicy {
        max_candidate_bytes: 1,
        ..SelectionPolicy::default()
    };
    assert!(matches!(
        plan_recovery(&candidate, &policy),
        Err(RecoveryError::CandidateTooLarge {
            actual: 2,
            limit: 1
        })
    ));
}

#[test]
fn rejects_unsafe_names_paths_and_catalog_size_disagreement() {
    let mut candidate = request(b"x");
    candidate.record.name = "../escape".into();
    candidate.record.logical_path = "/deleted/../escape".into();
    assert!(matches!(
        plan_recovery(&candidate, &SelectionPolicy::default()),
        Err(RecoveryError::InvalidName(_))
    ));

    candidate = request(b"x");
    candidate.record.logical_path = "/other-name.txt".into();
    assert!(matches!(
        plan_recovery(&candidate, &SelectionPolicy::default()),
        Err(RecoveryError::InvalidPath(_))
    ));

    candidate = request(b"x");
    candidate.record.streams[0].logical_size = 2;
    assert!(matches!(
        plan_recovery(&candidate, &SelectionPolicy::default()),
        Err(RecoveryError::StreamSizeMismatch {
            record_size: 1,
            stream_size: 2
        })
    ));
}

#[test]
fn ambiguous_streams_require_an_exact_identity() {
    let mut candidate = request(b"hello");
    candidate.record.streams.push(DeletedStream {
        kind: StreamKind::Data,
        identity: identity(Some("Zone.Identifier"), 2),
        logical_size: 5,
        resident: Some(true),
    });
    assert!(matches!(
        plan_recovery(&candidate, &SelectionPolicy::default()),
        Err(RecoveryError::AmbiguousStream)
    ));

    candidate.stream = Some(identity(None, 1));
    let plan = plan_recovery(&candidate, &SelectionPolicy::default()).unwrap();
    assert_eq!(plan.stream, identity(None, 1));

    candidate
        .record
        .streams
        .push(candidate.record.streams[0].clone());
    assert!(matches!(
        plan_recovery(&candidate, &SelectionPolicy::default()),
        Err(RecoveryError::StreamNotUnique)
    ));
}

#[test]
fn batch_limits_total_bytes_count_and_duplicate_candidates() {
    let candidate = request(b"abc");
    assert!(matches!(
        plan_recovery_batch(
            &[candidate.clone(), candidate.clone()],
            &SelectionPolicy::default()
        ),
        Err(RecoveryError::DuplicateCandidate)
    ));
    assert!(matches!(
        plan_recovery_batch(
            &[candidate.clone(), {
                let mut other = candidate.clone();
                other.record.metadata_address = 41;
                other
            }],
            &SelectionPolicy {
                max_total_bytes: 5,
                ..SelectionPolicy::default()
            }
        ),
        Err(RecoveryError::TotalBytesLimit {
            actual: 6,
            limit: 5
        })
    ));
    let mut other = candidate.clone();
    other.record.metadata_address = 42;
    assert!(matches!(
        plan_recovery_batch(
            &[candidate, other],
            &SelectionPolicy {
                max_candidates: 1,
                ..SelectionPolicy::default()
            }
        ),
        Err(RecoveryError::CandidateCountLimit {
            actual: 2,
            limit: 1
        })
    ));
}

#[test]
fn validates_materialized_bytes_and_emits_bound_claims() {
    let bytes = b"recovered bytes";
    let request = request(bytes);
    let policy = SelectionPolicy::default();
    let plan = plan_recovery(&request, &policy).unwrap();
    let temp = tempdir().unwrap();
    let output = temp.path().join(&plan.output_relative_path);
    fs::write(&output, bytes).unwrap();

    let outcome =
        verify_materialized_recovery(&request, &plan, temp.path(), &output, &policy).unwrap();
    assert_eq!(outcome.artifact.artifact_type, "file.deleted_recovery");
    assert_eq!(outcome.artifact.attributes["allocation_status"], "deleted");
    assert_eq!(outcome.artifact.attributes["recovered_size"], 15);
    assert_eq!(outcome.derived_file.relationship, "recovered_deleted_file");
    assert_eq!(outcome.derived_file.size, 15);
    assert_eq!(outcome.derived_file.sha256.len(), 64);
    assert_eq!(
        outcome.derived_file.relationship_metadata["metadata_address"],
        40
    );
    assert_eq!(
        outcome.derived_file.relationship_metadata["candidate_digest"],
        plan.candidate_digest
    );
}

#[test]
fn rejects_wrong_output_path_size_and_stale_plan() {
    let request = request(b"abc");
    let policy = SelectionPolicy::default();
    let plan = plan_recovery(&request, &policy).unwrap();
    let temp = tempdir().unwrap();
    let wrong = temp.path().join("wrong.bin");
    fs::write(&wrong, b"abc").unwrap();
    assert!(matches!(
        verify_materialized_recovery(&request, &plan, temp.path(), &wrong, &policy),
        Err(RecoveryError::UnexpectedOutputPath)
    ));

    let expected = temp.path().join(&plan.output_relative_path);
    fs::write(&expected, b"ab").unwrap();
    assert!(matches!(
        verify_materialized_recovery(&request, &plan, temp.path(), &expected, &policy),
        Err(RecoveryError::OutputSizeMismatch {
            actual: 2,
            expected: 3
        })
    ));

    let mut stale = plan.clone();
    stale.metadata_address = 99;
    assert!(matches!(
        verify_materialized_recovery(&request, &stale, temp.path(), &expected, &policy),
        Err(RecoveryError::CandidateDigestMismatch)
    ));
}

#[cfg(unix)]
#[test]
fn rejects_symlink_outputs() {
    use std::os::unix::fs::symlink;

    let request = request(b"abc");
    let policy = SelectionPolicy::default();
    let plan = plan_recovery(&request, &policy).unwrap();
    let temp = tempdir().unwrap();
    let outside = temp.path().join("outside");
    fs::write(&outside, b"abc").unwrap();
    let output = temp.path().join(&plan.output_relative_path);
    symlink(&outside, &output).unwrap();
    assert!(matches!(
        verify_materialized_recovery(&request, &plan, temp.path(), &output, &policy),
        Err(RecoveryError::UnsafeOutputPath)
    ));
}

#[test]
fn output_path_is_one_normal_component() {
    let plan = plan_recovery(&request(b"abc"), &SelectionPolicy::default()).unwrap();
    assert_eq!(
        Path::new(&plan.output_relative_path).components().count(),
        1
    );
}
