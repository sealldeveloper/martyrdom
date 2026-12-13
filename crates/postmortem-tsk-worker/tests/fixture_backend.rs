use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicBool},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use postmortem_tsk_worker::{
    BackendOperation, BackendResult, BoundaryBackend, OperationContext, ReadTarget, SourceBackend,
    SourceKind, SourceSegment, SourceSpec, backend::ProgressSink,
};

fn fixture_source() -> SourceSpec {
    SourceSpec {
        evidence_id: Some("fixture-acquisition".into()),
        kind: SourceKind::Fixture,
        segments: vec![SourceSegment {
            path: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/raw-gpt-ext4.pmtsk.json"),
            expected_size: None,
            sha256: None,
        }],
        format_hint: None,
        sector_size_hint: None,
        metadata: BTreeMap::new(),
    }
}

fn context() -> OperationContext {
    let sink: ProgressSink = Arc::new(|_| {});
    OperationContext::new(Arc::new(AtomicBool::new(false)), sink)
}

#[test]
fn fixture_enumerates_hierarchy_deleted_entries_and_unallocated_ranges() {
    let mut backend = BoundaryBackend::new();
    let opened = match backend
        .execute(
            BackendOperation::Open {
                source: fixture_source(),
            },
            &context(),
        )
        .unwrap()
    {
        BackendResult::Open(opened) => opened,
        other => panic!("unexpected result: {other:?}"),
    };
    assert_eq!(opened.root_objects.len(), 1);
    assert!(opened.root_objects[0].object_id.starts_with("obj_"));
    let image_id = opened.root_objects[0].object_id.clone();

    let volumes = enumerate(&mut backend, &opened.handle, Some(image_id), true, true);
    assert_eq!(volumes.len(), 1);
    let volume_system_id = volumes[0].object_id.clone();
    let volumes = enumerate(
        &mut backend,
        &opened.handle,
        Some(volume_system_id),
        true,
        true,
    );
    let volume_id = volumes[0].object_id.clone();
    let volume_children = enumerate(&mut backend, &opened.handle, Some(volume_id), true, true);
    assert!(
        volume_children
            .iter()
            .any(|record| record.metadata.is_unallocated_range())
    );
    let fs_id = volume_children
        .iter()
        .find(|record| {
            matches!(
                record.metadata,
                postmortem_tsk_worker::ObjectMetadata::FileSystem { .. }
            )
        })
        .unwrap()
        .object_id
        .clone();
    let fs_children = enumerate(&mut backend, &opened.handle, Some(fs_id), true, true);
    let root_dir_id = fs_children[0].object_id.clone();

    let without_deleted = enumerate(
        &mut backend,
        &opened.handle,
        Some(root_dir_id.clone()),
        false,
        false,
    );
    assert_eq!(without_deleted.len(), 1);
    assert_eq!(without_deleted[0].name, "hello.txt");

    let with_deleted = enumerate(&mut backend, &opened.handle, Some(root_dir_id), true, false);
    assert_eq!(with_deleted.len(), 2);
    assert!(
        with_deleted
            .iter()
            .any(|record| record.metadata.is_deleted_file())
    );

    let allocated = with_deleted
        .iter()
        .find(|record| record.name == "hello.txt")
        .unwrap();
    let read = backend
        .execute(
            BackendOperation::Read {
                handle: opened.handle.clone(),
                target: ReadTarget::Object {
                    object_id: allocated.object_id.clone(),
                },
                offset: 6,
                length: 9,
            },
            &context(),
        )
        .unwrap();
    let BackendResult::Read(read) = read else {
        panic!("expected read result")
    };
    assert_eq!(BASE64.decode(read.data_base64).unwrap(), b"from allo");
}

#[test]
fn stable_ids_repeat_across_opens() {
    let mut backend = BoundaryBackend::new();
    let first = open_root_id(&mut backend);
    let second = open_root_id(&mut backend);
    assert_eq!(first, second);
}

fn open_root_id(backend: &mut BoundaryBackend) -> String {
    let BackendResult::Open(opened) = backend
        .execute(
            BackendOperation::Open {
                source: fixture_source(),
            },
            &context(),
        )
        .unwrap()
    else {
        panic!("expected open result")
    };
    opened.root_objects[0].object_id.clone()
}

fn enumerate(
    backend: &mut BoundaryBackend,
    handle: &str,
    parent_id: Option<String>,
    include_deleted: bool,
    include_unallocated: bool,
) -> Vec<postmortem_tsk_worker::ObjectRecord> {
    let BackendResult::Enumerate(page) = backend
        .execute(
            BackendOperation::Enumerate {
                handle: handle.to_owned(),
                parent_id,
                cursor: None,
                limit: 100,
                include_deleted,
                include_unallocated,
            },
            &context(),
        )
        .unwrap()
    else {
        panic!("expected enumerate result")
    };
    page.objects
}
