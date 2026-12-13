use postmortem_registry_view::{
    BinaryRegistryStore, CancellationToken, DecimalU64, EvidenceAllocation, EvidenceBlob,
    EvidenceIdentity, ExposureDecision, HiveEvidence, HiveKind, HiveLocator, KeyPageRequest,
    MemoryEvidenceProvider, PageQuery, RecoveryState, RegistryError, RegistryExposurePolicy,
    RegistryLimits, RegistryValueData, RegistryViewerService, SearchRequest, SearchScope,
    ValuePageRequest,
};
use std::sync::Arc;

const HIVE: &[u8] = include_bytes!("fixtures/sanitized.regf");

struct AllowAll;
impl RegistryExposurePolicy for AllowAll {
    fn decide(&self, _: HiveKind, _: &str, _: &str) -> ExposureDecision {
        ExposureDecision::Allow
    }
}

fn locator(file_id: &str) -> HiveLocator {
    HiveLocator::new("case-fixture", "source-fixture", file_id)
}

fn identity(file_id: &str, source_path: &str, bytes: &[u8]) -> EvidenceIdentity {
    EvidenceIdentity {
        locator: locator(file_id),
        object_id: Some("42".into()),
        allocation: EvidenceAllocation::Allocated,
        display_name: source_path.rsplit('/').next().unwrap().into(),
        source_path: source_path.into(),
        byte_length: DecimalU64(bytes.len() as u64),
        sha256: None,
    }
}

fn service(
    file_id: &str,
    source_path: &str,
    limits: RegistryLimits,
) -> RegistryViewerService<BinaryRegistryStore<Arc<MemoryEvidenceProvider>>> {
    service_from_bytes(file_id, source_path, limits, HIVE)
}

fn service_from_bytes(
    file_id: &str,
    source_path: &str,
    limits: RegistryLimits,
    bytes: &[u8],
) -> RegistryViewerService<BinaryRegistryStore<Arc<MemoryEvidenceProvider>>> {
    let provider = Arc::new(MemoryEvidenceProvider::new());
    let blob = EvidenceBlob::new(identity(file_id, source_path, bytes), bytes.to_vec()).unwrap();
    provider
        .insert(HiveEvidence {
            primary: blob,
            log1: None,
            log2: None,
        })
        .unwrap();
    RegistryViewerService::new(BinaryRegistryStore::new(provider), [7; 32], limits).unwrap()
}

#[test]
fn opens_synthetic_binary_hive_and_preserves_header_metadata() {
    let service = service(
        "fixture",
        "/Windows/System32/config/FIXTURE",
        RegistryLimits::default(),
    );
    let opened = service
        .open_hive(&locator("fixture"), &CancellationToken::new())
        .unwrap();
    assert_eq!(opened.root.path, "ROOT");
    assert_eq!(opened.root.subkey_count, DecimalU64(1));
    assert_eq!(opened.metadata.hive_kind, HiveKind::Other);
    assert!(!opened.metadata.dirty);
    assert!(opened.metadata.checksum_valid);
    assert_eq!(opened.metadata.root_cell_offset, DecimalU64(4_128));
    assert_eq!(
        opened.metadata.internal_filename.as_deref(),
        Some("SANITIZED\\fixture")
    );
    assert!(!opened.metadata.deleted_recovery_enabled);
    assert!(opened.metadata.snapshot_token.starts_with("registry:v1:"));
}

#[test]
fn reports_dirty_hives_without_overstating_recovery() {
    let mut dirty = HIVE.to_vec();
    dirty[4..8].copy_from_slice(&2u32.to_le_bytes());
    dirty[508..512].fill(0);
    let mut checksum = 0u32;
    for offset in (0..508).step_by(4) {
        checksum ^= u32::from_le_bytes(dirty[offset..offset + 4].try_into().unwrap());
    }
    checksum = match checksum {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        value => value,
    };
    dirty[508..512].copy_from_slice(&checksum.to_le_bytes());
    let service = service_from_bytes(
        "dirty",
        "/evidence/DIRTY",
        RegistryLimits::default(),
        &dirty,
    );
    let opened = service
        .open_hive(&locator("dirty"), &CancellationToken::new())
        .unwrap();
    assert!(opened.metadata.dirty);
    assert_eq!(
        opened.metadata.recovery_state,
        RecoveryState::RequiredButLogsUnavailable
    );
    assert!(opened.metadata.transaction_logs.is_empty());
}

#[test]
fn browses_keys_and_decodes_typed_values_without_expansion() {
    let limits = RegistryLimits {
        max_binary_preview_bytes: DecimalU64(8),
        ..RegistryLimits::default()
    };
    let service = service("fixture", "/evidence/FIXTURE", limits);
    let cancel = CancellationToken::new();

    let root_children = service
        .list_subkeys(
            &KeyPageRequest {
                locator: locator("fixture"),
                parent_path: String::new(),
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(root_children.items[0].path, "ROOT\\Software");

    let software_children = service
        .list_subkeys(
            &KeyPageRequest {
                locator: locator("fixture"),
                parent_path: "root/software".into(),
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(software_children.items[0].path, "ROOT\\Software\\Fixture");

    let values = service
        .list_values(
            &ValuePageRequest {
                locator: locator("fixture"),
                key_path: "ROOT\\Software\\Fixture".into(),
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(values.total, DecimalU64(6));

    let expand = values
        .items
        .iter()
        .find(|value| value.name == "ExpandPath")
        .unwrap();
    match &expand.data {
        RegistryValueData::ExpandString { value, expanded } => {
            assert_eq!(value.text, "%SystemRoot%\\Fixture");
            assert!(!expanded);
        }
        other => panic!("unexpected expand value: {other:?}"),
    }
    let count = values
        .items
        .iter()
        .find(|value| value.name == "Count")
        .unwrap();
    match &count.data {
        RegistryValueData::Integer {
            unsigned_decimal,
            signed_decimal,
            hexadecimal,
            bits,
            ..
        } => {
            assert_eq!(unsigned_decimal, "4026531841");
            assert_eq!(signed_decimal.as_deref(), Some("-268435455"));
            assert_eq!(hexadecimal, "0xF0000001");
            assert_eq!(*bits, 32);
        }
        other => panic!("unexpected integer value: {other:?}"),
    }
    let big_count = values
        .items
        .iter()
        .find(|value| value.name == "BigCount")
        .unwrap();
    match &big_count.data {
        RegistryValueData::Integer {
            unsigned_decimal,
            signed_decimal,
            hexadecimal,
            bits,
            ..
        } => {
            assert_eq!(unsigned_decimal, "18446744073709551614");
            assert_eq!(signed_decimal.as_deref(), Some("-2"));
            assert_eq!(hexadecimal, "0xFFFFFFFFFFFFFFFE");
            assert_eq!(*bits, 64);
        }
        other => panic!("unexpected QWORD value: {other:?}"),
    }
    let blob = values
        .items
        .iter()
        .find(|value| value.name == "Blob")
        .unwrap();
    match &blob.data {
        RegistryValueData::Binary {
            byte_length,
            preview_hex,
            preview_length,
            truncated,
        } => {
            assert_eq!(*byte_length, DecimalU64(64));
            assert_eq!(preview_hex.as_deref(), Some("0001020304050607"));
            assert_eq!(*preview_length, DecimalU64(8));
            assert!(*truncated);
        }
        other => panic!("unexpected binary value: {other:?}"),
    }
    assert!(blob.provenance.value_cell.is_some());
    assert_eq!(blob.provenance.data_ranges.len(), 1);
}

#[test]
fn cursor_is_authenticated_and_scoped_to_the_query() {
    let service = service("fixture", "/evidence/FIXTURE", RegistryLimits::default());
    let cancel = CancellationToken::new();
    let first = service
        .list_values(
            &ValuePageRequest {
                locator: locator("fixture"),
                key_path: "ROOT\\Software\\Fixture".into(),
                page: PageQuery {
                    cursor: None,
                    limit: 2,
                },
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(first.items.len(), 2);
    let second = service
        .list_values(
            &ValuePageRequest {
                locator: locator("fixture"),
                key_path: "ROOT\\Software\\Fixture".into(),
                page: PageQuery {
                    cursor: first.next_cursor.clone(),
                    limit: 2,
                },
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(second.items.len(), 2);
    assert!(second.previous_cursor.is_some());

    let cursor = first.next_cursor.as_ref().unwrap();
    let mut raw = cursor.expose().as_bytes().to_vec();
    let last = raw.last_mut().unwrap();
    *last = if *last == b'A' { b'B' } else { b'A' };
    let tampered: postmortem_registry_view::OpaqueCursor =
        serde_json::from_value(serde_json::Value::String(String::from_utf8(raw).unwrap())).unwrap();
    let tampered_result = service.list_values(
        &ValuePageRequest {
            locator: locator("fixture"),
            key_path: "ROOT\\Software\\Fixture".into(),
            page: PageQuery {
                cursor: Some(tampered),
                limit: 2,
            },
        },
        &cancel,
    );
    assert_eq!(tampered_result.unwrap_err(), RegistryError::InvalidCursor);

    let wrong_limit = service.list_values(
        &ValuePageRequest {
            locator: locator("fixture"),
            key_path: "ROOT\\Software\\Fixture".into(),
            page: PageQuery {
                cursor: first.next_cursor,
                limit: 3,
            },
        },
        &cancel,
    );
    assert_eq!(wrong_limit.unwrap_err(), RegistryError::InvalidCursor);

    let traversal = service.list_values(
        &ValuePageRequest {
            locator: locator("fixture"),
            key_path: "ROOT\\..\\Fixture".into(),
            page: PageQuery::default(),
        },
        &cancel,
    );
    assert_eq!(
        traversal.unwrap_err(),
        RegistryError::InvalidRequest("keyPath")
    );
}

#[test]
fn search_is_bounded_and_never_searches_restricted_content() {
    let service = service("fixture", "/evidence/FIXTURE", RegistryLimits::default());
    let cancel = CancellationToken::new();
    let result = service
        .search(
            &SearchRequest {
                locator: locator("fixture"),
                query: "hello".into(),
                scope: SearchScope::SafeText,
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.items[0].value.as_ref().unwrap().name, "Greeting");

    let sam = crate::service(
        "sam",
        "/Windows/System32/config/SAM",
        RegistryLimits::default(),
    );
    let values = sam
        .list_values(
            &ValuePageRequest {
                locator: locator("sam"),
                key_path: "ROOT\\Software\\Fixture".into(),
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert!(
        values
            .items
            .iter()
            .all(|value| matches!(value.data, RegistryValueData::Restricted { .. }))
    );
    let result = sam
        .search(
            &SearchRequest {
                locator: locator("sam"),
                query: "hello".into(),
                scope: SearchScope::SafeText,
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert!(result.items.is_empty());

    let provider = Arc::new(MemoryEvidenceProvider::new());
    provider
        .insert(HiveEvidence {
            primary: EvidenceBlob::new(
                identity("sam-custom", "/Windows/System32/config/SAM", HIVE),
                HIVE.to_vec(),
            )
            .unwrap(),
            log1: None,
            log2: None,
        })
        .unwrap();
    let custom = RegistryViewerService::new(
        BinaryRegistryStore::with_exposure_policy(provider, AllowAll),
        [8; 32],
        RegistryLimits::default(),
    )
    .unwrap();
    let values = custom
        .list_values(
            &ValuePageRequest {
                locator: locator("sam-custom"),
                key_path: "ROOT\\Software\\Fixture".into(),
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert!(
        values
            .items
            .iter()
            .all(|value| matches!(value.data, RegistryValueData::Restricted { .. }))
    );
}

#[test]
fn enforces_cancellation_and_resource_limits() {
    let service = service("fixture", "/evidence/FIXTURE", RegistryLimits::default());
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        service
            .open_hive(&locator("fixture"), &cancelled)
            .unwrap_err(),
        RegistryError::Cancelled
    );

    let limits = RegistryLimits {
        max_hive_bytes: DecimalU64(4_096),
        ..RegistryLimits::default()
    };
    let limited = crate::service("fixture", "/evidence/FIXTURE", limits);
    assert_eq!(
        limited
            .open_hive(&locator("fixture"), &CancellationToken::new())
            .unwrap_err(),
        RegistryError::ResourceLimit("maxHiveBytes")
    );

    let limits = RegistryLimits {
        max_output_bytes: DecimalU64(100),
        ..RegistryLimits::default()
    };
    let output_limited = crate::service("output", "/evidence/FIXTURE", limits);
    assert_eq!(
        output_limited
            .open_hive(&locator("output"), &CancellationToken::new())
            .unwrap_err(),
        RegistryError::OutputLimit
    );
}
