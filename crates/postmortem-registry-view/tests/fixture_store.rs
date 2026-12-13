use postmortem_registry_view::{
    BoundedText, ByteRange, CancellationToken, DecimalU64, EvidenceAllocation, EvidenceIdentity,
    HiveKind, HiveLocator, HiveMetadata, KeyPageRequest, MemoryFixtureStore, PageQuery,
    RecoveryState, RegistryError, RegistryKeySummary, RegistryLimits, RegistryProvenance,
    RegistryTimestamp, RegistryValue, RegistryValueData, RegistryValueKind, RegistryViewerService,
    SanitizedHiveFixture, SanitizedKeyFixture, ValuePageRequest,
};

fn locator() -> HiveLocator {
    HiveLocator::new("case-memory", "source-memory", "file-memory")
}

fn identity() -> EvidenceIdentity {
    EvidenceIdentity {
        locator: locator(),
        object_id: Some("9007199254740993".into()),
        allocation: EvidenceAllocation::Derived,
        display_name: "Fixture.dat".into(),
        source_path: "/derived/Fixture.dat".into(),
        byte_length: DecimalU64(8_192),
        sha256: Some("00".repeat(32)),
    }
}

fn timestamp() -> RegistryTimestamp {
    RegistryTimestamp {
        raw_filetime: DecimalU64(133_485_518_450_000_000),
        utc: Some("2024-01-02T03:04:05.000000000Z".into()),
    }
}

fn provenance(path: &str, value: Option<&str>, offset: u64) -> RegistryProvenance {
    RegistryProvenance {
        evidence: identity(),
        hive_kind: HiveKind::Other,
        key_path: path.into(),
        value_name: value.map(str::to_owned),
        key_cell: ByteRange {
            offset: DecimalU64(offset),
            length: DecimalU64(88),
        },
        value_cell: value.map(|_| ByteRange {
            offset: DecimalU64(offset + 88),
            length: DecimalU64(40),
        }),
        data_ranges: Vec::new(),
    }
}

fn summary(
    name: &str,
    path: &str,
    depth: u16,
    subkeys: u64,
    values: u64,
    offset: u64,
) -> RegistryKeySummary {
    RegistryKeySummary {
        name: name.into(),
        path: path.into(),
        depth,
        subkey_count: DecimalU64(subkeys),
        value_count: DecimalU64(values),
        last_written: timestamp(),
        cell: ByteRange {
            offset: DecimalU64(offset),
            length: DecimalU64(88),
        },
        values_restricted: false,
        provenance: provenance(path, None, offset),
    }
}

fn fixture() -> SanitizedHiveFixture {
    let root = summary("ROOT", "ROOT", 0, 1, 0, 4_128);
    let child = summary("Fixture", "ROOT\\Fixture", 1, 0, 1, 4_216);
    let value = RegistryValue {
        name: "Greeting".into(),
        display_name: "Greeting".into(),
        registry_type: "REG_SZ".into(),
        value_kind: RegistryValueKind::String,
        data: RegistryValueData::String {
            value: BoundedText {
                text: "sanitized".into(),
                byte_length: DecimalU64(20),
                truncated: false,
            },
        },
        cell: ByteRange {
            offset: DecimalU64(4_304),
            length: DecimalU64(40),
        },
        provenance: provenance("ROOT\\Fixture", Some("Greeting"), 4_216),
    };
    SanitizedHiveFixture {
        metadata: HiveMetadata {
            schema_version: "1".into(),
            identity: identity(),
            hive_kind: HiveKind::Other,
            internal_filename: Some("SANITIZED".into()),
            primary_sequence_number: DecimalU64(1),
            secondary_sequence_number: DecimalU64(1),
            dirty: false,
            checksum_valid: true,
            root_cell_offset: DecimalU64(4_128),
            hive_bins_data_size: DecimalU64(4_096),
            last_written: timestamp(),
            recovery_state: RecoveryState::NotRequired,
            transaction_logs: Vec::new(),
            deleted_recovery_enabled: false,
            snapshot_token: "registry:v1:memory-fixture".into(),
        },
        root_path: "ROOT".into(),
        keys: vec![
            SanitizedKeyFixture {
                summary: root,
                values: Vec::new(),
            },
            SanitizedKeyFixture {
                summary: child,
                values: vec![value],
            },
        ],
    }
}

#[test]
fn memory_fixture_store_supports_the_same_bounded_service_contract() {
    let store = MemoryFixtureStore::new();
    store.insert(fixture()).unwrap();
    let service = RegistryViewerService::new(store, [9; 32], RegistryLimits::default()).unwrap();
    let cancel = CancellationToken::new();

    let opened = service.open_hive(&locator(), &cancel).unwrap();
    assert_eq!(opened.root.path, "ROOT");
    let keys = service
        .list_subkeys(
            &KeyPageRequest {
                locator: locator(),
                parent_path: String::new(),
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(keys.items[0].path, "ROOT\\Fixture");
    let values = service
        .list_values(
            &ValuePageRequest {
                locator: locator(),
                key_path: "root/fixture".into(),
                page: PageQuery::default(),
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(values.items[0].display_name, "Greeting");
}

#[test]
fn fixture_validation_rejects_count_mismatch_and_exposed_protected_values() {
    let store = MemoryFixtureStore::new();
    let mut bad_count = fixture();
    bad_count.keys[0].summary.subkey_count = DecimalU64(2);
    assert_eq!(
        store.insert(bad_count).unwrap_err(),
        RegistryError::InvalidFixture("count mismatch")
    );

    let mut protected = fixture();
    protected.metadata.hive_kind = HiveKind::Sam;
    for key in &mut protected.keys {
        key.summary.provenance.hive_kind = HiveKind::Sam;
        for value in &mut key.values {
            value.provenance.hive_kind = HiveKind::Sam;
        }
    }
    assert_eq!(
        store.insert(protected).unwrap_err(),
        RegistryError::InvalidFixture("protected hive contains exposed value data")
    );
}

#[test]
fn decimal_offsets_serialize_as_strings() {
    let json = serde_json::to_value(fixture()).unwrap();
    assert_eq!(json["metadata"]["identity"]["objectId"], "9007199254740993");
    assert_eq!(json["metadata"]["rootCellOffset"], "4128");
    assert_eq!(json["keys"][0]["summary"]["cell"]["offset"], "4128");
}
