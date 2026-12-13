use postmortem_registry_view::{
    BinaryRegistryStore, CancellationToken, DecimalU64, EvidenceAllocation, EvidenceBlob,
    EvidenceIdentity, HiveEvidence, HiveLocator, MemoryEvidenceProvider, PageQuery, RegistryLimits,
    RegistryViewerService, ValuePageRequest,
};
use std::{hint::black_box, sync::Arc, time::Instant};

const HIVE: &[u8] = include_bytes!("../tests/fixtures/sanitized.regf");

fn main() {
    let locator = HiveLocator::new("case-bench", "source-bench", "file-bench");
    let identity = EvidenceIdentity {
        locator: locator.clone(),
        object_id: Some("1".into()),
        allocation: EvidenceAllocation::Allocated,
        display_name: "Fixture".into(),
        source_path: "/evidence/Fixture".into(),
        byte_length: DecimalU64(HIVE.len() as u64),
        sha256: None,
    };
    let provider = Arc::new(MemoryEvidenceProvider::new());
    provider
        .insert(HiveEvidence {
            primary: EvidenceBlob::new(identity, HIVE.to_vec()).unwrap(),
            log1: None,
            log2: None,
        })
        .unwrap();
    let service = RegistryViewerService::new(
        BinaryRegistryStore::new(provider),
        [0x5a; 32],
        RegistryLimits::default(),
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    let iterations = if cfg!(debug_assertions) { 25 } else { 1_000 };

    let started = Instant::now();
    for _ in 0..iterations {
        black_box(service.open_hive(&locator, &cancellation).unwrap());
        black_box(
            service
                .list_values(
                    &ValuePageRequest {
                        locator: locator.clone(),
                        key_path: "ROOT\\Software\\Fixture".into(),
                        page: PageQuery::default(),
                    },
                    &cancellation,
                )
                .unwrap(),
        );
    }
    println!(
        "completed {iterations} bounded binary-hive open + value-page operations in {:?}",
        started.elapsed()
    );
}
