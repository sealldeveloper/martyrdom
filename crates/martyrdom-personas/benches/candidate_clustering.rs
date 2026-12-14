use martyrdom_personas::{
    CandidateSubject, EntityKind, EntityRef, EvidenceSignal, Sensitivity, cluster_candidates,
};
use std::{collections::BTreeSet, hint::black_box, time::Instant};

fn main() {
    let count = 10_000;
    let subjects: Vec<_> = (0..count)
        .map(|index| CandidateSubject {
            id: format!("subject-{index:05}"),
            label: format!("Subject {index}"),
            entity: EntityRef {
                kind: EntityKind::Account,
                id: format!("account-{index:05}"),
            },
            existing_person_id: None,
            sensitivity: Sensitivity::Internal,
            source_ids: BTreeSet::from(["source-a".to_owned()]),
        })
        .collect();
    let signals: Vec<_> = (0..count - 1)
        .map(|index| EvidenceSignal {
            id: format!("signal-{index:05}"),
            left_subject_id: format!("subject-{index:05}"),
            right_subject_id: format!("subject-{:05}", index + 1),
            confidence_basis_points: if index % 10 == 9 { 3_000 } else { 9_200 },
            reasons: vec!["bounded benchmark edge".into()],
            provenance: vec![],
        })
        .collect();
    let start = Instant::now();
    let candidates = cluster_candidates(black_box(&subjects), black_box(&signals), &[], 5_500)
        .expect("benchmark fixture is valid");
    println!(
        "clustered {count} subjects into {} advisory candidates in {:?}",
        candidates.len(),
        start.elapsed()
    );
    assert_eq!(candidates.len(), 1_000);
}
