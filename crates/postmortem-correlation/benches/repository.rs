use std::time::Instant;

use chrono::Utc;
use postmortem_correlation::{
    CaseRecord, CommonPropertyQuery, DataSourceRecord, FileProperty, IngestBatch, OccurrenceInput,
    PageRequest, PropertyInput, Repository, RepositoryConfig, RepositoryKey,
};

fn main() {
    let repository = Repository::in_memory(RepositoryConfig::new(RepositoryKey::new([9; 32])))
        .expect("repository");
    for case_number in 0..10 {
        let case_id = format!("case-{case_number}");
        repository
            .register_case(&CaseRecord {
                case_id: case_id.clone(),
                display_name: None,
                created_at: Utc::now(),
            })
            .expect("case");
        repository
            .register_data_source(&DataSourceRecord {
                case_id: case_id.clone(),
                data_source_id: "disk".into(),
                display_name: None,
            })
            .expect("source");
        let occurrences = (0..1_000)
            .map(|item| OccurrenceInput {
                property: PropertyInput::File(FileProperty {
                    md5: Some(format!("{item:032x}")),
                    ..FileProperty::default()
                }),
                external_item_id: format!("item-{item}"),
                observed_at: None,
                path_hint: None,
                context: Default::default(),
            })
            .collect();
        let started = Instant::now();
        repository
            .ingest(&IngestBatch {
                batch_id: format!("batch-{case_number}"),
                case_id,
                data_source_id: "disk".into(),
                occurrences,
            })
            .expect("ingest");
        println!("ingest 1000 occurrences: {:?}", started.elapsed());
    }

    let started = Instant::now();
    let page = repository
        .common_properties(
            &CommonPropertyQuery {
                property_types: vec![],
                minimum_data_sources: 2,
                maximum_frequency_percent: None,
                required_case_id: None,
            },
            &PageRequest {
                limit: 500,
                cursor: None,
            },
        )
        .expect("query");
    println!(
        "first 500 common properties from 10k occurrences: {:?} ({})",
        started.elapsed(),
        page.items.len()
    );
}
