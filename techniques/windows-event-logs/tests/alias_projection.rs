use std::{
    hash::{Hash, Hasher},
    hint::black_box,
    path::PathBuf,
    time::Instant,
};

use martyrdom_windows_event_logs::{InputMessage, ParseConfig, normalize_record};
use serde_json::{Map, Value, json};

fn input() -> InputMessage {
    InputMessage {
        input_id: "synthetic-alias".into(),
        object_id: Some(json!(7)),
        staged_path: PathBuf::from("synthetic.evtx"),
        companions: Vec::new(),
        metadata: Map::new(),
    }
}

fn record(fields: usize) -> Value {
    let mut data = Map::new();
    for index in 0..fields.saturating_sub(9) {
        data.insert(format!("Filler{index:04}"), json!(index));
    }
    for (name, value) in [
        ("A.TargetUserName", "lexical-first"),
        ("B.targetusername", "lexical-second"),
        ("TargetUserName", "direct"),
        ("User", "fallback"),
        ("IpAddress", "192.0.2.10"),
        ("Address", "198.51.100.7"),
        ("NewProcessId", "123"),
        ("ProcessId", "456"),
        ("ParentProcessId", "789"),
    ] {
        data.insert(name.into(), json!(value));
    }
    json!({"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Security-Auditing"}},"EventID":4688,"EventRecordID":91},"EventData":data}})
}

fn output_digest(value: &Value) -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.to_string().hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

#[test]
fn alias_priority_and_lexical_first_match_hold_on_large_and_small_events() {
    for fields in [16, 64, 128, 512] {
        for include_base in [false, true] {
            let config = ParseConfig {
                include_base_event_for_specialized: include_base,
                ..ParseConfig::default()
            };
            let output = normalize_record(&input(), 91, false, &record(fields), config).unwrap();
            assert!(output.warnings.is_empty());
            assert_eq!(output.artifacts.len(), if include_base { 2 } else { 1 });
            for artifact in &output.artifacts {
                assert_eq!(artifact.attributes["target_user_name"], "lexical-first");
                assert_eq!(artifact.attributes["source_ip"], "192.0.2.10");
                assert_eq!(artifact.attributes["process_id"], "123");
                assert_eq!(artifact.attributes["parent_process_id"], "789");
                assert_eq!(
                    artifact.provenance.fields["target_user_name"],
                    "$.Event.EventData['A.TargetUserName']"
                );
            }
        }
    }
}

// Run explicitly to compare a pinned pre-change source and the candidate build.
// This is normalization-only, not EVTX decoding or end-to-end ingestion.
#[test]
#[ignore]
fn benchmark_alias_projection() {
    for fields in [16, 63, 64, 65, 96, 128, 512] {
        let fixture = record(fields);
        let input = input();
        let config = ParseConfig::default();
        let exemplar = normalize_record(&input, 91, false, &fixture, config).unwrap();
        let serialized = json!({"artifacts":exemplar.artifacts,"warnings":exemplar.warnings});
        let iterations = match fields {
            16 => 2_000,
            63 | 64 | 65 | 96 | 128 => 800,
            _ => 200,
        };
        let start = Instant::now();
        let mut count = 0;
        for _ in 0..iterations {
            let result = black_box(
                normalize_record(&input, 91, false, black_box(&fixture), config).unwrap(),
            );
            count += result.artifacts.len();
        }
        println!(
            "alias_fields={fields} iterations={iterations} duration_ms={:.3} digest={} artifacts={count}",
            start.elapsed().as_secs_f64() * 1_000.,
            output_digest(&serialized)
        );
        assert_eq!(count, iterations);
    }
}
