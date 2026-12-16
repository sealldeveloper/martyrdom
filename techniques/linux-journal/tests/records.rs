use martyrdom_linux_journal::{InputMessage, parse_record};
use serde_json::{Map, Value};
use std::path::PathBuf;

#[test]
fn representative_adapter_fixture_covers_all_semantic_types() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/journalctl-records.jsonl");
    let input = InputMessage {
        input_id: "fixture".into(),
        object_id: None,
        staged_path: PathBuf::from("/tmp/system.journal"),
        companions: vec![],
        metadata: Map::new(),
    };
    let actual = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line).unwrap();
            parse_record(
                &value,
                &input,
                "/var/log/journal/fixture/system.journal",
                "systemd fixture",
                4096,
            )
            .unwrap()
            .artifact_type
        })
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            "os.system_log_event",
            "os.authentication_event",
            "os.service_event",
            "os.audit_event"
        ]
    );
}
