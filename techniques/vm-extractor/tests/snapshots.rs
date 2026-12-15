use martyrdom_vm_extractor::{CollectingSink, InputMessage, ParseConfig, PluginError, parse_input};
use serde_json::{Map, Value};
use std::{
    fs,
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;

fn parse(content: &str, config: ParseConfig) -> Result<CollectingSink, PluginError> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inventory.vmsd");
    fs::write(&path, content).unwrap();
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        Value::String("Users/alice/VMs/inventory.vmsd".into()),
    );
    let mut sink = CollectingSink::default();
    parse_input(
        &InputMessage {
            input_id: "test".into(),
            object_id: None,
            staged_path: path,
            companions: vec![],
            metadata,
        },
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )?;
    Ok(sink)
}

#[test]
fn snapshot_inventory_emits_identity_and_state_reference_not_guest_execution() {
    let sink = parse("snapshot0.displayName = \"Before update\"\nsnapshot0.filename = \"inventory-Snapshot1.vmsn\"\nsnapshot0.createTimeHigh = \"321\"\nsnapshot1.parent = \"0\"\nsnapshot1.displayName = \"After update\"\nsnapshot1.filename = \"../external.vmsn\"\nsecret.token = \"SYNTHETIC_NEVER_EMIT\"\n", ParseConfig::default()).unwrap();
    let snapshots: Vec<_> = sink
        .artifacts
        .iter()
        .filter(|a| a.artifact_type == "vm.snapshot_metadata")
        .collect();
    assert_eq!(snapshots.len(), 2);
    assert_eq!(snapshots[0].attributes["snapshot_index"], "0");
    assert_eq!(snapshots[0].attributes["display_name"], "Before update");
    assert_eq!(
        snapshots[0].attributes["state_filename_raw"],
        "inventory-Snapshot1.vmsn"
    );
    assert_eq!(snapshots[0].attributes["creation_time"], Value::Null);
    assert_eq!(snapshots[0].timestamp, None);
    assert_eq!(snapshots[0].provenance.locator["first_field_line"], 1);
    assert_eq!(snapshots[1].attributes["parent_index_raw"], "0");
    assert_eq!(snapshots[1].attributes["snapshot_execution_claim"], false);
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("SYNTHETIC_NEVER_EMIT")
    );
    assert!(
        sink.artifacts
            .iter()
            .all(|a| a.artifact_type != "vm.data_source_candidate")
    );
}

#[test]
fn snapshot_record_count_is_bounded_and_non_vmsd_config_does_not_extract_snapshots() {
    let mut config = ParseConfig::default();
    config.max_references = 1;
    assert!(matches!(
        parse(
            "snapshot0.displayName=\"first\"\nsnapshot1.displayName=\"second\"\n",
            config
        ),
        Err(PluginError::ReferenceLimit(1))
    ));
    let sink = parse(
        "snapshotFoo.displayName=\"ignored\"\nsnapshot0.createTimeLow=\"123\"\n",
        ParseConfig::default(),
    )
    .unwrap();
    assert!(
        !sink
            .artifacts
            .iter()
            .any(|a| a.artifact_type == "vm.snapshot_metadata")
    );
}
