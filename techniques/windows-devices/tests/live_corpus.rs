use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_devices::{CollectingSink, DeviceRun, InputMessage, ParseConfig};
use serde_json::{Map, Value};

fn input(
    id: &str,
    path: PathBuf,
    basename: &str,
    source: &str,
    companions: Vec<PathBuf>,
) -> InputMessage {
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path: path,
        companions,
        metadata: Map::from_iter([
            ("basename".into(), Value::String(basename.into())),
            ("source_path".into(), Value::String(source.into())),
        ]),
    }
}

#[test]
fn validates_prepared_read_only_windows_corpus_when_available() {
    let root = std::env::var_os("MARTYRDOM_WINDOWS_REGISTRY_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/jimmy-registry-readonly"));
    let system = root.join("SYSTEM");
    let software = root.join("SOFTWARE");
    let ntuser = root.join("NTUSER.DAT");
    if !system.is_file() || !software.is_file() || !ntuser.is_file() {
        eprintln!(
            "skipping: prepared read-only Windows corpus is unavailable at {}",
            root.display()
        );
        return;
    }
    let companions = [root.join("NTUSER.DAT.LOG1"), root.join("NTUSER.DAT.LOG2")]
        .into_iter()
        .filter(|path| path.is_file() && std::fs::metadata(path).is_ok_and(|meta| meta.len() > 0))
        .collect();
    let mut run = DeviceRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
    run.ingest(input(
        "system",
        system,
        "SYSTEM",
        "Windows/System32/config/SYSTEM",
        vec![],
    ))
    .unwrap();
    run.ingest(input(
        "software",
        software,
        "SOFTWARE",
        "Windows/System32/config/SOFTWARE",
        vec![],
    ))
    .unwrap();
    run.ingest(input(
        "ntuser",
        ntuser,
        "NTUSER.DAT",
        "USERS/Jimmy Wilson/NTUSER.DAT",
        companions,
    ))
    .unwrap();
    let mut sink = CollectingSink::default();
    run.finish(&mut sink).unwrap();
    let types = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact.artifact_type.as_str())
        .collect::<Vec<_>>();
    assert!(
        types
            .iter()
            .filter(|kind| **kind == "os.usb_device")
            .count()
            >= 6
    );
    assert!(
        types
            .iter()
            .filter(|kind| **kind == "os.volume_mount")
            .count()
            >= 20
    );
    assert!(
        types
            .iter()
            .filter(|kind| **kind == "os.device_connection")
            .count()
            >= 20
    );
    assert!(
        types
            .iter()
            .filter(|kind| **kind == "network.interface")
            .count()
            >= 10
    );
    let interface_ids = sink
        .artifacts
        .iter()
        .filter(|(_, artifact)| artifact.artifact_type == "network.interface")
        .filter_map(|(_, artifact)| artifact.attributes.get("id").and_then(Value::as_str))
        .collect::<Vec<_>>();
    assert_eq!(
        interface_ids.len(),
        interface_ids.iter().copied().collect::<BTreeSet<_>>().len()
    );
    let encoded = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!encoded.to_ascii_lowercase().contains("keymaterial"));
    assert!(!encoded.contains("NEVER-EMIT"));
    assert!(Path::new(&root).is_dir());
}
