use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use postmortem_vm_extractor::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};
use tempfile::tempdir;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn input(path: PathBuf, source_path: &str, companions: Vec<PathBuf>) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: "input-1".into(),
        object_id: Some(Value::String("object-7".into())),
        staged_path: path,
        companions,
        metadata,
    }
}

fn attributes<'a>(sink: &'a CollectingSink, artifact_type: &str) -> Vec<&'a Map<String, Value>> {
    sink.artifacts
        .iter()
        .filter(|artifact| artifact.artifact_type == artifact_type)
        .map(|artifact| &artifact.attributes)
        .collect()
}

#[test]
fn vmx_emits_configuration_safe_and_unsafe_references_and_resolved_candidate() {
    let temp = tempdir().unwrap();
    let config_path = temp.path().join("lab.vmx");
    fs::copy(fixture("lab.vmx"), &config_path).unwrap();
    fs::create_dir(temp.path().join("disks")).unwrap();
    let disk = temp.path().join("disks/lab.vmdk");
    fs::write(
        &disk,
        b"# Disk DescriptorFile\nversion=1\ncreateType=\"monolithicFlat\"\n",
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(
            config_path,
            "Users/alice/VMs/lab/lab.vmx",
            vec![disk.clone()],
        ),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    let configs = attributes(&sink, "vm.configuration");
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0]["platform"], "vmware");
    assert_eq!(configs[0]["name"], "Evidence Lab");
    let references = attributes(&sink, "vm.disk_reference");
    assert_eq!(references.len(), 2);
    assert!(references.iter().any(|value| {
        value["normalized_relative_reference"] == "disks/lab.vmdk"
            && value["available_in_staging"] == true
    }));
    assert!(references.iter().any(|value| {
        value["raw_reference"] == "../outside.vmdk"
            && value["safe_relative_reference"] == false
            && value["available_in_staging"] == false
    }));
    let candidates = attributes(&sink, "vm.data_source_candidate");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["mounted"], false);
    assert_eq!(candidates[0]["executed"], false);
    assert_eq!(stats.references, 2);
    assert_eq!(stats.candidates, 1);
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "UNSAFE_DISK_REFERENCE")
    );
}

#[test]
fn virtualbox_preserves_snapshot_parentage_and_rejects_absolute_windows_path() {
    let mut sink = CollectingSink::default();
    parse_input(
        &input(
            fixture("lab.vbox"),
            "Users/alice/VirtualBox VMs/ForensicBox/ForensicBox.vbox",
            vec![],
        ),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    let references = attributes(&sink, "vm.disk_reference");
    assert_eq!(references.len(), 3);
    let snapshot = references
        .iter()
        .find(|value| value["relationship"] == "snapshot_child")
        .unwrap();
    assert_eq!(snapshot["parent_reference"], "{base}");
    let unsafe_reference = references
        .iter()
        .find(|value| value["raw_reference"].as_str().unwrap().starts_with("C:"))
        .unwrap();
    assert_eq!(unsafe_reference["safe_relative_reference"], false);
}

#[test]
fn libvirt_accepts_disk_but_not_cdrom_and_does_not_resolve_absolute_backing_store() {
    let mut sink = CollectingSink::default();
    parse_input(
        &input(
            fixture("lab.domain.xml"),
            "etc/libvirt/qemu/lab.domain.xml",
            vec![],
        ),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let references = attributes(&sink, "vm.disk_reference");
    assert_eq!(references.len(), 2);
    assert!(
        references
            .iter()
            .all(|value| value["raw_reference"] != "installer.iso")
    );
    assert!(references.iter().any(|value| {
        value["relationship"] == "backing_store" && value["safe_relative_reference"] == false
    }));
}

#[test]
fn vmdk_descriptor_is_a_candidate_only_when_extent_set_is_available() {
    let mut sink = CollectingSink::default();
    parse_input(
        &input(fixture("descriptor.vmdk"), "VMs/descriptor.vmdk", vec![]),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let disks = attributes(&sink, "vm.disk");
    assert_eq!(disks[0]["format"], "vmware-vmdk-descriptor");
    assert_eq!(disks[0]["virtual_size_bytes"], 4_292_870_144_u64);
    let candidates = attributes(&sink, "vm.data_source_candidate");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["ready"], false);
    assert_eq!(attributes(&sink, "vm.disk_reference").len(), 2);
}

#[test]
fn probes_vhdx_qcow2_and_vdi_headers_with_bounded_reads() {
    let temp = tempdir().unwrap();
    let cases = [
        ("disk.vhdx", make_vhdx(), "microsoft-vhdx", None),
        (
            "disk.qcow2",
            make_qcow2(),
            "qemu-qcow",
            Some(16 * 1024 * 1024_u64),
        ),
        (
            "disk.vdi",
            make_vdi(),
            "virtualbox-vdi",
            Some(32 * 1024 * 1024_u64),
        ),
    ];
    for (name, bytes, format, virtual_size) in cases {
        let path = temp.path().join(name);
        fs::write(&path, bytes).unwrap();
        let mut sink = CollectingSink::default();
        parse_input(
            &input(path, &format!("VMs/{name}"), vec![]),
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        let disk = attributes(&sink, "vm.disk")[0];
        assert_eq!(disk["format"], format);
        assert_eq!(disk["signature_valid"], true);
        if let Some(size) = virtual_size {
            assert_eq!(disk["virtual_size_bytes"], size);
        }
        assert_eq!(attributes(&sink, "vm.data_source_candidate").len(), 1);
    }
}

#[test]
fn vhd_footer_is_read_from_end_without_loading_disk() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("disk.vhd");
    let mut bytes = vec![0u8; 1024 * 1024];
    let footer = bytes.len() - 512;
    bytes[footer..footer + 8].copy_from_slice(b"conectix");
    bytes[footer + 48..footer + 56].copy_from_slice(&(64 * 1024 * 1024_u64).to_be_bytes());
    fs::write(&path, bytes).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(path, "VMs/disk.vhd", vec![]),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let disk = attributes(&sink, "vm.disk")[0];
    assert_eq!(disk["signature_valid"], true);
    assert_eq!(disk["virtual_size_bytes"], 64 * 1024 * 1024_u64);
}

#[test]
fn configuration_byte_and_reference_limits_fail_closed() {
    let temp = tempdir().unwrap();
    let oversized = temp.path().join("oversized.vmx");
    fs::write(&oversized, vec![b'x'; 128]).unwrap();
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input(oversized, "oversized.vmx", vec![]),
        ParseConfig {
            max_config_bytes: 64,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::InputTooLarge { .. }));

    let many = temp.path().join("many.vmx");
    fs::write(
        &many,
        "displayName = \"many\"\nscsi0:0.fileName = \"one.vmdk\"\nscsi0:1.fileName = \"two.vmdk\"\n",
    )
    .unwrap();
    let error = parse_input(
        &input(many, "many.vmx", vec![]),
        ParseConfig {
            max_references: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::ReferenceLimit(1)));
}

#[test]
fn xml_doctype_is_rejected() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("unsafe.domain.xml");
    fs::write(
        &path,
        "<!DOCTYPE domain [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><domain><name>&xxe;</name></domain>",
    )
    .unwrap();
    let error = parse_input(
        &input(path, "etc/libvirt/qemu/unsafe.domain.xml", vec![]),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::MalformedConfig(_)));
}

#[test]
fn cancellation_is_honored_before_opening_input() {
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input(fixture("lab.vmx"), "lab.vmx", vec![]),
        ParseConfig::default(),
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn symlink_escape_is_not_resolved() {
    let temp = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let config_path = temp.path().join("lab.vmx");
    fs::copy(fixture("lab.vmx"), &config_path).unwrap();
    fs::create_dir(temp.path().join("disks")).unwrap();
    let target = outside.path().join("lab.vmdk");
    fs::write(&target, b"outside").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, temp.path().join("disks/lab.vmdk")).unwrap();

    let mut sink = CollectingSink::default();
    parse_input(
        &input(config_path, "lab.vmx", vec![]),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let reference = attributes(&sink, "vm.disk_reference")
        .into_iter()
        .find(|value| value["raw_reference"] == "disks/lab.vmdk")
        .unwrap();
    assert_eq!(reference["available_in_staging"], false);
}

fn make_vhdx() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    bytes[..8].copy_from_slice(b"vhdxfile");
    bytes
}

fn make_qcow2() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    bytes[..4].copy_from_slice(&[b'Q', b'F', b'I', 0xfb]);
    bytes[4..8].copy_from_slice(&3u32.to_be_bytes());
    bytes[24..32].copy_from_slice(&(16 * 1024 * 1024_u64).to_be_bytes());
    bytes
}

fn make_vdi() -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[64..68].copy_from_slice(&0xbeda_107f_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&0x0001_0001_u32.to_le_bytes());
    bytes[368..376].copy_from_slice(&(32 * 1024 * 1024_u64).to_le_bytes());
    bytes
}
