use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_hypervisor_configs::{
    CollectingSink, InputMessage, PLUGIN_ID, ParserConfig, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn make_input(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

#[test]
fn parses_vmware_vmx_configuration() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("KaliOps.vmx");
    let vmx = r#"
.encoding = "UTF-8"
displayName = "Kali-RedTeam"
guestOS = "debian12-64"
memsize = "8192"
numvcpus = "4"
uuid.bios = "56 4d 11 22 33 44 55 66-77 88 99 aa bb cc dd ee"
scsi0:0.fileName = "KaliOps-disk0.vmdk"
scsi0:0.deviceType = "scsi-hardDisk"
ide1:0.fileName = "C:\ISOs\kali-linux-2026.iso"
ide1:0.deviceType = "cdrom-image"
sharedFolder0.enabled = "TRUE"
sharedFolder0.hostPath = "C:\Users\Alice\SharedDrop"
sharedFolder0.guestName = "drop"
ethernet0.connectionType = "nat"
ethernet0.generatedAddress = "00:0c:29:aa:bb:cc"
ethernet0.virtualDev = "e1000e"
"#;
    std::fs::write(&path, vmx).unwrap();

    let source = r"C:\Users\Alice\Documents\Virtual Machines\KaliOps\KaliOps.vmx";
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("vmx-1", path, source),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "vm.configuration");
    assert_eq!(a.attributes["hypervisor"], "vmware");
    assert_eq!(a.attributes["vm_name"], "Kali-RedTeam");
    assert_eq!(a.attributes["guest_os"], "debian12-64");
    assert_eq!(a.attributes["memory_mb"], 8192);
    assert_eq!(a.attributes["vcpus"], 4);
    assert_eq!(a.attributes["disks"].as_array().unwrap().len(), 2);
    assert_eq!(
        a.attributes["shared_folders"][0]["host_path"],
        r"C:\Users\Alice\SharedDrop"
    );
    assert_eq!(a.attributes["shared_folders"][0]["guest_name"], "drop");
    assert_eq!(
        a.attributes["network_adapters"][0]["mac_address"],
        "00:0c:29:aa:bb:cc"
    );
    assert_eq!(a.attributes["network_adapters"][0]["connection_type"], "nat");
    assert_eq!(a.provenance.parser, PLUGIN_ID);
}

#[test]
fn parses_virtualbox_vbox_and_global_registry_xml() {
    let dir = TempDir::new().unwrap();

    let vbox_path = dir.path().join("Whonix-Workstation.vbox");
    let vbox_xml = r#"<?xml version="1.0"?>
<VirtualBox version="1.19-linux">
  <Machine uuid="{11111111-2222-3333-4444-555555555555}" name="Whonix-Workstation" OSType="Debian_64" lastStateChange="2026-05-01T12:00:00Z">
    <MediaRegistry>
      <HardDisks>
        <HardDisk uuid="{aaaa-bbbb}" location="Whonix-Workstation.vdi" format="VDI"/>
      </HardDisks>
    </MediaRegistry>
    <Hardware>
      <CPU count="2"/>
      <Memory RAMSize="4096"/>
      <Network>
        <Adapter slot="0" enabled="true" MACAddress="080027112233">
          <InternalNetwork name="Whonix"/>
        </Adapter>
      </Network>
    </Hardware>
    <SharedFolders>
      <SharedFolder name="transfer" hostPath="/home/alice/transfer" writable="true"/>
    </SharedFolders>
  </Machine>
</VirtualBox>"#;
    std::fs::write(&vbox_path, vbox_xml).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("vbox-1", vbox_path, "/home/alice/VirtualBox VMs/Whonix-Workstation/Whonix-Workstation.vbox"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.attributes["hypervisor"], "virtualbox");
    assert_eq!(a.attributes["vm_name"], "Whonix-Workstation");
    assert_eq!(a.attributes["guest_os"], "Debian_64");
    assert_eq!(a.attributes["memory_mb"], 4096);
    assert_eq!(a.attributes["vcpus"], 2);
    assert_eq!(a.timestamp.as_deref(), Some("2026-05-01T12:00:00Z"));
    assert_eq!(a.attributes["disks"][0]["location"], "Whonix-Workstation.vdi");
    assert_eq!(
        a.attributes["shared_folders"][0]["host_path"],
        "/home/alice/transfer"
    );
    assert_eq!(
        a.attributes["network_adapters"][0]["mac_address"],
        "080027112233"
    );
    assert_eq!(
        a.attributes["network_adapters"][0]["network_name"],
        "Whonix"
    );

    // VirtualBox.xml global registry.
    let reg_path = dir.path().join("VirtualBox.xml");
    let reg_xml = r#"<?xml version="1.0"?>
<VirtualBox version="1.12-windows">
  <Global>
    <MachineRegistry>
      <MachineEntry uuid="{1111}" src="C:\VMs\Win11Lab\Win11Lab.vbox"/>
      <MachineEntry uuid="{2222}" src="E:\HiddenVMs\Tails\Tails.vbox"/>
    </MachineRegistry>
    <SystemProperties defaultMachineFolder="C:\VMs"/>
  </Global>
</VirtualBox>"#;
    std::fs::write(&reg_path, reg_xml).unwrap();

    let mut sink2 = CollectingSink::default();
    let stats2 = parse_input(
        &make_input("vbox-reg-1", reg_path, r"C:\Users\Alice\.VirtualBox\VirtualBox.xml"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink2,
    )
    .unwrap();
    assert_eq!(stats2.artifacts, 2);
    assert_eq!(sink2.artifacts[0].attributes["config_kind"], "machine_registry");
    assert_eq!(
        sink2.artifacts[0].attributes["config_path"],
        r"C:\VMs\Win11Lab\Win11Lab.vbox"
    );
    assert_eq!(
        sink2.artifacts[1].attributes["config_path"],
        r"E:\HiddenVMs\Tails\Tails.vbox"
    );
}

#[test]
fn parses_libvirt_qemu_domain_xml() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("malware-lab.xml");
    let xml = r#"<domain type='kvm'>
  <name>malware-lab</name>
  <uuid>9a8b7c6d-1234-5678-9abc-def012345678</uuid>
  <memory unit='KiB'>4194304</memory>
  <vcpu placement='static'>4</vcpu>
  <os>
    <type arch='x86_64' machine='pc-q35-8.2'>hvm</type>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <source file='/var/lib/libvirt/images/malware-lab.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <filesystem type='mount' accessmode='mapped'>
      <source dir='/srv/vm-share'/>
      <target dir='hostshare'/>
    </filesystem>
    <interface type='network'>
      <mac address='52:54:00:ab:cd:ef'/>
      <source network='isolated-net'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>"#;
    std::fs::write(&path, xml).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("libvirt-1", path, "/etc/libvirt/qemu/malware-lab.xml"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.attributes["hypervisor"], "libvirt_qemu");
    assert_eq!(a.attributes["vm_name"], "malware-lab");
    assert_eq!(a.attributes["vm_id"], "9a8b7c6d-1234-5678-9abc-def012345678");
    assert_eq!(a.attributes["memory_mb"], 4096);
    assert_eq!(a.attributes["vcpus"], 4);
    assert_eq!(
        a.attributes["disks"][0]["source_file"],
        "/var/lib/libvirt/images/malware-lab.qcow2"
    );
    assert_eq!(
        a.attributes["network_adapters"][0]["mac_address"],
        "52:54:00:ab:cd:ef"
    );
    assert_eq!(a.attributes["shared_folders"][0]["source_dir"], "/srv/vm-share");
}

#[test]
fn parses_hyperv_utf16le_xml() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("A1B2C3D4-E5F6-7890-ABCD-EF1234567890.xml");
    let xml = r#"<?xml version="1.0" encoding="UTF-16" standalone="yes"?>
<configuration>
  <properties>
    <global_id type="string">A1B2C3D4-E5F6-7890-ABCD-EF1234567890</global_id>
    <name type="string">CorpDC-Clone</name>
    <last_powered_on_time type="integer">134221194220000000</last_powered_on_time>
  </properties>
  <settings>
    <memory>
      <bank>
        <size type="integer">16384</size>
      </bank>
    </memory>
    <processors>
      <count type="integer">8</count>
    </processors>
    <scsi0>
      <drive0>
        <pathname type="string">D:\HyperV\Virtual Hard Disks\CorpDC-Clone.vhdx</pathname>
      </drive0>
    </scsi0>
    <VMBus>
      <switch_name type="string">External-Corp-vSwitch</switch_name>
      <static_mac_address type="string">00155D010203</static_mac_address>
    </VMBus>
  </settings>
</configuration>"#;
    std::fs::write(&path, encode_utf16le_bom(xml)).unwrap();

    let source = r"C:\ProgramData\Microsoft\Windows\Hyper-V\Virtual Machines\A1B2C3D4-E5F6-7890-ABCD-EF1234567890.xml";
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("hv-1", path, source),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.attributes["hypervisor"], "hyperv");
    assert_eq!(a.attributes["vm_name"], "CorpDC-Clone");
    assert_eq!(a.attributes["vm_id"], "A1B2C3D4-E5F6-7890-ABCD-EF1234567890");
    assert_eq!(a.attributes["memory_mb"], 16384);
    assert_eq!(a.attributes["vcpus"], 8);
    assert_eq!(a.attributes["encoding"], "utf-16le-bom");
    assert_eq!(
        a.attributes["virtual_disks"][0],
        r"D:\HyperV\Virtual Hard Disks\CorpDC-Clone.vhdx"
    );
    assert_eq!(a.attributes["network_switches"][0], "External-Corp-vSwitch");
    assert_eq!(a.attributes["mac_addresses"][0], "00155D010203");
    assert!(a.timestamp.is_some());
}

#[test]
fn cli_protocol_roundtrip_emits_vm_configuration() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("test.vmx");
    std::fs::write(&path, "displayName = \"DemoVM\"\nmemsize = \"2048\"\n").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-hypervisor-configs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "vm1",
                "staged_path": path,
                "metadata": {"source_path": "/home/alice/vmware/test.vmx"}
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["artifact"]["type"], "vm.configuration");
    assert_eq!(frames[1]["artifact"]["attributes"]["vm_name"], "DemoVM");
}
