//! VirtualBox `.vbox` machine and `VirtualBox.xml` global registry parsers.

use std::sync::atomic::AtomicBool;

use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde::Serialize;

use crate::{PluginError, check_cancelled, text::xml_attr};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VboxDisk {
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VboxSharedFolder {
    pub name: String,
    pub host_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writable: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VboxAdapter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VboxMachineConfig {
    pub name: Option<String>,
    pub uuid: Option<String>,
    pub os_type: Option<String>,
    pub last_state_change: Option<String>,
    pub memory_mb: Option<u64>,
    pub vcpus: Option<u32>,
    pub disks: Vec<VboxDisk>,
    pub shared_folders: Vec<VboxSharedFolder>,
    pub network_adapters: Vec<VboxAdapter>,
    pub warnings: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VboxRegistryEntry {
    pub uuid: Option<String>,
    pub src: String,
    pub default_machine_folder: Option<String>,
}

#[derive(Debug)]
pub enum VboxParseResult {
    Machine(VboxMachineConfig),
    Registry {
        entries: Vec<VboxRegistryEntry>,
        warnings: u64,
        truncated: bool,
    },
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.filter(|s| !s.is_empty())
}

fn parse_adapter_start(e: &BytesStart<'_>) -> VboxAdapter {
    VboxAdapter {
        slot: non_empty(xml_attr(e, "slot")),
        enabled: xml_attr(e, "enabled").map(|v| v.eq_ignore_ascii_case("true")),
        mac_address: non_empty(xml_attr(e, "MACAddress")),
        attachment_type: None,
        network_name: None,
    }
}

pub fn parse_virtualbox_xml(
    xml: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<VboxParseResult, PluginError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    let mut saw_vbox = false;
    let mut is_machine = false;
    let mut is_global = false;
    let mut default_machine_folder: Option<String> = None;

    let mut machine = VboxMachineConfig {
        name: None,
        uuid: None,
        os_type: None,
        last_state_change: None,
        memory_mb: None,
        vcpus: None,
        disks: Vec::new(),
        shared_folders: Vec::new(),
        network_adapters: Vec::new(),
        warnings: 0,
    };

    let mut current_adapter: Option<VboxAdapter> = None;
    let mut registry_entries: Vec<VboxRegistryEntry> = Vec::new();
    let mut warnings = 0u64;
    let mut truncated = false;

    loop {
        check_cancelled(cancelled)?;
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                if tag.eq_ignore_ascii_case("VirtualBox") {
                    saw_vbox = true;
                } else if tag.eq_ignore_ascii_case("Global") {
                    is_global = true;
                } else if tag.eq_ignore_ascii_case("Machine") {
                    is_machine = true;
                    machine.name = non_empty(xml_attr(e, "name"));
                    machine.uuid = non_empty(xml_attr(e, "uuid"));
                    machine.os_type = non_empty(xml_attr(e, "OSType"));
                    machine.last_state_change = non_empty(xml_attr(e, "lastStateChange"));
                } else if tag.eq_ignore_ascii_case("Adapter") {
                    current_adapter = Some(parse_adapter_start(e));
                } else {
                    handle_vbox_leaf(
                        tag,
                        e,
                        &mut machine,
                        &mut current_adapter,
                        &mut default_machine_folder,
                        &mut registry_entries,
                        max_records,
                        &mut truncated,
                    );
                }
            }
            Ok(Event::Empty(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                if tag.eq_ignore_ascii_case("Adapter") {
                    let adapter = parse_adapter_start(e);
                    if adapter.mac_address.is_some() || adapter.enabled == Some(true) {
                        machine.network_adapters.push(adapter);
                    }
                } else {
                    handle_vbox_leaf(
                        tag,
                        e,
                        &mut machine,
                        &mut current_adapter,
                        &mut default_machine_folder,
                        &mut registry_entries,
                        max_records,
                        &mut truncated,
                    );
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.name();
                let tag: &str = name.as_ref();
                if tag.eq_ignore_ascii_case("Adapter") {
                    if let Some(adapter) = current_adapter.take() {
                        if adapter.mac_address.is_some() || adapter.enabled == Some(true) {
                            machine.network_adapters.push(adapter);
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                warnings += 1;
                break;
            }
            _ => {}
        }
    }

    if !saw_vbox && !is_machine && !is_global {
        return Err(PluginError::Malformed(
            "XML is not a VirtualBox .vbox or VirtualBox.xml configuration",
        ));
    }

    if is_machine {
        machine.warnings = warnings;
        Ok(VboxParseResult::Machine(machine))
    } else {
        for entry in &mut registry_entries {
            if entry.default_machine_folder.is_none() {
                entry.default_machine_folder = default_machine_folder.clone();
            }
        }
        Ok(VboxParseResult::Registry {
            entries: registry_entries,
            warnings,
            truncated,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_vbox_leaf(
    tag: &str,
    e: &BytesStart<'_>,
    machine: &mut VboxMachineConfig,
    current_adapter: &mut Option<VboxAdapter>,
    default_machine_folder: &mut Option<String>,
    registry_entries: &mut Vec<VboxRegistryEntry>,
    max_records: usize,
    truncated: &mut bool,
) {
    if tag.eq_ignore_ascii_case("Memory") {
        if let Some(ram) = xml_attr(e, "RAMSize").and_then(|v| v.parse::<u64>().ok()) {
            machine.memory_mb = Some(ram);
        }
    } else if tag.eq_ignore_ascii_case("CPU") {
        if let Some(cnt) = xml_attr(e, "count").and_then(|v| v.parse::<u32>().ok()) {
            machine.vcpus = Some(cnt);
        }
    } else if tag.eq_ignore_ascii_case("HardDisk") {
        if let Some(location) = non_empty(xml_attr(e, "location")) {
            machine.disks.push(VboxDisk {
                location,
                uuid: non_empty(xml_attr(e, "uuid")),
                format: non_empty(xml_attr(e, "format")),
                kind: "hard_disk",
            });
        }
    } else if tag.eq_ignore_ascii_case("Image") {
        if let Some(location) = non_empty(xml_attr(e, "location")) {
            machine.disks.push(VboxDisk {
                location,
                uuid: non_empty(xml_attr(e, "uuid")),
                format: non_empty(xml_attr(e, "format")),
                kind: "dvd_image",
            });
        }
    } else if tag.eq_ignore_ascii_case("SharedFolder") {
        if let (Some(name), Some(host_path)) = (
            non_empty(xml_attr(e, "name")),
            non_empty(xml_attr(e, "hostPath")),
        ) {
            machine.shared_folders.push(VboxSharedFolder {
                name,
                host_path,
                writable: xml_attr(e, "writable").map(|v| v.eq_ignore_ascii_case("true")),
            });
        }
    } else if tag.eq_ignore_ascii_case("SystemProperties") {
        if let Some(folder) = non_empty(xml_attr(e, "defaultMachineFolder")) {
            *default_machine_folder = Some(folder);
        }
    } else if tag.eq_ignore_ascii_case("MachineEntry") {
        if let Some(src) = non_empty(xml_attr(e, "src")) {
            if registry_entries.len() >= max_records {
                *truncated = true;
            } else {
                registry_entries.push(VboxRegistryEntry {
                    uuid: non_empty(xml_attr(e, "uuid")),
                    src,
                    default_machine_folder: default_machine_folder.clone(),
                });
            }
        }
    } else if let Some(adapter) = current_adapter.as_mut() {
        if tag.eq_ignore_ascii_case("NAT") {
            adapter.attachment_type = Some("NAT".into());
        } else if tag.eq_ignore_ascii_case("BridgedInterface") {
            adapter.attachment_type = Some("BridgedInterface".into());
            adapter.network_name = non_empty(xml_attr(e, "name"));
        } else if tag.eq_ignore_ascii_case("HostOnlyInterface") {
            adapter.attachment_type = Some("HostOnlyInterface".into());
            adapter.network_name = non_empty(xml_attr(e, "name"));
        } else if tag.eq_ignore_ascii_case("InternalNetwork") {
            adapter.attachment_type = Some("InternalNetwork".into());
            adapter.network_name = non_empty(xml_attr(e, "name"));
        } else if tag.eq_ignore_ascii_case("NATNetwork") {
            adapter.attachment_type = Some("NATNetwork".into());
            adapter.network_name = non_empty(xml_attr(e, "name"));
        }
    }
}
