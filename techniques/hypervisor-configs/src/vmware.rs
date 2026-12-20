//! VMware `.vmx` configuration parser.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::PluginError;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VmDisk {
    pub controller: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VmSharedFolder {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VmNetworkAdapter {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_dev: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmwareConfig {
    pub display_name: Option<String>,
    pub guest_os: Option<String>,
    pub uuid_bios: Option<String>,
    pub memsize_mb: Option<u64>,
    pub num_vcpus: Option<u32>,
    pub disks: Vec<VmDisk>,
    pub shared_folders: Vec<VmSharedFolder>,
    pub network_adapters: Vec<VmNetworkAdapter>,
    pub warnings: u64,
}

fn unquote_vmx_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].replace("\\\"", "\"")
    } else {
        trimmed.to_owned()
    }
}

pub fn parse_vmx(text: &str) -> Result<VmwareConfig, PluginError> {
    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    let mut warnings = 0u64;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            warnings += 1;
            continue;
        };
        let k = key.trim().to_ascii_lowercase();
        let v = unquote_vmx_value(val);
        if !k.is_empty() {
            kv.insert(k, v);
        }
    }

    if kv.is_empty() {
        return Err(PluginError::Malformed(
            "VMware .vmx file contains no key = value entries",
        ));
    }

    let display_name = kv.get("displayname").cloned().filter(|s| !s.is_empty());
    let guest_os = kv.get("guestos").cloned().filter(|s| !s.is_empty());
    let uuid_bios = kv
        .get("uuid.bios")
        .or_else(|| kv.get("uuid.location"))
        .cloned()
        .filter(|s| !s.is_empty());
    let memsize_mb = kv.get("memsize").and_then(|v| v.parse::<u64>().ok());
    let num_vcpus = kv.get("numvcpus").and_then(|v| v.parse::<u32>().ok());

    // Extract virtual disks and ISO images (`*.filename`).
    let mut disks = Vec::new();
    for (k, v) in &kv {
        if let Some(prefix) = k.strip_suffix(".filename") {
            if v.is_empty() || v.eq_ignore_ascii_case("auto detect") {
                continue;
            }
            let device_type = kv
                .get(&format!("{prefix}.devicetype"))
                .cloned()
                .filter(|s| !s.is_empty());
            disks.push(VmDisk {
                controller: prefix.to_owned(),
                path: v.clone(),
                device_type,
            });
        }
    }

    // Extract shared folders (`sharedfolderN.*`).
    let mut folder_prefixes: BTreeMap<String, VmSharedFolder> = BTreeMap::new();
    for (k, v) in &kv {
        if k.starts_with("sharedfolder") {
            if let Some((prefix, prop)) = k.split_once('.') {
                if prefix == "sharedfolder" {
                    continue;
                }
                let entry = folder_prefixes
                    .entry(prefix.to_owned())
                    .or_insert_with(|| VmSharedFolder {
                        id: prefix.to_owned(),
                        guest_name: None,
                        host_path: None,
                        enabled: None,
                    });
                match prop {
                    "hostpath" if !v.is_empty() => entry.host_path = Some(v.clone()),
                    "guestname" if !v.is_empty() => entry.guest_name = Some(v.clone()),
                    "enabled" => entry.enabled = Some(v.eq_ignore_ascii_case("true")),
                    _ => {}
                }
            }
        }
    }
    let shared_folders: Vec<VmSharedFolder> = folder_prefixes
        .into_values()
        .filter(|sf| sf.host_path.is_some() || sf.guest_name.is_some())
        .collect();

    // Extract network adapters (`ethernetN.*`).
    let mut nic_prefixes: BTreeMap<String, VmNetworkAdapter> = BTreeMap::new();
    for (k, v) in &kv {
        if k.starts_with("ethernet") {
            if let Some((prefix, prop)) = k.split_once('.') {
                let entry = nic_prefixes
                    .entry(prefix.to_owned())
                    .or_insert_with(|| VmNetworkAdapter {
                        id: prefix.to_owned(),
                        mac_address: None,
                        connection_type: None,
                        virtual_dev: None,
                    });
                match prop {
                    "generatedaddress" if !v.is_empty() && entry.mac_address.is_none() => {
                        entry.mac_address = Some(v.clone());
                    }
                    "address" if !v.is_empty() => {
                        entry.mac_address = Some(v.clone());
                    }
                    "connectiontype" if !v.is_empty() => {
                        entry.connection_type = Some(v.clone());
                    }
                    "virtualdev" if !v.is_empty() => {
                        entry.virtual_dev = Some(v.clone());
                    }
                    _ => {}
                }
            }
        }
    }
    let network_adapters: Vec<VmNetworkAdapter> = nic_prefixes
        .into_values()
        .filter(|n| n.mac_address.is_some() || n.connection_type.is_some())
        .collect();

    Ok(VmwareConfig {
        display_name,
        guest_os,
        uuid_bios,
        memsize_mb,
        num_vcpus,
        disks,
        shared_folders,
        network_adapters,
        warnings,
    })
}
