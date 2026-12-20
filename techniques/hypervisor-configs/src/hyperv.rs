//! Hyper-V XML virtual machine configuration parser (UTF-16LE or UTF-8).

use std::sync::atomic::AtomicBool;

use quick_xml::{Reader, events::Event};

use crate::{
    PluginError, check_cancelled,
    text::{filetime_to_rfc3339, push_general_ref},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperVConfig {
    pub name: Option<String>,
    pub vm_id: Option<String>,
    pub last_powered_on: Option<String>,
    pub memory_mb: Option<u64>,
    pub vcpus: Option<u32>,
    pub virtual_disks: Vec<String>,
    pub network_switches: Vec<String>,
    pub mac_addresses: Vec<String>,
    pub warnings: u64,
}

fn looks_like_disk_path(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.ends_with(".vhd")
        || lower.ends_with(".vhdx")
        || lower.ends_with(".avhd")
        || lower.ends_with(".avhdx")
        || lower.ends_with(".iso")
}

pub fn parse_hyperv_xml(xml: &str, cancelled: &AtomicBool) -> Result<HyperVConfig, PluginError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    let mut saw_config = false;
    let mut cfg = HyperVConfig {
        name: None,
        vm_id: None,
        last_powered_on: None,
        memory_mb: None,
        vcpus: None,
        virtual_disks: Vec::new(),
        network_switches: Vec::new(),
        mac_addresses: Vec::new(),
        warnings: 0,
    };

    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();

    loop {
        check_cancelled(cancelled)?;
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.name();
                let tag = name.as_ref().to_ascii_lowercase();
                if tag == "configuration" {
                    saw_config = true;
                }
                stack.push(tag);
                text_buf.clear();
            }
            Ok(Event::Text(ref e)) => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::CData(ref e)) => {
                text_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(ref e)) => {
                push_general_ref(&mut text_buf, e);
            }
            Ok(Event::End(ref e)) => {
                let name = e.name();
                let tag = name.as_ref().to_ascii_lowercase();
                if stack.last().map(String::as_str) == Some(tag.as_str()) {
                    stack.pop();
                }
                let val = text_buf.trim().to_owned();
                if !val.is_empty() {
                    let in_properties = stack.iter().any(|t| t == "properties");
                    let in_memory = stack.iter().any(|t| t == "memory");
                    let in_processors = stack.iter().any(|t| t == "processors");

                    match tag.as_str() {
                        "name" if in_properties && cfg.name.is_none() => {
                            cfg.name = Some(val);
                        }
                        "global_id" if cfg.vm_id.is_none() => {
                            cfg.vm_id = Some(val);
                        }
                        "last_powered_on_time" if cfg.last_powered_on.is_none() => {
                            if let Ok(ticks) = val.parse::<u64>() {
                                cfg.last_powered_on = filetime_to_rfc3339(ticks);
                            }
                        }
                        "size" if in_memory && cfg.memory_mb.is_none() => {
                            cfg.memory_mb = val.parse::<u64>().ok();
                        }
                        "count" if in_processors && cfg.vcpus.is_none() => {
                            cfg.vcpus = val.parse::<u32>().ok();
                        }
                        "pathname" => {
                            if looks_like_disk_path(&val) && !cfg.virtual_disks.contains(&val) {
                                cfg.virtual_disks.push(val);
                            }
                        }
                        "switch_name" | "alt_switch_name" => {
                            if !cfg.network_switches.contains(&val) {
                                cfg.network_switches.push(val);
                            }
                        }
                        "address" | "static_mac_address" => {
                            let hex_only: String = val
                                .chars()
                                .filter(|c| c.is_ascii_hexdigit())
                                .collect();
                            if hex_only.len() == 12 && !cfg.mac_addresses.contains(&val) {
                                cfg.mac_addresses.push(val);
                            }
                        }
                        _ => {
                            if looks_like_disk_path(&val) && !cfg.virtual_disks.contains(&val) {
                                cfg.virtual_disks.push(val);
                            }
                        }
                    }
                }
                text_buf.clear();
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                cfg.warnings += 1;
                break;
            }
            _ => {}
        }
    }

    if !saw_config && cfg.name.is_none() && cfg.vm_id.is_none() && cfg.virtual_disks.is_empty() {
        return Err(PluginError::Malformed(
            "XML is not a recognized Hyper-V virtual machine configuration",
        ));
    }

    Ok(cfg)
}
