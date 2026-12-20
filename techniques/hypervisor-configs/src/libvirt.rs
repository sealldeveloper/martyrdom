//! libvirt / QEMU domain XML parser.

use std::sync::atomic::AtomicBool;

use quick_xml::{Reader, events::Event};
use serde::Serialize;

use crate::{
    PluginError, check_cancelled,
    text::{push_general_ref, xml_attr},
};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LibvirtDisk {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_dev: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_bus: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LibvirtInterface {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LibvirtFilesystem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibvirtDomainConfig {
    pub domain_type: Option<String>,
    pub name: Option<String>,
    pub uuid: Option<String>,
    pub os_arch: Option<String>,
    pub memory_mb: Option<u64>,
    pub memory_raw: Option<u64>,
    pub memory_unit: Option<String>,
    pub vcpus: Option<u32>,
    pub disks: Vec<LibvirtDisk>,
    pub interfaces: Vec<LibvirtInterface>,
    pub filesystems: Vec<LibvirtFilesystem>,
    pub warnings: u64,
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.filter(|s| !s.is_empty())
}

fn to_memory_mb(raw: u64, unit: Option<&str>) -> u64 {
    match unit.unwrap_or("KiB").to_ascii_lowercase().as_str() {
        "b" | "bytes" => raw / (1024 * 1024),
        "k" | "kb" | "kib" => raw / 1024,
        "m" | "mb" | "mib" => raw,
        "g" | "gb" | "gib" => raw.saturating_mul(1024),
        "t" | "tb" | "tib" => raw.saturating_mul(1024 * 1024),
        _ => raw / 1024,
    }
}

pub fn parse_libvirt_xml(
    xml: &str,
    cancelled: &AtomicBool,
) -> Result<LibvirtDomainConfig, PluginError> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = false;

    let mut saw_domain = false;
    let mut cfg = LibvirtDomainConfig {
        domain_type: None,
        name: None,
        uuid: None,
        os_arch: None,
        memory_mb: None,
        memory_raw: None,
        memory_unit: None,
        vcpus: None,
        disks: Vec::new(),
        interfaces: Vec::new(),
        filesystems: Vec::new(),
        warnings: 0,
    };

    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut cur_disk: Option<LibvirtDisk> = None;
    let mut cur_iface: Option<LibvirtInterface> = None;
    let mut cur_fs: Option<LibvirtFilesystem> = None;

    loop {
        check_cancelled(cancelled)?;
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.name();
                let tag = name.as_ref().to_ascii_lowercase();
                text_buf.clear();
                let parent = stack.last().map(String::as_str);

                if tag == "domain" && stack.is_empty() {
                    saw_domain = true;
                    cfg.domain_type = non_empty(xml_attr(e, "type"));
                } else if tag == "memory" && parent == Some("domain") {
                    cfg.memory_unit = non_empty(xml_attr(e, "unit"));
                } else if tag == "type" && parent == Some("os") {
                    cfg.os_arch = non_empty(xml_attr(e, "arch"));
                } else if tag == "disk" && parent == Some("devices") {
                    cur_disk = Some(LibvirtDisk {
                        disk_type: non_empty(xml_attr(e, "type")),
                        device: non_empty(xml_attr(e, "device")),
                        source_file: None,
                        target_dev: None,
                        target_bus: None,
                    });
                } else if tag == "interface" && parent == Some("devices") {
                    cur_iface = Some(LibvirtInterface {
                        interface_type: non_empty(xml_attr(e, "type")),
                        mac_address: None,
                        source: None,
                        model: None,
                    });
                } else if tag == "filesystem" && parent == Some("devices") {
                    cur_fs = Some(LibvirtFilesystem {
                        source_dir: None,
                        target_dir: None,
                    });
                } else {
                    apply_device_child(&tag, e, &mut cur_disk, &mut cur_iface, &mut cur_fs);
                }

                stack.push(tag);
            }
            Ok(Event::Empty(ref e)) => {
                let name = e.name();
                let tag = name.as_ref().to_ascii_lowercase();
                apply_device_child(&tag, e, &mut cur_disk, &mut cur_iface, &mut cur_fs);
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
                let parent = stack.last().map(String::as_str);
                let val = text_buf.trim().to_owned();

                if parent == Some("domain") && !val.is_empty() {
                    match tag.as_str() {
                        "name" if cfg.name.is_none() => cfg.name = Some(val),
                        "uuid" if cfg.uuid.is_none() => cfg.uuid = Some(val),
                        "memory" if cfg.memory_raw.is_none() => {
                            if let Ok(raw) = val.parse::<u64>() {
                                cfg.memory_raw = Some(raw);
                                cfg.memory_mb = Some(to_memory_mb(raw, cfg.memory_unit.as_deref()));
                            }
                        }
                        "vcpu" if cfg.vcpus.is_none() => {
                            cfg.vcpus = val.parse::<u32>().ok();
                        }
                        _ => {}
                    }
                } else if tag == "disk" {
                    if let Some(d) = cur_disk.take() {
                        if d.source_file.is_some() || d.target_dev.is_some() {
                            cfg.disks.push(d);
                        }
                    }
                } else if tag == "interface" {
                    if let Some(i) = cur_iface.take() {
                        if i.mac_address.is_some() || i.source.is_some() {
                            cfg.interfaces.push(i);
                        }
                    }
                } else if tag == "filesystem" {
                    if let Some(fs) = cur_fs.take() {
                        if fs.source_dir.is_some() || fs.target_dir.is_some() {
                            cfg.filesystems.push(fs);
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

    if !saw_domain {
        return Err(PluginError::Malformed(
            "XML is not a libvirt/QEMU <domain> configuration",
        ));
    }

    Ok(cfg)
}

fn apply_device_child(
    tag: &str,
    e: &quick_xml::events::BytesStart<'_>,
    cur_disk: &mut Option<LibvirtDisk>,
    cur_iface: &mut Option<LibvirtInterface>,
    cur_fs: &mut Option<LibvirtFilesystem>,
) {
    if let Some(d) = cur_disk.as_mut() {
        if tag == "source" {
            d.source_file = non_empty(xml_attr(e, "file"))
                .or_else(|| non_empty(xml_attr(e, "dev")))
                .or_else(|| non_empty(xml_attr(e, "name")));
        } else if tag == "target" {
            d.target_dev = non_empty(xml_attr(e, "dev"));
            d.target_bus = non_empty(xml_attr(e, "bus"));
        }
    } else if let Some(i) = cur_iface.as_mut() {
        if tag == "mac" {
            i.mac_address = non_empty(xml_attr(e, "address"));
        } else if tag == "source" {
            i.source = non_empty(xml_attr(e, "network"))
                .or_else(|| non_empty(xml_attr(e, "bridge")))
                .or_else(|| non_empty(xml_attr(e, "dev")));
        } else if tag == "model" {
            i.model = non_empty(xml_attr(e, "type"));
        }
    } else if let Some(fs) = cur_fs.as_mut() {
        if tag == "source" {
            fs.source_dir = non_empty(xml_attr(e, "dir"));
        } else if tag == "target" {
            fs.target_dir = non_empty(xml_attr(e, "dir"));
        }
    }
}
