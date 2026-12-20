//! Opt-in, bounded offline forensic parser for VMware, VirtualBox, QEMU/libvirt,
//! and Hyper-V virtual machine configuration artifacts.

pub mod hyperv;
pub mod libvirt;
pub mod text;
pub mod virtualbox;
pub mod vmware;

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    hyperv::parse_hyperv_xml,
    libvirt::parse_libvirt_xml,
    text::{decode_text, extract_user_profile, path_basename, validate_source_path},
    virtualbox::{VboxParseResult, parse_virtualbox_xml},
    vmware::parse_vmx,
};

pub const PLUGIN_ID: &str = "org.martyrdom.vm.configs";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 100_000;
pub const MAX_RECORDS_CAP: usize = 100_000;

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub records_extracted: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub progress_updates: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_updates
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_RECORDS_CAP as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            max_input_bytes,
            max_records,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid hypervisor configs parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported hypervisor configuration: {0}")]
    Malformed(&'static str),
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} byte limit")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed(_) => "MALFORMED_INPUT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    VmwareVmx,
    VirtualBoxXml,
    LibvirtXml,
    HyperVXml,
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() || opened_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input.metadata.get("source_path") {
        let s = raw.as_str().ok_or(PluginError::InvalidContext)?;
        validate_source_path(s)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn classify_input(source_path: &str, text: &str) -> Result<InputKind, PluginError> {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    let basename = path_basename(source_path).to_ascii_lowercase();

    if basename.ends_with(".vmx") {
        return Ok(InputKind::VmwareVmx);
    }
    if basename.ends_with(".vbox") || basename == "virtualbox.xml" {
        return Ok(InputKind::VirtualBoxXml);
    }
    if normalized.contains("libvirt/qemu/") {
        return Ok(InputKind::LibvirtXml);
    }
    if normalized.contains("hyper-v/virtual machines/") {
        return Ok(InputKind::HyperVXml);
    }

    // Content-based fallback.
    if text.contains("<VirtualBox") {
        return Ok(InputKind::VirtualBoxXml);
    }
    if text.contains("<domain") {
        return Ok(InputKind::LibvirtXml);
    }
    if text.contains("<configuration") && (text.contains("<properties") || text.contains("<settings"))
    {
        return Ok(InputKind::HyperVXml);
    }
    if text.contains("displayName") || text.contains("guestOS") {
        return Ok(InputKind::VmwareVmx);
    }

    Err(PluginError::Malformed(
        "file is not a recognized VMware, VirtualBox, libvirt/QEMU, or Hyper-V configuration",
    ))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    check_cancelled(cancelled)?;

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let (decoded, encoding) = decode_text(&bytes)?;
    let user_profile = extract_user_profile(&source_path);
    let kind = classify_input(&source_path, &decoded)?;

    match kind {
        InputKind::VmwareVmx => {
            let vmx = parse_vmx(&decoded)?;
            let mut attributes = Map::new();
            attributes.insert("hypervisor".into(), json!("vmware"));
            attributes.insert("config_kind".into(), json!("vmx"));
            insert_opt_str(&mut attributes, "vm_name", vmx.display_name.as_deref());
            insert_opt_str(&mut attributes, "guest_os", vmx.guest_os.as_deref());
            insert_opt_str(&mut attributes, "vm_id", vmx.uuid_bios.as_deref());
            if let Some(mem) = vmx.memsize_mb {
                attributes.insert("memory_mb".into(), json!(mem));
            }
            if let Some(cpus) = vmx.num_vcpus {
                attributes.insert("vcpus".into(), json!(cpus));
            }
            attributes.insert("disks".into(), serde_json::to_value(&vmx.disks)?);
            attributes.insert(
                "shared_folders".into(),
                serde_json::to_value(&vmx.shared_folders)?,
            );
            attributes.insert(
                "network_adapters".into(),
                serde_json::to_value(&vmx.network_adapters)?,
            );
            attributes.insert("encoding".into(), json!(encoding.as_str()));
            insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

            sink.artifact(Artifact {
                artifact_type: "vm.configuration".into(),
                category: "system".into(),
                timestamp: None,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline VMware .vmx configuration parsing".into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                },
                sensitivity: "private".into(),
            })?;
            sink.progress(bytes_read, Some(bytes_read), "VMware .vmx parsing complete")?;
            Ok(ParseStats {
                artifacts: 1,
                warnings: vmx.warnings,
                bytes_read,
                records_extracted: 1,
                truncated: false,
                cancelled: false,
            })
        }
        InputKind::VirtualBoxXml => match parse_virtualbox_xml(&decoded, config.max_records, cancelled)? {
            VboxParseResult::Machine(m) => {
                let mut attributes = Map::new();
                attributes.insert("hypervisor".into(), json!("virtualbox"));
                attributes.insert("config_kind".into(), json!("vbox"));
                insert_opt_str(&mut attributes, "vm_name", m.name.as_deref());
                insert_opt_str(&mut attributes, "vm_id", m.uuid.as_deref());
                insert_opt_str(&mut attributes, "guest_os", m.os_type.as_deref());
                if let Some(mem) = m.memory_mb {
                    attributes.insert("memory_mb".into(), json!(mem));
                }
                if let Some(cpus) = m.vcpus {
                    attributes.insert("vcpus".into(), json!(cpus));
                }
                attributes.insert("disks".into(), serde_json::to_value(&m.disks)?);
                attributes.insert(
                    "shared_folders".into(),
                    serde_json::to_value(&m.shared_folders)?,
                );
                attributes.insert(
                    "network_adapters".into(),
                    serde_json::to_value(&m.network_adapters)?,
                );
                attributes.insert("encoding".into(), json!(encoding.as_str()));
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "vm.configuration".into(),
                    category: "system".into(),
                    timestamp: m.last_state_change,
                    attributes,
                    provenance: Provenance {
                        source: source_path,
                        input_id: input.input_id.clone(),
                        operation: "offline VirtualBox .vbox configuration parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256,
                    },
                    sensitivity: "private".into(),
                })?;
                sink.progress(
                    bytes_read,
                    Some(bytes_read),
                    "VirtualBox .vbox parsing complete",
                )?;
                Ok(ParseStats {
                    artifacts: 1,
                    warnings: m.warnings,
                    bytes_read,
                    records_extracted: 1,
                    truncated: false,
                    cancelled: false,
                })
            }
            VboxParseResult::Registry {
                entries,
                warnings,
                truncated,
            } => {
                let mut emitted = 0u64;
                for entry in entries {
                    check_cancelled(cancelled)?;
                    let mut attributes = Map::new();
                    attributes.insert("hypervisor".into(), json!("virtualbox"));
                    attributes.insert("config_kind".into(), json!("machine_registry"));
                    insert_opt_str(&mut attributes, "vm_id", entry.uuid.as_deref());
                    attributes.insert("config_path".into(), json!(entry.src));
                    insert_opt_str(
                        &mut attributes,
                        "default_machine_folder",
                        entry.default_machine_folder.as_deref(),
                    );
                    attributes.insert("encoding".into(), json!(encoding.as_str()));
                    insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                    sink.artifact(Artifact {
                        artifact_type: "vm.configuration".into(),
                        category: "system".into(),
                        timestamp: None,
                        attributes,
                        provenance: Provenance {
                            source: source_path.clone(),
                            input_id: input.input_id.clone(),
                            operation: "offline VirtualBox.xml machine registry parsing".into(),
                            parser: PLUGIN_ID.into(),
                            parser_version: PLUGIN_VERSION.into(),
                            sha256: sha256.clone(),
                        },
                        sensitivity: "private".into(),
                    })?;
                    emitted += 1;
                }
                sink.progress(
                    bytes_read,
                    Some(bytes_read),
                    "VirtualBox.xml parsing complete",
                )?;
                Ok(ParseStats {
                    artifacts: emitted,
                    warnings,
                    bytes_read,
                    records_extracted: emitted,
                    truncated,
                    cancelled: false,
                })
            }
        },
        InputKind::LibvirtXml => {
            let dom = parse_libvirt_xml(&decoded, cancelled)?;
            let mut attributes = Map::new();
            attributes.insert("hypervisor".into(), json!("libvirt_qemu"));
            attributes.insert("config_kind".into(), json!("libvirt_domain_xml"));
            insert_opt_str(&mut attributes, "domain_type", dom.domain_type.as_deref());
            insert_opt_str(&mut attributes, "vm_name", dom.name.as_deref());
            insert_opt_str(&mut attributes, "vm_id", dom.uuid.as_deref());
            insert_opt_str(&mut attributes, "os_arch", dom.os_arch.as_deref());
            if let Some(mem) = dom.memory_mb {
                attributes.insert("memory_mb".into(), json!(mem));
            }
            if let Some(raw) = dom.memory_raw {
                attributes.insert("memory_raw".into(), json!(raw));
            }
            insert_opt_str(&mut attributes, "memory_unit", dom.memory_unit.as_deref());
            if let Some(cpus) = dom.vcpus {
                attributes.insert("vcpus".into(), json!(cpus));
            }
            attributes.insert("disks".into(), serde_json::to_value(&dom.disks)?);
            attributes.insert(
                "network_adapters".into(),
                serde_json::to_value(&dom.interfaces)?,
            );
            attributes.insert(
                "shared_folders".into(),
                serde_json::to_value(&dom.filesystems)?,
            );
            attributes.insert("encoding".into(), json!(encoding.as_str()));

            sink.artifact(Artifact {
                artifact_type: "vm.configuration".into(),
                category: "system".into(),
                timestamp: None,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline libvirt/QEMU domain XML parsing".into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                },
                sensitivity: "private".into(),
            })?;
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "libvirt/QEMU XML parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: 1,
                warnings: dom.warnings,
                bytes_read,
                records_extracted: 1,
                truncated: false,
                cancelled: false,
            })
        }
        InputKind::HyperVXml => {
            let hv = parse_hyperv_xml(&decoded, cancelled)?;
            let mut attributes = Map::new();
            attributes.insert("hypervisor".into(), json!("hyperv"));
            attributes.insert("config_kind".into(), json!("hyperv_xml"));
            insert_opt_str(&mut attributes, "vm_name", hv.name.as_deref());
            insert_opt_str(&mut attributes, "vm_id", hv.vm_id.as_deref());
            if let Some(mem) = hv.memory_mb {
                attributes.insert("memory_mb".into(), json!(mem));
            }
            if let Some(cpus) = hv.vcpus {
                attributes.insert("vcpus".into(), json!(cpus));
            }
            attributes.insert("virtual_disks".into(), json!(hv.virtual_disks));
            attributes.insert("network_switches".into(), json!(hv.network_switches));
            attributes.insert("mac_addresses".into(), json!(hv.mac_addresses));
            attributes.insert("encoding".into(), json!(encoding.as_str()));

            sink.artifact(Artifact {
                artifact_type: "vm.configuration".into(),
                category: "system".into(),
                timestamp: hv.last_powered_on,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline Hyper-V XML configuration parsing".into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                },
                sensitivity: "private".into(),
            })?;
            sink.progress(bytes_read, Some(bytes_read), "Hyper-V XML parsing complete")?;
            Ok(ParseStats {
                artifacts: 1,
                warnings: hv.warnings,
                bytes_read,
                records_extracted: 1,
                truncated: false,
                cancelled: false,
            })
        }
    }
}
