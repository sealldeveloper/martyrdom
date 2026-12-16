use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::Value;

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning, input_basename,
        is_backup_path, source_name,
    },
    registry::parse_registry_hive,
    setupapi::parse_setupapi,
    wlan::parse_wlan_profile,
};

pub trait ArtifactSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _input_id: &str,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<(String, Artifact)>,
    pub warnings: Vec<(String, Warning)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push((input_id.to_owned(), artifact));
        Ok(())
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push((input_id.to_owned(), warning));
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PendingArtifact {
    pub input_id: String,
    pub artifact: Artifact,
}

#[derive(Debug, Clone)]
pub(crate) struct UsbIdentity {
    pub match_key: String,
    pub device_id: String,
}

#[derive(Debug, Default)]
pub(crate) struct ParsedInput {
    pub artifacts: Vec<PendingArtifact>,
    pub usb_identities: Vec<UsbIdentity>,
    pub warnings: Vec<Warning>,
    pub records_seen: u64,
    pub bytes_read: u64,
}

impl ParsedInput {
    pub fn push(
        &mut self,
        input_id: &str,
        artifact: Artifact,
        config: ParseConfig,
    ) -> Result<(), PluginError> {
        if self.artifacts.len() as u64 >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        self.artifacts.push(PendingArtifact {
            input_id: input_id.to_owned(),
            artifact,
        });
        Ok(())
    }
}

pub struct DeviceRun {
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    total_bytes: u64,
    stats_by_input: BTreeMap<String, ParseStats>,
    pending: Vec<PendingArtifact>,
    warnings: Vec<(String, Warning)>,
    usb_identities: Vec<UsbIdentity>,
    seen_machine_hives: BTreeSet<String>,
}

impl DeviceRun {
    pub fn new(config: ParseConfig, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            config,
            cancelled,
            total_bytes: 0,
            stats_by_input: BTreeMap::new(),
            pending: Vec::new(),
            warnings: Vec::new(),
            usb_identities: Vec::new(),
            seen_machine_hives: BTreeSet::new(),
        }
    }

    pub fn ingest(&mut self, input: InputMessage) -> Result<(), PluginError> {
        check_cancelled(&self.cancelled)?;
        let metadata = std::fs::metadata(&input.staged_path)?;
        if !metadata.is_file() {
            return Err(PluginError::UnsupportedInput(format!(
                "{} is not a regular file",
                input.staged_path.display()
            )));
        }
        let input_kind = classify_input(&input)?;
        let mut bytes = metadata.len();
        if bytes > self.config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: bytes,
                limit: self.config.max_input_bytes,
            });
        }
        if matches!(input_kind.as_str(), "system" | "software" | "ntuser.dat") {
            for companion in transaction_logs(&input) {
                bytes = bytes
                    .checked_add(std::fs::metadata(companion)?.len())
                    .ok_or(PluginError::InputTooLarge {
                        actual: u64::MAX,
                        limit: self.config.max_input_bytes,
                    })?;
                if bytes > self.config.max_input_bytes {
                    return Err(PluginError::InputTooLarge {
                        actual: bytes,
                        limit: self.config.max_input_bytes,
                    });
                }
            }
        }
        self.total_bytes = self
            .total_bytes
            .checked_add(bytes)
            .ok_or(PluginError::RunTooLarge {
                actual: u64::MAX,
                limit: self.config.max_total_bytes,
            })?;
        if self.total_bytes > self.config.max_total_bytes {
            return Err(PluginError::RunTooLarge {
                actual: self.total_bytes,
                limit: self.config.max_total_bytes,
            });
        }

        if matches!(input_kind.as_str(), "system" | "software") {
            if is_backup_path(&source_name(&input)) && !self.config.include_backup_hives {
                self.warnings.push((
                    input.input_id.clone(),
                    Warning {
                        code: "BACKUP_REGISTRY_HIVE_SKIPPED".into(),
                        message: format!(
                            "{} is a backup or snapshot hive and was excluded from current device state",
                            source_name(&input)
                        ),
                    },
                ));
                self.stats_by_input.insert(
                    input.input_id,
                    ParseStats {
                        bytes_read: bytes,
                        warnings: 1,
                        ..ParseStats::default()
                    },
                );
                return Ok(());
            }
            if !self.seen_machine_hives.insert(input_kind.clone()) {
                self.warnings.push((
                    input.input_id.clone(),
                    Warning {
                        code: "DUPLICATE_ACTIVE_HIVE_SKIPPED".into(),
                        message: format!(
                            "a {input_kind} hive was already parsed in this run; refusing to merge devices from multiple Windows installations"
                        ),
                    },
                ));
                self.stats_by_input.insert(
                    input.input_id,
                    ParseStats {
                        bytes_read: bytes,
                        warnings: 1,
                        ..ParseStats::default()
                    },
                );
                return Ok(());
            }
        }
        if input_kind == "ntuser.dat"
            && is_backup_path(&source_name(&input))
            && !self.config.include_backup_hives
        {
            self.warnings.push((
                input.input_id.clone(),
                Warning {
                    code: "BACKUP_REGISTRY_HIVE_SKIPPED".into(),
                    message: format!("{} is a backup or snapshot hive", source_name(&input)),
                },
            ));
            self.stats_by_input.insert(
                input.input_id,
                ParseStats {
                    bytes_read: bytes,
                    warnings: 1,
                    ..ParseStats::default()
                },
            );
            return Ok(());
        }

        let mut parsed = match input_kind.as_str() {
            "system" | "software" | "ntuser.dat" => {
                parse_registry_hive(&input, &input_kind, self.config, &self.cancelled)?
            }
            "wlan-xml" => parse_wlan_profile(&input, self.config, &self.cancelled)?,
            "setupapi" => parse_setupapi(&input, self.config, &self.cancelled)?,
            _ => return Err(PluginError::UnsupportedInput(input_kind)),
        };
        parsed.bytes_read = bytes;
        let warning_count = parsed.warnings.len() as u64;
        for warning in parsed.warnings.drain(..) {
            self.warnings.push((input.input_id.clone(), warning));
        }
        let next_artifacts = self
            .pending
            .len()
            .checked_add(parsed.artifacts.len())
            .ok_or(PluginError::ArtifactLimit(self.config.max_artifacts))?;
        if next_artifacts as u64 > self.config.max_artifacts {
            return Err(PluginError::ArtifactLimit(self.config.max_artifacts));
        }
        self.usb_identities.append(&mut parsed.usb_identities);
        self.pending.append(&mut parsed.artifacts);
        self.stats_by_input.insert(
            input.input_id,
            ParseStats {
                warnings: warning_count,
                records_seen: parsed.records_seen,
                bytes_read: parsed.bytes_read,
                ..ParseStats::default()
            },
        );
        Ok(())
    }

    pub fn finish(
        &mut self,
        sink: &mut dyn ArtifactSink,
    ) -> Result<BTreeMap<String, ParseStats>, PluginError> {
        check_cancelled(&self.cancelled)?;
        for (input_id, warning) in std::mem::take(&mut self.warnings) {
            sink.warning(&input_id, warning)?;
        }
        correlate_usb(&mut self.pending, &self.usb_identities);
        merge_network_interfaces(&mut self.pending);
        if self.pending.len() as u64 > self.config.max_artifacts {
            return Err(PluginError::ArtifactLimit(self.config.max_artifacts));
        }
        for pending in std::mem::take(&mut self.pending) {
            check_cancelled(&self.cancelled)?;
            sink.artifact(&pending.input_id, pending.artifact.clone())?;
            let stats = self
                .stats_by_input
                .entry(pending.input_id.clone())
                .or_default();
            stats.record(&pending.artifact.artifact_type);
            if stats
                .artifacts
                .is_multiple_of(self.config.progress_interval)
            {
                sink.progress(
                    &pending.input_id,
                    stats.artifacts,
                    None,
                    "Emitting Windows device and network artifacts",
                )?;
            }
        }
        Ok(self.stats_by_input.clone())
    }
}

fn merge_network_interfaces(pending: &mut Vec<PendingArtifact>) {
    let mut primary_by_id = BTreeMap::<String, usize>::new();
    let mut remove = Vec::new();
    for index in 0..pending.len() {
        if pending[index].artifact.artifact_type != "network.interface" {
            continue;
        }
        let Some(id) = pending[index]
            .artifact
            .attributes
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        let Some(&primary_index) = primary_by_id.get(&id) else {
            primary_by_id.insert(id, index);
            continue;
        };
        let secondary = pending[index].artifact.clone();
        let primary = &mut pending[primary_index].artifact;
        for (key, value) in &secondary.attributes {
            if matches!(key.as_str(), "field_provenance" | "timestamps") {
                let target = primary
                    .attributes
                    .entry(key.clone())
                    .or_insert_with(|| Value::Object(Default::default()));
                if let (Some(target), Some(source)) = (target.as_object_mut(), value.as_object()) {
                    for (field, source_value) in source {
                        target
                            .entry(field.clone())
                            .or_insert_with(|| source_value.clone());
                    }
                }
            } else {
                primary
                    .attributes
                    .entry(key.clone())
                    .or_insert_with(|| value.clone());
            }
        }
        let provenance = serde_json::to_value(&secondary.provenance).unwrap_or(Value::Null);
        primary
            .attributes
            .entry("corroborating_provenance")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .expect("corroborating provenance is an array")
            .push(provenance);
        if primary.timestamp.is_none() {
            primary.timestamp = secondary.timestamp;
        }
        remove.push(index);
    }
    for index in remove.into_iter().rev() {
        pending.remove(index);
    }
}

fn correlate_usb(pending: &mut [PendingArtifact], identities: &[UsbIdentity]) {
    for item in pending {
        if item.artifact.attributes.contains_key("related_device_id") {
            continue;
        }
        let haystacks = [
            item.artifact.attributes.get("device_instance_id"),
            item.artifact.attributes.get("device_interface_path"),
            item.artifact.attributes.get("target_raw"),
        ];
        let Some(value) = haystacks.into_iter().flatten().find_map(Value::as_str) else {
            continue;
        };
        let normalized = normalize_match_key(value);
        if let Some(identity) = identities
            .iter()
            .filter(|identity| normalized.contains(&identity.match_key))
            .max_by_key(|identity| identity.match_key.len())
        {
            item.artifact.attributes.insert(
                "related_device_id".into(),
                Value::String(identity.device_id.clone()),
            );
            item.artifact.attributes.insert(
                "correlation_basis".into(),
                Value::String("exact_normalized_device_instance_substring".into()),
            );
        }
    }
}

pub(crate) fn normalize_match_key(value: &str) -> String {
    value
        .trim_matches(|character: char| character == '\0' || character.is_whitespace())
        .replace(['#', '/', '\\'], "\\")
        .to_ascii_uppercase()
}

fn classify_input(input: &InputMessage) -> Result<String, PluginError> {
    let basename = input_basename(input).to_ascii_lowercase();
    let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    match basename.as_str() {
        "system" | "software" | "ntuser.dat" => Ok(basename),
        "setupapi.dev.log" => Ok("setupapi".into()),
        _ if basename.ends_with(".xml")
            && source.contains("programdata/microsoft/wlansvc/profiles/interfaces/") =>
        {
            Ok("wlan-xml".into())
        }
        _ => Err(PluginError::UnsupportedInput(format!(
            "{} ({})",
            basename,
            source_name(input)
        ))),
    }
}

fn transaction_logs(input: &InputMessage) -> Vec<&std::path::PathBuf> {
    let mut log1 = None;
    let mut log2 = None;
    for path in &input.companions {
        let Some(name) = path
            .file_name()
            .and_then(|value| value.to_str())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        if std::fs::metadata(path)
            .map(|meta| meta.len() == 0)
            .unwrap_or(true)
        {
            continue;
        }
        if name.ends_with(".log1") && log1.is_none() {
            log1 = Some(path);
        } else if name.ends_with(".log2") && log2.is_none() {
            log2 = Some(path);
        }
    }
    log1.into_iter().chain(log2).collect()
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

    #[test]
    fn dhcp_configuration_survives_guid_merge_without_duplicate_interfaces() {
        let provenance = |hive: &str| crate::model::Provenance {
            source: format!("Windows/System32/config/{hive}"),
            source_object_id: None,
            parser: "fixture".into(),
            parser_version: "1".into(),
            format: "windows-registry-hive".into(),
            locator: format!("registry:{hive}"),
            schema_version: None,
            byte_offset: Some(4096),
            byte_length: None,
        };
        let system = Artifact {
            artifact_type: "network.interface".into(), category: "data".into(), timestamp: None,
            attributes: serde_json::from_value(serde_json::json!({
                "id":"windows:network-interface:synthetic-guid", "dhcp_enabled":true,
                "dhcp_enabled_raw":"1", "dhcp_subnet_mask":"255.255.255.0",
                "field_provenance": {
                    "dhcp_enabled":{"hive":"SYSTEM","registryValue":"EnableDHCP","valueOffset":"8192"},
                    "dhcp_enabled_raw":{"hive":"SYSTEM","registryValue":"EnableDHCP","valueOffset":"8192"},
                    "dhcp_subnet_mask":{"hive":"SYSTEM","registryValue":"DhcpSubnetMask","valueOffset":"8256"}
                }
            })).unwrap(), provenance: provenance("SYSTEM"), sensitivity: "private".into(),
        };
        let software = Artifact {
            artifact_type: "network.interface".into(), category: "data".into(), timestamp: None,
            attributes: serde_json::from_value(serde_json::json!({
                "id":"windows:network-interface:synthetic-guid", "description":"Synthetic adapter inventory",
                "field_provenance":{"description":{"hive":"SOFTWARE","registryValue":"Description"}}
            })).unwrap(), provenance: provenance("SOFTWARE"), sensitivity: "private".into(),
        };
        for artifacts in [
            [system.clone(), software.clone()],
            [software.clone(), system.clone()],
        ] {
            let mut pending: Vec<_> = artifacts
                .into_iter()
                .enumerate()
                .map(|(index, artifact)| PendingArtifact {
                    input_id: index.to_string(),
                    artifact,
                })
                .collect();
            merge_network_interfaces(&mut pending);
            assert_eq!(pending.len(), 1);
            let attributes = &pending[0].artifact.attributes;
            assert_eq!(attributes["dhcp_enabled"], true);
            assert_eq!(attributes["dhcp_enabled_raw"], "1");
            assert_eq!(attributes["dhcp_subnet_mask"], "255.255.255.0");
            assert_eq!(
                attributes["field_provenance"]["dhcp_enabled"]["hive"],
                "SYSTEM"
            );
            assert_eq!(
                attributes["field_provenance"]["description"]["hive"],
                "SOFTWARE"
            );
            assert_eq!(
                attributes["corroborating_provenance"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
    }

    #[test]
    fn usb_matching_is_separator_and_case_insensitive() {
        let artifact = Artifact {
            artifact_type: "os.volume_mount".into(),
            category: "data".into(),
            timestamp: None,
            attributes: Map::from_iter([(
                "target_raw".into(),
                Value::String(r"\??\USBSTOR#Disk&Ven_Fixture&Prod_Disk#SERIAL#{guid}".into()),
            )]),
            provenance: crate::model::Provenance {
                source: "fixture".into(),
                source_object_id: None,
                parser: "fixture".into(),
                parser_version: "1".into(),
                format: "fixture".into(),
                locator: "fixture".into(),
                schema_version: None,
                byte_offset: None,
                byte_length: None,
            },
            sensitivity: "internal".into(),
        };
        let mut pending = vec![PendingArtifact {
            input_id: "1".into(),
            artifact,
        }];
        correlate_usb(
            &mut pending,
            &[UsbIdentity {
                match_key: normalize_match_key(r"USBSTOR\Disk&Ven_Fixture&Prod_Disk\SERIAL"),
                device_id: "fixture-id".into(),
            }],
        );
        assert_eq!(
            pending[0].artifact.attributes["related_device_id"],
            "fixture-id"
        );
    }
}
