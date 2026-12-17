use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value, json};

use crate::{
    formats::{format_from_name, is_disk_name, parse_libvirt, parse_vbox, parse_vmx, probe_disk},
    model::{
        Artifact, ConfigDetails, DiskDetails, DiskReference, InputMessage, PLUGIN_ID,
        PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, Provenance, Warning,
    },
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: u64, message: &str) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, u64, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(&mut self, completed: u64, total: u64, message: &str) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.to_string()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged path is not a regular file".into(),
        ));
    }
    let source = source_path(input);
    let logical_name = source.rsplit('/').next().unwrap_or(&source);
    let extension = logical_name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    sink.progress(0, 3, "Identifying virtual machine input")?;

    let mut emitter = Emitter::new(input, config, sink, source.clone());
    match extension.as_str() {
        "vmx" => {
            let bytes = read_config(&input.staged_path, metadata.len(), config)?;
            let details = parse_vmx(&bytes, config, false)?;
            emitter.emit_configuration(details)?;
        }
        "vmsd" => {
            let bytes = read_config(&input.staged_path, metadata.len(), config)?;
            let details = parse_vmx(&bytes, config, true)?;
            emitter.emit_configuration(details)?;
        }
        "vbox" => {
            let bytes = read_config(&input.staged_path, metadata.len(), config)?;
            let details = parse_vbox(&bytes, config)?;
            emitter.emit_configuration(details)?;
        }
        "xml" => {
            let bytes = read_config(&input.staged_path, metadata.len(), config)?;
            let details = parse_libvirt(&bytes, config)?;
            emitter.emit_configuration(details)?;
        }
        "vmcx" => {
            if metadata.len() > config.max_config_bytes.saturating_mul(2) {
                return Err(PluginError::InputTooLarge {
                    actual: metadata.len(),
                    limit: config.max_config_bytes.saturating_mul(2),
                });
            }
            emitter.emit_configuration(ConfigDetails {
                platform: "microsoft-hyper-v",
                format: "hyper-v-vmcx",
                warnings: vec![Warning {
                    code: "OPAQUE_CONFIGURATION".into(),
                    message: "Hyper-V VMCX configuration was identified, but this version does not decode its proprietary binary relationship store; sibling VHD/VHDX/AVHDX disks are analyzed independently".into(),
                }],
                ..Default::default()
            })?;
        }
        _ if is_disk_name(logical_name) => {
            let details = probe_disk(&input.staged_path, &extension)?;
            emitter.emit_disk(details, metadata.len())?;
        }
        _ => {
            return Err(PluginError::UnsupportedInput(logical_name.to_string()));
        }
    }
    check_cancelled(&cancelled)?;
    emitter
        .sink
        .progress(3, 3, "Virtual machine analysis complete")?;
    emitter.stats.formats.insert(extension, 1);
    Ok(emitter.stats)
}

fn read_config(path: &Path, size: u64, config: ParseConfig) -> Result<Vec<u8>, PluginError> {
    if size > config.max_config_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_config_bytes,
        });
    }
    Ok(fs::read(path)?)
}

struct Emitter<'a> {
    input: &'a InputMessage,
    config: ParseConfig,
    sink: &'a mut dyn ArtifactSink,
    source: String,
    canonical_root: Option<PathBuf>,
    canonical_companions: Vec<(PathBuf, Vec<OsString>)>,
    stats: ParseStats,
}

impl<'a> Emitter<'a> {
    fn new(
        input: &'a InputMessage,
        config: ParseConfig,
        sink: &'a mut dyn ArtifactSink,
        source: String,
    ) -> Self {
        let canonical_root = input
            .staged_path
            .parent()
            .and_then(|parent| parent.canonicalize().ok());
        let canonical_companions = canonical_root
            .as_ref()
            .map(|root| {
                input
                    .companions
                    .iter()
                    .filter_map(|path| {
                        let canonical = path.canonicalize().ok()?;
                        if !canonical.starts_with(root) || !canonical.is_file() {
                            return None;
                        }
                        let components: Vec<OsString> = canonical
                            .components()
                            .filter_map(|component| match component {
                                Component::Normal(value) => Some(value.to_os_string()),
                                _ => None,
                            })
                            .collect();
                        Some((canonical, components))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            input,
            config,
            sink,
            source,
            canonical_root,
            canonical_companions,
            stats: ParseStats::default(),
        }
    }

    fn emit_configuration(&mut self, details: ConfigDetails) -> Result<(), PluginError> {
        self.sink
            .progress(1, 3, "Parsing virtual machine configuration")?;
        let ConfigDetails {
            platform,
            format,
            name,
            guest_os,
            firmware,
            references,
            snapshots,
            warnings,
        } = details;
        let safe_count = references
            .iter()
            .filter(|reference| reference.normalized.is_some())
            .count();
        self.emit(
            "vm.configuration",
            format,
            json!({
                "platform": platform,
                "name": name,
                "guest_os": guest_os,
                "firmware": firmware,
                "reference_count": references.len(),
                "snapshot_record_count": snapshots.len(),
                "safe_relative_reference_count": safe_count,
                "read_only": true
            }),
            json!({"file":"configuration"}),
        )?;
        for warning in warnings {
            self.warn(warning)?;
        }
        for snapshot in snapshots {
            self.emit(
                "vm.snapshot_metadata",
                format,
                json!({
                    "platform": platform,
                    "snapshot_index": snapshot.snapshot_id,
                    "display_name": snapshot.name,
                    "parent_index_raw": snapshot.parent_id,
                    "state_filename_raw": snapshot.state_file,
                    "creation_time": null,
                    "snapshot_execution_claim": false,
                    "read_only": true
                }),
                snapshot.locator,
            )?;
        }
        self.emit_references(format, references)?;
        Ok(())
    }

    fn emit_disk(&mut self, details: DiskDetails, source_size_bytes: u64) -> Result<(), PluginError> {
        self.sink.progress(1, 3, "Probing virtual disk metadata")?;
        let DiskDetails {
            format,
            signature_valid,
            virtual_size,
            version,
            disk_role,
            references,
            warnings,
        } = details;
        self.emit(
            "vm.disk",
            format,
            json!({
                "format": format,
                "signature_valid": signature_valid,
                "virtual_size_bytes": virtual_size,
                "format_version": version,
                "disk_role": disk_role,
                "source_size_bytes": source_size_bytes,
                "read_only": true
            }),
            json!({"header_probe_bytes": crate::model::DISK_PROBE_BYTES}),
        )?;
        for warning in warnings {
            self.warn(warning)?;
        }
        let all_dependencies_ready = references.iter().all(|reference| {
            reference
                .normalized
                .as_deref()
                .and_then(|path| self.resolve_reference(path))
                .is_some()
        });
        self.emit_references(format, references)?;
        if signature_valid {
            self.emit_candidate(
                format,
                self.source.clone(),
                self.input.staged_path.to_string_lossy().into_owned(),
                disk_role,
                all_dependencies_ready,
                "direct_disk_input",
                json!({"file":"disk"}),
            )?;
        }
        Ok(())
    }

    fn emit_references(
        &mut self,
        format: &'static str,
        references: Vec<DiskReference>,
    ) -> Result<(), PluginError> {
        self.sink
            .progress(2, 3, "Resolving virtual disk relationships")?;
        let mut seen = BTreeSet::new();
        for reference in references {
            if !seen.insert((reference.relationship.clone(), reference.raw.clone())) {
                continue;
            }
            self.stats.references += 1;
            let resolved = reference
                .normalized
                .as_deref()
                .and_then(|value| self.resolve_reference(value));
            let safe = reference.normalized.is_some();
            let reference_format = reference
                .declared_format
                .clone()
                .or_else(|| format_from_name(&reference.raw));
            self.emit(
                "vm.disk_reference",
                format,
                json!({
                    "relationship": reference.relationship,
                    "raw_reference": reference.raw,
                    "normalized_relative_reference": reference.normalized,
                    "safe_relative_reference": safe,
                    "declared_format": reference_format,
                    "parent_reference": reference.parent_reference,
                    "available_in_staging": resolved.is_some(),
                    "resolved_staged_path": resolved.as_ref().map(|path| path.to_string_lossy().into_owned())
                }),
                reference.locator,
            )?;
            if !safe {
                self.warn(Warning {
                    code: "UNSAFE_DISK_REFERENCE".into(),
                    message: "A virtual-machine disk reference was retained as evidence but not resolved because it was absolute, traversed a parent directory, or used a URI".into(),
                })?;
            }
            let independently_ingestible = matches!(
                reference.relationship.as_str(),
                "configured_disk" | "snapshot_child"
            );
            if let (Some(path), Some(candidate_format)) = (resolved, reference_format) {
                if independently_ingestible {
                    match probe_disk(&path, &candidate_format) {
                        Ok(details) if details.signature_valid => {
                            self.emit_candidate(
                                &candidate_format,
                                reference.raw,
                                path.to_string_lossy().into_owned(),
                                details.disk_role,
                                true,
                                "resolved_and_signature_verified_configuration_reference",
                                json!({"relationship":"configuration_reference"}),
                            )?;
                        }
                        Ok(_) => self.warn(Warning {
                            code: "REFERENCE_SIGNATURE_MISMATCH".into(),
                            message: "A resolved configured disk did not pass its bounded format signature check and was not emitted as a data-source candidate".into(),
                        })?,
                        Err(error) => self.warn(Warning {
                            code: "REFERENCE_PROBE_FAILED".into(),
                            message: format!(
                                "A resolved configured disk could not be safely probed and was not emitted as a data-source candidate: {error}"
                            ),
                        })?,
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_candidate(
        &mut self,
        format: &str,
        display_path: String,
        staged_path: String,
        role: &str,
        ready: bool,
        reason: &str,
        locator: Value,
    ) -> Result<(), PluginError> {
        self.emit(
            "vm.data_source_candidate",
            format,
            json!({
                "format": format,
                "display_path": display_path,
                "staged_path": staged_path,
                "disk_role": role,
                "ready": ready,
                "reason": reason,
                "action": "coordinator_may_copy_and_add_as_data_source",
                "mounted": false,
                "executed": false
            }),
            locator,
        )?;
        self.stats.candidates += 1;
        Ok(())
    }

    fn resolve_reference(&self, reference: &str) -> Option<PathBuf> {
        if Path::new(reference)
            .components()
            .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
        {
            return None;
        }
        let root = self.canonical_root.as_ref()?;
        let direct = root.join(reference);
        if let Some(path) = canonical_file_within(&direct, root) {
            return Some(path);
        }
        let reference_components: Vec<_> = Path::new(reference)
            .components()
            .filter_map(|component| match component {
                Component::Normal(value) => Some(value.to_os_string()),
                _ => None,
            })
            .collect();
        let mut matches = self
            .canonical_companions
            .iter()
            .filter_map(|(canonical, components)| {
                components
                    .ends_with(&reference_components)
                    .then(|| canonical.clone())
            })
            .take(2);
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    fn emit(
        &mut self,
        artifact_type: &str,
        format: &str,
        attributes: Value,
        locator: Value,
    ) -> Result<(), PluginError> {
        if self.stats.artifacts >= self.config.max_artifacts {
            return Err(PluginError::ArtifactLimit(self.config.max_artifacts));
        }
        let attributes = match attributes {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        self.sink.artifact(Artifact {
            artifact_type: artifact_type.to_string(),
            category: "analysis".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: self.source.clone(),
                format: format.to_string(),
                locator,
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
            },
            sensitivity: "metadata".into(),
        })?;
        self.stats.artifacts += 1;
        Ok(())
    }

    fn warn(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.sink.warning(warning)?;
        self.stats.warnings += 1;
        Ok(())
    }
}

fn canonical_file_within(path: &Path, root: &Path) -> Option<PathBuf> {
    let canonical = path.canonicalize().ok()?;
    (canonical.starts_with(root) && canonical.is_file()).then_some(canonical)
}

fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(|value| value.replace('\\', "/"))
        .unwrap_or_else(|| input.staged_path.to_string_lossy().replace('\\', "/"))
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
