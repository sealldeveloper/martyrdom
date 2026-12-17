use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::AtomicBool,
};

use chrono::{Datelike, TimeZone, Timelike, Utc};
use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::ParserIterator,
    parser_builder::ParserBuilder,
};
use serde_json::{Map, Value, json};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance, source_name,
    },
    parser::{ArtifactSink, check_cancelled, emit_artifact, emit_warning},
    recycle_bin::decode_utf16_nul,
    time::{filetime_to_rfc3339, unix_to_rfc3339, yyyymmdd_to_rfc3339},
};

pub fn parse_registry_hive(
    input: &InputMessage,
    basename: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let hive = basename.to_ascii_lowercase();
    let mut stats = ParseStats::default();
    let source_path = source_name(input);
    if matches!(hive.as_str(), "software" | "system") && is_regback_hive(&source_path, &hive) {
        emit_warning(
            "BACKUP_REGISTRY_HIVE_SKIPPED",
            format!(
                "{} is a RegBack backup hive; only the active SOFTWARE and SYSTEM hives identify the current installation",
                source_path
            ),
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }

    let mut builder = ParserBuilder::from_path(input.staged_path.clone());
    let mut total_registry_bytes = std::fs::metadata(&input.staged_path)?.len();
    for companion in input
        .companions
        .iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.to_ascii_lowercase().ends_with(".log1")
                        || name.to_ascii_lowercase().ends_with(".log2")
                })
        })
        .take(2)
    {
        total_registry_bytes = total_registry_bytes
            .checked_add(std::fs::metadata(companion)?.len())
            .ok_or(PluginError::InputTooLarge {
                actual: u64::MAX,
                limit: config.max_input_bytes,
            })?;
        if total_registry_bytes > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: total_registry_bytes,
                limit: config.max_input_bytes,
            });
        }
        builder.with_transaction_log(companion.clone());
    }
    builder.recover_deleted(false);
    let parser = builder
        .build()
        .map_err(|error| PluginError::Registry(error.to_string()))?;
    let mut system_identity = WindowsSystemIdentity::default();
    for key in ParserIterator::new(&parser) {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        let path = key.get_pretty_path().trim_start_matches('\\');
        let lower = path.to_ascii_lowercase();
        if hive == "ntuser.dat" {
            if lower.contains(r"software\microsoft\windows\currentversion\explorer\userassist\")
                && lower.ends_with(r"\count")
            {
                parse_userassist(input, &key, config, &mut stats, sink)?;
            } else if lower == r"software\microsoft\windows\currentversion\explorer\recentdocs"
                || lower.contains(r"software\microsoft\windows\currentversion\explorer\recentdocs\")
            {
                parse_recent_docs(input, &key, config, &mut stats, sink)?;
            }
        } else if hive == "system" {
            system_identity.observe(&key, &lower);
            if lower.contains(r"\enum\usbstor\") {
                parse_usbstor(input, &key, config, &mut stats, sink)?;
            }
        } else if hive == "software" {
            if is_windows_current_version_key(&lower) {
                parse_windows_version(input, &key, config, &mut stats, sink)?;
            } else if is_uninstall_entry(&lower) {
                parse_uninstall_entry(input, &key, config, &mut stats, sink)?;
            } else if lower.contains(r"microsoft\windows nt\currentversion\networklist\profiles\") {
                parse_network_profile(input, &key, config, &mut stats, sink)?;
            }
        }
    }
    if hive == "system" {
        system_identity.emit(input, config, &mut stats, sink)?;
    }
    if stats.artifacts == 0 {
        emit_warning(
            "NO_SUPPORTED_REGISTRY_ARTIFACTS",
            format!(
                "{basename} parsed successfully but contained no supported recent-activity keys"
            ),
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn key_values(key: &CellKeyNode) -> HashMap<String, (CellValue, usize)> {
    key.value_iter()
        .map(|value| {
            let name = value.detail.value_name();
            let (content, _) = value.get_content();
            (name, (content, value.file_offset_absolute))
        })
        .collect()
}

fn cell_string(value: &CellValue) -> Option<String> {
    match value {
        CellValue::String(value) => Some(value.trim_end_matches('\0').to_owned()),
        CellValue::MultiString(values) => Some(values.join("; ")),
        CellValue::U32(value) => Some(value.to_string()),
        CellValue::I32(value) => Some(value.to_string()),
        CellValue::U64(value) => Some(value.to_string()),
        CellValue::I64(value) => Some(value.to_string()),
        _ => None,
    }
}

fn cell_u64(value: &CellValue) -> Option<u64> {
    match value {
        CellValue::U32(v) => Some((*v).into()),
        CellValue::U64(v) => Some(*v),
        CellValue::I32(v) if *v >= 0 => Some(*v as u64),
        CellValue::I64(v) if *v >= 0 => Some(*v as u64),
        CellValue::String(v) => v.parse().ok(),
        _ => None,
    }
}
fn cell_binary(value: &CellValue) -> Option<&[u8]> {
    if let CellValue::Binary(value) = value {
        Some(value)
    } else {
        None
    }
}
fn key_time(key: &CellKeyNode) -> Option<String> {
    let value = key.last_key_written_date_and_time();
    (value.year() > 1601).then(|| value.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

fn parse_userassist(
    input: &InputMessage,
    key: &CellKeyNode,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    for value in key.value_iter() {
        let encoded_name = value.detail.value_name();
        if encoded_name.is_empty() {
            continue;
        }
        let (content, _) = value.get_content();
        let Some(data) = cell_binary(&content) else {
            continue;
        };
        let Some(decoded) = decode_userassist(data) else {
            emit_warning(
                "UNSUPPORTED_USERASSIST_SCHEMA",
                format!(
                    "{}\\{} has unsupported {}-byte data",
                    key.get_pretty_path(),
                    encoded_name,
                    data.len()
                ),
                stats,
                sink,
            )?;
            continue;
        };
        let mut attributes = Map::new();
        attributes.insert("program".into(), Value::String(rot13(&encoded_name)));
        attributes.insert(
            "value_name_rot13".into(),
            Value::String(encoded_name.clone()),
        );
        attributes.insert("run_count".into(), json!(decoded.run_count));
        attributes.insert("run_count_raw".into(), json!(decoded.run_count_raw));
        if let Some(count) = decoded.focus_count {
            attributes.insert("focus_count".into(), json!(count));
        }
        if let Some(ms) = decoded.focus_time_ms {
            attributes.insert("focus_time_milliseconds".into(), json!(ms));
        }
        attributes.insert(
            "last_execution_time_raw_filetime".into(),
            json!(decoded.last_execution_raw),
        );
        attributes.insert("platform".into(), Value::String("windows".into()));
        let mut prov = provenance(
            input,
            "windows-registry",
            format!("{}\\{}", key.get_pretty_path(), encoded_name),
            Some(decoded.schema),
        );
        prov.byte_offset = Some(value.file_offset_absolute as u64);
        emit_artifact(
            Artifact {
                artifact_type: "os.program_execution".into(),
                category: "data".into(),
                timestamp: filetime_to_rfc3339(decoded.last_execution_raw),
                attributes,
                provenance: prov,
                sensitivity: "private".into(),
            },
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}

struct UserAssist {
    schema: &'static str,
    run_count: u32,
    run_count_raw: u32,
    focus_count: Option<u32>,
    focus_time_ms: Option<u32>,
    last_execution_raw: u64,
}
fn decode_userassist(data: &[u8]) -> Option<UserAssist> {
    if data.len() >= 68 {
        let run = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?);
        Some(UserAssist {
            schema: "userassist-v5",
            run_count: run,
            run_count_raw: run,
            focus_count: Some(u32::from_le_bytes(data.get(8..12)?.try_into().ok()?)),
            focus_time_ms: Some(u32::from_le_bytes(data.get(12..16)?.try_into().ok()?)),
            last_execution_raw: u64::from_le_bytes(data.get(60..68)?.try_into().ok()?),
        })
    } else if data.len() >= 16 {
        let raw = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?);
        Some(UserAssist {
            schema: "userassist-v3",
            run_count: raw.saturating_sub(5),
            run_count_raw: raw,
            focus_count: None,
            focus_time_ms: None,
            last_execution_raw: u64::from_le_bytes(data.get(8..16)?.try_into().ok()?),
        })
    } else {
        None
    }
}

fn rot13(value: &str) -> String {
    value
        .chars()
        .map(|ch| match ch {
            'a'..='m' | 'A'..='M' => char::from_u32(ch as u32 + 13).unwrap(),
            'n'..='z' | 'N'..='Z' => char::from_u32(ch as u32 - 13).unwrap(),
            _ => ch,
        })
        .collect()
}

fn parse_recent_docs(
    input: &InputMessage,
    key: &CellKeyNode,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let values = key_values(key);
    let order = values
        .get("MRUListEx")
        .and_then(|(value, _)| cell_binary(value))
        .map(parse_mru_list_ex)
        .unwrap_or_default();
    let key_last_write = key_time(key);
    let category = key
        .get_pretty_path()
        .rsplit('\\')
        .next()
        .filter(|part| !part.eq_ignore_ascii_case("RecentDocs"))
        .map(ToOwned::to_owned);
    for (rank, index) in order.into_iter().enumerate() {
        let name = index.to_string();
        let Some((value, offset)) = values.get(&name) else {
            continue;
        };
        let Some(data) = cell_binary(value) else {
            continue;
        };
        let document = decode_utf16_nul(data);
        if document.is_empty() {
            continue;
        }
        let mut attributes = Map::new();
        attributes.insert("name".into(), Value::String(document));
        attributes.insert("mru_rank".into(), json!(rank));
        attributes.insert("registry_value".into(), Value::String(name.clone()));
        attributes.insert("platform".into(), Value::String("windows".into()));
        if let Some(category) = &category {
            attributes.insert("document_type".into(), Value::String(category.clone()));
        }
        if let Some(raw) = &key_last_write {
            attributes.insert("key_last_write_time".into(), Value::String(raw.clone()));
            attributes.insert(
                "timestamp_scope".into(),
                Value::String(
                    if rank == 0 {
                        "most_recent_entry"
                    } else {
                        "key_only_not_entry_specific"
                    }
                    .into(),
                ),
            );
        }
        let mut prov = provenance(
            input,
            "windows-registry",
            format!("{}\\{}", key.get_pretty_path(), name),
            Some("RecentDocs-MRUListEx"),
        );
        prov.byte_offset = Some(*offset as u64);
        emit_artifact(
            Artifact {
                artifact_type: "os.recent_document".into(),
                category: "data".into(),
                timestamp: if rank == 0 {
                    key_last_write.clone()
                } else {
                    None
                },
                attributes,
                provenance: prov,
                sensitivity: "private".into(),
            },
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn parse_mru_list_ex(data: &[u8]) -> Vec<u32> {
    data.chunks_exact(4)
        .filter_map(|bytes| Some(u32::from_le_bytes(bytes.try_into().ok()?)))
        .take_while(|value| *value != u32::MAX)
        .take(10_000)
        .collect()
}

fn parse_usbstor(
    input: &InputMessage,
    key: &CellKeyNode,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let components = key.get_pretty_path().split('\\').collect::<Vec<_>>();
    let Some(index) = components
        .iter()
        .position(|part| part.eq_ignore_ascii_case("USBSTOR"))
    else {
        return Ok(());
    };
    if components.len() != index + 3 {
        return Ok(());
    }
    let values = key_values(key);
    let mut attributes = Map::new();
    attributes.insert(
        "device_class".into(),
        Value::String(components[index + 1].into()),
    );
    attributes.insert(
        "device_instance_id".into(),
        Value::String(components[index + 2].into()),
    );
    for (source, target) in [
        ("FriendlyName", "friendly_name"),
        ("DeviceDesc", "device_description"),
        ("Mfg", "manufacturer"),
        ("ParentIdPrefix", "parent_id_prefix"),
        ("ClassGUID", "class_guid"),
        ("ContainerID", "container_id"),
    ] {
        if let Some((value, _)) = values
            .get(source)
            .and_then(|(value, offset)| cell_string(value).map(|value| (value, offset)))
        {
            attributes.insert(target.into(), Value::String(value));
        }
    }
    attributes.insert("platform".into(), Value::String("windows".into()));
    let mut prov = provenance(
        input,
        "windows-registry",
        key.get_pretty_path(),
        Some("USBSTOR-device-instance"),
    );
    prov.byte_offset = Some(key.file_offset_absolute as u64);
    emit_artifact(
        Artifact {
            artifact_type: "os.usb_device".into(),
            category: "data".into(),
            timestamp: key_time(key),
            attributes,
            provenance: prov,
            sensitivity: "private".into(),
        },
        config,
        stats,
        sink,
    )
}

fn is_windows_current_version_key(lower_path: &str) -> bool {
    let path = lower_path.strip_prefix(r"root\").unwrap_or(lower_path);
    path == r"microsoft\windows nt\currentversion"
}

fn is_regback_hive(source_path: &str, hive: &str) -> bool {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    let components = normalized
        .split('/')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    components
        .windows(3)
        .any(|window| window == ["config", "regback", hive])
}

fn registry_cell<'a>(
    values: &'a HashMap<String, (CellValue, usize)>,
    name: &str,
) -> Option<&'a CellValue> {
    values
        .iter()
        .find_map(|(candidate, (value, _))| candidate.eq_ignore_ascii_case(name).then_some(value))
}

fn registry_string(values: &HashMap<String, (CellValue, usize)>, name: &str) -> Option<String> {
    registry_cell(values, name)
        .and_then(cell_string)
        .filter(|value| !value.is_empty())
}

fn registry_u64(values: &HashMap<String, (CellValue, usize)>, name: &str) -> Option<u64> {
    registry_cell(values, name).and_then(cell_u64)
}

fn insert_registry_string(
    attributes: &mut Map<String, Value>,
    values: &HashMap<String, (CellValue, usize)>,
    source: &str,
    target: &str,
) {
    if let Some(value) = registry_string(values, source) {
        attributes.insert(target.into(), Value::String(value));
    }
}

fn attribute_string<'a>(attributes: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    attributes.get(name).and_then(Value::as_str)
}

fn windows_version_summary(attributes: &Map<String, Value>) -> String {
    let product_name = attribute_string(attributes, "product_name").unwrap_or("Microsoft Windows");
    let service_pack = attribute_string(attributes, "service_pack").filter(|value| {
        !product_name
            .to_ascii_lowercase()
            .contains(&value.to_ascii_lowercase())
    });
    let display_version = attribute_string(attributes, "display_version")
        .or_else(|| attribute_string(attributes, "release_id"))
        .or_else(|| attribute_string(attributes, "version"));
    let build = attribute_string(attributes, "full_build")
        .or_else(|| attribute_string(attributes, "build"));

    let mut summary = product_name.to_owned();
    if let Some(service_pack) = service_pack {
        summary.push(' ');
        summary.push_str(service_pack);
    }
    if let Some(version) = display_version {
        summary.push_str(" · Version ");
        summary.push_str(version);
    }
    if let Some(build) = build {
        summary.push_str(" · Build ");
        summary.push_str(build);
    }
    summary
}

fn windows_version_attributes(
    values: &HashMap<String, (CellValue, usize)>,
) -> (Map<String, Value>, Option<u64>, Option<String>) {
    let mut attributes = Map::new();
    for (source, target) in [
        ("ProductName", "product_name"),
        ("EditionID", "edition"),
        ("CompositionEditionID", "composition_edition_id"),
        ("CSDVersion", "service_pack"),
        ("DisplayVersion", "display_version"),
        ("ReleaseId", "release_id"),
        ("CurrentVersion", "version"),
        ("CurrentBuild", "current_build"),
        ("CurrentBuildNumber", "current_build_number"),
        ("BuildLab", "build_lab"),
        ("BuildLabEx", "build_lab_ex"),
        ("InstallationType", "installation_type"),
        ("SystemRoot", "system_root"),
        ("PathName", "path_name"),
        ("RegisteredOwner", "registered_owner"),
    ] {
        insert_registry_string(&mut attributes, values, source, target);
    }

    if let Some(build) = attribute_string(&attributes, "current_build_number")
        .or_else(|| attribute_string(&attributes, "current_build"))
        .map(ToOwned::to_owned)
    {
        attributes.insert("build".into(), Value::String(build));
    }
    let major_version = registry_u64(values, "CurrentMajorVersionNumber");
    let minor_version = registry_u64(values, "CurrentMinorVersionNumber");
    if let Some(major) = major_version {
        attributes.insert("current_major_version_number".into(), json!(major));
    }
    if let Some(minor) = minor_version {
        attributes.insert("current_minor_version_number".into(), json!(minor));
    }
    if !attributes.contains_key("version") {
        if let (Some(major), Some(minor)) = (major_version, minor_version) {
            attributes.insert("version".into(), Value::String(format!("{major}.{minor}")));
        }
    }
    if let Some(ubr) = registry_u64(values, "UBR") {
        attributes.insert("ubr".into(), json!(ubr));
        if let Some(build) = attribute_string(&attributes, "build") {
            attributes.insert("full_build".into(), Value::String(format!("{build}.{ubr}")));
        }
    }

    let install_raw = registry_u64(values, "InstallDate").filter(|value| *value > 0);
    let install_time = install_raw
        .and_then(|value| i64::try_from(value).ok())
        .and_then(unix_to_rfc3339);
    if let Some(raw) = install_raw {
        attributes.insert("install_time_raw_unix".into(), json!(raw));
        attributes.insert(
            "install_timestamp".into(),
            json!({
                "raw": raw.to_string(),
                "epoch": "unix",
                "unit": "seconds",
                "precision": "seconds",
                "timezone": "UTC",
                "normalized_utc": install_time,
                "source_field": "InstallDate"
            }),
        );
    }

    let name = attribute_string(&attributes, "product_name")
        .unwrap_or("Microsoft Windows")
        .to_owned();
    attributes.insert("name".into(), Value::String(name));
    attributes.insert(
        "summary".into(),
        Value::String(windows_version_summary(&attributes)),
    );
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert("os_family".into(), Value::String("Windows NT".into()));
    attributes.insert(
        "record_kind".into(),
        Value::String("windows_version".into()),
    );
    (attributes, install_raw, install_time)
}

fn parse_windows_version(
    input: &InputMessage,
    key: &CellKeyNode,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let values = key_values(key);
    let (attributes, _, install_time) = windows_version_attributes(&values);
    let mut prov = provenance(
        input,
        "windows-registry",
        key.get_pretty_path(),
        Some("Windows-CurrentVersion"),
    );
    prov.byte_offset = Some(key.file_offset_absolute as u64);
    emit_artifact(
        Artifact {
            artifact_type: "os.system_info".into(),
            category: "data".into(),
            timestamp: install_time,
            attributes,
            provenance: prov,
            sensitivity: "private".into(),
        },
        config,
        stats,
        sink,
    )
}

#[derive(Default)]
struct WindowsControlSetIdentity {
    attributes: Map<String, Value>,
    byte_offset: Option<u64>,
}

#[derive(Default)]
struct WindowsSystemIdentity {
    current_control_set: Option<u32>,
    control_sets: BTreeMap<u32, WindowsControlSetIdentity>,
}

impl WindowsSystemIdentity {
    fn observe(&mut self, key: &CellKeyNode, lower_path: &str) {
        if lower_path == "select" || lower_path.ends_with(r"\select") {
            let values = key_values(key);
            self.current_control_set =
                registry_u64(&values, "Current").and_then(|value| u32::try_from(value).ok());
            return;
        }
        let kind = if lower_path.ends_with(r"\control\session manager\environment") {
            0
        } else if lower_path.ends_with(r"\control\computername\computername") {
            1
        } else if lower_path.ends_with(r"\control\productoptions") {
            2
        } else {
            return;
        };
        let Some(control_set) = control_set_number(lower_path) else {
            return;
        };
        let values = key_values(key);
        let identity = self.control_sets.entry(control_set).or_default();
        identity
            .byte_offset
            .get_or_insert(key.file_offset_absolute as u64);
        match kind {
            0 => {
                insert_registry_string(
                    &mut identity.attributes,
                    &values,
                    "PROCESSOR_ARCHITECTURE",
                    "architecture",
                );
                insert_registry_string(
                    &mut identity.attributes,
                    &values,
                    "PROCESSOR_IDENTIFIER",
                    "processor_identifier",
                );
                insert_registry_string(
                    &mut identity.attributes,
                    &values,
                    "NUMBER_OF_PROCESSORS",
                    "processor_count",
                );
            }
            1 => {
                insert_registry_string(
                    &mut identity.attributes,
                    &values,
                    "ComputerName",
                    "hostname",
                );
            }
            2 => {
                insert_registry_string(
                    &mut identity.attributes,
                    &values,
                    "ProductType",
                    "product_type",
                );
                insert_registry_string(
                    &mut identity.attributes,
                    &values,
                    "ProductSuite",
                    "product_suite",
                );
            }
            _ => unreachable!(),
        }
    }

    fn emit(
        mut self,
        input: &InputMessage,
        config: ParseConfig,
        stats: &mut ParseStats,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), PluginError> {
        let selected = self
            .current_control_set
            .filter(|control_set| self.control_sets.contains_key(control_set))
            .or_else(|| self.control_sets.contains_key(&1).then_some(1))
            .or_else(|| self.control_sets.keys().next().copied());
        let Some(control_set) = selected else {
            return Ok(());
        };
        let Some(mut identity) = self.control_sets.remove(&control_set) else {
            return Ok(());
        };
        if identity.attributes.is_empty() {
            return Ok(());
        }

        if let Some(architecture) = attribute_string(&identity.attributes, "architecture") {
            identity.attributes.insert(
                "architecture_normalized".into(),
                Value::String(normalized_windows_architecture(architecture)),
            );
        }
        identity.attributes.insert(
            "current_control_set".into(),
            Value::String(format!("ControlSet{control_set:03}")),
        );
        identity.attributes.insert(
            "name".into(),
            Value::String("Windows system configuration".into()),
        );
        let summary = [
            attribute_string(&identity.attributes, "hostname"),
            attribute_string(&identity.attributes, "architecture"),
            attribute_string(&identity.attributes, "product_type"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        if !summary.is_empty() {
            identity
                .attributes
                .insert("summary".into(), Value::String(summary));
        }
        identity
            .attributes
            .insert("platform".into(), Value::String("windows".into()));
        identity
            .attributes
            .insert("os_family".into(), Value::String("Windows NT".into()));
        identity.attributes.insert(
            "record_kind".into(),
            Value::String("windows_system_configuration".into()),
        );

        let mut prov = provenance(
            input,
            "windows-registry",
            format!(r"SYSTEM\ControlSet{control_set:03}\Control"),
            Some("Windows-SYSTEM-identity"),
        );
        prov.byte_offset = identity.byte_offset;
        emit_artifact(
            Artifact {
                artifact_type: "os.system_info".into(),
                category: "data".into(),
                timestamp: None,
                attributes: identity.attributes,
                provenance: prov,
                sensitivity: "private".into(),
            },
            config,
            stats,
            sink,
        )
    }
}

fn normalized_windows_architecture(value: &str) -> String {
    match value.to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" => "x86_64".into(),
        "x86" | "i386" | "i686" => "x86".into(),
        "arm64" | "aarch64" => "aarch64".into(),
        _ => value.to_owned(),
    }
}

fn control_set_number(lower_path: &str) -> Option<u32> {
    lower_path.split('\\').find_map(|component| {
        let suffix = component.strip_prefix("controlset")?;
        if suffix.len() == 3 && suffix.bytes().all(|byte| byte.is_ascii_digit()) {
            suffix.parse().ok()
        } else {
            None
        }
    })
}

fn is_uninstall_entry(lower: &str) -> bool {
    for marker in [
        r"microsoft\windows\currentversion\uninstall\",
        r"wow6432node\microsoft\windows\currentversion\uninstall\",
    ] {
        if let Some((_, suffix)) = lower.split_once(marker) {
            return !suffix.is_empty() && !suffix.contains('\\');
        }
    }
    false
}

fn parse_uninstall_entry(
    input: &InputMessage,
    key: &CellKeyNode,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let values = key_values(key);
    let Some(name) = values
        .get("DisplayName")
        .and_then(|(value, _)| cell_string(value))
        .filter(|value| !value.is_empty())
    else {
        return Ok(());
    };
    let mut attributes = Map::new();
    attributes.insert("name".into(), Value::String(name));
    for (source, target) in [
        ("DisplayVersion", "version"),
        ("Publisher", "publisher"),
        ("InstallLocation", "install_location"),
        ("InstallSource", "install_source"),
        ("URLInfoAbout", "information_url"),
    ] {
        if let Some(value) = values.get(source).and_then(|(value, _)| cell_string(value)) {
            attributes.insert(target.into(), Value::String(value));
        }
    }
    let install_raw = values
        .get("InstallDate")
        .and_then(|(value, _)| cell_string(value));
    if let Some(raw) = &install_raw {
        attributes.insert("install_date_raw".into(), Value::String(raw.clone()));
    }
    attributes.insert("platform".into(), Value::String("windows".into()));
    let mut prov = provenance(
        input,
        "windows-registry",
        key.get_pretty_path(),
        Some("Windows-Uninstall"),
    );
    prov.byte_offset = Some(key.file_offset_absolute as u64);
    emit_artifact(
        Artifact {
            artifact_type: "os.installed_application".into(),
            category: "data".into(),
            timestamp: install_raw.as_deref().and_then(yyyymmdd_to_rfc3339),
            attributes,
            provenance: prov,
            sensitivity: "private".into(),
        },
        config,
        stats,
        sink,
    )
}

fn parse_network_profile(
    input: &InputMessage,
    key: &CellKeyNode,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let values = key_values(key);
    let Some(name) = values
        .get("ProfileName")
        .and_then(|(value, _)| cell_string(value))
    else {
        return Ok(());
    };
    let mut attributes = Map::new();
    attributes.insert("name".into(), Value::String(name));
    for (source, target) in [
        ("Description", "description"),
        ("Managed", "managed"),
        ("Category", "category_raw"),
    ] {
        if let Some(value) = values.get(source).and_then(|(value, _)| cell_string(value)) {
            attributes.insert(target.into(), Value::String(value));
        }
    }
    let raw_date = values
        .get("DateLastConnected")
        .and_then(|(value, _)| cell_binary(value))
        .and_then(systemtime_binary);
    if let Some(raw) = &raw_date {
        attributes.insert("last_connected_time_raw".into(), Value::String(raw.clone()));
    }
    attributes.insert(
        "profile_id".into(),
        Value::String(
            key.get_pretty_path()
                .rsplit('\\')
                .next()
                .unwrap_or_default()
                .into(),
        ),
    );
    attributes.insert("platform".into(), Value::String("windows".into()));
    let mut prov = provenance(
        input,
        "windows-registry",
        key.get_pretty_path(),
        Some("NetworkList-Profile"),
    );
    prov.byte_offset = Some(key.file_offset_absolute as u64);
    emit_artifact(
        Artifact {
            artifact_type: "os.network_profile".into(),
            category: "data".into(),
            timestamp: raw_date.or_else(|| key_time(key)),
            attributes,
            provenance: prov,
            sensitivity: "private".into(),
        },
        config,
        stats,
        sink,
    )
}

fn systemtime_binary(data: &[u8]) -> Option<String> {
    if data.len() < 16 {
        return None;
    }
    let words = data[..16]
        .chunks_exact(2)
        .map(|v| u16::from_le_bytes([v[0], v[1]]))
        .collect::<Vec<_>>();
    let (year, month, day, hour, minute, second, millis) = (
        words[0] as i32,
        words[1] as u32,
        words[3] as u32,
        words[4] as u32,
        words[5] as u32,
        words[6] as u32,
        words[7] as u32,
    );
    Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
        .single()
        .and_then(|value| value.with_nanosecond(millis * 1_000_000))
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use notatin::cell_value::CellValue;

    use super::{
        control_set_number, decode_userassist, is_regback_hive, is_windows_current_version_key,
        normalized_windows_architecture, parse_mru_list_ex, rot13, windows_version_attributes,
    };

    fn registry_values(
        values: impl IntoIterator<Item = (&'static str, CellValue)>,
    ) -> HashMap<String, (CellValue, usize)> {
        values
            .into_iter()
            .map(|(name, value)| (name.into(), (value, 0)))
            .collect()
    }

    #[test]
    fn decodes_userassist_v5_and_rot13() {
        let mut bytes = vec![0u8; 72];
        bytes[4..8].copy_from_slice(&7u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&2u32.to_le_bytes());
        bytes[60..68].copy_from_slice(&132_537_600_000_000_000u64.to_le_bytes());
        let decoded = decode_userassist(&bytes).unwrap();
        assert_eq!(decoded.run_count, 7);
        assert_eq!(decoded.focus_count, Some(2));
        assert_eq!(
            rot13(r"P:\Jvaqbjf\flfgrz32\abgrcnq.rkr"),
            r"C:\Windows\system32\notepad.exe"
        );
    }
    #[test]
    fn parses_mru_list_ex_until_sentinel() {
        let mut data = Vec::new();
        data.extend(3u32.to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data.extend(u32::MAX.to_le_bytes());
        data.extend(9u32.to_le_bytes());
        assert_eq!(parse_mru_list_ex(&data), vec![3, 1]);
    }

    #[test]
    fn builds_complete_lossless_windows_version_identity_without_product_id() {
        let values = registry_values([
            (
                "ProductName",
                CellValue::String("Windows 7 Ultimate".into()),
            ),
            ("EditionID", CellValue::String("Ultimate".into())),
            ("CSDVersion", CellValue::String("Service Pack 1".into())),
            ("CurrentVersion", CellValue::String("6.1".into())),
            ("CurrentBuild", CellValue::String("7601".into())),
            ("CurrentBuildNumber", CellValue::String("7601".into())),
            (
                "BuildLab",
                CellValue::String("7601.win7sp1_gdr.130828-1532".into()),
            ),
            (
                "BuildLabEx",
                CellValue::String("7601.18247.amd64fre.win7sp1_gdr.130828-1532".into()),
            ),
            ("InstallationType", CellValue::String("Client".into())),
            ("SystemRoot", CellValue::String(r"C:\Windows".into())),
            ("PathName", CellValue::String(r"C:\Windows".into())),
            ("InstallDate", CellValue::U32(0x52e31312)),
            (
                "ProductId",
                CellValue::String("sensitive-product-id".into()),
            ),
            (
                "DigitalProductId",
                CellValue::Binary(b"sensitive-product-key-material".to_vec()),
            ),
        ]);
        let (attributes, raw, timestamp) = windows_version_attributes(&values);

        assert_eq!(attributes["name"], "Windows 7 Ultimate");
        assert_eq!(attributes["edition"], "Ultimate");
        assert_eq!(attributes["service_pack"], "Service Pack 1");
        assert_eq!(attributes["version"], "6.1");
        assert_eq!(attributes["build"], "7601");
        assert_eq!(attributes["installation_type"], "Client");
        assert_eq!(attributes["system_root"], r"C:\Windows");
        assert_eq!(attributes["install_timestamp"]["raw"], "1390613266");
        assert_eq!(
            attributes["install_timestamp"]["normalized_utc"],
            "2014-01-25T01:27:46Z"
        );
        assert_eq!(raw, Some(1_390_613_266));
        assert_eq!(timestamp.as_deref(), Some("2014-01-25T01:27:46Z"));
        assert_eq!(
            attributes["summary"],
            "Windows 7 Ultimate Service Pack 1 · Version 6.1 · Build 7601"
        );
        assert!(!attributes.contains_key("product_id"));
        assert!(
            !serde_json::to_string(&attributes)
                .unwrap()
                .contains("sensitive-product")
        );
    }

    #[test]
    fn composes_full_build_from_ubr_without_guessing_the_windows_release() {
        let values = registry_values([
            (
                "ProductName",
                CellValue::String("Windows 10 Enterprise".into()),
            ),
            ("DisplayVersion", CellValue::String("23H2".into())),
            ("CurrentBuildNumber", CellValue::String("22631".into())),
            ("CurrentMajorVersionNumber", CellValue::U32(10)),
            ("CurrentMinorVersionNumber", CellValue::U32(0)),
            ("UBR", CellValue::U32(4602)),
            (
                "CompositionEditionID",
                CellValue::String("Enterprise".into()),
            ),
        ]);
        let (attributes, _, _) = windows_version_attributes(&values);

        assert_eq!(attributes["product_name"], "Windows 10 Enterprise");
        assert_eq!(attributes["display_version"], "23H2");
        assert_eq!(attributes["version"], "10.0");
        assert_eq!(attributes["current_major_version_number"], 10);
        assert_eq!(attributes["current_minor_version_number"], 0);
        assert_eq!(attributes["ubr"], 4602);
        assert_eq!(attributes["full_build"], "22631.4602");
        assert_eq!(
            attributes["summary"],
            "Windows 10 Enterprise · Version 23H2 · Build 22631.4602"
        );
    }

    #[test]
    fn identifies_only_the_native_current_version_key() {
        assert!(is_windows_current_version_key(
            r"microsoft\windows nt\currentversion"
        ));
        assert!(is_windows_current_version_key(
            r"root\microsoft\windows nt\currentversion"
        ));
        assert!(!is_windows_current_version_key(
            r"wow6432node\microsoft\windows nt\currentversion"
        ));
    }

    #[test]
    fn identifies_regback_hives_and_system_control_sets() {
        assert!(is_regback_hive(
            r"C:\Windows\System32\config\RegBack\SOFTWARE",
            "software"
        ));
        assert!(is_regback_hive(
            "/Windows/System32/config/RegBack/SYSTEM",
            "system"
        ));
        assert!(!is_regback_hive(
            r"C:\Windows\System32\config\SOFTWARE",
            "software"
        ));
        assert!(!is_regback_hive("/selected-hive/SOFTWARE", "software"));
        assert_eq!(
            control_set_number(r"root\controlset001\control\computername\computername"),
            Some(1)
        );
        assert_eq!(normalized_windows_architecture("AMD64"), "x86_64");
        assert_eq!(normalized_windows_architecture("ARM64"), "aarch64");
    }
}
