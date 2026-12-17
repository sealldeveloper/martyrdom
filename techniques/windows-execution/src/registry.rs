use std::{collections::BTreeMap, sync::atomic::AtomicBool};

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
    time::{filetime_json, filetime_to_rfc3339},
};

#[derive(Debug, Clone)]
struct RegValue {
    name: String,
    lower_name: String,
    content: CellValue,
    offset: u64,
    length: u64,
}

#[derive(Debug, Clone)]
struct KeySnapshot {
    path: String,
    lower_path: String,
    offset: u64,
    last_write_raw: u64,
    values: Vec<RegValue>,
}

impl KeySnapshot {
    fn value(&self, name: &str) -> Option<&RegValue> {
        self.values
            .iter()
            .find(|value| value.lower_name.eq_ignore_ascii_case(name))
    }
}

#[derive(Debug, Clone, Default)]
struct ServiceCandidate {
    root: Option<KeySnapshot>,
    parameters: Option<KeySnapshot>,
}

#[derive(Debug, Clone)]
struct ShimcacheRecord {
    signature: String,
    blob_offset: usize,
    blob_length: usize,
    path: String,
    modified_raw: u64,
    insert_flags: Option<u32>,
    shim_flags: Option<u32>,
}

pub fn parse_registry_hive(
    input: &InputMessage,
    hive: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if !config.include_backup_hives && is_backup_path(&source_name(input)) {
        let mut stats = ParseStats::default();
        emit_warning(
            "BACKUP_REGISTRY_HIVE_SKIPPED",
            format!("{} is a backup or snapshot hive", source_name(input)),
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }

    let mut total_bytes = std::fs::metadata(&input.staged_path)?.len();
    let mut builder = ParserBuilder::from_path(input.staged_path.clone());
    for companion in input
        .companions
        .iter()
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    let name = name.to_ascii_lowercase();
                    name.ends_with(".log1") || name.ends_with(".log2")
                })
        })
        .take(2)
    {
        total_bytes = total_bytes
            .checked_add(std::fs::metadata(companion)?.len())
            .ok_or(PluginError::InputTooLarge {
                actual: u64::MAX,
                limit: config.max_input_bytes,
            })?;
        if total_bytes > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: total_bytes,
                limit: config.max_input_bytes,
            });
        }
        builder.with_transaction_log(companion.clone());
    }
    builder.recover_deleted(false);
    let registry = builder
        .build()
        .map_err(|error| PluginError::Registry(error.to_string()))?;

    let mut stats = ParseStats {
        bytes_read: total_bytes,
        ..ParseStats::default()
    };
    let mut system_keys = Vec::new();
    let mut selected_control_set = None;

    for key in ParserIterator::new(&registry) {
        check_cancelled(cancelled)?;
        if stats.records_seen >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        stats.records_seen += 1;
        let path = clean_key_path(&key);
        let lower_path = path.to_ascii_lowercase();
        match hive {
            "amcache.hve" => {
                if amcache_key_kind(&lower_path).is_some() {
                    let snapshot = snapshot_key_with_path(&key, path, lower_path);
                    parse_amcache_key(input, &snapshot, config, &mut stats, sink)?;
                }
            }
            "software" => {
                if run_key_kind(&lower_path).is_some() {
                    let snapshot = snapshot_key_with_path(&key, path, lower_path);
                    parse_run_key(input, hive, &snapshot, config, &mut stats, sink)?;
                }
            }
            "ntuser.dat" => {
                let is_run = run_key_kind(&lower_path).is_some();
                let is_mru = classify_mru_key(&lower_path).is_some();
                if is_run || is_mru {
                    let snapshot = snapshot_key_with_path(&key, path, lower_path);
                    if is_run {
                        parse_run_key(input, hive, &snapshot, config, &mut stats, sink)?;
                    }
                    if is_mru {
                        parse_mru_key(input, hive, &snapshot, config, &mut stats, sink)?;
                    }
                }
            }
            "system" => {
                let is_select = is_select_key(&lower_path);
                let is_relevant = is_relevant_system_key(&lower_path);
                if is_select || is_relevant {
                    let snapshot = snapshot_key_with_path(&key, path, lower_path);
                    if is_select {
                        selected_control_set = snapshot
                            .value("current")
                            .and_then(cell_u64)
                            .map(|v| v as u32);
                    }
                    if is_relevant {
                        system_keys.push(snapshot);
                    }
                }
            }
            _ => return Err(PluginError::UnsupportedInput(hive.into())),
        }
    }

    if hive == "system" {
        parse_system_keys(
            input,
            system_keys,
            selected_control_set,
            config,
            cancelled,
            &mut stats,
            sink,
        )?;
    }
    if stats.artifacts == 0 {
        emit_warning(
            "NO_SUPPORTED_EXECUTION_ARTIFACTS",
            format!("{hive} parsed successfully but contained no supported records"),
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn clean_key_path(key: &CellKeyNode) -> String {
    key.get_pretty_path().trim_start_matches('\\').to_owned()
}

fn snapshot_key_with_path(key: &CellKeyNode, path: String, lower_path: String) -> KeySnapshot {
    let values = key
        .value_iter()
        .map(|value| {
            let name = value.detail.value_name();
            let (content, _) = value.get_content();
            RegValue {
                lower_name: name.to_ascii_lowercase(),
                length: cell_length(&content),
                name,
                content,
                offset: value.file_offset_absolute as u64,
            }
        })
        .collect();
    KeySnapshot {
        lower_path,
        path,
        offset: key.file_offset_absolute as u64,
        last_write_raw: key.detail.last_key_written_date_and_time(),
        values,
    }
}

fn amcache_key_kind(lower_path: &str) -> Option<&'static str> {
    // Pretty paths may omit the hive root. Match one exact record shape only.
    let path = lower_path.rsplit_once(r"\root\").map_or(
        lower_path.strip_prefix(r"root\").unwrap_or(lower_path),
        |(_, tail)| tail,
    );
    let mut parts = path.split('\\');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (_, None | Some(""), _, _) => None,
        (Some("inventoryapplicationfile"), _, None, _) => Some("amcache_inventory_application_file"),
        (Some("inventoryapplication"), _, None, _) => Some("amcache_inventory_application"),
        (Some("programs"), _, None, _) => Some("amcache_program_legacy"),
        (Some("file"), _, Some(id), None) if !id.is_empty() => Some("amcache_file_entry_legacy"),
        _ => None,
    }
}

fn parse_amcache_key(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let Some(kind) = amcache_key_kind(&key.lower_path) else {
        return Ok(());
    };

    let mut attributes = base_attributes("os.program_presence", kind, "context_only", false);
    attributes.insert(
        "interpretation".into(),
        Value::String(
            "application inventory or compatibility evidence; file presence only and not proof of execution"
                .into(),
        ),
    );
    attributes.insert("hive".into(), Value::String("Amcache.hve".into()));
    attributes.insert("registry_key".into(), Value::String(key.path.clone()));
    attributes.insert(
        "timestamp_scope".into(),
        Value::String("registry_key_last_write_not_execution_time".into()),
    );

    let mut fields = Map::new();
    let mappings: &[(&str, &str)] = if kind == "amcache_file_entry_legacy" {
        &[
            ("15", "path"),
            ("101", "sha1"),
            ("100", "program_id"),
            ("0", "product_name"),
            ("1", "publisher"),
            ("2", "file_version"),
            ("6", "size"),
        ]
    } else if kind == "amcache_program_legacy" {
        &[("0", "name"), ("1", "version"), ("2", "publisher")]
    } else if kind == "amcache_inventory_application" {
        &[
            ("Name", "name"),
            ("Publisher", "publisher"),
            ("Version", "version"),
            ("RootDirPath", "root_directory"),
            ("ProgramId", "program_id"),
            ("Source", "inventory_source"),
            ("MsiPackageCode", "msi_package_code"),
            ("MsiProductCode", "msi_product_code"),
            ("InstallDate", "install_date_raw"),
            ("UninstallDate", "uninstall_date_raw"),
        ]
    } else {
        &[
            ("LowerCaseLongPath", "path"),
            ("LongPath", "path"),
            ("Name", "file_name"),
            ("Publisher", "publisher"),
            ("Version", "file_version"),
            ("FileVersion", "file_version"),
            ("OriginalFileName", "original_file_name"),
            ("FileDescription", "file_description"),
            ("Language", "language"),
            ("ProductName", "product_name"),
            ("ProductVersion", "product_version"),
            ("BinaryType", "binary_type"),
            ("Size", "size"),
            ("SHA1", "sha1"),
            ("FileId", "file_id"),
            ("ProgramId", "program_id"),
            ("LinkDate", "link_date_raw"),
        ]
    };
    let mut primary = None;
    for (registry_name, role) in mappings {
        if attributes.contains_key(*role) {
            continue;
        }
        if let Some(value) = key.value(registry_name) {
            let content = if *role == "size" {
                cell_u64(value).map(|number| Value::String(number.to_string()))
            } else {
                cell_json(&value.content, config.max_text_bytes)
            };
            if let Some(content) = content {
                if content.as_str().is_some_and(|text| text.trim().is_empty()) {
                    continue;
                }
                primary.get_or_insert(value);
                attributes.insert((*role).into(), content);
                fields.insert(
                    (*role).into(),
                    reg_source("Amcache.hve", key, Some(value), None),
                );
            }
        }
    }
    if !attributes.contains_key("path")
        && !attributes.contains_key("file_name")
        && !attributes.contains_key("name")
    {
        return Ok(());
    }
    fields.insert(
        "registry_key_last_write".into(),
        reg_source("Amcache.hve", key, None, None),
    );
    let timestamp_value = filetime_json(
        key.last_write_raw,
        reg_source("Amcache.hve", key, None, None),
    );
    attributes.insert(
        "timestamps".into(),
        json!({"registry_key_last_write":timestamp_value}),
    );
    attributes.insert("field_provenance".into(), Value::Object(fields));

    let prov = registry_provenance(input, "Amcache.hve", key, primary, "amcache/v1");
    emit_artifact(
        Artifact {
            artifact_type: "os.program_presence".into(),
            category: "data".into(),
            timestamp: filetime_to_rfc3339(key.last_write_raw),
            attributes,
            provenance: prov,
            sensitivity: "private".into(),
        },
        config,
        stats,
        sink,
    )
}

fn parse_system_keys(
    input: &InputMessage,
    keys: Vec<KeySnapshot>,
    selected: Option<u32>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let available = keys
        .iter()
        .filter_map(|key| control_set_number(&key.lower_path))
        .collect::<std::collections::BTreeSet<_>>();
    let active = selected
        .filter(|number| available.contains(number))
        .or_else(|| available.iter().next().copied());
    if selected.is_none() && active.is_some() {
        emit_warning(
            "CONTROL_SET_FALLBACK",
            format!(
                "SYSTEM\\Select\\Current was unavailable; parsing ControlSet{:03}",
                active.unwrap_or_default()
            ),
            stats,
            sink,
        )?;
    }
    let Some(active) = active else {
        return Ok(());
    };

    let mut services: BTreeMap<String, ServiceCandidate> = BTreeMap::new();
    for key in &keys {
        check_cancelled(cancelled)?;
        if control_set_number(&key.lower_path) != Some(active) {
            continue;
        }
        if let Some((service_name, parameters)) = service_key_parts(&key.path, &key.lower_path) {
            let candidate = services.entry(service_name).or_default();
            if parameters {
                candidate.parameters = Some(key.clone());
            } else {
                candidate.root = Some(key.clone());
            }
        }
        if is_appcompat_key(&key.lower_path) {
            parse_appcompat_key(input, key, config, stats, sink)?;
        }
        if let Some(kind) = bam_dam_kind(&key.lower_path) {
            parse_bam_dam_key(input, key, kind, config, stats, sink)?;
        }
    }
    for (name, candidate) in services {
        check_cancelled(cancelled)?;
        parse_service(input, active, &name, &candidate, config, stats, sink)?;
    }
    Ok(())
}

fn parse_appcompat_key(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let Some(value) = key.value("appcompatcache") else {
        return Ok(());
    };
    let CellValue::Binary(data) = &value.content else {
        return Ok(());
    };
    let records = parse_shimcache(data, config.max_text_bytes);
    if records.is_empty() {
        emit_warning(
            "UNSUPPORTED_SHIMCACHE_SCHEMA",
            format!(
                "{}\\{} contains no bounded 10ts/00ts or BADC0FEE entries; unknown schemas are not guessed",
                key.path, value.name
            ),
            stats,
            sink,
        )?;
        return Ok(());
    }
    for record in records {
        let mut attributes = base_attributes(
            "os.program_presence",
            "shimcache_appcompatcache",
            "context_only",
            false,
        );
        attributes.insert("path".into(), Value::String(record.path));
        attributes.insert(
            "interpretation".into(),
            Value::String(
                "application compatibility cache presence evidence; not proof of execution".into(),
            ),
        );
        attributes.insert("signature".into(), Value::String(record.signature));
        attributes.insert("hive".into(), Value::String("SYSTEM".into()));
        attributes.insert("registry_key".into(), Value::String(key.path.clone()));
        attributes.insert("registry_value".into(), Value::String(value.name.clone()));
        attributes.insert(
            "cache_blob_offset".into(),
            json!(record.blob_offset.to_string()),
        );
        attributes.insert(
            "cache_entry_length".into(),
            json!(record.blob_length.to_string()),
        );
        if let Some(flags) = record.insert_flags {
            attributes.insert("insert_flags_raw".into(), json!(flags));
        }
        if let Some(flags) = record.shim_flags {
            attributes.insert("shim_flags_raw".into(), json!(flags));
        }
        attributes.insert(
            "timestamp_scope".into(),
            Value::String("cached_file_modified_time_not_execution_time".into()),
        );
        let timestamp = filetime_json(
            record.modified_raw,
            json!({
                "hive":"SYSTEM",
                "key":key.path,
                "value":value.name,
                "value_offset":value.offset.to_string(),
                "blob_offset":record.blob_offset.to_string()
            }),
        );
        attributes.insert(
            "timestamps".into(),
            json!({"cached_file_modified":timestamp}),
        );
        attributes.insert(
            "field_provenance".into(),
            json!({
                "path":reg_source("SYSTEM",key,Some(value),Some(record.blob_offset)),
                "cached_file_modified":reg_source("SYSTEM",key,Some(value),Some(record.blob_offset))
            }),
        );
        let mut prov =
            registry_provenance(input, "SYSTEM", key, Some(value), "appcompatcache-10ts");
        prov.byte_length = Some(value.length);
        emit_artifact(
            Artifact {
                artifact_type: "os.program_presence".into(),
                category: "data".into(),
                timestamp: filetime_to_rfc3339(record.modified_raw),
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

fn parse_bam_dam_key(
    input: &InputMessage,
    key: &KeySnapshot,
    kind: &str,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let user_sid = key.path.rsplit('\\').next().unwrap_or_default();
    for value in &key.values {
        if value.name.is_empty()
            || matches!(value.lower_name.as_str(), "version" | "sequencenumber")
        {
            continue;
        }
        let CellValue::Binary(data) = &value.content else {
            continue;
        };
        let Some(raw) = le_u64(data, 0) else {
            continue;
        };
        if filetime_to_rfc3339(raw).is_none() {
            continue;
        }
        let mut attributes = base_attributes("os.program_execution", kind, "high", true);
        attributes.insert("path".into(), Value::String(value.name.clone()));
        attributes.insert("user_sid".into(), Value::String(user_sid.into()));
        attributes.insert("hive".into(), Value::String("SYSTEM".into()));
        attributes.insert("registry_key".into(), Value::String(key.path.clone()));
        attributes.insert("registry_value".into(), Value::String(value.name.clone()));
        attributes.insert(
            "timestamps".into(),
            json!({
                "recorded_execution":filetime_json(raw,reg_source("SYSTEM",key,Some(value),Some(0)))
            }),
        );
        attributes.insert(
            "field_provenance".into(),
            json!({
                "path":reg_source("SYSTEM",key,Some(value),None),
                "recorded_execution":reg_source("SYSTEM",key,Some(value),Some(0))
            }),
        );
        let mut prov = registry_provenance(input, "SYSTEM", key, Some(value), "bam-dam/v1");
        prov.byte_length = Some(value.length);
        emit_artifact(
            Artifact {
                artifact_type: "os.program_execution".into(),
                category: "data".into(),
                timestamp: filetime_to_rfc3339(raw),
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

fn parse_service(
    input: &InputMessage,
    control_set: u32,
    service_name: &str,
    candidate: &ServiceCandidate,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let Some(root) = candidate.root.as_ref() else {
        return Ok(());
    };
    let image = root.value("imagepath");
    let service_dll = candidate
        .parameters
        .as_ref()
        .and_then(|key| key.value("servicedll"));
    if image.is_none() && service_dll.is_none() {
        return Ok(());
    }

    let mut attributes = base_attributes("os.service", "windows_service", "high", false);
    attributes.insert(
        "configuration_kind".into(),
        Value::String("persistence".into()),
    );
    attributes.insert("service_name".into(), Value::String(service_name.into()));
    attributes.insert("control_set".into(), json!(control_set));
    attributes.insert("hive".into(), Value::String("SYSTEM".into()));
    attributes.insert("registry_key".into(), Value::String(root.path.clone()));
    let mut fields = Map::new();
    for (registry_name, role) in [
        ("ImagePath", "image_path"),
        ("DisplayName", "display_name"),
        ("Description", "description"),
        ("ObjectName", "service_account"),
        ("FailureCommand", "failure_command"),
        ("DependOnService", "dependencies"),
        ("RequiredPrivileges", "required_privileges"),
    ] {
        if let Some(value) = root.value(registry_name) {
            if let Some(content) = cell_json(&value.content, config.max_text_bytes) {
                attributes.insert(role.into(), content);
                fields.insert(role.into(), reg_source("SYSTEM", root, Some(value), None));
            }
        }
    }
    for (registry_name, role) in [
        ("Start", "start_type_raw"),
        ("Type", "service_type_raw"),
        ("ErrorControl", "error_control_raw"),
        ("DelayedAutoStart", "delayed_auto_start"),
    ] {
        if let Some(value) = root.value(registry_name) {
            if let Some(number) = cell_u64(value) {
                attributes.insert(role.into(), json!(number));
                fields.insert(role.into(), reg_source("SYSTEM", root, Some(value), None));
            }
        }
    }
    if let Some(start) = root.value("start").and_then(cell_u64) {
        attributes.insert(
            "start_type".into(),
            Value::String(service_start_type(start).into()),
        );
        attributes.insert("enabled".into(), Value::Bool(start != 4));
    }
    if let Some(kind) = root.value("type").and_then(cell_u64) {
        attributes.insert("service_type_flags".into(), json!(service_type_flags(kind)));
    }
    if let (Some(parameters), Some(value)) = (candidate.parameters.as_ref(), service_dll) {
        if let Some(content) = cell_json(&value.content, config.max_text_bytes) {
            attributes.insert("service_dll".into(), content);
            fields.insert(
                "service_dll".into(),
                reg_source("SYSTEM", parameters, Some(value), None),
            );
        }
    }
    let timestamp = filetime_json(root.last_write_raw, reg_source("SYSTEM", root, None, None));
    attributes.insert(
        "timestamps".into(),
        json!({"registry_key_last_write":timestamp}),
    );
    attributes.insert(
        "timestamp_scope".into(),
        Value::String("service_registry_key_last_write".into()),
    );
    attributes.insert("field_provenance".into(), Value::Object(fields));
    let primary_provenance = if let Some(value) = image {
        registry_provenance(input, "SYSTEM", root, Some(value), "windows-service/v1")
    } else if let (Some(parameters), Some(value)) = (candidate.parameters.as_ref(), service_dll) {
        registry_provenance(
            input,
            "SYSTEM",
            parameters,
            Some(value),
            "windows-service/v1",
        )
    } else {
        registry_provenance(input, "SYSTEM", root, None, "windows-service/v1")
    };
    emit_artifact(
        Artifact {
            artifact_type: "os.service".into(),
            category: "data".into(),
            timestamp: filetime_to_rfc3339(root.last_write_raw),
            attributes,
            provenance: primary_provenance,
            sensitivity: "private".into(),
        },
        config,
        stats,
        sink,
    )
}

fn parse_run_key(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let Some(run_kind) = run_key_kind(&key.lower_path) else {
        return Ok(());
    };
    for value in &key.values {
        if value.name.is_empty() {
            continue;
        }
        for command in cell_strings(&value.content, config.max_text_bytes) {
            if command.is_empty() {
                continue;
            }
            let mut attributes = base_attributes("os.autorun_entry", run_kind, "high", false);
            attributes.insert(
                "configuration_kind".into(),
                Value::String("persistence".into()),
            );
            attributes.insert(
                "autorun_scope".into(),
                Value::String(
                    if hive == "ntuser.dat" {
                        "user"
                    } else {
                        "machine"
                    }
                    .into(),
                ),
            );
            attributes.insert("entry_name".into(), Value::String(value.name.clone()));
            attributes.insert("command".into(), Value::String(command));
            attributes.insert("hive".into(), Value::String(display_hive(hive).into()));
            attributes.insert("registry_key".into(), Value::String(key.path.clone()));
            attributes.insert("registry_value".into(), Value::String(value.name.clone()));
            add_profile_context(input, &mut attributes);
            attributes.insert(
                "timestamps".into(),
                json!({
                    "registry_key_last_write":filetime_json(key.last_write_raw,reg_source(display_hive(hive),key,None,None))
                }),
            );
            attributes.insert(
                "timestamp_scope".into(),
                Value::String("autorun_key_last_write_not_entry_creation".into()),
            );
            attributes.insert(
                "field_provenance".into(),
                json!({"command":reg_source(display_hive(hive),key,Some(value),None)}),
            );
            let mut prov =
                registry_provenance(input, display_hive(hive), key, Some(value), "run-key/v1");
            prov.byte_length = Some(value.length);
            emit_artifact(
                Artifact {
                    artifact_type: "os.autorun_entry".into(),
                    category: "data".into(),
                    timestamp: filetime_to_rfc3339(key.last_write_raw),
                    attributes,
                    provenance: prov,
                    sensitivity: "private".into(),
                },
                config,
                stats,
                sink,
            )?;
        }
    }
    Ok(())
}

fn parse_mru_key(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let Some((application, mru_kind)) = classify_mru_key(&key.lower_path) else {
        return Ok(());
    };
    for value in &key.values {
        if value.name.is_empty() || matches!(value.lower_name.as_str(), "mrulist" | "mrulistex") {
            continue;
        }
        for (index, raw_item) in cell_strings(&value.content, config.max_text_bytes)
            .into_iter()
            .enumerate()
        {
            let Some(item) = normalize_mru_item(application, &raw_item) else {
                continue;
            };
            let mut attributes = base_attributes("os.application_mru", mru_kind, "high", false);
            attributes.insert("application".into(), Value::String(application.into()));
            attributes.insert("item".into(), Value::String(item));
            attributes.insert("item_raw".into(), Value::String(raw_item));
            attributes.insert("registry_value".into(), Value::String(value.name.clone()));
            attributes.insert("value_item_index".into(), json!(index));
            attributes.insert("hive".into(), Value::String(display_hive(hive).into()));
            attributes.insert("registry_key".into(), Value::String(key.path.clone()));
            add_profile_context(input, &mut attributes);
            attributes.insert(
                "timestamps".into(),
                json!({
                    "registry_key_last_write":filetime_json(key.last_write_raw,reg_source(display_hive(hive),key,None,None))
                }),
            );
            attributes.insert(
                "timestamp_scope".into(),
                Value::String("mru_key_last_write_not_item_access_time".into()),
            );
            attributes.insert(
                "field_provenance".into(),
                json!({"item":reg_source(display_hive(hive),key,Some(value),None)}),
            );
            let mut prov = registry_provenance(
                input,
                display_hive(hive),
                key,
                Some(value),
                "application-mru/v1",
            );
            prov.byte_length = Some(value.length);
            emit_artifact(
                Artifact {
                    artifact_type: "os.application_mru".into(),
                    category: "data".into(),
                    timestamp: filetime_to_rfc3339(key.last_write_raw),
                    attributes,
                    provenance: prov,
                    sensitivity: "private".into(),
                },
                config,
                stats,
                sink,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn base_attributes(
    semantic_type: &str,
    evidence_kind: &str,
    confidence: &str,
    execution_claim: bool,
) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert("semantic_type".into(), Value::String(semantic_type.into()));
    attributes.insert("evidence_kind".into(), Value::String(evidence_kind.into()));
    attributes.insert("confidence".into(), Value::String(confidence.into()));
    attributes.insert("execution_claim".into(), Value::Bool(execution_claim));
    if semantic_type == "os.program_execution" {
        attributes.insert(
            "execution_semantics".into(),
            Value::String("observed".into()),
        );
    }
    attributes
}

fn registry_provenance(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    value: Option<&RegValue>,
    schema: &str,
) -> crate::model::Provenance {
    let locator = if let Some(value) = value {
        format!("{hive}:\\{}\\{}", key.path, value.name)
    } else {
        format!("{hive}:\\{}", key.path)
    };
    let mut prov = provenance(input, "windows-registry-hive", locator, Some(schema));
    prov.byte_offset = Some(value.map_or(key.offset, |value| value.offset));
    prov.byte_length = value.map(|value| value.length);
    prov
}

fn reg_source(
    hive: &str,
    key: &KeySnapshot,
    value: Option<&RegValue>,
    blob_offset: Option<usize>,
) -> Value {
    json!({
        "hive":hive,
        "key":key.path,
        "value":value.map(|value| value.name.clone()),
        "key_offset":key.offset.to_string(),
        "value_offset":value.map(|value| value.offset.to_string()),
        "value_length":value.map(|value| value.length.to_string()),
        "blob_offset":blob_offset.map(|offset| offset.to_string())
    })
}

fn run_key_kind(path: &str) -> Option<&'static str> {
    if path_eq_or_ends(path, r"microsoft\windows\currentversion\runonce") {
        Some("runonce_registry_entry")
    } else if path_eq_or_ends(path, r"microsoft\windows\currentversion\run") {
        Some("run_registry_entry")
    } else if path_eq_or_ends(path, r"microsoft\windows\currentversion\runservicesonce") {
        Some("runservicesonce_registry_entry")
    } else if path_eq_or_ends(path, r"microsoft\windows\currentversion\runservices") {
        Some("runservices_registry_entry")
    } else if path_eq_or_ends(
        path,
        r"microsoft\windows\currentversion\policies\explorer\run",
    ) {
        Some("policy_explorer_run_entry")
    } else {
        None
    }
}

fn path_eq_or_ends(path: &str, suffix: &str) -> bool {
    path == suffix
        || path
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('\\'))
}

fn classify_mru_key(path: &str) -> Option<(&'static str, &'static str)> {
    if path.contains(r"software\microsoft\office\")
        && (path.ends_with(r"\file mru")
            || path.ends_with(r"\place mru")
            || path.ends_with(r"\recent files"))
    {
        return Some(("microsoft_office", "office_mru"));
    }
    if path.contains(r"software\adobe\")
        && (path.contains(r"\avgeneral\crecentfiles")
            || path.contains(r"\avgeneral\crecentfolders"))
    {
        return Some(("adobe_acrobat", "adobe_recent_file"));
    }
    if path.ends_with(r"software\microsoft\mediaplayer\player\recentfilelist") {
        return Some(("windows_media_player", "media_player_recent_file"));
    }
    if path.ends_with(r"software\microsoft\mediaplayer\player\recenturllist") {
        return Some(("windows_media_player", "media_player_recent_url"));
    }
    if path.ends_with(r"software\7-zip\fm") || path.ends_with(r"software\7-zip\compression") {
        return Some(("7-zip", "7zip_history"));
    }
    if path.ends_with(r"software\winrar\archistory")
        || path.contains(r"software\winrar\dialogedithistory\")
    {
        return Some(("winrar", "winrar_history"));
    }
    if path.ends_with(r"software\microsoft\microsoft management console\recent file list") {
        return Some(("microsoft_management_console", "mmc_recent_file"));
    }
    if path.contains(r"software\microsoft\windows\currentversion\applets\")
        && (path.ends_with(r"\recent file list") || path.ends_with(r"\regedit"))
    {
        return Some(("windows_applet", "applet_mru"));
    }
    None
}

fn normalize_mru_item(application: &str, raw: &str) -> Option<String> {
    let mut value = raw.trim_matches('\0').trim().to_owned();
    if application == "microsoft_office" && value.starts_with('[') {
        if let Some(position) = value.rfind("]*") {
            value = value[position + 2..].to_owned();
        } else if let Some(position) = value.rfind('*') {
            value = value[position + 1..].to_owned();
        }
    }
    if value.is_empty() || value.chars().all(char::is_control) {
        None
    } else {
        Some(value)
    }
}

fn is_relevant_system_key(path: &str) -> bool {
    is_select_key(path)
        || path.contains(r"\control\session manager\appcompatcache")
        || bam_dam_kind(path).is_some()
        || path.contains(r"\services\")
}

fn is_select_key(path: &str) -> bool {
    path == "select" || path.ends_with(r"\select")
}

fn is_appcompat_key(path: &str) -> bool {
    path.ends_with(r"\control\session manager\appcompatcache")
}

fn bam_dam_kind(path: &str) -> Option<&'static str> {
    if path.contains(r"\services\bam\") && path.contains(r"\usersettings\") {
        Some("background_activity_manager")
    } else if path.contains(r"\services\dam\") && path.contains(r"\usersettings\") {
        Some("desktop_activity_moderator")
    } else {
        None
    }
}

fn service_key_parts(path: &str, lower: &str) -> Option<(String, bool)> {
    let marker = r"\services\";
    let position = lower.find(marker)?;
    let tail = &path[position + marker.len()..];
    let mut parts = tail.split('\\');
    let name = parts.next()?.to_owned();
    if name.is_empty() {
        return None;
    }
    match (parts.next(), parts.next()) {
        (None, None) => Some((name, false)),
        (Some(parameters), None) if parameters.eq_ignore_ascii_case("parameters") => {
            Some((name, true))
        }
        _ => None,
    }
}

fn control_set_number(path: &str) -> Option<u32> {
    let position = path.find("controlset")? + "controlset".len();
    let digits = path.get(position..position + 3)?;
    digits.parse().ok()
}

fn parse_shimcache(data: &[u8], max_text_bytes: usize) -> Vec<ShimcacheRecord> {
    let modern = parse_modern_shimcache(data, max_text_bytes);
    if !modern.is_empty() {
        return modern;
    }
    if le_u32(data, 0) == Some(0xbadc0fee) {
        let x64 = parse_win7_shimcache(data, max_text_bytes, 0x30, true);
        let x86 = parse_win7_shimcache(data, max_text_bytes, 0x20, false);
        if x64.len() >= x86.len() {
            return x64;
        }
        return x86;
    }
    Vec::new()
}

fn parse_win7_shimcache(
    data: &[u8],
    max_text_bytes: usize,
    entry_size: usize,
    x64: bool,
) -> Vec<ShimcacheRecord> {
    let Some(count) = le_u32(data, 4).map(|value| value as usize) else {
        return Vec::new();
    };
    if count == 0 || count > 100_000 {
        return Vec::new();
    }
    let Some(table_end) = 0x80usize.checked_add(count.saturating_mul(entry_size)) else {
        return Vec::new();
    };
    if table_end > data.len() {
        return Vec::new();
    }
    let mut records = Vec::new();
    for index in 0..count {
        let offset = 0x80 + index * entry_size;
        let Some(path_len) = le_u16(data, offset).map(usize::from) else {
            continue;
        };
        if path_len == 0 || path_len % 2 != 0 || path_len > max_text_bytes {
            continue;
        }
        let path_offset = if x64 {
            le_u64(data, offset + 8).and_then(|value| usize::try_from(value).ok())
        } else {
            le_u32(data, offset + 4).map(|value| value as usize)
        };
        let Some(path_offset) = path_offset else {
            continue;
        };
        let Some(path_end) = path_offset.checked_add(path_len) else {
            continue;
        };
        if path_offset < table_end || path_end > data.len() {
            continue;
        }
        let Some(path) = decode_utf16(&data[path_offset..path_end], max_text_bytes) else {
            continue;
        };
        if !looks_like_windows_path(&path) {
            continue;
        }
        let time_offset = if x64 { offset + 16 } else { offset + 8 };
        let flags_offset = if x64 { offset + 24 } else { offset + 16 };
        let Some(modified_raw) = le_u64(data, time_offset) else {
            continue;
        };
        records.push(ShimcacheRecord {
            signature: if x64 {
                "badc0fee-win7-x64".into()
            } else {
                "badc0fee-win7-x86".into()
            },
            blob_offset: offset,
            blob_length: entry_size,
            path,
            modified_raw,
            insert_flags: le_u32(data, flags_offset),
            shim_flags: le_u32(data, flags_offset + 4),
        });
    }
    records
}

fn parse_modern_shimcache(data: &[u8], max_text_bytes: usize) -> Vec<ShimcacheRecord> {
    let mut records = Vec::new();
    let mut cursor = 0usize;
    while cursor + 14 <= data.len() && records.len() < 100_000 {
        let Some(relative) = data[cursor..]
            .windows(4)
            .position(|window| window == b"10ts" || window == b"00ts")
        else {
            break;
        };
        let offset = cursor + relative;
        let Some(entry_len) = le_u32(data, offset + 8).map(|value| value as usize) else {
            break;
        };
        let payload = offset + 12;
        let Some(end) = payload.checked_add(entry_len) else {
            cursor = offset + 4;
            continue;
        };
        if entry_len < 14 || end > data.len() {
            cursor = offset + 4;
            continue;
        }
        let Some(path_len) = le_u16(data, payload).map(usize::from) else {
            cursor = offset + 4;
            continue;
        };
        let path_start = payload + 2;
        let Some(path_end) = path_start.checked_add(path_len) else {
            cursor = offset + 4;
            continue;
        };
        if path_len == 0 || path_len > max_text_bytes || path_len % 2 != 0 || path_end + 12 > end {
            cursor = offset + 4;
            continue;
        }
        let Some(path) = decode_utf16(&data[path_start..path_end], max_text_bytes) else {
            cursor = offset + 4;
            continue;
        };
        if !looks_like_windows_path(&path) {
            cursor = offset + 4;
            continue;
        }
        let Some(modified_raw) = le_u64(data, path_end) else {
            cursor = offset + 4;
            continue;
        };
        records.push(ShimcacheRecord {
            signature: String::from_utf8_lossy(&data[offset..offset + 4]).into_owned(),
            blob_offset: offset,
            blob_length: end - offset,
            path,
            modified_raw,
            insert_flags: None,
            shim_flags: None,
        });
        cursor = end;
    }
    records
}

fn looks_like_windows_path(value: &str) -> bool {
    let value = value.trim();
    value.contains('\\')
        && value
            .chars()
            .any(|character| character.is_ascii_alphanumeric())
        && !value.chars().any(|character| character == '\u{fffd}')
}

fn service_start_type(value: u64) -> &'static str {
    match value {
        0 => "boot",
        1 => "system",
        2 => "automatic",
        3 => "demand",
        4 => "disabled",
        _ => "unknown",
    }
}

fn service_type_flags(value: u64) -> Vec<&'static str> {
    [
        (0x1, "kernel_driver"),
        (0x2, "file_system_driver"),
        (0x10, "win32_own_process"),
        (0x20, "win32_share_process"),
        (0x100, "interactive_process"),
        (0x200, "user_service"),
        (0x400, "user_service_instance"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (value & bit != 0).then_some(name))
    .collect()
}

fn display_hive(hive: &str) -> &'static str {
    match hive {
        "ntuser.dat" => "NTUSER.DAT",
        "software" => "SOFTWARE",
        "system" => "SYSTEM",
        "amcache.hve" => "Amcache.hve",
        _ => "UNKNOWN",
    }
}

fn add_profile_context(input: &InputMessage, attributes: &mut Map<String, Value>) {
    let source = source_name(input).replace('\\', "/");
    let components = source.split('/').collect::<Vec<_>>();
    for marker in ["Users", "Documents and Settings"] {
        if let Some(position) = components
            .iter()
            .position(|component| component.eq_ignore_ascii_case(marker))
        {
            if let Some(profile) = components
                .get(position + 1)
                .filter(|value| !value.is_empty())
            {
                attributes.insert("profile_name".into(), Value::String((*profile).into()));
                attributes.insert(
                    "profile_root".into(),
                    Value::String(components[..=position + 1].join("/")),
                );
            }
        }
    }
}

fn cell_json(value: &CellValue, max: usize) -> Option<Value> {
    match value {
        CellValue::String(value) => {
            Some(Value::String(truncate(value.trim_end_matches('\0'), max)))
        }
        CellValue::MultiString(values) => {
            let mut remaining = max;
            let mut output = Vec::new();
            for value in values.iter().take(10_000) {
                if remaining == 0 {
                    break;
                }
                let bounded = truncate(value, remaining);
                remaining = remaining.saturating_sub(bounded.len());
                output.push(Value::String(bounded));
            }
            Some(Value::Array(output))
        }
        CellValue::U32(value) => Some(json!(value)),
        CellValue::I32(value) => Some(json!(value)),
        CellValue::U64(value) => Some(Value::String(value.to_string())),
        CellValue::I64(value) => Some(Value::String(value.to_string())),
        CellValue::Binary(value) => decode_utf16(value, max).map(Value::String),
        _ => None,
    }
}

fn cell_strings(value: &CellValue, max: usize) -> Vec<String> {
    match value {
        CellValue::String(value) => vec![truncate(value.trim_end_matches('\0'), max)],
        CellValue::MultiString(values) => {
            let mut remaining = max;
            let mut output = Vec::new();
            for value in values.iter().take(10_000) {
                if remaining == 0 {
                    break;
                }
                let bounded = truncate(value, remaining);
                remaining = remaining.saturating_sub(bounded.len());
                output.push(bounded);
            }
            output
        }
        CellValue::Binary(value) => decode_utf16_list(value, max),
        _ => Vec::new(),
    }
}

fn cell_u64(value: &RegValue) -> Option<u64> {
    match &value.content {
        CellValue::U32(value) => Some((*value).into()),
        CellValue::U64(value) => Some(*value),
        CellValue::I32(value) if *value >= 0 => Some(*value as u64),
        CellValue::I64(value) if *value >= 0 => Some(*value as u64),
        CellValue::String(value) => value.parse().ok(),
        _ => None,
    }
}

fn cell_length(value: &CellValue) -> u64 {
    match value {
        CellValue::String(value) => value.encode_utf16().count().saturating_mul(2) as u64,
        CellValue::MultiString(values) => values
            .iter()
            .map(|value| {
                value
                    .encode_utf16()
                    .count()
                    .saturating_add(1)
                    .saturating_mul(2)
            })
            .sum::<usize>() as u64,
        CellValue::Binary(value) => value.len() as u64,
        CellValue::U32(_) | CellValue::I32(_) => 4,
        CellValue::U64(_) | CellValue::I64(_) => 8,
        _ => 0,
    }
}

fn decode_utf16(data: &[u8], max: usize) -> Option<String> {
    if data.is_empty() || data.len() > max || data.len() % 2 != 0 {
        return None;
    }
    let words = data
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .take_while(|value| *value != 0)
        .collect::<Vec<_>>();
    let value = String::from_utf16(&words).ok()?;
    (!value.is_empty()).then_some(value)
}

fn decode_utf16_list(data: &[u8], max: usize) -> Vec<String> {
    if data.is_empty() || data.len() > max || data.len() % 2 != 0 {
        return Vec::new();
    }
    let words = data
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect::<Vec<_>>();
    words
        .split(|value| *value == 0)
        .filter(|part| !part.is_empty())
        .filter_map(|part| String::from_utf16(part).ok())
        .filter(|value| !value.is_empty() && !value.chars().any(|ch| ch == '\u{fffd}'))
        .take(10_000)
        .collect()
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le_u64(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn is_backup_path(source: &str) -> bool {
    let path = source.replace('\\', "/").to_ascii_lowercase();
    path.contains("/regback/")
        || path.contains("/repair/")
        || path.contains("/windows.old/")
        || path.contains("/system volume information/")
        || path.contains("/vss/")
}

#[cfg(test)]
mod tests {
    #[test]
    fn amcache_one_record_per_inventory_key() {
        use super::*;
        let input: InputMessage = serde_json::from_value(json!({
            "input_id":"test", "staged_path":"Amcache.hve"
        }))
        .unwrap();
        for (path, field, source) in [
            (r"InventoryApplicationFile\id", "path", "LongPath"),
            (r"Root\InventoryApplication\id", "name", "Name"),
            (r"ROOT\File\vol\id", "path", "15"),
            (r"Programs\id", "name", "0"),
            (r"Root\InventoryApplication\id\nested", "", ""),
            (r"File\vol", "", ""),
        ] {
            let values = [
                "LowerCaseLongPath",
                "LongPath",
                "Name",
                "15",
                "0",
                "Version",
                "FileVersion",
            ]
            .into_iter()
            .enumerate()
            .map(|(n, name)| RegValue {
                name: name.into(),
                lower_name: name.to_ascii_lowercase(),
                content: CellValue::String(if n == 0 { "" } else { "fixture" }.into()),
                length: 14,
                offset: 100 + n as u64,
            })
            .collect();
            let key = KeySnapshot {
                path: path.into(),
                lower_path: path.to_ascii_lowercase(),
                offset: 10,
                last_write_raw: 0,
                values,
            };
            let mut sink = crate::CollectingSink::default();
            parse_amcache_key(
                &input,
                &key,
                Default::default(),
                &mut ParseStats::default(),
                &mut sink,
            )
            .unwrap();
            if field.is_empty() {
                assert!(sink.artifacts.is_empty());
                continue;
            }
            assert_eq!(sink.artifacts.len(), 1);
            let row = &sink.artifacts[0];
            assert_eq!(row.attributes["execution_claim"], false);
            assert_eq!(row.attributes["field_provenance"][field]["value"], source);
            assert!(row.provenance.locator.ends_with(source));
        }
    }

    use super::{
        base_attributes, cell_json, classify_mru_key, normalize_mru_item, parse_modern_shimcache,
        parse_shimcache, run_key_kind, service_type_flags,
    };

    #[test]
    fn office_metadata_prefix_is_not_reported_as_path() {
        assert_eq!(
            normalize_mru_item(
                "microsoft_office",
                "[F00000000][T01DA000000000000]*C:\\Cases\\report.docx"
            )
            .as_deref(),
            Some("C:\\Cases\\report.docx")
        );
    }

    #[test]
    fn classifiers_are_path_specific() {
        assert_eq!(
            run_key_kind(r"software\microsoft\windows\currentversion\runonce"),
            Some("runonce_registry_entry")
        );
        assert_eq!(
            run_key_kind(r"microsoft\windows\currentversion\run"),
            Some("run_registry_entry")
        );
        assert_eq!(
            classify_mru_key(r"software\microsoft\mediaplayer\player\recentfilelist"),
            Some(("windows_media_player", "media_player_recent_file"))
        );
        assert!(run_key_kind(r"software\vendor\run").is_none());
    }

    #[test]
    fn parses_bounded_modern_shimcache_fixture() {
        let data = include_bytes!("../tests/fixtures/shimcache-10ts.bin");
        let records = parse_modern_shimcache(data, 4096);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].path, r"C:\Windows\System32\fixture.exe");
    }

    #[test]
    fn parses_bounded_win7_x64_shimcache_fixture() {
        let data = include_bytes!("../tests/fixtures/shimcache-win7-x64.bin");
        let records = parse_shimcache(data, 4096);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].path, r"C:\Program Files\Fixture\legacy.exe");
        assert_eq!(records[0].signature, "badc0fee-win7-x64");
        assert_eq!(records[0].insert_flags, Some(7));
    }

    #[test]
    fn execution_artifacts_declare_observed_semantics() {
        let attributes = base_attributes(
            "os.program_execution",
            "background_activity_manager",
            "high",
            true,
        );
        assert_eq!(attributes["execution_semantics"], "observed");
    }

    #[test]
    fn large_registry_integers_are_decimal_strings() {
        assert_eq!(
            cell_json(&notatin::cell_value::CellValue::U64(u64::MAX), 4096),
            Some(serde_json::Value::String(u64::MAX.to_string()))
        );
    }

    #[test]
    fn service_flags_are_explicit() {
        assert_eq!(
            service_type_flags(0x110),
            vec!["win32_own_process", "interactive_process"]
        );
    }
}
