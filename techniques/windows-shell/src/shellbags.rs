use std::{collections::HashMap, sync::atomic::AtomicBool};

use chrono::Datelike;
use notatin::{cell_value::CellValue, parser::ParserIterator, parser_builder::ParserBuilder};
use serde_json::{Value, json};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance},
    parser::{ArtifactSink, check_cancelled, emit_artifact, emit_warning},
    time::unix_to_rfc3339,
    util::{profile_context, read_u32},
};

#[derive(Debug, Clone)]
struct BagValue {
    name: String,
    data: Vec<u8>,
    offset: usize,
}

#[derive(Debug, Clone)]
struct BagKey {
    path: String,
    lower_path: String,
    key_offset: usize,
    last_write: Option<String>,
    mru: HashMap<u32, usize>,
    values: Vec<BagValue>,
}

#[derive(Debug, Default, Clone)]
struct ShellItem {
    component: Option<String>,
    item_type: u8,
    item_kind: &'static str,
    modified_raw_dos: Option<u32>,
    modified_time: Option<String>,
    created_time: Option<String>,
    accessed_time: Option<String>,
    root_folder_id: Option<String>,
    volume_name: Option<String>,
    file_size: Option<u32>,
    mft_entry: Option<u64>,
    mft_sequence: Option<u16>,
    extraction_method: Option<String>,
}

pub fn parse_shellbags(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut total_bytes = std::fs::metadata(&input.staged_path)?.len();
    let mut builder = ParserBuilder::from_path(input.staged_path.clone());
    for companion in input
        .companions
        .iter()
        .filter(|path| {
            path.file_name()
                .and_then(|value| value.to_str())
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
    let mut keys = Vec::new();
    let mut stats = ParseStats::default();
    for key in ParserIterator::new(&registry) {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        let path = key.get_pretty_path().trim_start_matches('\\').to_owned();
        let lower_path = path.to_ascii_lowercase();
        if !is_bagmru_key(&lower_path) {
            continue;
        }
        let mut values = Vec::new();
        let mut mru = HashMap::new();
        for value in key.value_iter() {
            let name = value.detail.value_name();
            let (content, _) = value.get_content();
            let CellValue::Binary(data) = content else {
                continue;
            };
            if name.eq_ignore_ascii_case("MRUListEx") {
                for (rank, index) in parse_mru_list_ex(&data).into_iter().enumerate() {
                    mru.insert(index, rank);
                }
            } else if name.bytes().all(|byte| byte.is_ascii_digit()) {
                values.push(BagValue {
                    name,
                    data,
                    offset: value.file_offset_absolute,
                });
            }
        }
        keys.push(BagKey {
            path,
            lower_path,
            key_offset: key.file_offset_absolute,
            last_write: {
                let time = key.last_key_written_date_and_time();
                (time.year() > 1601)
                    .then(|| time.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
            },
            mru,
            values,
        });
    }

    let mut components: HashMap<String, String> = HashMap::new();
    for key in &keys {
        for value in &key.values {
            if let Some(item) = parse_shell_item_list(&value.data, config.max_string_bytes) {
                if let Some(component) = item.component {
                    components.insert(format!("{}\\{}", key.lower_path, value.name), component);
                }
            }
        }
    }

    let profile = profile_context(input);
    for key in &keys {
        check_cancelled(cancelled)?;
        let base_path = logical_parent_path(key, &components);
        for value in &key.values {
            check_cancelled(cancelled)?;
            let Some(item) = parse_shell_item_list(&value.data, config.max_string_bytes) else {
                emit_warning(
                    "UNSUPPORTED_SHELL_ITEM",
                    format!("{}\\{} has no supported shell item", key.path, value.name),
                    &mut stats,
                    sink,
                )?;
                continue;
            };
            let mut attributes = profile.clone();
            attributes.insert("platform".into(), Value::String("windows".into()));
            attributes.insert("evidence_kind".into(), Value::String("shellbag".into()));
            attributes.insert("registry_value".into(), Value::String(value.name.clone()));
            attributes.insert("shell_item_type_raw".into(), json!(item.item_type));
            attributes.insert(
                "shell_item_kind".into(),
                Value::String(item.item_kind.into()),
            );
            attributes.insert(
                "key_last_write_time".into(),
                key.last_write
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            );
            attributes.insert(
                "timestamp_scope".into(),
                Value::String("BagMRU_key_not_entry_specific".into()),
            );
            if let Ok(index) = value.name.parse::<u32>() {
                if let Some(rank) = key.mru.get(&index) {
                    attributes.insert("mru_rank".into(), json!(rank));
                }
            }
            if !base_path.is_empty() {
                attributes.insert("parent_path".into(), Value::String(base_path.clone()));
            }
            if let Some(component) = item.component.as_ref() {
                attributes.insert("path_component".into(), Value::String(component.clone()));
                let target = join_shell_path(&base_path, component);
                attributes.insert("target_path".into(), Value::String(target));
            }
            if let Some(method) = item.extraction_method {
                attributes.insert("name_extraction_method".into(), Value::String(method));
            }
            if let Some(raw) = item.modified_raw_dos {
                attributes.insert("shell_item_modified_raw_dos".into(), json!(raw));
            }
            if let Some(value) = item.modified_time.clone() {
                attributes.insert("shell_item_modified_time".into(), Value::String(value));
            }
            if let Some(value) = item.created_time {
                attributes.insert("shell_item_created_time".into(), Value::String(value));
            }
            if let Some(value) = item.accessed_time {
                attributes.insert("shell_item_accessed_time".into(), Value::String(value));
            }
            if let Some(value) = item.file_size {
                attributes.insert("file_size".into(), json!(value));
            }
            if let Some(value) = item.mft_entry {
                attributes.insert("mft_entry".into(), json!(value));
            }
            if let Some(value) = item.mft_sequence {
                attributes.insert("mft_sequence".into(), json!(value));
            }
            if let Some(value) = item.root_folder_id {
                attributes.insert("root_folder_id".into(), Value::String(value));
            }
            if let Some(value) = item.volume_name {
                attributes.insert("volume_name".into(), Value::String(value));
            }
            attributes.insert(
                "field_provenance".into(),
                json!({
                    "shell_item": {"registry_value_offset":value.offset,"byte_length":value.data.len()},
                    "key": {"registry_key_offset":key.key_offset}
                }),
            );
            let mut prov = provenance(
                input,
                "windows-registry",
                format!("{}\\{}", key.path, value.name),
                Some("BagMRU-shell-item-list"),
            );
            prov.byte_offset = Some(value.offset as u64);
            prov.byte_length = Some(value.data.len() as u64);
            emit_artifact(
                Artifact {
                    artifact_type: "os.folder_access".into(),
                    category: "data".into(),
                    timestamp: key.last_write.clone().or(item.modified_time),
                    attributes,
                    provenance: prov,
                    sensitivity: "private".into(),
                },
                config,
                &mut stats,
                sink,
            )?;
        }
    }
    if stats.artifacts == 0 {
        emit_warning(
            "NO_SHELLBAGS",
            "registry hive parsed successfully but contained no supported BagMRU entries",
            &mut stats,
            sink,
        )?;
    }
    stats.bytes_read = total_bytes;
    Ok(stats)
}

fn is_bagmru_key(path: &str) -> bool {
    path == r"software\microsoft\windows\shell\bagmru"
        || path.starts_with(r"software\microsoft\windows\shell\bagmru\")
        || path == r"software\microsoft\windows\shellnoroam\bagmru"
        || path.starts_with(r"software\microsoft\windows\shellnoroam\bagmru\")
        || path == r"local settings\software\microsoft\windows\shell\bagmru"
        || path.starts_with(r"local settings\software\microsoft\windows\shell\bagmru\")
        || path == r"local settings\software\microsoft\windows\shellnoroam\bagmru"
        || path.starts_with(r"local settings\software\microsoft\windows\shellnoroam\bagmru\")
        || path == r"root\software\microsoft\windows\shell\bagmru"
        || path.starts_with(r"root\software\microsoft\windows\shell\bagmru\")
        || path == r"root\software\microsoft\windows\shellnoroam\bagmru"
        || path.starts_with(r"root\software\microsoft\windows\shellnoroam\bagmru\")
        || path == r"root\local settings\software\microsoft\windows\shell\bagmru"
        || path.starts_with(r"root\local settings\software\microsoft\windows\shell\bagmru\")
        || path == r"root\local settings\software\microsoft\windows\shellnoroam\bagmru"
        || path.starts_with(r"root\local settings\software\microsoft\windows\shellnoroam\bagmru\")
}

fn logical_parent_path(key: &BagKey, components: &HashMap<String, String>) -> String {
    let Some(marker) = key.lower_path.find("\\bagmru") else {
        return String::new();
    };
    let prefix_end = marker + "\\bagmru".len();
    let root = &key.lower_path[..prefix_end];
    let suffix = key.lower_path[prefix_end..].trim_start_matches('\\');
    if suffix.is_empty() {
        return String::new();
    }
    let mut registry_parent = root.to_owned();
    let mut logical = String::new();
    for component in suffix.split('\\') {
        let lookup = format!("{registry_parent}\\{component}");
        if let Some(name) = components.get(&lookup) {
            logical = join_shell_path(&logical, name);
        }
        registry_parent.push('\\');
        registry_parent.push_str(component);
    }
    logical
}

fn parse_mru_list_ex(data: &[u8]) -> Vec<u32> {
    data.chunks_exact(4)
        .filter_map(|chunk| Some(u32::from_le_bytes(chunk.try_into().ok()?)))
        .take_while(|value| *value != u32::MAX)
        .take(100_000)
        .collect()
}

fn parse_shell_item_list(data: &[u8], max_string_bytes: usize) -> Option<ShellItem> {
    let item = shellitem::parse_idlist(data)
        .into_iter()
        .take(4096)
        .last()?;
    let component = item
        .display_name()
        .filter(|value| value.len() <= max_string_bytes)
        .filter(|value| plausible_component(value))
        .map(ToOwned::to_owned);
    let modified_raw_dos = matches!(item.kind, shellitem::ShellItemKind::FileEntry)
        .then(|| read_u32(&item.raw, 8).unwrap_or_default())
        .filter(|value| *value != 0);
    let extraction_method = if item.long_name.is_some() {
        Some("file-entry-extension-long-name".into())
    } else if component.is_some() {
        Some(
            match item.kind {
                shellitem::ShellItemKind::Root => "root-folder-guid",
                shellitem::ShellItemKind::Volume => "volume-shell-item",
                shellitem::ShellItemKind::FileEntry => "file-entry-primary-name",
                shellitem::ShellItemKind::Network => "network-location-shell-item",
                shellitem::ShellItemKind::Uri => "uri-shell-item",
                shellitem::ShellItemKind::ControlPanel => "control-panel-shell-item",
                _ => "typed-shell-item",
            }
            .into(),
        )
    } else {
        None
    };
    Some(ShellItem {
        component,
        item_type: item.class,
        item_kind: shell_item_kind(item.kind),
        modified_raw_dos,
        modified_time: item.modified.and_then(unix_to_rfc3339),
        created_time: item.created.and_then(unix_to_rfc3339),
        accessed_time: item.accessed.and_then(unix_to_rfc3339),
        root_folder_id: item.guid,
        volume_name: matches!(item.kind, shellitem::ShellItemKind::Volume)
            .then(|| item.name)
            .flatten(),
        file_size: item.file_size,
        mft_entry: item.mft_entry,
        mft_sequence: item.mft_sequence,
        extraction_method,
    })
}

fn shell_item_kind(kind: shellitem::ShellItemKind) -> &'static str {
    match kind {
        shellitem::ShellItemKind::Root => "root",
        shellitem::ShellItemKind::Volume => "volume",
        shellitem::ShellItemKind::FileEntry => "file_entry",
        shellitem::ShellItemKind::Network => "network",
        shellitem::ShellItemKind::Uri => "uri",
        shellitem::ShellItemKind::ControlPanel => "control_panel",
        _ => "unknown",
    }
}

fn plausible_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 4096
        && !value.contains('\u{fffd}')
        && value.chars().all(|ch| !ch.is_control())
        && value.chars().any(|ch| ch.is_alphanumeric())
}

fn join_shell_path(base: &str, component: &str) -> String {
    if base.is_empty() {
        component.to_owned()
    } else if base.ends_with('\\') || component.starts_with('\\') {
        format!("{base}{component}")
    } else {
        format!("{base}\\{component}")
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_mru_list_ex, parse_shell_item_list};

    #[test]
    fn parses_file_entry_name_and_dos_time() {
        let name = b"REPORT~1.DOC\0";
        let size = 14 + name.len();
        let mut item = vec![0u8; size + 2];
        item[0..2].copy_from_slice(&(size as u16).to_le_bytes());
        item[2] = 0x31;
        item[8..12].copy_from_slice(&0x4a210000u32.to_le_bytes());
        item[14..14 + name.len()].copy_from_slice(name);
        item[size..size + 2].copy_from_slice(&0u16.to_le_bytes());
        let parsed = parse_shell_item_list(&item, 1024).unwrap();
        assert_eq!(parsed.component.as_deref(), Some("REPORT~1.DOC"));
        assert_eq!(parsed.item_type, 0x31);
    }

    #[test]
    fn parses_mru_order_until_sentinel() {
        let mut data = Vec::new();
        data.extend(2u32.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(u32::MAX.to_le_bytes());
        assert_eq!(parse_mru_list_ex(&data), vec![2, 0]);
    }
}
