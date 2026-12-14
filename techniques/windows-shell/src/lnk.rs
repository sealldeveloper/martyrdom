use serde_json::{Map, Value, json};

use crate::{
    model::PluginError,
    time::filetime_to_rfc3339,
    util::{
        c_string, counted_string, guid, insert_offset, join_windows_path, read_u16, read_u32,
        read_u64, utf16_nul,
    },
};

const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

#[derive(Debug, Clone)]
pub struct ParsedLnk {
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub consumed: usize,
    pub warnings: Vec<String>,
}

pub fn is_lnk(data: &[u8], offset: usize) -> bool {
    read_u32(data, offset) == Some(0x4c)
        && data.get(offset + 4..offset + 20) == Some(LNK_CLSID.as_slice())
}

pub fn parse_lnk(
    data: &[u8],
    base: usize,
    max_string_bytes: usize,
) -> Result<ParsedLnk, PluginError> {
    if !is_lnk(data, base) {
        return Err(PluginError::Malformed(format!(
            "Shell Link header or CLSID is invalid at byte {base}"
        )));
    }
    let header_end = base
        .checked_add(0x4c)
        .ok_or_else(|| PluginError::Malformed("Shell Link offset overflow".into()))?;
    if header_end > data.len() {
        return Err(PluginError::Malformed("truncated Shell Link header".into()));
    }

    let flags = read_u32(data, base + 20).unwrap_or_default();
    let file_attributes = read_u32(data, base + 24).unwrap_or_default();
    let creation_raw = read_u64(data, base + 28).unwrap_or_default();
    let access_raw = read_u64(data, base + 36).unwrap_or_default();
    let write_raw = read_u64(data, base + 44).unwrap_or_default();
    let target_file_size = read_u32(data, base + 52).unwrap_or_default();
    let icon_index = i32::from_le_bytes(data[base + 56..base + 60].try_into().unwrap());
    let show_command = read_u32(data, base + 60).unwrap_or_default();
    let hot_key = read_u16(data, base + 64).unwrap_or_default();
    let unicode = flags & (1 << 7) != 0;

    let mut attributes = Map::new();
    let mut fields = Map::new();
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert("link_flags_raw".into(), json!(flags));
    attributes.insert("file_attributes_raw".into(), json!(file_attributes));
    attributes.insert("target_file_size".into(), json!(target_file_size));
    attributes.insert("icon_index".into(), json!(icon_index));
    attributes.insert("show_command_raw".into(), json!(show_command));
    attributes.insert("hot_key_raw".into(), json!(hot_key));
    insert_offset(&mut fields, "link_flags_raw", base + 20, 4);
    insert_offset(&mut fields, "file_attributes_raw", base + 24, 4);
    insert_timestamp(
        &mut attributes,
        &mut fields,
        "target_creation_time",
        creation_raw,
        base + 28,
    );
    insert_timestamp(
        &mut attributes,
        &mut fields,
        "target_access_time",
        access_raw,
        base + 36,
    );
    insert_timestamp(
        &mut attributes,
        &mut fields,
        "target_write_time",
        write_raw,
        base + 44,
    );

    let mut cursor = header_end;
    let mut id_list_paths = Vec::new();
    if flags & 1 != 0 {
        let size = usize::from(
            read_u16(data, cursor)
                .ok_or_else(|| PluginError::Malformed("truncated LinkTargetIDList size".into()))?,
        );
        let start = cursor + 2;
        let end = start
            .checked_add(size)
            .ok_or_else(|| PluginError::Malformed("LinkTargetIDList overflow".into()))?;
        let id_list = data
            .get(start..end)
            .ok_or_else(|| PluginError::Malformed("truncated LinkTargetIDList".into()))?;
        let (paths, item_metadata) = parse_id_list(id_list, start, max_string_bytes, &mut fields);
        id_list_paths = paths;
        if !id_list_paths.is_empty() {
            attributes.insert("shell_item_path_components".into(), json!(id_list_paths));
        }
        if !item_metadata.is_empty() {
            attributes.insert("shell_item_identifiers".into(), Value::Array(item_metadata));
        }
        attributes.insert("target_id_list_size".into(), json!(size));
        insert_offset(&mut fields, "target_id_list", start, size);
        cursor = end;
    }

    let mut local_base_path = None;
    let mut common_suffix = None;
    let mut network_name = None;
    if flags & (1 << 1) != 0 {
        let size = read_u32(data, cursor)
            .ok_or_else(|| PluginError::Malformed("truncated LinkInfo size".into()))?
            as usize;
        if size < 0x1c {
            return Err(PluginError::Malformed(format!(
                "invalid LinkInfo size {size}"
            )));
        }
        let end = cursor
            .checked_add(size)
            .ok_or_else(|| PluginError::Malformed("LinkInfo overflow".into()))?;
        if end > data.len() {
            return Err(PluginError::Malformed("truncated LinkInfo".into()));
        }
        let info = &data[cursor..end];
        parse_link_info(
            info,
            cursor,
            max_string_bytes,
            &mut attributes,
            &mut fields,
            &mut local_base_path,
            &mut common_suffix,
            &mut network_name,
        );
        cursor = end;
    }

    for (flag, key) in [
        (1 << 2, "description"),
        (1 << 3, "relative_path"),
        (1 << 4, "working_directory"),
        (1 << 5, "command_line_arguments"),
        (1 << 6, "icon_location"),
    ] {
        if flags & flag != 0 {
            let start = cursor;
            let (value, next) = counted_string(data, cursor, unicode, max_string_bytes)
                .ok_or_else(|| {
                    PluginError::Malformed(format!("truncated or oversized {key} StringData"))
                })?;
            if !value.is_empty() {
                attributes.insert(key.into(), Value::String(value));
            }
            insert_offset(&mut fields, key, start, next - start);
            cursor = next;
        }
    }

    let mut warnings = Vec::new();
    loop {
        let Some(block_size) = read_u32(data, cursor) else {
            warnings.push("Shell Link ExtraData has no terminal block".into());
            break;
        };
        if block_size == 0 {
            cursor += 4;
            break;
        }
        let block_size = block_size as usize;
        if block_size < 8 {
            warnings.push(format!(
                "invalid ExtraData block size {block_size} at byte {cursor}"
            ));
            break;
        }
        let end = match cursor.checked_add(block_size) {
            Some(end) if end <= data.len() => end,
            _ => {
                warnings.push(format!("truncated ExtraData block at byte {cursor}"));
                break;
            }
        };
        let signature = read_u32(data, cursor + 4).unwrap_or_default();
        parse_extra_data(
            &data[cursor..end],
            cursor,
            signature,
            max_string_bytes,
            &mut attributes,
            &mut fields,
        );
        cursor = end;
    }

    let target_path = join_windows_path(local_base_path.as_deref(), common_suffix.as_deref())
        .or_else(|| {
            network_name
                .as_deref()
                .and_then(|network| join_windows_path(Some(network), common_suffix.as_deref()))
        })
        .or_else(|| {
            attributes
                .get("relative_path")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .or_else(|| (!id_list_paths.is_empty()).then(|| id_list_paths.join("\\")));
    if let Some(target_path) = target_path {
        attributes.insert("target_path".into(), Value::String(target_path));
    }
    attributes.insert("field_provenance".into(), Value::Object(fields));

    Ok(ParsedLnk {
        timestamp: filetime_to_rfc3339(write_raw)
            .or_else(|| filetime_to_rfc3339(access_raw))
            .or_else(|| filetime_to_rfc3339(creation_raw)),
        attributes,
        consumed: cursor.saturating_sub(base),
        warnings,
    })
}

fn insert_timestamp(
    attributes: &mut Map<String, Value>,
    fields: &mut Map<String, Value>,
    field: &str,
    raw: u64,
    offset: usize,
) {
    attributes.insert(format!("{field}_raw_filetime"), json!(raw));
    if let Some(value) = filetime_to_rfc3339(raw) {
        attributes.insert(field.into(), Value::String(value));
    }
    insert_offset(fields, &format!("{field}_raw_filetime"), offset, 8);
}

#[allow(clippy::too_many_arguments)]
fn parse_link_info(
    info: &[u8],
    absolute: usize,
    max_string_bytes: usize,
    attributes: &mut Map<String, Value>,
    fields: &mut Map<String, Value>,
    local_base_path: &mut Option<String>,
    common_suffix: &mut Option<String>,
    network_name: &mut Option<String>,
) {
    let header_size = read_u32(info, 4).unwrap_or_default() as usize;
    let info_flags = read_u32(info, 8).unwrap_or_default();
    attributes.insert("link_info_flags_raw".into(), json!(info_flags));
    insert_offset(fields, "link_info_flags_raw", absolute + 8, 4);
    let volume_offset = read_u32(info, 12).unwrap_or_default() as usize;
    let local_offset = read_u32(info, 16).unwrap_or_default() as usize;
    let network_offset = read_u32(info, 20).unwrap_or_default() as usize;
    let suffix_offset = read_u32(info, 24).unwrap_or_default() as usize;
    let unicode_local_offset = (header_size >= 0x24)
        .then(|| read_u32(info, 28).unwrap_or_default() as usize)
        .unwrap_or_default();
    let unicode_suffix_offset = (header_size >= 0x24)
        .then(|| read_u32(info, 32).unwrap_or_default() as usize)
        .unwrap_or_default();

    if volume_offset > 0 && volume_offset + 16 <= info.len() {
        let volume = &info[volume_offset..];
        let volume_size = read_u32(volume, 0).unwrap_or_default() as usize;
        if volume_size >= 16 && volume_offset + volume_size <= info.len() {
            let drive_type = read_u32(volume, 4).unwrap_or_default();
            let serial = read_u32(volume, 8).unwrap_or_default();
            let label_offset = read_u32(volume, 12).unwrap_or_default() as usize;
            attributes.insert("volume_drive_type_raw".into(), json!(drive_type));
            attributes.insert(
                "volume_serial_number".into(),
                format!("{serial:08X}").into(),
            );
            insert_offset(
                fields,
                "volume_serial_number",
                absolute + volume_offset + 8,
                4,
            );
            let label = if label_offset == 0x14 && volume_size >= 20 {
                let unicode_offset = read_u32(volume, 16).unwrap_or_default() as usize;
                utf16_nul(volume, unicode_offset, max_string_bytes)
            } else {
                c_string(volume, label_offset, max_string_bytes)
            };
            if let Some(label) = label {
                attributes.insert("volume_label".into(), Value::String(label));
                insert_offset(
                    fields,
                    "volume_label",
                    absolute + volume_offset + label_offset,
                    volume_size.saturating_sub(label_offset),
                );
            }
        }
    }

    *local_base_path = if unicode_local_offset > 0 {
        utf16_nul(info, unicode_local_offset, max_string_bytes)
    } else if local_offset > 0 {
        c_string(info, local_offset, max_string_bytes)
    } else {
        None
    };
    if let Some(path) = local_base_path.as_ref() {
        attributes.insert("local_base_path".into(), Value::String(path.clone()));
        let offset = if unicode_local_offset > 0 {
            unicode_local_offset
        } else {
            local_offset
        };
        insert_offset(
            fields,
            "local_base_path",
            absolute + offset,
            info.len().saturating_sub(offset),
        );
    }

    *common_suffix = if unicode_suffix_offset > 0 {
        utf16_nul(info, unicode_suffix_offset, max_string_bytes)
    } else if suffix_offset > 0 {
        c_string(info, suffix_offset, max_string_bytes)
    } else {
        None
    };
    if let Some(suffix) = common_suffix.as_ref() {
        attributes.insert("common_path_suffix".into(), Value::String(suffix.clone()));
    }

    if network_offset > 0 && network_offset + 20 <= info.len() {
        let network = &info[network_offset..];
        let network_size = read_u32(network, 0).unwrap_or_default() as usize;
        if network_size >= 20 && network_offset + network_size <= info.len() {
            let flags = read_u32(network, 4).unwrap_or_default();
            let net_name_offset = read_u32(network, 8).unwrap_or_default() as usize;
            let device_offset = read_u32(network, 12).unwrap_or_default() as usize;
            let provider_type = read_u32(network, 16).unwrap_or_default();
            let (net_name_unicode, device_unicode) = if net_name_offset > 0x14 && network_size >= 28
            {
                (
                    read_u32(network, 20).unwrap_or_default() as usize,
                    read_u32(network, 24).unwrap_or_default() as usize,
                )
            } else {
                (0, 0)
            };
            *network_name = if net_name_unicode > 0 {
                utf16_nul(network, net_name_unicode, max_string_bytes)
            } else {
                c_string(network, net_name_offset, max_string_bytes)
            };
            attributes.insert("network_relative_link_flags_raw".into(), json!(flags));
            attributes.insert("network_provider_type_raw".into(), json!(provider_type));
            if let Some(name) = network_name.as_ref() {
                attributes.insert("network_share_name".into(), Value::String(name.clone()));
            }
            let device = if device_unicode > 0 {
                utf16_nul(network, device_unicode, max_string_bytes)
            } else {
                c_string(network, device_offset, max_string_bytes)
            };
            if let Some(device) = device {
                attributes.insert("network_device_name".into(), Value::String(device));
            }
        }
    }
}

fn parse_extra_data(
    block: &[u8],
    absolute: usize,
    signature: u32,
    max_string_bytes: usize,
    attributes: &mut Map<String, Value>,
    fields: &mut Map<String, Value>,
) {
    match signature {
        0xa0000001 | 0xa0000007 => {
            let name = if signature == 0xa0000001 {
                "environment_target"
            } else {
                "icon_environment_target"
            };
            let value = utf16_nul(block, 276, max_string_bytes).or_else(|| c_string(block, 8, 260));
            if let Some(value) = value {
                attributes.insert(name.into(), Value::String(value));
                insert_offset(fields, name, absolute + 8, block.len().saturating_sub(8));
            }
        }
        0xa0000003 if block.len() >= 96 => {
            if let Some(machine) = c_string(block, 16, 16) {
                attributes.insert("tracker_machine_id".into(), Value::String(machine));
            }
            for (offset, name) in [
                (32, "tracker_droid_volume_id"),
                (48, "tracker_droid_file_id"),
                (64, "tracker_birth_volume_id"),
                (80, "tracker_birth_file_id"),
            ] {
                if let Some(value) = guid(block, offset) {
                    attributes.insert(name.into(), Value::String(value));
                    insert_offset(fields, name, absolute + offset, 16);
                }
            }
        }
        0xa000000b if block.len() >= 28 => {
            if let Some(value) = guid(block, 8) {
                attributes.insert("known_folder_id".into(), Value::String(value));
                insert_offset(fields, "known_folder_id", absolute + 8, 16);
            }
            if let Some(offset) = read_u32(block, 24) {
                attributes.insert("known_folder_first_child_offset".into(), json!(offset));
            }
        }
        0xa000000c if block.len() >= 28 => {
            if let Some(value) = guid(block, 8) {
                attributes.insert("vista_id_list_known_folder_id".into(), Value::String(value));
            }
        }
        _ => {}
    }
}

fn parse_id_list(
    data: &[u8],
    absolute: usize,
    max_string_bytes: usize,
    fields: &mut Map<String, Value>,
) -> (Vec<String>, Vec<Value>) {
    let parsed = shellitem::parse_idlist(data);
    let mut values = Vec::new();
    let mut metadata = Vec::new();
    let mut cursor = 0usize;
    for (index, item) in parsed.into_iter().take(4096).enumerate() {
        let size = usize::from(read_u16(data, cursor).unwrap_or_default());
        if size < 3 || cursor + size > data.len() {
            break;
        }
        let name = item
            .display_name()
            .filter(|value| value.len() <= max_string_bytes)
            .map(ToOwned::to_owned);
        if let Some(name) = &name {
            fields.insert(
                format!("shell_item_path_components[{index}]"),
                json!({"byte_offset": absolute + cursor, "byte_length": size}),
            );
            values.push(name.clone());
        }
        let mut detail = Map::new();
        detail.insert("index".into(), json!(index));
        detail.insert("class_raw".into(), json!(item.class));
        detail.insert(
            "kind".into(),
            Value::String(shell_item_kind(item.kind).into()),
        );
        detail.insert("byte_offset".into(), json!(absolute + cursor));
        detail.insert("byte_length".into(), json!(size));
        if let Some(name) = name {
            detail.insert("name".into(), Value::String(name));
        }
        if let Some(entry) = item.mft_entry {
            detail.insert("mft_entry".into(), json!(entry));
        }
        if let Some(sequence) = item.mft_sequence {
            detail.insert("mft_sequence".into(), json!(sequence));
        }
        if let Some(file_size) = item.file_size {
            detail.insert("file_size".into(), json!(file_size));
        }
        if let Some(guid) = item.guid {
            detail.insert("guid".into(), Value::String(guid));
        }
        metadata.push(Value::Object(detail));
        cursor += size;
    }
    (values, metadata)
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

#[cfg(test)]
mod tests {
    use super::{is_lnk, parse_lnk};

    fn minimal_lnk(relative: &str) -> Vec<u8> {
        let mut data = vec![0u8; 0x4c];
        data[0..4].copy_from_slice(&0x4cu32.to_le_bytes());
        data[4..20].copy_from_slice(&super::LNK_CLSID);
        data[20..24].copy_from_slice(&(1u32 << 3 | 1u32 << 7).to_le_bytes());
        let words = relative.encode_utf16().collect::<Vec<_>>();
        data.extend((words.len() as u16).to_le_bytes());
        for word in words {
            data.extend(word.to_le_bytes());
        }
        data.extend(0u32.to_le_bytes());
        data
    }

    #[test]
    fn parses_minimal_unicode_relative_path() {
        let data = minimal_lnk(r"..\Documents\report.docx");
        assert!(is_lnk(&data, 0));
        let parsed = parse_lnk(&data, 0, 64 * 1024).unwrap();
        assert_eq!(
            parsed.attributes["relative_path"],
            r"..\Documents\report.docx"
        );
        assert_eq!(
            parsed.attributes["target_path"],
            r"..\Documents\report.docx"
        );
        assert_eq!(parsed.consumed, data.len());
    }
}
