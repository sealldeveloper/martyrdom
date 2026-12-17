use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use quick_xml::{Reader, events::Event};
use serde_json::json;

use crate::model::{
    ConfigDetails, DISK_PROBE_BYTES, DiskDetails, DiskReference, ParseConfig, PluginError,
    SnapshotDetails, Warning,
};

pub(crate) fn safe_relative_reference(raw: &str) -> Option<String> {
    let value = raw.trim().trim_matches('"').replace('\\', "/");
    if value.is_empty()
        || value.contains('\0')
        || value.contains("://")
        || value.starts_with('/')
        || value.starts_with("//")
        || value.as_bytes().get(1) == Some(&b':')
    {
        return None;
    }
    let mut parts = Vec::new();
    for component in value.split('/') {
        match component {
            "" | "." => {}
            ".." => return None,
            part if part.chars().any(char::is_control) => return None,
            part => parts.push(part),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

pub(crate) fn parse_vmx(
    bytes: &[u8],
    config: ParseConfig,
    snapshot_metadata: bool,
) -> Result<ConfigDetails, PluginError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| PluginError::MalformedConfig("VMware configuration is not UTF-8".into()))?;
    let mut details = ConfigDetails {
        platform: "vmware",
        format: if snapshot_metadata {
            "vmware-vmsd"
        } else {
            "vmware-vmx"
        },
        ..Default::default()
    };
    let mut snapshots: BTreeMap<String, SnapshotDetails> = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let value = unquote(raw_value.trim());
        if snapshot_metadata {
            if let Some((id, field)) = snapshot_field(key) {
                if value.len() <= 2048 && !value.chars().any(char::is_control) {
                    if !snapshots.contains_key(id) && snapshots.len() >= config.max_references {
                        return Err(PluginError::ReferenceLimit(config.max_references));
                    }
                    let record = snapshots.entry(id.to_string()).or_insert_with(|| SnapshotDetails {
                        snapshot_id: id.to_string(),
                        locator: json!({"snapshot_index":id,"first_field_line":index + 1,"first_field_key":key}),
                        ..Default::default()
                    });
                    match field {
                        "displayname" => record.name = Some(value.into()),
                        "parent" => record.parent_id = Some(value.into()),
                        "filename" => record.state_file = Some(value.into()),
                        _ => {}
                    }
                }
            }
        }
        let lower_key = key.to_ascii_lowercase();
        match lower_key.as_str() {
            "displayname" => details.name = Some(value.to_string()),
            "guestos" => details.guest_os = Some(value.to_string()),
            "firmware" => details.firmware = Some(value.to_string()),
            _ if is_vmware_disk_key_lower(&lower_key, value) => {
                push_reference(
                    &mut details.references,
                    config,
                    DiskReference {
                        raw: value.to_string(),
                        normalized: safe_relative_reference(value),
                        relationship: if lower_key.contains("parent") {
                            "snapshot_parent".into()
                        } else {
                            "configured_disk".into()
                        },
                        locator: json!({"line": index + 1, "key": key}),
                        declared_format: format_from_name(value),
                        parent_reference: None,
                    },
                )?;
            }
            _ => {}
        }
    }
    details.snapshots = snapshots
        .into_values()
        .filter(|item| item.name.is_some() || item.parent_id.is_some() || item.state_file.is_some())
        .collect();
    if details.references.is_empty() && details.name.is_none() && !snapshot_metadata {
        return Err(PluginError::MalformedConfig(
            "no recognized VMware VMX properties".into(),
        ));
    }
    Ok(details)
}

fn snapshot_field(key: &str) -> Option<(&str, &str)> {
    let key = key.strip_prefix("snapshot")?;
    let (index, field) = key.split_once('.')?;
    if index.is_empty() || index.len() > 16 || !index.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let field = match field {
        "displayName" | "displayname" => "displayname",
        "parent" => "parent",
        "filename" => "filename",
        _ => return None,
    };
    Some((index, field))
}

fn is_vmware_disk_key_lower(lower: &str, value: &str) -> bool {
    let filename_key = lower.ends_with(".filename") || lower.ends_with(".diskname");
    let excluded_device = lower.contains("nvram")
        || lower.contains("floppy")
        || lower.contains("cdrom")
        || lower == "extendedconfigfile";
    (filename_key && !excluded_device && is_disk_name(value))
        || (lower.starts_with("snapshot") && lower.ends_with(".filename") && is_disk_name(value))
        || (lower.ends_with(".parentfilename") && is_disk_name(value))
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

fn push_reference(
    references: &mut Vec<DiskReference>,
    config: ParseConfig,
    reference: DiskReference,
) -> Result<(), PluginError> {
    if references.len() >= config.max_references {
        return Err(PluginError::ReferenceLimit(config.max_references));
    }
    references.push(reference);
    Ok(())
}

pub(crate) fn parse_vbox(bytes: &[u8], config: ParseConfig) -> Result<ConfigDetails, PluginError> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    reader.config_mut().check_end_names = true;
    let mut details = ConfigDetails {
        platform: "virtualbox",
        format: "virtualbox-vbox",
        ..Default::default()
    };
    let mut stack: Vec<Option<String>> = Vec::new();
    loop {
        match reader.read_event()? {
            Event::Start(event) => {
                handle_vbox_element(&event, &reader, &mut details, &mut stack, config, true)?;
            }
            Event::Empty(event) => {
                handle_vbox_element(&event, &reader, &mut details, &mut stack, config, false)?;
            }
            Event::End(event) if event.local_name().as_ref() == b"HardDisk" => {
                stack.pop();
            }
            Event::DocType(_) => {
                return Err(PluginError::MalformedConfig(
                    "DOCTYPE is not allowed in VirtualBox configuration".into(),
                ));
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if details.references.is_empty() && details.name.is_none() {
        return Err(PluginError::MalformedConfig(
            "no recognized VirtualBox machine properties".into(),
        ));
    }
    Ok(details)
}

fn handle_vbox_element(
    event: &quick_xml::events::BytesStart<'_>,
    reader: &Reader<&[u8]>,
    details: &mut ConfigDetails,
    stack: &mut Vec<Option<String>>,
    config: ParseConfig,
    has_end_tag: bool,
) -> Result<(), PluginError> {
    let name = event.local_name();
    if name.as_ref() == b"Machine" {
        for attribute in event.attributes().with_checks(true) {
            let attribute = attribute.map_err(|error| {
                PluginError::MalformedConfig(format!("invalid XML attribute: {error}"))
            })?;
            let value = attribute
                .decode_and_unescape_value(reader.decoder())
                .map_err(|error| PluginError::MalformedConfig(error.to_string()))?
                .into_owned();
            match attribute.key.local_name().as_ref() {
                b"name" => details.name = Some(value),
                b"OSType" => details.guest_os = Some(value),
                b"firmware" => details.firmware = Some(value),
                _ => {}
            }
        }
    } else if name.as_ref() == b"HardDisk" {
        let mut location = None;
        let mut declared_format = None;
        let mut uuid = None;
        for attribute in event.attributes().with_checks(true) {
            let attribute = attribute.map_err(|error| {
                PluginError::MalformedConfig(format!("invalid XML attribute: {error}"))
            })?;
            let value = attribute
                .decode_and_unescape_value(reader.decoder())
                .map_err(|error| PluginError::MalformedConfig(error.to_string()))?
                .into_owned();
            match attribute.key.local_name().as_ref() {
                b"location" => location = Some(value),
                b"format" => declared_format = Some(value.to_ascii_lowercase()),
                b"uuid" => uuid = Some(value),
                _ => {}
            }
        }
        if let Some(raw) = location {
            let parent = stack.iter().rev().find_map(Clone::clone);
            push_reference(
                &mut details.references,
                config,
                DiskReference {
                    normalized: safe_relative_reference(&raw),
                    raw,
                    relationship: if parent.is_some() {
                        "snapshot_child".into()
                    } else {
                        "configured_disk".into()
                    },
                    locator: json!({"xml_element":"HardDisk", "uuid":uuid}),
                    declared_format,
                    parent_reference: parent,
                },
            )?;
        }
        if has_end_tag {
            stack.push(uuid);
        }
    }
    Ok(())
}

pub(crate) fn parse_libvirt(
    bytes: &[u8],
    config: ParseConfig,
) -> Result<ConfigDetails, PluginError> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    reader.config_mut().check_end_names = true;
    let mut details = ConfigDetails {
        platform: "qemu-libvirt",
        format: "libvirt-domain-xml",
        ..Default::default()
    };
    let mut in_domain = false;
    let mut text_target: Option<&'static str> = None;
    let mut disk_depth = 0usize;
    let mut backing_depth = 0usize;
    let mut declared_format = None;
    loop {
        match reader.read_event()? {
            Event::Start(event) => match event.local_name().as_ref() {
                b"domain" => in_domain = true,
                b"name" if in_domain => text_target = Some("name"),
                b"type" if in_domain => text_target = Some("guest_os"),
                b"disk" if in_domain => {
                    let mut is_disk = false;
                    for attribute in event.attributes().with_checks(true) {
                        let attribute = attribute.map_err(|error| {
                            PluginError::MalformedConfig(format!("invalid XML attribute: {error}"))
                        })?;
                        if attribute.key.local_name().as_ref() == b"device" {
                            let value = attribute
                                .decode_and_unescape_value(reader.decoder())
                                .map_err(|error| PluginError::MalformedConfig(error.to_string()))?;
                            is_disk = value.as_ref() == "disk";
                        }
                    }
                    disk_depth = usize::from(is_disk);
                }
                b"backingStore" if disk_depth > 0 => backing_depth += 1,
                b"driver" if disk_depth > 0 => {
                    for attribute in event.attributes().with_checks(true) {
                        let attribute = attribute.map_err(|error| {
                            PluginError::MalformedConfig(format!("invalid XML attribute: {error}"))
                        })?;
                        if attribute.key.local_name().as_ref() == b"type" {
                            declared_format = Some(
                                attribute
                                    .decode_and_unescape_value(reader.decoder())
                                    .map_err(|error| {
                                        PluginError::MalformedConfig(error.to_string())
                                    })?
                                    .into_owned(),
                            );
                        }
                    }
                }
                b"source" if disk_depth > 0 => {
                    if let Some(raw) = xml_source_path(&event, &reader)? {
                        push_reference(
                            &mut details.references,
                            config,
                            DiskReference {
                                normalized: safe_relative_reference(&raw),
                                raw,
                                relationship: if backing_depth > 0 {
                                    "backing_store".into()
                                } else {
                                    "configured_disk".into()
                                },
                                locator: json!({"xml_element": if backing_depth > 0 {"backingStore/source"} else {"devices/disk/source"}}),
                                declared_format: declared_format.clone(),
                                parent_reference: None,
                            },
                        )?;
                    }
                }
                _ if disk_depth > 0 => disk_depth += 1,
                _ => {}
            },
            Event::Empty(event) if event.local_name().as_ref() == b"source" && disk_depth > 0 => {
                if let Some(raw) = xml_source_path(&event, &reader)? {
                    push_reference(
                        &mut details.references,
                        config,
                        DiskReference {
                            normalized: safe_relative_reference(&raw),
                            raw,
                            relationship: if backing_depth > 0 {
                                "backing_store".into()
                            } else {
                                "configured_disk".into()
                            },
                            locator: json!({"xml_element": if backing_depth > 0 {"backingStore/source"} else {"devices/disk/source"}}),
                            declared_format: declared_format.clone(),
                            parent_reference: None,
                        },
                    )?;
                }
            }
            Event::Text(text) => {
                if let Some(target) = text_target.take() {
                    let value = text
                        .decode()
                        .map_err(|error| PluginError::MalformedConfig(error.to_string()))?
                        .into_owned();
                    if target == "name" {
                        details.name = Some(value);
                    } else {
                        details.guest_os = Some(value);
                    }
                }
            }
            Event::End(event) => match event.local_name().as_ref() {
                b"disk" => {
                    disk_depth = 0;
                    backing_depth = 0;
                    declared_format = None;
                }
                b"backingStore" if backing_depth > 0 => backing_depth -= 1,
                _ if disk_depth > 1 => disk_depth -= 1,
                _ => {}
            },
            Event::DocType(_) => {
                return Err(PluginError::MalformedConfig(
                    "DOCTYPE is not allowed in libvirt configuration".into(),
                ));
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !in_domain {
        return Err(PluginError::MalformedConfig(
            "XML root is not a libvirt domain".into(),
        ));
    }
    Ok(details)
}

fn xml_source_path(
    event: &quick_xml::events::BytesStart<'_>,
    reader: &Reader<&[u8]>,
) -> Result<Option<String>, PluginError> {
    for attribute in event.attributes().with_checks(true) {
        let attribute = attribute.map_err(|error| {
            PluginError::MalformedConfig(format!("invalid XML attribute: {error}"))
        })?;
        if matches!(attribute.key.local_name().as_ref(), b"file" | b"dev") {
            return Ok(Some(
                attribute
                    .decode_and_unescape_value(reader.decoder())
                    .map_err(|error| PluginError::MalformedConfig(error.to_string()))?
                    .into_owned(),
            ));
        }
    }
    Ok(None)
}

pub(crate) fn probe_disk(path: &Path, extension: &str) -> Result<DiskDetails, PluginError> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut head = vec![0; DISK_PROBE_BYTES.min(size as usize)];
    file.read_exact(&mut head)?;
    let extension = extension.to_ascii_lowercase();
    match extension.as_str() {
        "vmdk" => probe_vmdk(&head),
        "vhd" | "avhd" => probe_vhd(&mut file, size, extension == "avhd"),
        "vhdx" | "avhdx" => Ok(DiskDetails {
            format: "microsoft-vhdx",
            signature_valid: head.starts_with(b"vhdxfile"),
            disk_role: if extension == "avhdx" {
                "snapshot"
            } else {
                "base"
            },
            warnings: (!head.starts_with(b"vhdxfile"))
                .then(|| Warning {
                    code: "SIGNATURE_MISMATCH".into(),
                    message: "VHDX extension did not have a vhdxfile signature".into(),
                })
                .into_iter()
                .collect(),
            ..Default::default()
        }),
        "qcow" | "qcow2" => probe_qcow(&head),
        "vdi" => probe_vdi(&head),
        _ => Err(PluginError::UnsupportedInput(extension)),
    }
}

fn probe_vmdk(head: &[u8]) -> Result<DiskDetails, PluginError> {
    if head.starts_with(b"KDMV") {
        let version = le_u32(head, 4);
        let sectors = le_u64(head, 12);
        return Ok(DiskDetails {
            format: "vmware-vmdk-sparse",
            signature_valid: true,
            virtual_size: sectors.and_then(|v| v.checked_mul(512)),
            version,
            disk_role: "extent",
            ..Default::default()
        });
    }
    let text = std::str::from_utf8(head).map_err(|_| {
        PluginError::MalformedConfig("VMDK has neither sparse signature nor text descriptor".into())
    })?;
    if !text.contains("Disk DescriptorFile") && !text.contains("createType") {
        return Ok(DiskDetails {
            format: "vmware-vmdk",
            signature_valid: false,
            disk_role: "unknown",
            warnings: vec![Warning {
                code: "SIGNATURE_MISMATCH".into(),
                message: "VMDK extension did not contain a recognized sparse header or descriptor"
                    .into(),
            }],
            ..Default::default()
        });
    }
    let mut references = Vec::new();
    let mut sectors = 0u64;
    for (line_index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.strip_prefix("parentFileNameHint=") {
            let raw = unquote(value.trim()).to_string();
            references.push(DiskReference {
                normalized: safe_relative_reference(&raw),
                raw,
                relationship: "snapshot_parent".into(),
                locator: json!({"line":line_index + 1,"key":"parentFileNameHint"}),
                declared_format: Some("vmdk".into()),
                parent_reference: None,
            });
        } else if matches!(
            trimmed.split_whitespace().next(),
            Some("RW" | "RDONLY" | "NOACCESS")
        ) {
            let fields: Vec<_> = trimmed.split_whitespace().collect();
            if let Some(value) = fields.get(1).and_then(|v| v.parse::<u64>().ok()) {
                sectors = sectors.saturating_add(value);
            }
            if let Some(start) = trimmed.find('"') {
                if let Some(end) = trimmed[start + 1..].find('"') {
                    let raw = trimmed[start + 1..start + 1 + end].to_string();
                    references.push(DiskReference {
                        normalized: safe_relative_reference(&raw),
                        raw,
                        relationship: "descriptor_extent".into(),
                        locator: json!({"line":line_index + 1,"extent_access":fields.first()}),
                        declared_format: Some("vmdk".into()),
                        parent_reference: None,
                    });
                }
            }
        }
    }
    Ok(DiskDetails {
        format: "vmware-vmdk-descriptor",
        signature_valid: true,
        virtual_size: sectors.checked_mul(512),
        disk_role: "descriptor",
        references,
        ..Default::default()
    })
}

fn probe_vhd(file: &mut File, size: u64, snapshot: bool) -> Result<DiskDetails, PluginError> {
    let mut footer = [0u8; 512];
    if size >= 512 {
        file.seek(SeekFrom::End(-512))?;
        file.read_exact(&mut footer)?;
    }
    let valid = footer.starts_with(b"conectix");
    Ok(DiskDetails {
        format: "microsoft-vhd",
        signature_valid: valid,
        virtual_size: valid.then(|| be_u64(&footer, 48)).flatten(),
        disk_role: if snapshot { "snapshot" } else { "base" },
        warnings: (!valid)
            .then(|| Warning {
                code: "SIGNATURE_MISMATCH".into(),
                message: "VHD extension did not have a valid footer cookie".into(),
            })
            .into_iter()
            .collect(),
        ..Default::default()
    })
}

fn probe_qcow(head: &[u8]) -> Result<DiskDetails, PluginError> {
    let valid = head.starts_with(&[b'Q', b'F', b'I', 0xfb]);
    let version = valid.then(|| be_u32(head, 4)).flatten();
    let virtual_size = match version {
        Some(2 | 3) => be_u64(head, 24),
        _ => None,
    };
    let mut references = Vec::new();
    let mut warnings = Vec::new();
    let mut has_backing_store = false;
    if matches!(version, Some(2 | 3)) {
        if let (Some(offset), Some(length)) = (be_u64(head, 8), be_u32(head, 16)) {
            has_backing_store = length > 0;
            let start = usize::try_from(offset).ok();
            let end = start.and_then(|start| start.checked_add(length as usize));
            if let (Some(start), Some(end)) = (start, end) {
                if length > 0 && end <= head.len() {
                    let raw = String::from_utf8_lossy(&head[start..end]).into_owned();
                    references.push(DiskReference {
                        normalized: safe_relative_reference(&raw),
                        raw,
                        relationship: "backing_store".into(),
                        locator: json!({"header_offset":offset,"length":length}),
                        declared_format: None,
                        parent_reference: None,
                    });
                } else if length > 0 {
                    warnings.push(Warning {
                        code: "BACKING_REFERENCE_OUTSIDE_PROBE".into(),
                        message: "QCOW declares a backing filename outside the bounded 64 KiB header probe; the disk is marked as a snapshot but the filename was not read".into(),
                    });
                }
            }
        }
    }
    if !valid {
        warnings.push(Warning {
            code: "SIGNATURE_MISMATCH".into(),
            message: "QCOW extension did not have a QFI signature".into(),
        });
    }
    Ok(DiskDetails {
        format: "qemu-qcow",
        signature_valid: valid,
        virtual_size,
        version,
        disk_role: if has_backing_store {
            "snapshot"
        } else {
            "base"
        },
        references,
        warnings,
    })
}

fn probe_vdi(head: &[u8]) -> Result<DiskDetails, PluginError> {
    let signature = le_u32(head, 64);
    let valid = signature == Some(0xbeda_107f);
    Ok(DiskDetails {
        format: "virtualbox-vdi",
        signature_valid: valid,
        virtual_size: valid.then(|| le_u64(head, 368)).flatten(),
        version: valid.then(|| le_u32(head, 68)).flatten(),
        disk_role: "base",
        warnings: (!valid)
            .then(|| Warning {
                code: "SIGNATURE_MISMATCH".into(),
                message: "VDI extension did not have the VirtualBox disk signature".into(),
            })
            .into_iter()
            .collect(),
        ..Default::default()
    })
}

pub(crate) fn is_disk_name(name: &str) -> bool {
    name.rsplit('.').next().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("vmdk")
            || ext.eq_ignore_ascii_case("vhd")
            || ext.eq_ignore_ascii_case("vhdx")
            || ext.eq_ignore_ascii_case("avhd")
            || ext.eq_ignore_ascii_case("avhdx")
            || ext.eq_ignore_ascii_case("vdi")
            || ext.eq_ignore_ascii_case("qcow")
            || ext.eq_ignore_ascii_case("qcow2")
    })
}

pub(crate) fn format_from_name(name: &str) -> Option<String> {
    let ext = name.rsplit('.').next()?;
    if ext.eq_ignore_ascii_case("vmdk") {
        Some("vmdk".into())
    } else if ext.eq_ignore_ascii_case("vhd") {
        Some("vhd".into())
    } else if ext.eq_ignore_ascii_case("vhdx") {
        Some("vhdx".into())
    } else if ext.eq_ignore_ascii_case("avhd") {
        Some("avhd".into())
    } else if ext.eq_ignore_ascii_case("avhdx") {
        Some("avhdx".into())
    } else if ext.eq_ignore_ascii_case("vdi") {
        Some("vdi".into())
    } else if ext.eq_ignore_ascii_case("qcow") {
        Some("qcow".into())
    } else if ext.eq_ignore_ascii_case("qcow2") {
        Some("qcow2".into())
    } else {
        None
    }
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn be_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_be_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}
