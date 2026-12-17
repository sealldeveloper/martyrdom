use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::AtomicBool,
};

use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::ParserIterator,
    parser_builder::ParserBuilder,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, PluginError, provenance},
    parser::{ParsedInput, UsbIdentity, check_cancelled, normalize_match_key},
    time::{filetime_json, filetime_to_rfc3339, unix_seconds_json},
};

#[derive(Debug, Clone)]
struct RegValue {
    name: String,
    lower_name: String,
    content: CellValue,
    data_type_raw: u32,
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
struct InterfaceCandidate {
    guid: String,
    connection: Option<KeySnapshot>,
    tcpip: Option<KeySnapshot>,
    network_card: Option<KeySnapshot>,
}

pub fn parse_registry_hive(
    input: &InputMessage,
    hive: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedInput, PluginError> {
    let mut builder = ParserBuilder::from_path(input.staged_path.clone());
    for companion in transaction_logs(input) {
        builder.with_transaction_log(companion.clone());
    }
    builder.recover_deleted(false);
    let registry = builder
        .build()
        .map_err(|error| PluginError::Registry(error.to_string()))?;
    let mut parsed = ParsedInput::default();
    let mut keys = Vec::new();
    let mut selected_control_set = None;

    for key in ParserIterator::new(&registry) {
        check_cancelled(cancelled)?;
        if parsed.records_seen >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        parsed.records_seen += 1;
        let path = clean_key_path(&key);
        let lower_path = path.to_ascii_lowercase();
        let is_select = hive == "system" && is_select_key(&lower_path);
        let is_relevant = relevant_key(hive, &lower_path);
        if !is_select && !is_relevant {
            continue;
        }
        let snapshot = snapshot_key_with_path(&key, path, lower_path);
        if is_select {
            selected_control_set = snapshot
                .value("Current")
                .and_then(cell_u64)
                .map(|value| value as u32);
        }
        if is_relevant {
            keys.push(snapshot);
        }
    }

    match hive {
        "system" => parse_system(
            input,
            keys,
            selected_control_set,
            config,
            cancelled,
            &mut parsed,
        )?,
        "software" => parse_software(input, keys, config, cancelled, &mut parsed)?,
        "ntuser.dat" => parse_ntuser(input, keys, config, cancelled, &mut parsed)?,
        _ => return Err(PluginError::UnsupportedInput(hive.into())),
    }
    if parsed.artifacts.is_empty() {
        parsed.warnings.push(crate::model::Warning {
            code: "NO_SUPPORTED_DEVICE_ARTIFACTS".into(),
            message: format!(
                "{hive} parsed successfully but contained no supported device or network records"
            ),
        });
    }
    Ok(parsed)
}

fn parse_system(
    input: &InputMessage,
    keys: Vec<KeySnapshot>,
    selected: Option<u32>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    let available = keys
        .iter()
        .filter_map(|key| control_set_number(&key.lower_path))
        .collect::<BTreeSet<_>>();
    let active = selected
        .filter(|value| available.contains(value))
        .or_else(|| available.iter().next().copied());
    if selected.is_none() && active.is_some() {
        parsed.warnings.push(crate::model::Warning {
            code: "CONTROL_SET_FALLBACK".into(),
            message: format!(
                "SYSTEM\\Select\\Current was unavailable; parsing ControlSet{:03}",
                active.unwrap_or_default()
            ),
        });
    }

    let mut interfaces: BTreeMap<String, InterfaceCandidate> = BTreeMap::new();
    for key in &keys {
        check_cancelled(cancelled)?;
        if is_mounted_devices(&key.lower_path) {
            parse_mounted_devices(input, key, config, parsed)?;
            continue;
        }
        let Some(active) = active else { continue };
        if control_set_number(&key.lower_path) != Some(active) {
            continue;
        }
        if usb_instance_parts(&key.path, &key.lower_path).is_some() {
            parse_usbstor(input, key, config, parsed)?;
        } else if device_interface_instance(&key.path, &key.lower_path).is_some() {
            parse_device_interface(input, key, config, parsed)?;
        } else if bluetooth_address(&key.path, &key.lower_path).is_some() {
            parse_bluetooth(input, key, config, parsed)?;
        }
        if let Some(guid) = connection_guid(&key.path, &key.lower_path) {
            interfaces
                .entry(guid.clone())
                .or_insert_with(|| InterfaceCandidate {
                    guid,
                    ..InterfaceCandidate::default()
                })
                .connection = Some(key.clone());
        }
        if let Some(guid) = tcpip_interface_guid(&key.path, &key.lower_path) {
            interfaces
                .entry(guid.clone())
                .or_insert_with(|| InterfaceCandidate {
                    guid,
                    ..InterfaceCandidate::default()
                })
                .tcpip = Some(key.clone());
        }
    }
    for candidate in interfaces.into_values() {
        parse_network_interface(input, &candidate, config, parsed)?;
    }
    Ok(())
}

fn parse_software(
    input: &InputMessage,
    keys: Vec<KeySnapshot>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    for key in keys {
        check_cancelled(cancelled)?;
        let Some(card_number) = network_card_number(&key.path, &key.lower_path) else {
            continue;
        };
        let service_name = key.value("ServiceName").and_then(cell_string);
        let description = key.value("Description").and_then(cell_string);
        if service_name.is_none() && description.is_none() {
            continue;
        }
        let guid = service_name
            .clone()
            .unwrap_or_else(|| format!("network-card-{card_number}"));
        let candidate = InterfaceCandidate {
            guid,
            network_card: Some(key),
            ..InterfaceCandidate::default()
        };
        parse_network_interface(input, &candidate, config, parsed)?;
    }
    Ok(())
}

fn parse_ntuser(
    input: &InputMessage,
    keys: Vec<KeySnapshot>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    for key in keys {
        check_cancelled(cancelled)?;
        if let Some(drive) = mapped_drive_letter(&key.path, &key.lower_path) {
            parse_mapped_drive(input, &key, &drive, config, parsed)?;
        } else if let Some(remote) = mountpoints_share(&key.path, &key.lower_path) {
            parse_mountpoint_share(input, &key, &remote, config, parsed)?;
        }
    }
    Ok(())
}

fn parse_mounted_devices(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    for value in &key.values {
        if value.name.is_empty() {
            continue;
        }
        let CellValue::Binary(data) = &value.content else {
            continue;
        };
        let mut attributes = Map::new();
        attributes.insert("platform".into(), Value::String("windows".into()));
        attributes.insert(
            "evidence_kind".into(),
            Value::String("mounted_devices_registry".into()),
        );
        attributes.insert("mount_name".into(), Value::String(value.name.clone()));
        attributes.insert("hive".into(), Value::String("SYSTEM".into()));
        attributes.insert("registry_key".into(), Value::String(key.path.clone()));
        attributes.insert("registry_value".into(), Value::String(value.name.clone()));
        if let Some(drive) = value.name.strip_prefix(r"\DosDevices\") {
            attributes.insert("mount_point".into(), Value::String(drive.into()));
        }
        if let Some(volume) = volume_guid(&value.name) {
            attributes.insert("volume_guid".into(), Value::String(volume));
        }
        if data.len() == 12 {
            attributes.insert("disk_signature_hex".into(), Value::String(hex(&data[..4])));
            attributes.insert(
                "partition_offset_bytes".into(),
                Value::String(u64::from_le_bytes(data[4..12].try_into().unwrap()).to_string()),
            );
            attributes.insert(
                "target_encoding".into(),
                Value::String("mbr-signature-and-offset".into()),
            );
        } else if let Some(target) = decode_device_path_utf16(data, config.max_text_bytes) {
            attributes.insert("target_raw".into(), Value::String(target.clone()));
            attributes.insert("target_encoding".into(), Value::String("utf-16le".into()));
            if let Some(volume) = volume_guid(&target) {
                attributes.insert("target_volume_guid".into(), Value::String(volume));
            }
        } else {
            attributes.insert(
                "target_encoding".into(),
                Value::String("opaque-binary".into()),
            );
            attributes.insert(
                "target_length".into(),
                Value::String(data.len().to_string()),
            );
        }
        add_key_timestamp(&mut attributes, "registry_key_last_write", "SYSTEM", key);
        attributes.insert(
            "timestamp_scope".into(),
            Value::String("MountedDevices key last-write; not an individual mount time".into()),
        );
        attributes.insert(
            "field_provenance".into(),
            json!({
                "mount_name":reg_source("SYSTEM",key,Some(value)),
                "target":reg_source("SYSTEM",key,Some(value)),
                "registry_key_last_write":reg_source("SYSTEM",key,None)
            }),
        );
        let mut prov = registry_provenance(input, "SYSTEM", key, Some(value), "mounted-devices/v1");
        prov.byte_length = Some(value.length);
        parsed.push(
            &input.input_id,
            Artifact {
                artifact_type: "os.volume_mount".into(),
                category: "data".into(),
                timestamp: filetime_to_rfc3339(key.last_write_raw),
                attributes,
                provenance: prov,
                sensitivity: "private".into(),
            },
            config,
        )?;
    }
    Ok(())
}

fn parse_usbstor(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    let Some((device_class, instance)) = usb_instance_parts(&key.path, &key.lower_path) else {
        return Ok(());
    };
    let full_instance = format!(r"USBSTOR\{device_class}\{instance}");
    let device_id = format!("windows:usbstor:{}", stable_token(&full_instance));
    let mut attributes = Map::new();
    attributes.insert("id".into(), Value::String(device_id.clone()));
    attributes.insert("device_id".into(), Value::String(device_id.clone()));
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert(
        "device_type".into(),
        Value::String("usb_mass_storage".into()),
    );
    attributes.insert(
        "evidence_kind".into(),
        Value::String("usbstor_registry".into()),
    );
    // Compatibility fields used by the existing recent-activity artifact.
    attributes.insert("device_class".into(), Value::String(device_class.clone()));
    attributes.insert("device_instance_id".into(), Value::String(instance.clone()));
    attributes.insert(
        "full_device_instance_id".into(),
        Value::String(full_instance.clone()),
    );
    attributes.insert("hive".into(), Value::String("SYSTEM".into()));
    attributes.insert("registry_key".into(), Value::String(key.path.clone()));
    let mut fields = Map::new();
    fields.insert("device_class".into(), reg_source("SYSTEM", key, None));
    fields.insert("device_instance_id".into(), reg_source("SYSTEM", key, None));
    for (source, role) in [
        ("FriendlyName", "friendly_name"),
        ("DeviceDesc", "device_description"),
        ("Mfg", "manufacturer"),
        ("Service", "service"),
        ("ClassGUID", "class_guid"),
        ("ParentIdPrefix", "parent_id_prefix"),
        ("ContainerID", "container_id"),
        ("LocationInformation", "location_information"),
    ] {
        if let Some(value) = key.value(source) {
            if let Some(text) = cell_string(value) {
                attributes.insert(role.into(), Value::String(text));
                fields.insert(role.into(), reg_source("SYSTEM", key, Some(value)));
            }
        }
    }
    for (source, role) in [
        ("HardwareID", "hardware_ids"),
        ("CompatibleIDs", "compatible_ids"),
    ] {
        if let Some(value) = key.value(source) {
            if let Some(strings) = cell_strings(value, config.max_text_bytes) {
                attributes.insert(role.into(), serde_json::to_value(strings)?);
                fields.insert(role.into(), reg_source("SYSTEM", key, Some(value)));
            }
        }
    }
    for (role, value) in device_class_fields(&device_class) {
        attributes.insert(role.into(), Value::String(value));
    }
    attributes.insert("serial_number_raw".into(), Value::String(instance.clone()));
    attributes.insert(
        "serial_interpretation".into(),
        Value::String("USBSTOR instance component; may include Windows instance suffixes".into()),
    );
    add_key_timestamp(&mut attributes, "registry_key_last_write", "SYSTEM", key);
    attributes.insert(
        "timestamp_scope".into(),
        Value::String(
            "USBSTOR device-instance key last-write; connection time is not asserted".into(),
        ),
    );
    fields.insert(
        "registry_key_last_write".into(),
        reg_source("SYSTEM", key, None),
    );
    attributes.insert("field_provenance".into(), Value::Object(fields));
    let mut prov = registry_provenance(input, "SYSTEM", key, None, "usbstor-device-instance/v1");
    prov.byte_length = None;
    parsed.push(
        &input.input_id,
        Artifact {
            artifact_type: "os.usb_device".into(),
            category: "data".into(),
            timestamp: filetime_to_rfc3339(key.last_write_raw),
            attributes,
            provenance: prov,
            sensitivity: "private".into(),
        },
        config,
    )?;
    parsed.usb_identities.push(UsbIdentity {
        match_key: normalize_match_key(&full_instance),
        device_id,
    });
    Ok(())
}

fn parse_device_interface(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    let Some(interface_path) = device_interface_instance(&key.path, &key.lower_path) else {
        return Ok(());
    };
    let mut attributes = Map::new();
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert(
        "connection_kind".into(),
        Value::String("device_interface_registration".into()),
    );
    attributes.insert(
        "device_interface_path".into(),
        Value::String(interface_path),
    );
    attributes.insert("hive".into(), Value::String("SYSTEM".into()));
    attributes.insert("registry_key".into(), Value::String(key.path.clone()));
    add_key_timestamp(&mut attributes, "registry_key_last_write", "SYSTEM", key);
    attributes.insert(
        "timestamp_scope".into(),
        Value::String(
            "DeviceClasses interface key last-write; physical attachment time is not asserted"
                .into(),
        ),
    );
    attributes.insert(
        "field_provenance".into(),
        json!({"device_interface_path":reg_source("SYSTEM",key,None),"registry_key_last_write":reg_source("SYSTEM",key,None)}),
    );
    parsed.push(
        &input.input_id,
        Artifact {
            artifact_type: "os.device_connection".into(),
            category: "data".into(),
            timestamp: filetime_to_rfc3339(key.last_write_raw),
            attributes,
            provenance: registry_provenance(input, "SYSTEM", key, None, "device-classes/v1"),
            sensitivity: "private".into(),
        },
        config,
    )
}

fn parse_bluetooth(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    let Some(address_raw) = bluetooth_address(&key.path, &key.lower_path) else {
        return Ok(());
    };
    let address = format_bluetooth_address(&address_raw).unwrap_or_else(|| address_raw.clone());
    let device_id = format!("windows:bluetooth:{}", stable_token(&address_raw));
    let mut attributes = Map::new();
    attributes.insert("id".into(), Value::String(device_id.clone()));
    attributes.insert("device_id".into(), Value::String(device_id.clone()));
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert("device_type".into(), Value::String("bluetooth".into()));
    attributes.insert(
        "evidence_kind".into(),
        Value::String("bthport_paired_device".into()),
    );
    attributes.insert("paired".into(), Value::Bool(true));
    attributes.insert("address".into(), Value::String(address));
    attributes.insert("address_raw".into(), Value::String(address_raw));
    attributes.insert("hive".into(), Value::String("SYSTEM".into()));
    attributes.insert("registry_key".into(), Value::String(key.path.clone()));
    let mut fields = Map::new();
    fields.insert("address".into(), reg_source("SYSTEM", key, None));
    for (source, role) in [("Name", "name"), ("Class", "class_raw")] {
        if let Some(value) = key.value(source) {
            if let Some(text) = cell_string_or_utf16(value, config.max_text_bytes) {
                attributes.insert(role.into(), Value::String(text));
                fields.insert(role.into(), reg_source("SYSTEM", key, Some(value)));
            }
        }
    }
    let last_connected = key.value("LastConnected").and_then(cell_u64_or_binary);
    if let Some(raw) = last_connected {
        let mut timestamps = timestamp_map(&attributes);
        timestamps.insert(
            "last_connected".into(),
            filetime_json(raw, format!("SYSTEM\\{} value LastConnected", key.path)),
        );
        attributes.insert("timestamps".into(), Value::Object(timestamps));
        fields.insert(
            "last_connected".into(),
            reg_source("SYSTEM", key, key.value("LastConnected")),
        );
    }
    add_key_timestamp(&mut attributes, "registry_key_last_write", "SYSTEM", key);
    fields.insert(
        "registry_key_last_write".into(),
        reg_source("SYSTEM", key, None),
    );
    attributes.insert("field_provenance".into(), Value::Object(fields));
    parsed.push(
        &input.input_id,
        Artifact {
            artifact_type: "os.device".into(),
            category: "data".into(),
            timestamp: last_connected
                .and_then(filetime_to_rfc3339)
                .or_else(|| filetime_to_rfc3339(key.last_write_raw)),
            attributes,
            provenance: registry_provenance(input, "SYSTEM", key, None, "bthport-paired-device/v1"),
            sensitivity: "private".into(),
        },
        config,
    )?;
    if let Some(raw) = last_connected {
        let mut connection = Map::new();
        connection.insert("platform".into(), Value::String("windows".into()));
        connection.insert(
            "connection_kind".into(),
            Value::String("bluetooth_last_connected".into()),
        );
        connection.insert("related_device_id".into(), Value::String(device_id));
        connection.insert(
            "timestamps".into(),
            json!({"last_connected":filetime_json(raw,format!("SYSTEM\\{} value LastConnected",key.path))}),
        );
        connection.insert(
            "field_provenance".into(),
            json!({"last_connected":reg_source("SYSTEM",key,key.value("LastConnected"))}),
        );
        parsed.push(
            &input.input_id,
            Artifact {
                artifact_type: "os.device_connection".into(),
                category: "data".into(),
                timestamp: filetime_to_rfc3339(raw),
                attributes: connection,
                provenance: registry_provenance(
                    input,
                    "SYSTEM",
                    key,
                    key.value("LastConnected"),
                    "bthport-last-connected/v1",
                ),
                sensitivity: "private".into(),
            },
            config,
        )?;
    }
    Ok(())
}

fn parse_network_interface(
    input: &InputMessage,
    candidate: &InterfaceCandidate,
    config: ParseConfig,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    let Some(primary) = candidate
        .connection
        .as_ref()
        .or(candidate.tcpip.as_ref())
        .or(candidate.network_card.as_ref())
    else {
        return Ok(());
    };
    let mut attributes = Map::new();
    attributes.insert(
        "id".into(),
        Value::String(format!(
            "windows:network-interface:{}",
            stable_token(&candidate.guid)
        )),
    );
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert(
        "interface_guid".into(),
        Value::String(candidate.guid.clone()),
    );
    attributes.insert(
        "interface_kind".into(),
        Value::String("windows_network_adapter".into()),
    );
    let mut fields = Map::new();
    if let Some(key) = &candidate.connection {
        for (source, role) in [
            ("Name", "name"),
            ("PnpInstanceID", "pnp_instance_id"),
            ("DeviceName", "device_name"),
        ] {
            add_reg_string(&mut attributes, &mut fields, "SYSTEM", key, source, role);
        }
        for (source, role) in [
            ("MediaSubType", "media_subtype_raw"),
            ("ShowIcon", "show_icon_raw"),
        ] {
            add_reg_u64(&mut attributes, &mut fields, "SYSTEM", key, source, role);
        }
        add_key_timestamp(&mut attributes, "connection_key_last_write", "SYSTEM", key);
        fields.insert(
            "connection_key_last_write".into(),
            reg_source("SYSTEM", key, None),
        );
    }
    if let Some(key) = &candidate.tcpip {
        // Interpret only a real REG_DWORD, never a string/QWORD/binary coercion.
        // Unknown numeric states remain raw evidence, not a fabricated boolean.
        if let Some(value) = key.value("EnableDHCP") {
            if let (4, 4, CellValue::U32(raw)) = (value.data_type_raw, value.length, &value.content)
            {
                attributes.insert("dhcp_enabled_raw".into(), Value::String(raw.to_string()));
                fields.insert(
                    "dhcp_enabled_raw".into(),
                    reg_source("SYSTEM", key, Some(value)),
                );
                if *raw <= 1 {
                    attributes.insert("dhcp_enabled".into(), Value::Bool(*raw == 1));
                    fields.insert(
                        "dhcp_enabled".into(),
                        reg_source("SYSTEM", key, Some(value)),
                    );
                }
            }
        }
        if let Some(value) = key.value("DhcpSubnetMask") {
            // Reuse the bounded string/list projection, but do not let its
            // general-purpose numeric/binary fallback invent a subnet mask.
            if matches!(
                (value.data_type_raw, &value.content),
                (1, CellValue::String(_)) | (7, CellValue::MultiString(_))
            ) {
                add_reg_string_or_list(
                    &mut attributes,
                    &mut fields,
                    "SYSTEM",
                    key,
                    "DhcpSubnetMask",
                    "dhcp_subnet_mask",
                    config.max_text_bytes,
                );
            }
        }
        for (source, role) in [
            ("DhcpIPAddress", "dhcp_ip_address"),
            ("DhcpServer", "dhcp_server"),
            ("NameServer", "name_servers"),
            ("DhcpNameServer", "dhcp_name_servers"),
            ("Domain", "domain"),
            ("DhcpDomain", "dhcp_domain"),
        ] {
            add_reg_string_or_list(
                &mut attributes,
                &mut fields,
                "SYSTEM",
                key,
                source,
                role,
                config.max_text_bytes,
            );
        }
        for (source, role) in [
            ("IPAddress", "ip_addresses"),
            ("DefaultGateway", "default_gateways"),
            ("DhcpDefaultGateway", "dhcp_default_gateways"),
        ] {
            add_reg_string_or_list(
                &mut attributes,
                &mut fields,
                "SYSTEM",
                key,
                source,
                role,
                config.max_text_bytes,
            );
        }
        let mut timestamps = timestamp_map(&attributes);
        for (source, role) in [
            ("LeaseObtainedTime", "dhcp_lease_obtained"),
            ("LeaseTerminatesTime", "dhcp_lease_expires"),
        ] {
            if let Some(value) = key.value(source) {
                if let Some(raw) = cell_u64(value) {
                    timestamps.insert(
                        role.into(),
                        unix_seconds_json(raw, format!("SYSTEM\\{} value {source}", key.path)),
                    );
                    fields.insert(role.into(), reg_source("SYSTEM", key, Some(value)));
                }
            }
        }
        timestamps.insert(
            "tcpip_key_last_write".into(),
            filetime_json(
                key.last_write_raw,
                format!("SYSTEM\\{} key last-write", key.path),
            ),
        );
        attributes.insert("timestamps".into(), Value::Object(timestamps));
        fields.insert(
            "tcpip_key_last_write".into(),
            reg_source("SYSTEM", key, None),
        );
    }
    if let Some(key) = &candidate.network_card {
        for (source, role) in [
            ("Description", "description"),
            ("ServiceName", "service_name"),
        ] {
            add_reg_string(&mut attributes, &mut fields, "SOFTWARE", key, source, role);
        }
        add_key_timestamp(
            &mut attributes,
            "network_card_key_last_write",
            "SOFTWARE",
            key,
        );
        fields.insert(
            "network_card_key_last_write".into(),
            reg_source("SOFTWARE", key, None),
        );
    }
    attributes.insert("field_provenance".into(), Value::Object(fields));
    attributes.insert(
        "timestamp_scope".into(),
        Value::String(
            "configuration and DHCP lease metadata; no packet-level activity is asserted".into(),
        ),
    );
    let top_raw = candidate
        .connection
        .iter()
        .chain(candidate.tcpip.iter())
        .chain(candidate.network_card.iter())
        .map(|key| key.last_write_raw)
        .max();
    parsed.push(
        &input.input_id,
        Artifact {
            artifact_type: "network.interface".into(),
            category: "data".into(),
            timestamp: top_raw.and_then(filetime_to_rfc3339),
            attributes,
            provenance: registry_provenance(
                input,
                if candidate.network_card.is_some()
                    && candidate.connection.is_none()
                    && candidate.tcpip.is_none()
                {
                    "SOFTWARE"
                } else {
                    "SYSTEM"
                },
                primary,
                None,
                "windows-network-interface/v1",
            ),
            sensitivity: "private".into(),
        },
        config,
    )
}

fn parse_mapped_drive(
    input: &InputMessage,
    key: &KeySnapshot,
    drive: &str,
    config: ParseConfig,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    let Some(remote) = key.value("RemotePath").and_then(cell_string) else {
        return Ok(());
    };
    let mut attributes = Map::new();
    attributes.insert(
        "id".into(),
        Value::String(format!(
            "windows:network-share:{}",
            stable_token(&format!("{drive}:{remote}"))
        )),
    );
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert(
        "evidence_kind".into(),
        Value::String("mapped_drive_registry".into()),
    );
    attributes.insert("drive_letter".into(), Value::String(drive.into()));
    attributes.insert("remote_path".into(), Value::String(remote));
    attributes.insert("hive".into(), Value::String("NTUSER.DAT".into()));
    attributes.insert("registry_key".into(), Value::String(key.path.clone()));
    add_profile_context(input, &mut attributes);
    let mut fields = Map::new();
    fields.insert(
        "remote_path".into(),
        reg_source("NTUSER.DAT", key, key.value("RemotePath")),
    );
    for (source, role) in [("UserName", "username"), ("ProviderName", "provider_name")] {
        add_reg_string(
            &mut attributes,
            &mut fields,
            "NTUSER.DAT",
            key,
            source,
            role,
        );
    }
    for (source, role) in [
        ("ConnectionType", "connection_type_raw"),
        ("DeferFlags", "defer_flags_raw"),
    ] {
        add_reg_u64(
            &mut attributes,
            &mut fields,
            "NTUSER.DAT",
            key,
            source,
            role,
        );
    }
    add_key_timestamp(
        &mut attributes,
        "registry_key_last_write",
        "NTUSER.DAT",
        key,
    );
    fields.insert(
        "registry_key_last_write".into(),
        reg_source("NTUSER.DAT", key, None),
    );
    attributes.insert("field_provenance".into(), Value::Object(fields));
    attributes.insert(
        "timestamp_scope".into(),
        Value::String(
            "mapped-drive registry key last-write; connection time is not asserted".into(),
        ),
    );
    parsed.push(
        &input.input_id,
        Artifact {
            artifact_type: "network.share".into(),
            category: "data".into(),
            timestamp: filetime_to_rfc3339(key.last_write_raw),
            attributes,
            provenance: registry_provenance(
                input,
                "NTUSER.DAT",
                key,
                key.value("RemotePath"),
                "mapped-drive/v1",
            ),
            sensitivity: "private".into(),
        },
        config,
    )
}

fn parse_mountpoint_share(
    input: &InputMessage,
    key: &KeySnapshot,
    remote: &str,
    config: ParseConfig,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    attributes.insert(
        "id".into(),
        Value::String(format!("windows:network-share:{}", stable_token(remote))),
    );
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert(
        "evidence_kind".into(),
        Value::String("explorer_mountpoints2".into()),
    );
    attributes.insert("remote_path".into(), Value::String(remote.into()));
    attributes.insert("hive".into(), Value::String("NTUSER.DAT".into()));
    attributes.insert("registry_key".into(), Value::String(key.path.clone()));
    add_profile_context(input, &mut attributes);
    add_key_timestamp(
        &mut attributes,
        "registry_key_last_write",
        "NTUSER.DAT",
        key,
    );
    attributes.insert(
        "timestamp_scope".into(),
        Value::String("Explorer MountPoints2 key last-write; access time is not asserted".into()),
    );
    attributes.insert(
        "field_provenance".into(),
        json!({"remote_path":reg_source("NTUSER.DAT",key,None),"registry_key_last_write":reg_source("NTUSER.DAT",key,None)}),
    );
    parsed.push(
        &input.input_id,
        Artifact {
            artifact_type: "network.share".into(),
            category: "data".into(),
            timestamp: filetime_to_rfc3339(key.last_write_raw),
            attributes,
            provenance: registry_provenance(
                input,
                "NTUSER.DAT",
                key,
                None,
                "mountpoints2-share/v1",
            ),
            sensitivity: "private".into(),
        },
        config,
    )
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
                // Raw size includes terminators and masks only the inline-data
                // flag; decoded content length is not exact registry provenance.
                length: u64::from(value.detail.data_size_raw() & 0x7fff_ffff),
                name,
                content,
                data_type_raw: value.detail.data_type_raw(),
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

fn relevant_key(hive: &str, lower: &str) -> bool {
    match hive {
        "system" => {
            is_mounted_devices(lower)
                || lower.contains(r"\enum\usbstor\")
                || lower.contains(r"\control\deviceclasses\")
                || lower.contains(r"\services\bthport\parameters\devices\")
                || lower.contains(r"\control\network\")
                || lower.contains(r"\services\tcpip\parameters\interfaces\")
        }
        "software" => lower.contains(r"microsoft\windows nt\currentversion\networkcards\"),
        "ntuser.dat" => {
            lower.contains(r"\network\")
                || lower
                    .contains(r"software\microsoft\windows\currentversion\explorer\mountpoints2\")
        }
        _ => false,
    }
}

fn is_select_key(lower: &str) -> bool {
    lower == "select" || lower.ends_with(r"\select")
}

fn is_mounted_devices(lower: &str) -> bool {
    lower == "mounteddevices" || lower.ends_with(r"\mounteddevices")
}

fn control_set_number(lower: &str) -> Option<u32> {
    let position = lower.find("controlset")? + "controlset".len();
    lower.get(position..position + 3)?.parse().ok()
}

fn usb_instance_parts(path: &str, lower: &str) -> Option<(String, String)> {
    let marker = r"\enum\usbstor\";
    let position = lower.find(marker)? + marker.len();
    let tail = path.get(position..)?;
    let parts = tail.split('\\').collect::<Vec<_>>();
    if parts.len() != 2 || parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    Some((parts[0].into(), parts[1].into()))
}

fn device_interface_instance(path: &str, lower: &str) -> Option<String> {
    let marker = r"\control\deviceclasses\";
    let position = lower.find(marker)? + marker.len();
    let tail = path.get(position..)?;
    let parts = tail.split('\\').collect::<Vec<_>>();
    if parts.len() != 2 || !parts[1].to_ascii_lowercase().contains("usbstor#") {
        return None;
    }
    Some(parts[1].into())
}

fn bluetooth_address(path: &str, lower: &str) -> Option<String> {
    let marker = r"\services\bthport\parameters\devices\";
    let position = lower.find(marker)? + marker.len();
    let tail = path.get(position..)?;
    (!tail.is_empty() && !tail.contains('\\')).then(|| tail.to_owned())
}

fn connection_guid(path: &str, lower: &str) -> Option<String> {
    let marker = r"\control\network\";
    let position = lower.find(marker)? + marker.len();
    let tail = path.get(position..)?;
    let parts = tail.split('\\').collect::<Vec<_>>();
    (parts.len() == 3 && parts[2].eq_ignore_ascii_case("connection")).then(|| parts[1].to_owned())
}

fn tcpip_interface_guid(path: &str, lower: &str) -> Option<String> {
    let marker = r"\services\tcpip\parameters\interfaces\";
    let position = lower.find(marker)? + marker.len();
    let tail = path.get(position..)?;
    (!tail.is_empty() && !tail.contains('\\')).then(|| tail.to_owned())
}

fn network_card_number(path: &str, lower: &str) -> Option<String> {
    let marker = r"microsoft\windows nt\currentversion\networkcards\";
    let position = lower.find(marker)? + marker.len();
    let tail = path.get(position..)?;
    (!tail.is_empty() && !tail.contains('\\')).then(|| tail.to_owned())
}

fn mapped_drive_letter(path: &str, lower: &str) -> Option<String> {
    let stripped = lower.strip_prefix("root\\").unwrap_or(lower);
    let marker = "network\\";
    let position = stripped.find(marker)? + marker.len();
    let lower_tail = stripped.get(position..)?;
    if lower_tail.len() != 1 || !lower_tail.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let path_stripped = path.strip_prefix("ROOT\\").unwrap_or(path);
    path_stripped
        .rsplit('\\')
        .next()
        .map(str::to_ascii_uppercase)
}

fn mountpoints_share(path: &str, lower: &str) -> Option<String> {
    let marker = r"software\microsoft\windows\currentversion\explorer\mountpoints2\";
    let position = lower.find(marker)? + marker.len();
    let tail = path.get(position..)?;
    if tail.contains('\\') || !tail.starts_with("##") {
        return None;
    }
    let components = tail[2..]
        .split('#')
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    if components.len() < 2 {
        return None;
    }
    Some(format!(
        r"\\{}\{}",
        components[0],
        components[1..].join("\\")
    ))
}

fn volume_guid(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    let start = lower.find("volume{")?;
    let tail = value.get(start..)?;
    let end = tail.find('}')? + 1;
    Some(tail[..end].to_owned())
}

fn device_class_fields(value: &str) -> Vec<(&'static str, String)> {
    let mut fields = Vec::new();
    for component in value.split('&') {
        let lower = component.to_ascii_lowercase();
        if let Some(value) = component.get(4..).filter(|_| lower.starts_with("ven_")) {
            fields.push(("vendor", value.replace('_', " ").trim().to_owned()));
        } else if let Some(value) = component.get(5..).filter(|_| lower.starts_with("prod_")) {
            fields.push(("product", value.replace('_', " ").trim().to_owned()));
        } else if let Some(value) = component.get(4..).filter(|_| lower.starts_with("rev_")) {
            fields.push(("revision", value.to_owned()));
        }
    }
    fields
}

fn format_bluetooth_address(value: &str) -> Option<String> {
    let compact = value.replace([':', '-', ' '], "");
    if compact.len() != 12
        || !compact
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return None;
    }
    Some(
        compact
            .as_bytes()
            .chunks_exact(2)
            .map(|chunk| std::str::from_utf8(chunk).ok().map(str::to_ascii_uppercase))
            .collect::<Option<Vec<_>>>()?
            .join(":"),
    )
}

fn add_key_timestamp(
    attributes: &mut Map<String, Value>,
    role: &str,
    hive: &str,
    key: &KeySnapshot,
) {
    let mut timestamps = timestamp_map(attributes);
    timestamps.insert(
        role.into(),
        filetime_json(
            key.last_write_raw,
            format!("{hive}\\{} key last-write", key.path),
        ),
    );
    attributes.insert("timestamps".into(), Value::Object(timestamps));
}

fn timestamp_map(attributes: &Map<String, Value>) -> Map<String, Value> {
    attributes
        .get("timestamps")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn add_reg_string(
    attributes: &mut Map<String, Value>,
    fields: &mut Map<String, Value>,
    hive: &str,
    key: &KeySnapshot,
    source: &str,
    role: &str,
) {
    if is_secret_name(source) {
        return;
    }
    if let Some(value) = key.value(source) {
        if let Some(text) = cell_string(value) {
            attributes.insert(role.into(), Value::String(text));
            fields.insert(role.into(), reg_source(hive, key, Some(value)));
        }
    }
}

fn add_reg_string_or_list(
    attributes: &mut Map<String, Value>,
    fields: &mut Map<String, Value>,
    hive: &str,
    key: &KeySnapshot,
    source: &str,
    role: &str,
    max: usize,
) {
    if is_secret_name(source) {
        return;
    }
    if let Some(value) = key.value(source) {
        if let Some(strings) = cell_strings(value, max) {
            let output = if strings.len() == 1 {
                Value::String(strings[0].clone())
            } else {
                Value::Array(strings.into_iter().map(Value::String).collect())
            };
            attributes.insert(role.into(), output);
            fields.insert(role.into(), reg_source(hive, key, Some(value)));
        }
    }
}

fn add_reg_u64(
    attributes: &mut Map<String, Value>,
    fields: &mut Map<String, Value>,
    hive: &str,
    key: &KeySnapshot,
    source: &str,
    role: &str,
) {
    if let Some(value) = key.value(source) {
        if let Some(number) = cell_u64(value) {
            attributes.insert(role.into(), Value::String(number.to_string()));
            fields.insert(role.into(), reg_source(hive, key, Some(value)));
        }
    }
}

fn add_profile_context(input: &InputMessage, attributes: &mut Map<String, Value>) {
    for (metadata_name, role) in [
        ("profile_sid", "profile_sid"),
        ("profileSid", "profile_sid"),
        ("user_sid", "user_sid"),
        ("userSid", "user_sid"),
        ("account_sid", "account_sid"),
        ("accountSid", "account_sid"),
        ("username", "username_context"),
        ("profile_path", "profile_path"),
        ("profilePath", "profile_path"),
    ] {
        if attributes.contains_key(role) {
            continue;
        }
        if let Some(value) = input.metadata.get(metadata_name).and_then(Value::as_str) {
            attributes.insert(role.into(), Value::String(value.into()));
        }
    }
}

fn registry_provenance(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    value: Option<&RegValue>,
    schema: &str,
) -> crate::model::Provenance {
    let locator = match value {
        Some(value) => format!("registry:{hive}\\{} value {:?}", key.path, value.name),
        None => format!("registry:{hive}\\{}", key.path),
    };
    let mut output = provenance(input, "windows-registry-hive", locator, Some(schema));
    output.byte_offset = Some(value.map(|value| value.offset).unwrap_or(key.offset));
    output.byte_length = value.map(|value| value.length);
    output
}

fn reg_source(hive: &str, key: &KeySnapshot, value: Option<&RegValue>) -> Value {
    let mut source = Map::new();
    source.insert("hive".into(), Value::String(hive.into()));
    source.insert("registryKey".into(), Value::String(key.path.clone()));
    source.insert("keyOffset".into(), Value::String(key.offset.to_string()));
    if let Some(value) = value {
        source.insert("registryValue".into(), Value::String(value.name.clone()));
        source.insert(
            "valueOffset".into(),
            Value::String(value.offset.to_string()),
        );
        source.insert(
            "valueLength".into(),
            Value::String(value.length.to_string()),
        );
    }
    Value::Object(source)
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

fn cell_string(value: &RegValue) -> Option<String> {
    match &value.content {
        CellValue::String(value) => nonempty(value.trim_end_matches('\0')),
        CellValue::MultiString(values) => nonempty(&values.join("; ")),
        CellValue::U32(value) => Some(value.to_string()),
        CellValue::I32(value) => Some(value.to_string()),
        CellValue::U64(value) => Some(value.to_string()),
        CellValue::I64(value) => Some(value.to_string()),
        _ => None,
    }
}

fn cell_string_or_utf16(value: &RegValue, max: usize) -> Option<String> {
    cell_string(value).or_else(|| match &value.content {
        CellValue::Binary(bytes) => decode_utf16(bytes, max),
        _ => None,
    })
}

fn cell_strings(value: &RegValue, max: usize) -> Option<Vec<String>> {
    let values = match &value.content {
        CellValue::String(value) => vec![value.trim_end_matches('\0').to_owned()],
        CellValue::MultiString(values) => values.clone(),
        CellValue::Binary(bytes) => vec![decode_utf16(bytes, max)?],
        _ => vec![cell_string(value)?],
    };
    let values = values
        .into_iter()
        .filter(|value| !value.is_empty() && value.len() <= max)
        .collect::<Vec<_>>();
    (!values.is_empty()).then_some(values)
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

fn cell_u64_or_binary(value: &RegValue) -> Option<u64> {
    cell_u64(value).or_else(|| match &value.content {
        CellValue::Binary(bytes) if bytes.len() >= 8 => {
            Some(u64::from_le_bytes(bytes[..8].try_into().ok()?))
        }
        _ => None,
    })
}

fn decode_device_path_utf16(data: &[u8], max: usize) -> Option<String> {
    let value = decode_utf16(data, max)?;
    let lower = value.to_ascii_lowercase();
    (value.starts_with('\\')
        || lower.starts_with("dmio:")
        || lower.contains("usbstor")
        || lower.contains("volume{"))
    .then_some(value)
}

fn decode_utf16(data: &[u8], max: usize) -> Option<String> {
    if data.len() > max || data.len() % 2 != 0 {
        return None;
    }
    let words = data
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .take_while(|word| *word != 0)
        .collect::<Vec<_>>();
    let value = String::from_utf16(&words).ok()?;
    let printable = value
        .chars()
        .filter(|character| !character.is_control())
        .count();
    (printable * 10 >= value.chars().count().max(1) * 9).then_some(value)
}

#[cfg(test)]
fn cell_length(value: &CellValue) -> u64 {
    match value {
        CellValue::Binary(value) => value.len() as u64,
        CellValue::String(value) => value.len().saturating_mul(2) as u64,
        CellValue::MultiString(value) => value
            .iter()
            .map(|part| part.len().saturating_mul(2) + 2)
            .sum::<usize>() as u64,
        CellValue::U32(_) | CellValue::I32(_) => 4,
        CellValue::U64(_) | CellValue::I64(_) => 8,
        _ => 0,
    }
}

fn stable_token(value: &str) -> String {
    let digest = Sha256::digest(value.trim().to_ascii_uppercase().as_bytes());
    hex(&digest[..16])
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn nonempty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("keymaterial")
        || lower == "psk"
        || lower.contains("passphrase")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network_value(name: &str, data_type_raw: u32, content: CellValue) -> RegValue {
        RegValue {
            name: name.into(),
            lower_name: name.to_ascii_lowercase(),
            length: cell_length(&content),
            content,
            data_type_raw,
            offset: if name == "EnableDHCP" { 8192 } else { 8256 },
        }
    }

    fn network_fixture(guid: &str, values: Vec<RegValue>) -> Artifact {
        let path = format!(r"ROOT\ControlSet001\Services\Tcpip\Parameters\Interfaces\{guid}");
        let key = KeySnapshot {
            lower_path: path.to_ascii_lowercase(),
            path,
            offset: 4096,
            last_write_raw: 133485408000000000,
            values,
        };
        let input = InputMessage {
            input_id: "system".into(),
            object_id: Some(json!(42)),
            staged_path: "synthetic-SYSTEM".into(),
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("Windows/System32/config/SYSTEM"),
            )]),
        };
        let candidate = InterfaceCandidate {
            guid: guid.into(),
            tcpip: Some(key),
            ..InterfaceCandidate::default()
        };
        let mut parsed = ParsedInput::default();
        parse_network_interface(&input, &candidate, ParseConfig::default(), &mut parsed).unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        parsed.artifacts.remove(0).artifact
    }

    #[test]
    fn dhcp_dword_zero_and_one_are_explicit_booleans_with_exact_provenance() {
        for raw in [0, 1] {
            let artifact = network_fixture(
                "{SYNTHETIC-GUID}",
                vec![network_value("EnableDHCP", 4, CellValue::U32(raw))],
            );
            assert_eq!(artifact.attributes["dhcp_enabled"], json!(raw == 1));
            assert_eq!(artifact.attributes["dhcp_enabled_raw"], raw.to_string());
            for field in ["dhcp_enabled", "dhcp_enabled_raw"] {
                assert_eq!(
                    artifact.attributes["field_provenance"][field],
                    json!({
                        "hive":"SYSTEM", "registryKey":r"ROOT\ControlSet001\Services\Tcpip\Parameters\Interfaces\{SYNTHETIC-GUID}",
                        "keyOffset":"4096", "registryValue":"EnableDHCP", "valueOffset":"8192", "valueLength":"4"
                    })
                );
            }
        }
    }

    #[test]
    fn dhcp_unknown_dword_is_raw_only_and_absence_is_not_false() {
        for raw in [2, u32::MAX] {
            let artifact = network_fixture(
                "fixture",
                vec![network_value("EnableDHCP", 4, CellValue::U32(raw))],
            );
            assert_eq!(artifact.attributes["dhcp_enabled_raw"], raw.to_string());
            assert!(!artifact.attributes.contains_key("dhcp_enabled"));
            assert!(
                artifact.attributes["field_provenance"]
                    .get("dhcp_enabled")
                    .is_none()
            );
            assert_eq!(
                artifact.attributes["field_provenance"]["dhcp_enabled_raw"]["registryValue"],
                "EnableDHCP"
            );
        }
        let absent = network_fixture("fixture", vec![]);
        for name in ["dhcp_enabled", "dhcp_enabled_raw", "dhcp_subnet_mask"] {
            assert!(!absent.attributes.contains_key(name));
            assert!(absent.attributes["field_provenance"].get(name).is_none());
        }
    }

    #[test]
    fn dhcp_wrong_types_and_malformed_dword_lengths_are_not_coerced() {
        let mut malformed_length = network_value("EnableDHCP", 4, CellValue::U32(1));
        malformed_length.length = 8;
        for value in [
            network_value("EnableDHCP", 1, CellValue::String("1".into())),
            network_value("EnableDHCP", 11, CellValue::U64(1)),
            network_value("EnableDHCP", 5, CellValue::U32(1)),
            network_value("EnableDHCP", 4, CellValue::Binary(vec![1, 0, 0])),
            network_value("EnableDHCP", 4, CellValue::String("1".into())),
            malformed_length,
        ] {
            let artifact = network_fixture("fixture", vec![value]);
            assert!(!artifact.attributes.contains_key("dhcp_enabled"));
            assert!(!artifact.attributes.contains_key("dhcp_enabled_raw"));
        }
    }

    #[test]
    fn dhcp_subnet_mask_string_and_list_use_bounded_value_provenance() {
        for (kind, content, expected) in [
            (
                1,
                CellValue::String("255.255.255.0".into()),
                json!("255.255.255.0"),
            ),
            (
                7,
                CellValue::MultiString(vec!["255.255.255.0".into(), "255.255.0.0".into()]),
                json!(["255.255.255.0", "255.255.0.0"]),
            ),
        ] {
            let value = network_value("DhcpSubnetMask", kind, content);
            let length = value.length.to_string();
            let artifact = network_fixture("fixture", vec![value]);
            assert_eq!(artifact.attributes["dhcp_subnet_mask"], expected);
            let provenance = &artifact.attributes["field_provenance"]["dhcp_subnet_mask"];
            assert_eq!(provenance["registryValue"], "DhcpSubnetMask");
            assert_eq!(provenance["valueOffset"], "8256");
            assert_eq!(provenance["valueLength"], length);
            assert_eq!(provenance["hive"], "SYSTEM");
        }
        for value in [
            network_value("DhcpSubnetMask", 4, CellValue::U32(1)),
            network_value("DhcpSubnetMask", 3, CellValue::Binary(vec![b'1', 0])),
            network_value("DhcpSubnetMask", 1, CellValue::String(String::new())),
            network_value("DhcpSubnetMask", 7, CellValue::MultiString(vec![])),
            network_value(
                "DhcpSubnetMask",
                1,
                CellValue::String("x".repeat(ParseConfig::default().max_text_bytes + 1)),
            ),
        ] {
            assert!(
                !network_fixture("fixture", vec![value])
                    .attributes
                    .contains_key("dhcp_subnet_mask")
            );
        }
    }

    #[test]
    fn dhcp_configuration_keeps_stable_guid_and_does_not_assert_traffic_or_association_time() {
        let upper = network_fixture(
            "{AABBCCDD-0000-1111-2222-334455667788}",
            vec![network_value("EnableDHCP", 4, CellValue::U32(1))],
        );
        let lower = network_fixture("{aabbccdd-0000-1111-2222-334455667788}", vec![]);
        assert_eq!(upper.attributes["id"], lower.attributes["id"]);
        assert_eq!(upper.artifact_type, "network.interface");
        assert_eq!(upper.timestamp, filetime_to_rfc3339(133485408000000000));
        assert!(
            upper.attributes["timestamp_scope"]
                .as_str()
                .unwrap()
                .contains("no packet-level activity")
        );
        assert_eq!(
            upper.attributes["timestamps"]["tcpip_key_last_write"]["raw"],
            "133485408000000000"
        );
        for field in ["connected_at", "associated_at", "last_traffic_at"] {
            assert!(!upper.attributes.contains_key(field));
        }
    }

    #[test]
    fn parses_usbstor_and_mountpoint_paths() {
        let path = r"ROOT\ControlSet001\Enum\USBSTOR\Disk&Ven_Fixture&Prod_Disk&Rev_1.00\SERIAL&0";
        assert_eq!(
            usb_instance_parts(path, &path.to_ascii_lowercase()),
            Some((
                "Disk&Ven_Fixture&Prod_Disk&Rev_1.00".into(),
                "SERIAL&0".into()
            ))
        );
        let mount =
            r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##server#share";
        assert_eq!(
            mountpoints_share(mount, &mount.to_ascii_lowercase()).as_deref(),
            Some(r"\\server\share")
        );
    }

    #[test]
    fn usb_class_fields_are_conservative() {
        let values = device_class_fields("Disk&Ven_Fixture_Corp&Prod_Portable_Disk&Rev_2.00");
        assert!(values.contains(&("vendor", "Fixture Corp".into())));
        assert!(values.contains(&("product", "Portable Disk".into())));
        assert!(values.contains(&("revision", "2.00".into())));
    }

    #[test]
    fn secret_value_names_are_blocked() {
        for name in ["Password", "keyMaterial", "PSK", "Passphrase"] {
            assert!(is_secret_name(name));
        }
    }

    #[test]
    fn bluetooth_address_requires_exact_hex() {
        assert_eq!(
            format_bluetooth_address("001122aabbcc").as_deref(),
            Some("00:11:22:AA:BB:CC")
        );
        assert!(format_bluetooth_address("not-an-address").is_none());
    }
}
