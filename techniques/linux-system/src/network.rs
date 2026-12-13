use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::{Map, Value, json};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError, source_name},
    parser::{
        BoundedLineReader, Emitter, IniEntry, artifact_for_file, artifact_for_line,
        base_attributes, line_provenance, parse_ini,
    },
};

pub fn parse_and_emit(
    inputs: &[InputMessage],
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<BTreeSet<String>, PluginError> {
    let mut handled = BTreeSet::new();
    for input in inputs {
        let path = source_name(input);
        let basename = crate::model::input_basename(input);
        let lower = path.to_ascii_lowercase();
        let result = if basename == "fstab" && (lower.ends_with("/etc/fstab") || lower == "/fstab")
        {
            handled.insert(input.input_id.clone());
            parse_mounts(
                input,
                true,
                config,
                cancelled.clone(),
                emitter,
                stats_by_input,
            )
        } else if (basename == "mounts" && lower.ends_with("/proc/mounts"))
            || (basename == "mtab" && lower.ends_with("/etc/mtab"))
        {
            handled.insert(input.input_id.clone());
            parse_mounts(
                input,
                false,
                config,
                cancelled.clone(),
                emitter,
                stats_by_input,
            )
        } else if basename == "interfaces" && lower.ends_with("/etc/network/interfaces") {
            handled.insert(input.input_id.clone());
            parse_interfaces(input, config, cancelled.clone(), emitter, stats_by_input)
        } else if (basename.ends_with(".yaml") || basename.ends_with(".yml"))
            && lower.contains("/etc/netplan/")
        {
            handled.insert(input.input_id.clone());
            parse_netplan(input, config, cancelled.clone(), emitter, stats_by_input)
        } else if basename.ends_with(".network") && lower.contains("/systemd/network/") {
            handled.insert(input.input_id.clone());
            parse_systemd_network(input, config, cancelled.clone(), emitter, stats_by_input)
        } else if lower.contains("/networkmanager/system-connections/") {
            handled.insert(input.input_id.clone());
            parse_network_manager(input, config, cancelled.clone(), emitter, stats_by_input)
        } else if basename == "dev" && lower.ends_with("/proc/net/dev") {
            handled.insert(input.input_id.clone());
            parse_proc_net_dev(input, config, cancelled.clone(), emitter, stats_by_input)
        } else {
            Ok(())
        };
        if let Err(error) = result {
            let stats = stats_by_input.entry(input.input_id.clone()).or_default();
            emitter.warning(input, error.code(), error.to_string(), stats)?;
        }
    }
    Ok(handled)
}

fn parse_mounts(
    input: &InputMessage,
    configured: bool,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    while let Some(line) = reader.next_line()? {
        stats_by_input
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let text = line.text.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let fields = text.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 4 {
            continue;
        }
        let stats = stats_by_input.entry(input.input_id.clone()).or_default();
        let mut attributes = base_attributes("os.volume_mount", input);
        attributes.insert("source".into(), json!(unescape_mount(fields[0])));
        attributes.insert("mount_point".into(), json!(unescape_mount(fields[1])));
        attributes.insert("filesystem_type".into(), json!(fields[2]));
        attributes.insert(
            "options".into(),
            json!(fields[3].split(',').collect::<Vec<_>>()),
        );
        attributes.insert(
            "state".into(),
            json!(if configured {
                "configured"
            } else {
                "observed-mounted"
            }),
        );
        attributes.insert("configuration_path".into(), json!(source_name(input)));
        if configured {
            if let Some(dump) = fields.get(4) {
                attributes.insert("dump_frequency_raw".into(), json!(dump));
            }
            if let Some(pass) = fields.get(5) {
                attributes.insert("fsck_order_raw".into(), json!(pass));
            }
        }
        attributes.insert(
            "field_provenance".into(),
            json!({"record":line_provenance(&line,"mount-record")}),
        );
        emitter.artifact(
            input,
            artifact_for_line(
                input,
                "os.volume_mount",
                if configured { "fstab" } else { "mount table" },
                &line,
                None,
                attributes,
                "internal",
            ),
            stats,
        )?;
    }
    stats_by_input
        .entry(input.input_id.clone())
        .or_default()
        .bytes_read = reader.bytes_read();
    Ok(())
}

fn parse_interfaces(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let mut automatic = BTreeSet::new();
    let mut blocks = Vec::<(
        String,
        String,
        String,
        crate::parser::LineRecord,
        Map<String, Value>,
    )>::new();
    let mut current = None::<usize>;
    while let Some(line) = reader.next_line()? {
        stats_by_input
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let text = line.text.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let fields = text.split_whitespace().collect::<Vec<_>>();
        if matches!(
            fields.first().copied(),
            Some("auto" | "allow-auto" | "allow-hotplug")
        ) {
            automatic.extend(fields.iter().skip(1).map(|value| (*value).to_owned()));
        } else if fields.first() == Some(&"iface") && fields.len() >= 4 {
            blocks.push((
                fields[1].to_owned(),
                fields[2].to_owned(),
                fields[3].to_owned(),
                line.clone(),
                Map::new(),
            ));
            current = Some(blocks.len() - 1);
        } else if let Some(index) = current {
            if let Some((key, value)) = text.split_once(char::is_whitespace) {
                let value = value.trim();
                if !sensitive_network_key(key) {
                    blocks[index]
                        .4
                        .insert(key.replace('-', "_").into(), json!(value));
                }
            }
        }
    }
    let bytes = reader.bytes_read();
    for (name, family, method, line, extra) in blocks {
        let stats = stats_by_input.entry(input.input_id.clone()).or_default();
        let mut attributes = base_attributes("network.interface", input);
        attributes.insert("name".into(), json!(name));
        attributes.insert("address_family".into(), json!(family));
        attributes.insert("configuration_method".into(), json!(method));
        attributes.insert("automatic".into(), json!(automatic.contains(&name)));
        attributes.insert("configuration_source".into(), json!("ifupdown"));
        attributes.insert("configuration_path".into(), json!(source_name(input)));
        attributes.extend(extra);
        attributes.insert(
            "field_provenance".into(),
            json!({"iface":line_provenance(&line,"iface")}),
        );
        emitter.artifact(
            input,
            artifact_for_line(
                input,
                "network.interface",
                "ifupdown interfaces",
                &line,
                None,
                attributes,
                "private",
            ),
            stats,
        )?;
    }
    stats_by_input
        .entry(input.input_id.clone())
        .or_default()
        .bytes_read = bytes;
    Ok(())
}

fn parse_netplan(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let mut section_indent = None::<usize>;
    let mut kind = None::<String>;
    let mut interfaces = Vec::<(String, String, crate::parser::LineRecord)>::new();
    while let Some(line) = reader.next_line()? {
        stats_by_input
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let raw = line.text.split('#').next().unwrap_or_default();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw.len().saturating_sub(raw.trim_start().len());
        if matches!(
            trimmed,
            "ethernets:" | "wifis:" | "bridges:" | "bonds:" | "vlans:"
        ) {
            section_indent = Some(indent);
            kind = Some(trimmed.trim_end_matches(':').to_owned());
            continue;
        }
        if let (Some(base), Some(kind)) = (section_indent, kind.as_ref()) {
            if indent <= base {
                section_indent = None;
                continue;
            }
            if indent <= base + 4 && trimmed.ends_with(':') && !trimmed.contains(' ') {
                interfaces.push((trimmed.trim_end_matches(':').to_owned(), kind.clone(), line));
            }
        }
    }
    let bytes = reader.bytes_read();
    for (name, kind, line) in interfaces {
        let stats = stats_by_input.entry(input.input_id.clone()).or_default();
        let mut attributes = base_attributes("network.interface", input);
        attributes.insert("name".into(), json!(name));
        attributes.insert("interface_kind".into(), json!(kind));
        attributes.insert("configuration_source".into(), json!("netplan"));
        attributes.insert("configuration_path".into(), json!(source_name(input)));
        attributes.insert("credentials_emitted".into(), json!(false));
        attributes.insert(
            "field_provenance".into(),
            json!({"interface":line_provenance(&line,"interface-name")}),
        );
        emitter.artifact(
            input,
            artifact_for_line(
                input,
                "network.interface",
                "netplan YAML",
                &line,
                None,
                attributes,
                "private",
            ),
            stats,
        )?;
    }
    stats_by_input
        .entry(input.input_id.clone())
        .or_default()
        .bytes_read = bytes;
    Ok(())
}

fn parse_systemd_network(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let (entries, bytes) = parse_ini(input, config, cancelled)?;
    let stats = stats_by_input.entry(input.input_id.clone()).or_default();
    stats.bytes_read = bytes;
    stats.records_seen += entries.len() as u64;
    let mut names = entries
        .iter()
        .filter(|entry| {
            entry.section.eq_ignore_ascii_case("Match") && entry.key.eq_ignore_ascii_case("Name")
        })
        .flat_map(|entry| entry.value.split_whitespace().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    if names.is_empty() {
        names.push(
            crate::model::input_basename(input)
                .trim_end_matches(".network")
                .to_owned(),
        );
    }
    for name in names {
        let mut attributes = base_attributes("network.interface", input);
        attributes.insert("name".into(), json!(name));
        attributes.insert("configuration_source".into(), json!("systemd-networkd"));
        attributes.insert("configuration_path".into(), json!(source_name(input)));
        copy_ini_values(
            &mut attributes,
            &entries,
            "Network",
            &["Address", "Gateway", "DNS", "DHCP"],
        );
        emitter.artifact(
            input,
            artifact_for_file(
                input,
                "network.interface",
                "systemd-networkd unit",
                name,
                None,
                attributes,
                "private",
            ),
            stats,
        )?;
    }
    Ok(())
}

fn parse_network_manager(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let (entries, bytes) = parse_ini(input, config, cancelled)?;
    let stats = stats_by_input.entry(input.input_id.clone()).or_default();
    stats.bytes_read = bytes;
    stats.records_seen += entries.len() as u64;
    let name = ini_first(&entries, "connection", "interface-name")
        .or_else(|| ini_first(&entries, "connection", "id"))
        .map(|entry| entry.value.clone())
        .unwrap_or_else(|| crate::model::input_basename(input));
    let mut attributes = base_attributes("network.interface", input);
    attributes.insert("name".into(), json!(name));
    attributes.insert("configuration_source".into(), json!("NetworkManager"));
    attributes.insert("configuration_path".into(), json!(source_name(input)));
    attributes.insert("credentials_emitted".into(), json!(false));
    for (section, key, target) in [
        ("connection", "id", "connection_id"),
        ("connection", "uuid", "uuid"),
        ("connection", "type", "interface_kind"),
        ("connection", "interface-name", "interface_name"),
        ("ipv4", "method", "ipv4_method"),
        ("ipv4", "gateway", "ipv4_gateway"),
        ("ipv4", "dns", "dns"),
        ("ipv6", "method", "ipv6_method"),
    ] {
        if let Some(entry) = ini_first(&entries, section, key) {
            attributes.insert(target.into(), json!(entry.value));
        }
    }
    emitter.artifact(
        input,
        artifact_for_file(
            input,
            "network.interface",
            "NetworkManager connection",
            "[connection]",
            None,
            attributes,
            "restricted",
        ),
        stats,
    )?;
    Ok(())
}

fn parse_proc_net_dev(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    while let Some(line) = reader.next_line()? {
        stats_by_input
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let Some((name, counters)) = line.text.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let counters = counters.split_whitespace().collect::<Vec<_>>();
        if counters.len() < 16
            || !counters
                .iter()
                .all(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        {
            continue;
        }
        let stats = stats_by_input.entry(input.input_id.clone()).or_default();
        let mut attributes = base_attributes("network.interface", input);
        attributes.insert("name".into(), json!(name));
        attributes.insert("configuration_source".into(), json!("proc-net-dev"));
        attributes.insert("rx_bytes".into(), json!(counters[0]));
        attributes.insert("rx_packets".into(), json!(counters[1]));
        attributes.insert("tx_bytes".into(), json!(counters[8]));
        attributes.insert("tx_packets".into(), json!(counters[9]));
        attributes.insert(
            "counter_semantics".into(),
            json!("snapshot-at-evidence-capture"),
        );
        attributes.insert(
            "field_provenance".into(),
            json!({"record":line_provenance(&line,"interface-counters")}),
        );
        emitter.artifact(
            input,
            artifact_for_line(
                input,
                "network.interface",
                "proc net dev",
                &line,
                None,
                attributes,
                "internal",
            ),
            stats,
        )?;
    }
    stats_by_input
        .entry(input.input_id.clone())
        .or_default()
        .bytes_read = reader.bytes_read();
    Ok(())
}

fn unescape_mount(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn sensitive_network_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "psk",
        "secret",
        "private-key",
        "wep-key",
        "pin",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn ini_first<'a>(entries: &'a [IniEntry], section: &str, key: &str) -> Option<&'a IniEntry> {
    entries.iter().find(|entry| {
        entry.section.eq_ignore_ascii_case(section) && entry.key.eq_ignore_ascii_case(key)
    })
}

fn copy_ini_values(
    attributes: &mut Map<String, Value>,
    entries: &[IniEntry],
    section: &str,
    keys: &[&str],
) {
    for key in keys {
        let values = entries
            .iter()
            .filter(|entry| {
                entry.section.eq_ignore_ascii_case(section) && entry.key.eq_ignore_ascii_case(key)
            })
            .map(|entry| entry.value.clone())
            .collect::<Vec<_>>();
        if !values.is_empty() {
            attributes.insert(key.to_ascii_lowercase(), json!(values));
        }
    }
}
