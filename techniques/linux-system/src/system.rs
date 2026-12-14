use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::{Value, json};

use crate::{
    accounts::HostContext,
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance, source_name,
    },
    parser::{BoundedLineReader, Emitter, LineRecord, base_attributes, line_provenance},
};

#[derive(Debug, Clone)]
struct Field {
    input: InputMessage,
    line: LineRecord,
    value: String,
    source_field: String,
}

pub fn parse_and_emit(
    inputs: &[InputMessage],
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(HostContext, BTreeSet<String>), PluginError> {
    let mut handled = BTreeSet::new();
    let mut fields = BTreeMap::<String, Field>::new();
    let mut hostname = None;
    let mut machine_id = None;
    let mut timezone = None;
    let mut kernel = None;

    let mut ordered = inputs.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|input| {
        let path = source_name(input);
        if path.ends_with("/etc/os-release") {
            0
        } else {
            1
        }
    });

    for input in ordered {
        let path = source_name(input);
        let basename = crate::model::input_basename(input);
        if basename == "os-release" && (path.ends_with("/os-release") || path == "/os-release") {
            handled.insert(input.input_id.clone());
            parse_key_values(
                input,
                config,
                cancelled.clone(),
                &mut fields,
                stats_by_input,
            )?;
        } else if basename == "hostname" && (path.ends_with("/etc/hostname") || path == "/hostname")
        {
            handled.insert(input.input_id.clone());
            hostname = first_value(input, config, cancelled.clone(), stats_by_input, "hostname")?;
        } else if basename == "machine-id"
            && (path.ends_with("/machine-id") || path == "/machine-id")
        {
            handled.insert(input.input_id.clone());
            let value = first_value(
                input,
                config,
                cancelled.clone(),
                stats_by_input,
                "machine-id",
            )?;
            if let Some(value) = value.filter(|field| valid_machine_id(&field.value)) {
                machine_id = Some(value);
            }
        } else if basename == "timezone" && (path.ends_with("/etc/timezone") || path == "/timezone")
        {
            handled.insert(input.input_id.clone());
            timezone = first_value(input, config, cancelled.clone(), stats_by_input, "timezone")?;
        } else if basename == "clock"
            && (path.contains("/etc/sysconfig/") || path.contains("/etc/conf.d/"))
        {
            handled.insert(input.input_id.clone());
            let mut values = BTreeMap::new();
            parse_key_values(
                input,
                config,
                cancelled.clone(),
                &mut values,
                stats_by_input,
            )?;
            timezone = timezone
                .or_else(|| values.remove("ZONE"))
                .or_else(|| values.remove("TIMEZONE"));
        } else if basename == "version" && path.ends_with("/proc/version") {
            handled.insert(input.input_id.clone());
            kernel = first_value(
                input,
                config,
                cancelled.clone(),
                stats_by_input,
                "kernel-version",
            )?;
        } else if basename == "osrelease" && path.ends_with("/proc/sys/kernel/osrelease") {
            handled.insert(input.input_id.clone());
            kernel = first_value(
                input,
                config,
                cancelled.clone(),
                stats_by_input,
                "kernel-release",
            )?;
        } else if basename == "dmesg" && path.contains("/var/log/") {
            handled.insert(input.input_id.clone());
            kernel = kernel.or(parse_dmesg_kernel(
                input,
                config,
                cancelled.clone(),
                stats_by_input,
            )?);
        } else if basename.starts_with("config-") && path.contains("/boot/") {
            handled.insert(input.input_id.clone());
            let version = basename.trim_start_matches("config-");
            if !version.is_empty() {
                kernel = kernel.or(Some(Field {
                    input: input.clone(),
                    line: LineRecord {
                        number: 0,
                        offset: 0,
                        byte_length: 0,
                        text: String::new(),
                    },
                    value: version.to_owned(),
                    source_field: "boot-config-filename".into(),
                }));
            }
            let size = std::fs::metadata(&input.staged_path)?.len();
            stats_by_input
                .entry(input.input_id.clone())
                .or_default()
                .bytes_read = size;
        }
    }

    let host_context = HostContext {
        hostname: hostname.as_ref().map(|field| field.value.clone()),
        machine_id: machine_id.as_ref().map(|field| field.value.clone()),
    };

    if !fields.is_empty() || kernel.is_some() || hostname.is_some() || timezone.is_some() {
        let Some(anchor) = fields
            .get("PRETTY_NAME")
            .or_else(|| fields.get("NAME"))
            .map(|field| &field.input)
            .or_else(|| kernel.as_ref().map(|field| &field.input))
            .or_else(|| hostname.as_ref().map(|field| &field.input))
            .or_else(|| timezone.as_ref().map(|field| &field.input))
        else {
            return Ok((host_context, handled));
        };
        let mut attributes = base_attributes("os.system_info", anchor);
        for (source, target) in [
            ("NAME", "product_name"),
            ("PRETTY_NAME", "product_name_pretty"),
            ("ID", "distribution_id"),
            ("ID_LIKE", "distribution_family"),
            ("VERSION", "version"),
            ("VERSION_ID", "version_id"),
            ("BUILD_ID", "build_id"),
            ("VARIANT", "variant"),
            ("VARIANT_ID", "variant_id"),
            ("IMAGE_ID", "image_id"),
            ("IMAGE_VERSION", "image_version"),
        ] {
            if let Some(field) = fields.get(source) {
                attributes.insert(target.into(), json!(field.value));
            }
        }
        if let Some(field) = &kernel {
            attributes.insert("kernel_version".into(), json!(field.value));
        }
        if let Some(field) = &hostname {
            attributes.insert("hostname".into(), json!(field.value));
        }
        if let Some(field) = &timezone {
            attributes.insert("timezone".into(), json!(field.value));
        }
        let mut field_provenance = serde_json::Map::new();
        for (name, field) in &fields {
            field_provenance.insert(name.to_ascii_lowercase(), field_provenance_value(field));
        }
        if let Some(field) = &kernel {
            field_provenance.insert("kernel_version".into(), field_provenance_value(field));
        }
        if let Some(field) = &hostname {
            field_provenance.insert("hostname".into(), field_provenance_value(field));
        }
        if let Some(field) = &timezone {
            field_provenance.insert("timezone".into(), field_provenance_value(field));
        }
        attributes.insert("field_provenance".into(), Value::Object(field_provenance));
        attributes.insert(
            "evidence_sources".into(),
            json!(system_sources(
                &fields,
                kernel.as_ref(),
                hostname.as_ref(),
                timezone.as_ref()
            )),
        );
        let stats = stats_by_input.entry(anchor.input_id.clone()).or_default();
        emitter.artifact(
            anchor,
            Artifact {
                artifact_type: "os.system_info".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    anchor,
                    "Linux system identity",
                    "aggregated-current-system",
                    None,
                    None,
                ),
                sensitivity: "internal".into(),
            },
            stats,
        )?;
    }

    if hostname.is_some() || machine_id.is_some() {
        let Some(anchor) = machine_id
            .as_ref()
            .map(|field| &field.input)
            .or_else(|| hostname.as_ref().map(|field| &field.input))
        else {
            return Ok((host_context, handled));
        };
        let mut attributes = base_attributes("os.host_identity", anchor);
        attributes.insert("identity_scope".into(), json!("local_linux_host"));
        if let Some(field) = &hostname {
            attributes.insert("name".into(), json!(field.value));
            attributes.insert("hostname".into(), json!(field.value));
        }
        if config.include_machine_id {
            if let Some(field) = &machine_id {
                attributes.insert("machine_id".into(), json!(field.value));
                attributes.insert(
                    "id".into(),
                    json!(format!("linux:machine-id:{}", field.value)),
                );
            }
        } else if let Some(field) = &hostname {
            attributes.insert(
                "id".into(),
                json!(format!("linux:hostname:{}", field.value)),
            );
        }
        attributes.insert(
            "field_provenance".into(),
            json!({
                "hostname": hostname.as_ref().map(field_provenance_value),
                "machine_id": machine_id.as_ref().map(field_provenance_value)
            }),
        );
        let stats = stats_by_input.entry(anchor.input_id.clone()).or_default();
        emitter.artifact(
            anchor,
            Artifact {
                artifact_type: "os.host_identity".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(anchor, "Linux host identity", "host", None, None),
                sensitivity: "internal".into(),
            },
            stats,
        )?;
    }

    Ok((host_context, handled))
}

fn parse_key_values(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    fields: &mut BTreeMap<String, Field>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    while let Some(line) = reader.next_line()? {
        let text = line.text.trim().to_owned();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        stats
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let Some((key, raw)) = text.split_once('=') else {
            continue;
        };
        let key = key.trim().to_owned();
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        {
            continue;
        }
        let value = unquote(raw.trim());
        fields.entry(key.clone()).or_insert(Field {
            input: input.clone(),
            line,
            value,
            source_field: key,
        });
    }
    stats.entry(input.input_id.clone()).or_default().bytes_read = reader.bytes_read();
    Ok(())
}

fn first_value(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    stats: &mut BTreeMap<String, ParseStats>,
    source_field: &str,
) -> Result<Option<Field>, PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let mut result = None;
    while let Some(line) = reader.next_line()? {
        let value = line.text.trim().to_owned();
        if !value.is_empty() && !value.starts_with('#') {
            result = Some(Field {
                input: input.clone(),
                line,
                value,
                source_field: source_field.into(),
            });
            break;
        }
    }
    stats.entry(input.input_id.clone()).or_default().bytes_read = reader.bytes_read();
    stats
        .entry(input.input_id.clone())
        .or_default()
        .records_seen += u64::from(result.is_some());
    Ok(result)
}

fn parse_dmesg_kernel(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<Option<Field>, PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let mut result = None;
    while let Some(line) = reader.next_line()? {
        stats
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let Some(index) = line.text.find("Linux version ") else {
            continue;
        };
        let value = line.text[index + "Linux version ".len()..]
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned();
        if !value.is_empty() {
            result = Some(Field {
                input: input.clone(),
                line,
                value,
                source_field: "Linux version".into(),
            });
            break;
        }
    }
    stats.entry(input.input_id.clone()).or_default().bytes_read = reader.bytes_read();
    Ok(result)
}

fn unquote(value: &str) -> String {
    let value = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|value| value.strip_suffix('\''))
        })
        .unwrap_or(value);
    value
        .replace("\\\"", "\"")
        .replace("\\n", "\n")
        .replace("\\\\", "\\")
}

fn valid_machine_id(value: &str) -> bool {
    matches!(value.len(), 32 | 36)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

fn field_provenance_value(field: &Field) -> Value {
    let mut value = line_provenance(&field.line, &field.source_field);
    if let Some(object) = value.as_object_mut() {
        object.insert("source".into(), json!(source_name(&field.input)));
    }
    value
}

fn system_sources(
    fields: &BTreeMap<String, Field>,
    kernel: Option<&Field>,
    hostname: Option<&Field>,
    timezone: Option<&Field>,
) -> Vec<String> {
    let mut sources = fields
        .values()
        .map(|field| source_name(&field.input))
        .collect::<BTreeSet<_>>();
    for field in [kernel, hostname, timezone].into_iter().flatten() {
        sources.insert(source_name(&field.input));
    }
    sources.into_iter().collect()
}
