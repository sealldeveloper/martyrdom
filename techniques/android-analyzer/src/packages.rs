use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    sync::atomic::AtomicBool,
};

use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, HARD_MAX_TEXT_BYTES, InputMessage, ParseConfig, ParseStats,
    PluginError,
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance,
    sqlite::{column, expr, integer, open, q, string, table},
    time::add_timestamp,
};

pub fn parse_packages_xml(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let bytes = read_bounded(input, config)?;
    if bytes.starts_with(b"ABX") {
        return parse_packages_abx(&bytes, input, config, cancelled, sink);
    }
    let mut reader = Reader::from_reader(bytes.as_slice());
    reader.config_mut().trim_text(true);
    let mut stats = ParseStats::default();
    let mut index = 0u64;
    let mut events = 0usize;
    loop {
        check_cancelled(cancelled)?;
        events += 1;
        if events > 1_000_000 {
            return Err(PluginError::MalformedXml("XML event limit exceeded".into()));
        }
        match reader.read_event() {
            Ok(Event::Start(element)) | Ok(Event::Empty(element))
                if local_name(element.name().as_ref()).eq_ignore_ascii_case("package") =>
            {
                let mut attributes = Map::new();
                for attribute in element.attributes().with_checks(false).flatten() {
                    let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
                    if let Ok(value) = attribute.decode_and_unescape_value(reader.decoder()) {
                        add_package_attribute(&mut attributes, &key, &value);
                    }
                }
                if attributes.contains_key("package_name") {
                    index += 1;
                    emit_package(
                        attributes,
                        input,
                        config,
                        &mut stats,
                        sink,
                        index,
                        Some(format!("/packages/package[{index}]")),
                        None,
                    )?;
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => {
                return Err(PluginError::MalformedXml(format!(
                    "byte {}: {error}",
                    reader.error_position()
                )));
            }
        }
    }
    if stats.artifacts == 0 {
        emit_warning(
            "PARTIAL_SCHEMA",
            "packages.xml contained no package entries",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

pub fn parse_packages_list(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes = read_bounded(input, config)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut stats = ParseStats::default();
    for (index, line) in text.lines().enumerate() {
        check_cancelled(cancelled)?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        };
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 {
            continue;
        };
        let mut attributes = Map::new();
        attributes.insert("package_name".into(), Value::String(fields[0].into()));
        if let Ok(value) = fields[1].parse::<i64>() {
            attributes.insert("uid".into(), value.into());
        }
        if let Some(value) = fields.get(2) {
            attributes.insert("debuggable".into(), Value::Bool(*value == "1"));
        }
        if let Some(value) = fields.get(3) {
            attributes.insert("data_path".into(), Value::String(truncate(value, 8192)));
        }
        if let Some(value) = fields.get(4) {
            attributes.insert("seinfo".into(), Value::String(truncate(value, 1024)));
        }
        if let Some(value) = fields.get(5) {
            attributes.insert("gids".into(), Value::String(truncate(value, 8192)));
        }
        emit_package(
            attributes,
            input,
            config,
            &mut stats,
            sink,
            (index + 1) as u64,
            Some(format!("/line/{}", index + 1)),
            None,
        )?;
    }
    Ok(stats)
}

pub fn parse_library(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (connection, schema, version) = open(input)?;
    let mut stats = ParseStats::default();
    let Some(ownership) = table(&schema, &["ownership"]) else {
        emit_warning(
            "PARTIAL_SCHEMA",
            "library.db omitted ownership table",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    };
    if column(ownership, &["doc_id", "package_name"]).is_none() {
        return Ok(stats);
    }
    let sql = format!(
        "SELECT rowid, {}, {} FROM {} ORDER BY rowid",
        expr(ownership, &["doc_id", "package_name"], "package"),
        expr(
            ownership,
            &["purchase_time", "purchase_timestamp"],
            "purchase_time"
        ),
        q(&ownership.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid = integer(row, 0)?;
        let Some(package) = string(row, 1)? else {
            continue;
        };
        let mut attributes = Map::new();
        attributes.insert("package_name".into(), Value::String(package));
        attributes.insert(
            "source_catalog".into(),
            Value::String("google_play_library".into()),
        );
        let timestamp = add_timestamp(&mut attributes, "purchase_time", integer(row, 2)?);
        emit_artifact(
            Artifact {
                artifact_type: "software.package".into(),
                category: "software".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some(&ownership.name),
                    rowid.map(Value::from),
                    version,
                    None,
                ),
                sensitivity: "sensitive".into(),
            },
            "software.package",
            input,
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn emit_package(
    mut attributes: Map<String, Value>,
    input: &InputMessage,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
    rowid: u64,
    pointer: Option<String>,
    abx_source: Option<(u64, u64, &str)>,
) -> Result<(), PluginError> {
    let install = attributes
        .get("first_install_time_raw")
        .and_then(Value::as_i64);
    let timestamp = add_timestamp(&mut attributes, "first_install_time", install);
    if let Some(update) = attributes
        .get("last_update_time_raw")
        .and_then(Value::as_i64)
    {
        add_timestamp(&mut attributes, "last_update_time", Some(update));
    }
    let mut package_provenance =
        provenance(input, Some("packages"), Some(rowid.into()), None, pointer);
    if let Some((offset, length, digest)) = abx_source {
        package_provenance.format = Some("android_abx_v0".into());
        package_provenance.byte_offset = Some(offset);
        package_provenance.byte_length = Some(length);
        package_provenance.source_sha256 = Some(digest.into());
    }
    emit_artifact(
        Artifact {
            artifact_type: "software.package".into(),
            category: "software".into(),
            timestamp,
            attributes,
            provenance: package_provenance,
            sensitivity: "normal".into(),
        },
        "software.package",
        input,
        config,
        stats,
        sink,
    )
}

pub(super) fn known_attribute(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "name"
            | "codepath"
            | "resourcepath"
            | "native_library_path"
            | "nativelibrarypath"
            | "version"
            | "versioncode"
            | "versionname"
            | "userid"
            | "shareduserid"
            | "installer"
            | "installerpackage"
            | "installerpackagename"
            | "ft"
            | "it"
            | "ut"
            | "flags"
            | "publicflags"
            | "privateflags"
            | "enabled"
    )
}
fn parse_packages_abx(
    bytes: &[u8],
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    use crate::packages_abx::Value as AbxValue;
    // Decode and validate the entire bounded document before emitting anything.
    let packages = crate::packages_abx::parse(bytes, cancelled)?;
    let digest = format!("{:x}", Sha256::digest(bytes));
    let mut observations = Vec::new();
    for package in packages {
        check_cancelled(cancelled)?;
        let mut attributes = Map::new();
        for (key, value) in package.attributes {
            let lower = key.to_ascii_lowercase();
            let numeric = matches!(
                lower.as_str(),
                "version"
                    | "versioncode"
                    | "userid"
                    | "shareduserid"
                    | "flags"
                    | "publicflags"
                    | "privateflags"
                    | "ft"
                    | "it"
                    | "ut"
            );
            match value {
                AbxValue::Text(value) => add_package_attribute(&mut attributes, &key, &value),
                AbxValue::Integer(value) if numeric => {
                    if matches!(lower.as_str(), "ft" | "it" | "ut") {
                        attributes.insert(
                            if lower == "ut" {
                                "last_update_time_raw"
                            } else {
                                "first_install_time_raw"
                            }
                            .into(),
                            value.into(),
                        );
                    } else {
                        add_package_attribute(&mut attributes, &key, &value.to_string());
                    }
                }
                AbxValue::Boolean(value) if lower == "enabled" => {
                    attributes.insert("enabled".into(), value.into());
                }
                AbxValue::Integer(value) if lower == "enabled" && (value == 0 || value == 1) => {
                    attributes.insert("enabled".into(), (value == 1).into());
                }
                _ => {
                    return Err(PluginError::MalformedAbx(
                        "unsupported type for selected package attribute".into(),
                    ));
                }
            }
        }
        if attributes.contains_key("package_name") {
            observations.push((attributes, package.offset, package.length));
        }
    }
    let mut stats = ParseStats::default();
    for (index, (attributes, offset, length)) in observations.into_iter().enumerate() {
        check_cancelled(cancelled)?;
        let index = (index + 1) as u64;
        emit_package(
            attributes,
            input,
            config,
            &mut stats,
            sink,
            index,
            Some(format!("/packages/package[{index}]")),
            Some((offset, length, &digest)),
        )?;
    }
    if stats.artifacts == 0 {
        emit_warning(
            "PARTIAL_SCHEMA",
            "packages.xml ABX contained no package entries",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn add_package_attribute(attributes: &mut Map<String, Value>, raw_key: &str, value: &str) {
    let key = raw_key.to_ascii_lowercase();
    let output = match key.as_str() {
        "name" => "package_name",
        "codepath" => "code_path",
        "resourcepath" => "resource_path",
        "native_library_path" | "nativelibrarypath" => "native_library_path",
        "version" | "versioncode" => "version_code",
        "versionname" => "version_name",
        "userid" => "uid",
        "shareduserid" => "shared_uid",
        "installer" | "installerpackage" | "installerpackagename" => "installer_package",
        "ft" | "it" => "first_install_time_raw",
        "ut" => "last_update_time_raw",
        "flags" | "publicflags" => "public_flags",
        "privateflags" => "private_flags",
        "enabled" => "enabled",
        _ => return,
    };
    let parsed = if output.ends_with("_time_raw") {
        parse_package_epoch(value)
            .map(Value::from)
            .unwrap_or_else(|| Value::String(truncate(value, 1024)))
    } else if matches!(
        output,
        "uid" | "shared_uid" | "version_code" | "public_flags" | "private_flags"
    ) {
        value
            .parse::<i64>()
            .ok()
            .map(Value::from)
            .unwrap_or_else(|| Value::String(truncate(value, 1024)))
    } else if output == "enabled" {
        Value::Bool(value.eq_ignore_ascii_case("true") || value == "1")
    } else {
        Value::String(truncate(value, 8192))
    };
    attributes.insert(output.into(), parsed);
}
fn parse_package_epoch(value: &str) -> Option<i64> {
    let value = value.trim().strip_prefix("0x").unwrap_or(value.trim());
    i64::from_str_radix(value, 16).ok()
}
fn read_bounded(input: &InputMessage, config: ParseConfig) -> Result<Vec<u8>, PluginError> {
    let before = fs::symlink_metadata(&input.staged_path)?;
    if !before.is_file() || before.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(
            "packages input must be a regular non-symlink file".into(),
        ));
    }
    let limit = config.max_input_bytes.min(HARD_MAX_TEXT_BYTES);
    if before.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: before.len(),
            limit,
        });
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOATIME);
    }
    let file = options.open(&input.staged_path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() != before.len() {
        return Err(PluginError::UnsupportedInput(
            "input changed during open".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.ino() != before.ino() || opened.dev() != before.dev() {
            return Err(PluginError::UnsupportedInput(
                "input identity changed".into(),
            ));
        }
    }
    let mut bytes = Vec::new();
    let mut handle = &file;
    handle.by_ref().take(limit + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != opened.len()
        || after.len() != opened.len()
        || after.modified().ok() != opened.modified().ok()
    {
        return Err(PluginError::UnsupportedInput(
            "input changed during read".into(),
        ));
    }
    Ok(bytes)
}
fn local_name(value: &[u8]) -> String {
    String::from_utf8_lossy(value)
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_owned()
}
fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        value.to_owned()
    } else {
        let mut end = max;
        while !value.is_char_boundary(end) {
            end -= 1
        }
        format!("{}…", &value[..end])
    }
}
