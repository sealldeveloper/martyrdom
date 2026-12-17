use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    io::{BufRead, BufReader, Read},
    sync::atomic::AtomicBool,
};

use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance},
    parser::{ArtifactSink, check_cancelled, emit_artifact, emit_warning},
    time::{normalize_rfc3339, unix_to_rfc3339},
};

#[derive(Default)]
struct Bookmark {
    href: String,
    added: Option<String>,
    modified: Option<String>,
    visited: Option<String>,
    title: Option<String>,
    xml_path: String,
}

pub fn parse_xbel(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = File::open(&input.staged_path)?;
    let mut reader = Reader::from_reader(BufReader::with_capacity(64 * 1024, file));
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    let mut depth = 0usize;
    let mut events = 0u64;
    let mut bookmark: Option<Bookmark> = None;
    let mut in_title = false;
    let mut title = String::new();
    let mut index = 0u64;
    let mut stats = ParseStats::default();
    loop {
        check_cancelled(cancelled)?;
        events += 1;
        if events > config.max_xml_events {
            return Err(PluginError::XmlEventLimit(config.max_xml_events));
        }
        match reader.read_event_into(&mut buffer)? {
            Event::Start(event) => {
                depth += 1;
                if depth > config.max_xml_depth {
                    return Err(PluginError::XmlDepthLimit(config.max_xml_depth));
                }
                let qualified_name = event.name();
                let name = local_name(qualified_name.as_ref());
                if name == b"bookmark" {
                    index += 1;
                    bookmark = Some(bookmark_from_start(&event, index)?);
                } else if name == b"title" && bookmark.is_some() {
                    in_title = true;
                    title.clear();
                }
            }
            Event::Empty(event) => {
                let qualified_name = event.name();
                if local_name(qualified_name.as_ref()) == b"bookmark" {
                    index += 1;
                    let item = bookmark_from_start(&event, index)?;
                    stats.records_seen += 1;
                    if item.href.is_empty() {
                        emit_warning(
                            "XBEL_MISSING_HREF",
                            format!("{} has no href", item.xml_path),
                            &mut stats,
                            sink,
                        )?;
                    } else {
                        emit_recent_item(input, item, config, &mut stats, sink)?;
                    }
                }
            }
            Event::Text(event) if in_title => {
                let value = event.decode().map_err(|error| {
                    PluginError::Malformed(format!("invalid XBEL text: {error}"))
                })?;
                if title.len() + value.len() <= config.max_text_bytes {
                    title.push_str(&value);
                }
            }
            Event::End(event) => {
                let qualified_name = event.name();
                let name = local_name(qualified_name.as_ref());
                if name == b"title" {
                    if let Some(item) = bookmark.as_mut() {
                        item.title = Some(title.trim().to_owned()).filter(|v| !v.is_empty());
                    }
                    in_title = false;
                }
                if name == b"bookmark" {
                    if let Some(item) = bookmark.take() {
                        stats.records_seen += 1;
                        if item.href.is_empty() {
                            emit_warning(
                                "XBEL_MISSING_HREF",
                                format!("{} has no href", item.xml_path),
                                &mut stats,
                                sink,
                            )?;
                        } else {
                            emit_recent_item(input, item, config, &mut stats, sink)?;
                        }
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Event::DocType(_) => return Err(PluginError::UnsafeXml),
            Event::Eof => break,
            _ => {}
        }
        buffer.clear();
    }
    Ok(stats)
}

fn local_name(name: &[u8]) -> &[u8] {
    name.rsplit(|byte| *byte == b':').next().unwrap_or(name)
}

fn bookmark_from_start(event: &BytesStart<'_>, index: u64) -> Result<Bookmark, PluginError> {
    let mut item = Bookmark {
        xml_path: format!("/xbel/bookmark[{index}]"),
        ..Bookmark::default()
    };
    for attribute in event.attributes().with_checks(false) {
        let attribute = attribute
            .map_err(|error| PluginError::Malformed(format!("invalid XBEL attribute: {error}")))?;
        let key = local_name(attribute.key.as_ref());
        let value = attribute
            .unescape_value()
            .map_err(|error| {
                PluginError::Malformed(format!("invalid XBEL attribute value: {error}"))
            })?
            .into_owned();
        match key {
            b"href" => item.href = value,
            b"added" => item.added = Some(value),
            b"modified" => item.modified = Some(value),
            b"visited" => item.visited = Some(value),
            _ => {}
        }
    }
    Ok(item)
}

fn emit_recent_item(
    input: &InputMessage,
    item: Bookmark,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let raw_time = item
        .modified
        .as_deref()
        .or(item.visited.as_deref())
        .or(item.added.as_deref());
    let timestamp = raw_time.and_then(normalize_rfc3339);
    let mut attributes = Map::new();
    attributes.insert("target".into(), Value::String(item.href));
    if let Some(title) = item.title {
        attributes.insert("title".into(), Value::String(title));
    }
    if let Some(value) = item.added {
        attributes.insert("added_time_raw".into(), Value::String(value));
    }
    if let Some(value) = item.modified {
        attributes.insert("modified_time_raw".into(), Value::String(value));
    }
    if let Some(value) = item.visited {
        attributes.insert("visited_time_raw".into(), Value::String(value));
    }
    attributes.insert("platform".into(), Value::String("linux".into()));
    emit_artifact(
        Artifact {
            artifact_type: "os.recent_item".into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: provenance(input, "xbel", item.xml_path, Some("xbel-1.0")),
            sensitivity: "private".into(),
        },
        config,
        stats,
        sink,
    )
}

pub fn parse_shell_history(
    input: &InputMessage,
    kind: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = File::open(&input.staged_path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line = Vec::new();
    let mut line_number = 0u64;
    let mut pending_bash_time = None;
    let mut pending_fish_command: Option<(u64, String)> = None;
    let mut stats = ParseStats::default();
    loop {
        check_cancelled(cancelled)?;
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        line_number += 1;
        if line.len() > config.max_text_bytes {
            emit_warning(
                "SHELL_LINE_TOO_LONG",
                format!(
                    "line {line_number} exceeded {} bytes",
                    config.max_text_bytes
                ),
                &mut stats,
                sink,
            )?;
            continue;
        }
        let text = String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        if text.is_empty() {
            continue;
        }
        match kind {
            ".bash_history" => {
                if let Some(epoch) = text
                    .strip_prefix('#')
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                {
                    pending_bash_time = Some(epoch);
                    continue;
                }
                emit_shell(
                    input,
                    kind,
                    line_number,
                    &text,
                    pending_bash_time.take(),
                    None,
                    config,
                    &mut stats,
                    sink,
                )?;
            }
            ".zsh_history" => {
                if let Some(rest) = text.strip_prefix(": ") {
                    if let Some((header, command)) = rest.split_once(';') {
                        let mut fields = header.split(':');
                        let epoch = fields.next().and_then(|v| v.parse::<i64>().ok());
                        let duration = fields.next().and_then(|v| v.parse::<u64>().ok());
                        emit_shell(
                            input,
                            kind,
                            line_number,
                            command,
                            epoch,
                            duration,
                            config,
                            &mut stats,
                            sink,
                        )?;
                        continue;
                    }
                }
                emit_shell(
                    input,
                    kind,
                    line_number,
                    &text,
                    None,
                    None,
                    config,
                    &mut stats,
                    sink,
                )?;
            }
            "fish_history" => {
                if let Some(command) = text.strip_prefix("- cmd: ") {
                    pending_fish_command = Some((line_number, command.replace("\\n", "\n")));
                } else if let Some(epoch) = text
                    .trim_start()
                    .strip_prefix("when: ")
                    .and_then(|v| v.parse::<i64>().ok())
                {
                    if let Some((command_line, command)) = pending_fish_command.take() {
                        emit_shell(
                            input,
                            kind,
                            command_line,
                            &command,
                            Some(epoch),
                            None,
                            config,
                            &mut stats,
                            sink,
                        )?;
                    }
                }
            }
            _ => unreachable!(),
        }
    }
    if let Some((command_line, command)) = pending_fish_command.take() {
        emit_shell(
            input,
            kind,
            command_line,
            &command,
            None,
            None,
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn emit_shell(
    input: &InputMessage,
    shell: &str,
    line: u64,
    command: &str,
    epoch: Option<i64>,
    duration: Option<u64>,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    stats.records_seen += 1;
    let redacted = redact_command(command);
    let mut hasher = Sha256::new();
    hasher.update(command.as_bytes());
    let mut attributes = Map::new();
    attributes.insert(
        "shell".into(),
        Value::String(
            shell
                .trim_matches('_')
                .trim_start_matches('.')
                .trim_end_matches("_history")
                .to_owned(),
        ),
    );
    attributes.insert(
        "command_sha256".into(),
        Value::String(format!("{:x}", hasher.finalize())),
    );
    attributes.insert("command_redacted".into(), Value::Bool(redacted != command));
    if config.include_shell_commands {
        attributes.insert("command".into(), Value::String(redacted));
    }
    if let Some(epoch) = epoch {
        attributes.insert("timestamp_raw_unix".into(), json!(epoch));
    }
    if let Some(duration) = duration {
        attributes.insert("duration_seconds".into(), json!(duration));
    }
    attributes.insert("line".into(), json!(line));
    emit_artifact(
        Artifact {
            artifact_type: "os.shell_history".into(),
            category: "data".into(),
            timestamp: epoch.and_then(unix_to_rfc3339),
            attributes,
            provenance: provenance(input, "shell-history", format!("line:{line}"), Some(shell)),
            sensitivity: "restricted".into(),
        },
        config,
        stats,
        sink,
    )
}

pub(crate) fn redact_command(command: &str) -> String {
    const NEEDLES: [&[u8]; 14] = [
        b"password",
        b"passwd",
        b"token",
        b"secret",
        b"api_key",
        b"api-key",
        b"apikey",
        b"authorization",
        b"bearer ",
        b"private_key",
        b"private-key",
        b"aws_access_key",
        b"client_secret",
        b"begin private key",
    ];
    let bytes = command.as_bytes();
    let sensitive = NEEDLES
        .iter()
        .any(|needle| contains_ascii_ignore_case(bytes, needle));
    if sensitive {
        "[REDACTED: command contained a credential-like assignment]".into()
    } else {
        command.to_owned()
    }
}

fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

pub fn parse_os_release(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let fields = parse_key_value_file(input, config, cancelled)?;
    let mut attributes = Map::new();
    for key in [
        "NAME",
        "PRETTY_NAME",
        "ID",
        "ID_LIKE",
        "VERSION",
        "VERSION_ID",
        "BUILD_ID",
        "VARIANT",
        "VARIANT_ID",
    ] {
        if let Some(value) = fields.get(key) {
            attributes.insert(key.to_ascii_lowercase(), Value::String(value.clone()));
        }
    }
    if attributes.is_empty() {
        return Err(PluginError::Malformed(
            "os-release has no recognized fields".into(),
        ));
    }
    attributes.insert("platform".into(), Value::String("linux".into()));
    let mut stats = ParseStats {
        records_seen: 1,
        ..ParseStats::default()
    };
    emit_artifact(
        Artifact {
            artifact_type: "os.system_info".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: provenance(input, "freedesktop-os-release", "/", Some("os-release")),
            sensitivity: "public".into(),
        },
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_key_value_file(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<String, String>, PluginError> {
    let mut text = String::new();
    File::open(&input.staged_path)?
        .take(config.max_input_bytes + 1)
        .read_to_string(&mut text)?;
    check_cancelled(cancelled)?;
    if text.len() as u64 > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: text.len() as u64,
            limit: config.max_input_bytes,
        });
    }
    let mut fields = BTreeMap::new();
    for line in text.lines().take(10_000) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim().trim_matches('"').replace("\\\"", "\"");
            fields.insert(key.trim().to_owned(), value);
        }
    }
    Ok(fields)
}

pub fn parse_dpkg_status(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = File::open(&input.staged_path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut fields = BTreeMap::<&'static str, String>::new();
    let mut in_stanza = false;
    let mut stats = ParseStats::default();
    let mut bytes = 0u64;
    let mut seen = HashSet::new();
    let mut line = String::with_capacity(512);
    loop {
        check_cancelled(cancelled)?;
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed_line = line.trim_end_matches(['\r', '\n']);
        bytes = bytes.saturating_add(trimmed_line.len() as u64 + 1);
        if bytes > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: bytes,
                limit: config.max_input_bytes,
            });
        }
        if trimmed_line.is_empty() {
            emit_package(
                input,
                &mut fields,
                in_stanza,
                &mut seen,
                config,
                &mut stats,
                sink,
            )?;
            fields.clear();
            in_stanza = false;
            continue;
        }
        if trimmed_line.starts_with(' ') {
            continue;
        }
        if let Some((key, value)) = trimmed_line.split_once(':') {
            in_stanza = true;
            let static_key = match key {
                "Status" => Some("Status"),
                "Package" => Some("Package"),
                "Architecture" => Some("Architecture"),
                "Version" => Some("Version"),
                "Maintainer" => Some("Maintainer"),
                "Description" => Some("Description"),
                _ => None,
            };
            if let Some(static_key) = static_key {
                fields.insert(static_key, value.trim().to_owned());
            }
        }
    }
    emit_package(
        input,
        &mut fields,
        in_stanza,
        &mut seen,
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn emit_package(
    input: &InputMessage,
    fields: &mut BTreeMap<&'static str, String>,
    in_stanza: bool,
    seen: &mut HashSet<String>,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    stats.records_seen += u64::from(in_stanza);
    if fields.get("Status").map(String::as_str) != Some("install ok installed") {
        return Ok(());
    }
    let Some(package) = fields.get("Package").cloned() else {
        return Ok(());
    };
    let architecture = fields.get("Architecture").cloned().unwrap_or_default();
    let identity = format!("{package}:{architecture}");
    if !seen.insert(identity) {
        return Ok(());
    }
    let mut attributes = Map::new();
    attributes.insert("name".into(), Value::String(package));
    for (source, target) in [
        ("Version", "version"),
        ("Architecture", "architecture"),
        ("Maintainer", "publisher"),
        ("Description", "description"),
    ] {
        if let Some(value) = fields.get(source) {
            attributes.insert(target.into(), Value::String(value.clone()));
        }
    }
    attributes.insert("package_manager".into(), Value::String("dpkg".into()));
    attributes.insert("platform".into(), Value::String("linux".into()));
    emit_artifact(
        Artifact {
            artifact_type: "os.installed_application".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: provenance(
                input,
                "debian-status",
                format!(
                    "Package:{}/Architecture:{}",
                    fields.get("Package").unwrap(),
                    architecture
                ),
                Some("debian-control"),
            ),
            sensitivity: "public".into(),
        },
        config,
        stats,
        sink,
    )
}

#[cfg(test)]
mod tests {
    use super::redact_command;
    #[test]
    fn redacts_credential_like_shell_commands_only() {
        assert_eq!(redact_command("echo hello"), "echo hello");
        assert!(redact_command("curl --password hunter2 host").starts_with("[REDACTED"));
        assert!(redact_command("export AWS_SECRET_ACCESS_KEY=value").starts_with("[REDACTED"));
    }
}
