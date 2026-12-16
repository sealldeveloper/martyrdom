use std::{fs, sync::atomic::AtomicBool};

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError, normalize_path, source_name},
    parser::{
        ArtifactSink, artifact, check_cancelled, emit_artifact, emit_warning, looks_secret,
        put_string, safe_text,
    },
};

pub fn parse_homebrew_receipt(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let bytes = crate::developer::read(input, config, 16)?;
    let root: Value = serde_json::from_slice(&bytes)
        .map_err(|_| PluginError::Malformed("invalid Homebrew JSON".into()))?;
    let source = normalize_path(&source_name(input));
    if !root.is_object() || !crate::developer::safe(&source, config) {
        return Ok(ParseStats::default());
    }
    let install_path = source
        .rsplit_once('/')
        .map(|v| v.0)
        .ok_or_else(|| PluginError::Malformed("Homebrew receipt has no parent directory".into()))?;
    let components: Vec<_> = install_path.split('/').filter(|v| !v.is_empty()).collect();
    let marker = components
        .iter()
        .rposition(|v| v.eq_ignore_ascii_case("Cellar") || v.eq_ignore_ascii_case("Caskroom"));
    let (name, version) = marker
        .and_then(|index| {
            Some((
                components.get(index + 1)?.to_string(),
                components.get(index + 2).map(|v| v.to_string()),
            ))
        })
        .unwrap_or_else(|| (components.last().unwrap_or(&"unknown").to_string(), None));
    let mut attrs = base_attrs("homebrew_install_receipt");
    put_string(&mut attrs, "name", &name);
    put_string(&mut attrs, "install_path", install_path);
    if let Some(version) = version {
        put_string(&mut attrs, "version", version);
    }
    if let Some(value) = root
        .pointer("/source/tap")
        .and_then(Value::as_str)
        .filter(|v| crate::developer::safe(v, config) && !v.contains(' '))
    {
        put_string(&mut attrs, "package_source", value);
    }
    if let Some(value) = root
        .pointer("/source/path")
        .and_then(Value::as_str)
        .filter(|v| v.starts_with('/') && crate::developer::safe(v, config))
    {
        put_string(&mut attrs, "formula_source_path", value);
    }
    for (source_key, target) in [
        ("/installed_as_dependency", "installed_as_dependency"),
        ("/installed_on_request", "installed_on_request"),
        ("/poured_from_bottle", "poured_from_bottle"),
    ] {
        if let Some(value) = root.pointer(source_key).and_then(Value::as_bool) {
            attrs.insert(target.into(), Value::Bool(value));
        }
    }
    let timestamp = root.get("time").and_then(value_i64).and_then(unix_seconds);
    if let Some(raw) = root.get("time").and_then(value_i64) {
        put_string(&mut attrs, "install_time_raw_unix_seconds", raw.to_string());
    }
    attrs.insert(
        "path_basis".into(),
        Value::String("parent directory of INSTALL_RECEIPT.json".into()),
    );
    attrs.insert("field_provenance".into(), json!({"install_path":"evidence source parent","version":"evidence source path","package_source":"/source/tap","install_time_raw_unix_seconds":"/time"}));
    let mut stats = ParseStats {
        records_seen: 1,
        bytes_read: bytes.len() as u64,
        ..ParseStats::default()
    };
    emit_artifact(
        artifact(
            input,
            "os.installed_application",
            timestamp.clone(),
            attrs,
            "homebrew-install-receipt-json",
            "/",
            "internal",
            Some((0, bytes.len() as u64)),
        ),
        config,
        &mut stats,
        sink,
    )?;
    emit_artifact(
        crate::developer::trace(
            input,
            "Homebrew",
            "install_receipt",
            &name,
            timestamp,
            "homebrew-install-receipt-json",
            "/",
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

pub fn parse_tzfile(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let bytes = fs::read(&input.staged_path)?;
    if bytes.len() < 44 || &bytes[..4] != b"TZif" {
        return Err(PluginError::Malformed(
            "localtime is not a TZif file".into(),
        ));
    }
    let version = match bytes[4] {
        0 => "1",
        b'2' => "2",
        b'3' => "3",
        b'4' => "4",
        other => {
            return Err(PluginError::Malformed(format!(
                "unsupported TZif version byte {other}"
            )));
        }
    };
    let (abbreviations, posix_rule) = tzfile_metadata(&bytes)?;
    let mut attrs = base_attrs("tzfile");
    put_string(&mut attrs, "timezone_file", source_name(input));
    put_string(&mut attrs, "tzif_version", version);
    if !abbreviations.is_empty() {
        attrs.insert("timezone_abbreviations".into(), json!(abbreviations));
    }
    if let Some(rule) = posix_rule {
        put_string(&mut attrs, "posix_timezone_rule", rule);
    }
    if let Some(name) = input.metadata.get("timezone_name").and_then(Value::as_str) {
        put_string(&mut attrs, "timezone_identifier", name);
    }
    attrs.insert("timezone_identity_limit".into(), Value::String("TZif content does not reliably encode the IANA zone name; identifier is emitted only when supplied as evidence metadata".into()));
    attrs.insert("field_provenance".into(), json!({"tzif_version":"byte 4","timezone_abbreviations":"TZif ttinfo abbreviation table","posix_timezone_rule":"TZif v2+ footer"}));
    let mut stats = ParseStats {
        records_seen: 1,
        bytes_read: bytes.len() as u64,
        ..ParseStats::default()
    };
    emit_artifact(
        artifact(
            input,
            "os.system_info",
            None,
            attrs,
            "tzif",
            "header/ttinfo/footer",
            "internal",
            Some((0, bytes.len() as u64)),
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

pub fn parse_shell_history(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes = fs::read(&input.staged_path)?;
    if !config.include_shell_commands {
        let mut stats = ParseStats {
            bytes_read: bytes.len() as u64,
            ..ParseStats::default()
        };
        emit_warning(
            "SHELL_COMMANDS_DISABLED",
            "shell history parsing is disabled by configuration",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }
    if history_shell(&source_name(input)) == "fish" {
        return parse_fish_history(input, &bytes, config, cancelled, sink);
    }
    parse_lines(
        input,
        &bytes,
        config,
        cancelled,
        sink,
        |line, line_number, offset, length| {
            let (timestamp, command) = parse_history_line(line);
            let Some(command) = safe_text(command, config.max_text_bytes) else {
                return Ok(None);
            };
            let mut attrs = base_attrs("shell_history");
            put_string(&mut attrs, "shell", history_shell(&source_name(input)));
            put_string(&mut attrs, "history_path", source_name(input));
            attrs.insert("line_number".into(), Value::String(line_number.to_string()));
            if looks_secret(&command) {
                attrs.insert("command_redacted".into(), Value::Bool(true));
                attrs.insert(
                    "redaction_reason".into(),
                    Value::String("credential-like assignment or authorization material".into()),
                );
            } else {
                put_string(&mut attrs, "command", command);
            }
            if let Some(raw) = timestamp.as_ref().map(|v| v.1.clone()) {
                put_string(&mut attrs, "timestamp_raw", raw);
            }
            attrs.insert("field_provenance".into(), json!({"command":format!("line {line_number}"),"timestamp_raw":format!("line {line_number}")}));
            Ok(Some(artifact(
                input,
                "os.shell_history",
                timestamp.map(|v| v.0),
                attrs,
                "shell-history-text",
                format!("line:{line_number}"),
                "restricted",
                Some((offset, length)),
            )))
        },
    )
}

pub fn parse_mounts(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes = fs::read(&input.staged_path)?;
    parse_lines(
        input,
        &bytes,
        config,
        cancelled,
        sink,
        |line, line_number, offset, length| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return Ok(None);
            }
            let source = source_name(input);
            let basename = source.rsplit('/').next().unwrap_or_default();
            let mut attrs = base_attrs(if basename.starts_with("auto_") {
                "automount_map"
            } else {
                "filesystem_table"
            });
            let fields: Vec<_> = trimmed.split_whitespace().collect();
            if basename == "auto_master" || basename.starts_with("auto_") {
                if fields.len() < 2 {
                    return Ok(None);
                }
                put_string(&mut attrs, "mount_point", fields[0]);
                put_string(&mut attrs, "map", fields[1]);
                if fields.len() > 2 {
                    attrs.insert("options".into(), json!(fields[2..]));
                }
            } else {
                if fields.len() < 3 {
                    return Ok(None);
                }
                put_string(&mut attrs, "device_or_source", fields[0]);
                put_string(&mut attrs, "mount_point", fields[1]);
                put_string(&mut attrs, "filesystem_type", fields[2]);
                if let Some(options) = fields.get(3) {
                    attrs.insert(
                        "options".into(),
                        json!(options.split(',').collect::<Vec<_>>()),
                    );
                }
            }
            put_string(&mut attrs, "definition_path", source);
            attrs.insert("line_number".into(), Value::String(line_number.to_string()));
            attrs.insert(
                "field_provenance".into(),
                json!({"definition":format!("line {line_number}")}),
            );
            Ok(Some(artifact(
                input,
                "os.volume_mount",
                None,
                attrs,
                "mount-configuration-text",
                format!("line:{line_number}"),
                "internal",
                Some((offset, length)),
            )))
        },
    )
}

pub fn parse_scheduled_text(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes = fs::read(&input.staged_path)?;
    parse_lines(
        input,
        &bytes,
        config,
        cancelled,
        sink,
        |line, line_number, offset, length| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || is_environment_assignment(trimmed)
            {
                return Ok(None);
            }
            let fields: Vec<_> = trimmed.split_whitespace().collect();
            let source = source_name(input);
            let system_crontab =
                source.ends_with("/etc/crontab") || source.contains("/etc/cron.d/");
            let (schedule, user_index, command_index) =
                if fields.first().is_some_and(|value| value.starts_with('@')) {
                    let command_index = if system_crontab { 2 } else { 1 };
                    (
                        fields.first().copied().unwrap_or_default().to_owned(),
                        if system_crontab { Some(1) } else { None },
                        command_index,
                    )
                } else {
                    if fields.len() < 6 {
                        return Ok(None);
                    }
                    (
                        fields[..5].join(" "),
                        if system_crontab { Some(5) } else { None },
                        if system_crontab { 6 } else { 5 },
                    )
                };
            if fields.len() <= command_index {
                return Ok(None);
            }
            let command = fields[command_index..].join(" ");
            let mut attrs = base_attrs("cron_or_at_task");
            put_string(&mut attrs, "schedule", schedule);
            if let Some(index) = user_index {
                if let Some(user) = fields.get(index) {
                    put_string(&mut attrs, "user_name", *user);
                }
            }
            if looks_secret(&command) {
                attrs.insert("command_redacted".into(), Value::Bool(true));
            } else {
                put_string(&mut attrs, "command", command.clone());
            }
            if let Some(target) = command_target(&command) {
                put_string(&mut attrs, "program_path", target.clone());
                add_unusual(&mut attrs, &target);
            }
            put_string(&mut attrs, "definition_path", source);
            attrs.insert("line_number".into(), Value::String(line_number.to_string()));
            attrs.insert("field_provenance".into(), json!({"schedule":format!("line {line_number}, fields 1-5"),"command":format!("line {line_number}")}));
            Ok(Some(artifact(
                input,
                "os.scheduled_task",
                None,
                attrs,
                "cron-text",
                format!("line:{line_number}"),
                "restricted",
                Some((offset, length)),
            )))
        },
    )
}

pub fn parse_startup_script(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes = fs::read(&input.staged_path)?;
    parse_lines(
        input,
        &bytes,
        config,
        cancelled,
        sink,
        |line, line_number, offset, length| {
            let trimmed = line.trim();
            if is_non_execution_shell_line(trimmed) {
                return Ok(None);
            }
            let mut attrs = base_attrs(if source_name(input).contains("/etc/periodic/") {
                "periodic_script"
            } else {
                "shell_startup"
            });
            put_string(&mut attrs, "definition_path", source_name(input));
            attrs.insert("line_number".into(), Value::String(line_number.to_string()));
            if looks_secret(trimmed) {
                attrs.insert("command_redacted".into(), Value::Bool(true));
            } else {
                put_string(&mut attrs, "command", trimmed);
            }
            if let Some(target) = command_target(trimmed) {
                put_string(&mut attrs, "program_path", target.clone());
                add_unusual(&mut attrs, &target);
            }
            attrs.insert(
                "field_provenance".into(),
                json!({"command":format!("line {line_number}")}),
            );
            let artifact_type = if source_name(input).contains("/etc/periodic/") {
                "os.scheduled_task"
            } else {
                "os.autorun_entry"
            };
            Ok(Some(artifact(
                input,
                artifact_type,
                None,
                attrs,
                "shell-startup-text",
                format!("line:{line_number}"),
                "restricted",
                Some((offset, length)),
            )))
        },
    )
}

fn parse_lines<F>(
    _input: &InputMessage,
    bytes: &[u8],
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    mut parse: F,
) -> Result<ParseStats, PluginError>
where
    F: FnMut(&str, u64, u64, u64) -> Result<Option<crate::model::Artifact>, PluginError>,
{
    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..ParseStats::default()
    };
    let mut start = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'\n' {
            continue;
        }
        check_cancelled(cancelled)?;
        let line_number = stats.records_seen + 1;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let raw = &bytes[start..index];
        if raw.len() > config.max_text_bytes {
            return Err(PluginError::TextLimit(raw.len()));
        }
        let line = String::from_utf8_lossy(raw)
            .trim_end_matches('\r')
            .to_owned();
        if let Some(artifact_value) =
            parse(&line, line_number, start as u64, (index + 1 - start) as u64)?
        {
            emit_artifact(artifact_value, config, &mut stats, sink)?;
        }
        start = index + 1;
        if stats.records_seen % config.progress_interval == 0 {
            sink.progress(
                start as u64,
                Some(bytes.len() as u64),
                "parsing text records",
            )?;
        }
    }
    if start < bytes.len() {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let raw = &bytes[start..];
        if raw.len() > config.max_text_bytes {
            return Err(PluginError::TextLimit(raw.len()));
        }
        let line = String::from_utf8_lossy(raw)
            .trim_end_matches('\r')
            .to_owned();
        if let Some(artifact_value) =
            parse(&line, stats.records_seen, start as u64, raw.len() as u64)?
        {
            emit_artifact(artifact_value, config, &mut stats, sink)?;
        }
    }
    Ok(stats)
}

fn parse_fish_history(
    input: &InputMessage,
    bytes: &[u8],
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let text = String::from_utf8_lossy(bytes);
    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..ParseStats::default()
    };
    let mut offset = 0usize;
    let mut current: Option<(String, usize, u64, Option<String>)> = None;
    for raw in text.split_inclusive('\n') {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let line = raw.trim_end_matches(['\r', '\n']);
        if let Some(command) = line.trim_start().strip_prefix("- cmd:") {
            if let Some(record) = current.take() {
                emit_fish_record(input, record, offset, config, &mut stats, sink)?;
            }
            current = safe_text(command.trim(), config.max_text_bytes)
                .map(|value| (value, offset, stats.records_seen, None));
        } else if let Some(raw_when) = line.trim_start().strip_prefix("when:") {
            if let Some((_, _, _, timestamp)) = current.as_mut() {
                *timestamp = safe_text(raw_when.trim(), 64);
            }
        }
        offset += raw.len();
    }
    if let Some(record) = current.take() {
        emit_fish_record(input, record, bytes.len(), config, &mut stats, sink)?;
    }
    Ok(stats)
}
fn emit_fish_record(
    input: &InputMessage,
    record: (String, usize, u64, Option<String>),
    end: usize,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let (command, start, line_number, raw_timestamp) = record;
    let mut attrs = base_attrs("shell_history");
    put_string(&mut attrs, "shell", "fish");
    put_string(&mut attrs, "history_path", source_name(input));
    attrs.insert("line_number".into(), Value::String(line_number.to_string()));
    if looks_secret(&command) {
        attrs.insert("command_redacted".into(), Value::Bool(true));
        attrs.insert(
            "redaction_reason".into(),
            Value::String("credential-like assignment or authorization material".into()),
        );
    } else {
        put_string(&mut attrs, "command", command);
    }
    if let Some(raw) = raw_timestamp.as_ref() {
        put_string(&mut attrs, "timestamp_raw", raw);
    }
    attrs.insert("field_provenance".into(), json!({"command":format!("line {line_number}, cmd"),"timestamp_raw":"following when field"}));
    let timestamp = raw_timestamp
        .as_deref()
        .and_then(|value| value.parse::<i64>().ok())
        .and_then(unix_seconds);
    emit_artifact(
        artifact(
            input,
            "os.shell_history",
            timestamp,
            attrs,
            "fish-history-yaml",
            format!("line:{line_number}"),
            "restricted",
            Some((start as u64, end.saturating_sub(start) as u64)),
        ),
        config,
        stats,
        sink,
    )
}

fn parse_history_line(line: &str) -> (Option<(String, String)>, &str) {
    if let Some(rest) = line.strip_prefix(": ") {
        if let Some((meta, command)) = rest.split_once(';') {
            let raw = meta.split(':').next().unwrap_or_default().trim();
            if let Ok(seconds) = raw.parse::<i64>() {
                return (
                    unix_seconds(seconds).map(|utc| (utc, raw.to_owned())),
                    command,
                );
            }
        }
    }
    (None, line)
}
fn history_shell(source: &str) -> &'static str {
    let lower = source.to_ascii_lowercase();
    if lower.contains("zsh") {
        "zsh"
    } else if lower.contains("bash") {
        "bash"
    } else if lower.contains("fish") {
        "fish"
    } else {
        "shell"
    }
}
fn unix_seconds(value: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp(value, 0).map(|v| v.to_rfc3339())
}
fn value_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
        .or_else(|| value.as_str()?.parse().ok())
}
fn is_environment_assignment(line: &str) -> bool {
    let first = line.split_whitespace().next().unwrap_or_default();
    first.contains('=') && !first.starts_with('/')
}
fn is_non_execution_shell_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || is_environment_assignment(trimmed) {
        return true;
    }
    let first = trimmed
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_end_matches(';')
        .to_ascii_lowercase();
    matches!(
        first.as_str(),
        "export"
            | "unset"
            | "typeset"
            | "readonly"
            | "alias"
            | "unalias"
            | "setopt"
            | "unsetopt"
            | "autoload"
            | "bindkey"
            | "zstyle"
            | "compdef"
            | "function"
            | "if"
            | "then"
            | "elif"
            | "else"
            | "fi"
            | "case"
            | "esac"
            | "for"
            | "while"
            | "until"
            | "select"
            | "do"
            | "done"
            | "{"
            | "}"
            | "return"
    )
}
fn command_target(command: &str) -> Option<String> {
    let paths: Vec<String> = command
        .split_whitespace()
        .map(|word| {
            word.trim_matches(|c| c == '\'' || c == '"' || c == '(' || c == ')' || c == ';')
                .to_owned()
        })
        .filter(|word| word.starts_with('/') || word.starts_with("~/"))
        .collect();
    if paths.len() > 1
        && matches!(
            paths[0].as_str(),
            "/bin/sh"
                | "/bin/bash"
                | "/bin/zsh"
                | "/bin/csh"
                | "/bin/tcsh"
                | "/usr/bin/python"
                | "/usr/bin/python3"
                | "/usr/bin/ruby"
                | "/usr/bin/perl"
                | "/usr/bin/osascript"
        )
    {
        return paths.get(1).cloned();
    }
    paths.into_iter().next()
}
fn add_unusual(attrs: &mut Map<String, Value>, path: &str) {
    let lower = normalize_path(path).to_ascii_lowercase();
    let reason = if lower.starts_with("/tmp/")
        || lower.starts_with("/private/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("/private/var/tmp/")
    {
        Some("startup target is in a temporary directory")
    } else if lower.starts_with("/users/shared/") {
        Some("startup target is in the shared user directory")
    } else if lower.contains("/downloads/") {
        Some("startup target is in a Downloads directory")
    } else if lower.contains("/.trash/") || lower.contains("/.cache/") {
        Some("startup target is in a hidden trash or cache directory")
    } else {
        None
    };
    if let Some(reason) = reason {
        attrs.insert("unusual_location".into(), Value::Bool(true));
        attrs.insert("location_reason".into(), Value::String(reason.into()));
        attrs.insert(
            "assessment".into(),
            Value::String("location-review-only; no maliciousness claim".into()),
        );
    }
}
fn base_attrs(kind: &str) -> Map<String, Value> {
    let mut attrs = Map::new();
    attrs.insert("platform".into(), Value::String("macos".into()));
    attrs.insert("evidence_kind".into(), Value::String(kind.into()));
    attrs
}

fn tzfile_metadata(bytes: &[u8]) -> Result<(Vec<String>, Option<String>), PluginError> {
    let first = tz_block(bytes, 0, 4)?;
    let mut abbreviations = first.0;
    let mut posix = None;
    if bytes[4] >= b'2' {
        let second_header = first.1;
        if second_header + 44 <= bytes.len() && &bytes[second_header..second_header + 4] == b"TZif"
        {
            let second = tz_block(bytes, second_header, 8)?;
            abbreviations = second.0;
            let tail = &bytes[second.1..];
            if let Some(start) = tail.iter().position(|v| *v == b'\n') {
                if let Some(end) = tail[start + 1..].iter().position(|v| *v == b'\n') {
                    posix = safe_text(
                        &String::from_utf8_lossy(&tail[start + 1..start + 1 + end]),
                        4096,
                    );
                }
            }
        }
    }
    abbreviations.sort();
    abbreviations.dedup();
    Ok((abbreviations, posix))
}
fn tz_block(
    bytes: &[u8],
    header: usize,
    time_width: usize,
) -> Result<(Vec<String>, usize), PluginError> {
    if header + 44 > bytes.len() {
        return Err(PluginError::Malformed("truncated TZif header".into()));
    }
    let ttisgmt = be32(bytes, header + 20)? as usize;
    let ttisstd = be32(bytes, header + 24)? as usize;
    let leap = be32(bytes, header + 28)? as usize;
    let timecnt = be32(bytes, header + 32)? as usize;
    let typecnt = be32(bytes, header + 36)? as usize;
    let charcnt = be32(bytes, header + 40)? as usize;
    if typecnt > 256 || charcnt > 65536 || timecnt > 10_000_000 || leap > 1_000_000 {
        return Err(PluginError::Malformed("unreasonable TZif counts".into()));
    }
    let data = header + 44;
    let ttinfo = data
        .checked_add(
            timecnt
                .checked_mul(time_width)
                .ok_or_else(|| PluginError::Malformed("TZif size overflow".into()))?,
        )
        .and_then(|v| v.checked_add(timecnt))
        .ok_or_else(|| PluginError::Malformed("TZif size overflow".into()))?;
    let abbreviations_start = ttinfo
        .checked_add(
            typecnt
                .checked_mul(6)
                .ok_or_else(|| PluginError::Malformed("TZif size overflow".into()))?,
        )
        .ok_or_else(|| PluginError::Malformed("TZif size overflow".into()))?;
    let end = abbreviations_start
        .checked_add(charcnt)
        .and_then(|v| v.checked_add(leap.checked_mul(time_width + 4)?))
        .and_then(|v| v.checked_add(ttisstd))
        .and_then(|v| v.checked_add(ttisgmt))
        .ok_or_else(|| PluginError::Malformed("TZif size overflow".into()))?;
    if end > bytes.len() {
        return Err(PluginError::Malformed("truncated TZif data block".into()));
    }
    let table = &bytes[abbreviations_start..abbreviations_start + charcnt];
    let mut values = Vec::new();
    for entry in table.split(|b| *b == 0) {
        if let Ok(text) = std::str::from_utf8(entry) {
            if let Some(text) = safe_text(text, 64) {
                values.push(text);
            }
        }
    }
    Ok((values, end))
}
fn be32(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    let raw: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PluginError::Malformed("truncated TZif integer".into()))?
        .try_into()
        .map_err(|_| PluginError::Malformed("invalid TZif integer".into()))?;
    Ok(u32::from_be_bytes(raw))
}
