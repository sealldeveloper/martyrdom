use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
};

use chrono::{DateTime, Utc};
use serde_json::json;

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError, source_name},
    parser::{
        BoundedLineReader, Emitter, artifact_for_line, base_attributes, line_provenance,
        redact_command,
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
        let basename = crate::model::input_basename(input);
        let path = source_name(input);
        if matches!(
            basename.as_str(),
            ".bash_history" | ".zsh_history" | "fish_history"
        ) && (path.contains("/home/")
            || path.starts_with("/root/")
            || path.contains("/.local/share/fish/"))
        {
            handled.insert(input.input_id.clone());
            if let Err(error) = parse_history(
                input,
                &basename,
                config,
                cancelled.clone(),
                emitter,
                stats_by_input,
            ) {
                let stats = stats_by_input.entry(input.input_id.clone()).or_default();
                emitter.warning(input, error.code(), error.to_string(), stats)?;
            }
        }
    }
    Ok(handled)
}

fn parse_history(
    input: &InputMessage,
    kind: &str,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let mut pending_bash_time = None;
    let mut pending_fish = None;
    while let Some(line) = reader.next_line()? {
        stats_by_input
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let text = line.text.trim_end().to_owned();
        if text.is_empty() {
            continue;
        }
        match kind {
            ".bash_history" => {
                if let Some(epoch) = text.strip_prefix('#').filter(|value| decimal(value)) {
                    pending_bash_time = Some(epoch.to_owned());
                } else {
                    emit_command(
                        input,
                        kind,
                        line,
                        &text,
                        pending_bash_time.take(),
                        None,
                        config,
                        emitter,
                        stats_by_input,
                    )?;
                }
            }
            ".zsh_history" => {
                if let Some(rest) = text.strip_prefix(": ") {
                    if let Some((header, command)) = rest.split_once(';') {
                        let mut fields = header.split(':');
                        let epoch = fields
                            .next()
                            .filter(|value| decimal(value))
                            .map(ToOwned::to_owned);
                        let duration = fields
                            .next()
                            .filter(|value| decimal(value))
                            .map(ToOwned::to_owned);
                        let command = command.to_owned();
                        emit_command(
                            input,
                            kind,
                            line,
                            &command,
                            epoch,
                            duration,
                            config,
                            emitter,
                            stats_by_input,
                        )?;
                        continue;
                    }
                }
                emit_command(
                    input,
                    kind,
                    line,
                    &text,
                    None,
                    None,
                    config,
                    emitter,
                    stats_by_input,
                )?;
            }
            "fish_history" => {
                if let Some(command) = text.strip_prefix("- cmd: ") {
                    let command = command.replace("\\n", "\n");
                    pending_fish = Some((line, command));
                } else if let Some(epoch) = text
                    .trim_start()
                    .strip_prefix("when: ")
                    .filter(|value| decimal(value))
                {
                    if let Some((command_line, command)) = pending_fish.take() {
                        emit_command(
                            input,
                            kind,
                            command_line,
                            &command,
                            Some(epoch.to_owned()),
                            None,
                            config,
                            emitter,
                            stats_by_input,
                        )?;
                    }
                }
            }
            _ => {}
        }
    }
    if let Some((line, command)) = pending_fish {
        emit_command(
            input,
            kind,
            line,
            &command,
            None,
            None,
            config,
            emitter,
            stats_by_input,
        )?;
    }
    stats_by_input
        .entry(input.input_id.clone())
        .or_default()
        .bytes_read = reader.bytes_read();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_command(
    input: &InputMessage,
    kind: &str,
    line: crate::parser::LineRecord,
    command: &str,
    epoch: Option<String>,
    duration: Option<String>,
    config: ParseConfig,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let stats = stats_by_input.entry(input.input_id.clone()).or_default();
    let (safe, redacted) = redact_command(command);
    let mut attributes = base_attributes("os.shell_history", input);
    attributes.insert(
        "shell".into(),
        json!(kind.trim_start_matches('.').trim_end_matches("_history")),
    );
    attributes.insert("command_redacted".into(), json!(redacted));
    attributes.insert(
        "command_length_bytes".into(),
        json!(command.len().to_string()),
    );
    if config.include_shell_commands {
        attributes.insert("command".into(), json!(safe));
    }
    if let Some(epoch) = &epoch {
        attributes.insert("timestamp_raw_unix".into(), json!(epoch));
    }
    if let Some(duration) = duration {
        attributes.insert("duration_seconds".into(), json!(duration));
    }
    if let Some(username) = username_from_path(&source_name(input)) {
        attributes.insert("username".into(), json!(username));
    }
    attributes.insert(
        "field_provenance".into(),
        json!({"command":line_provenance(&line,"command")}),
    );
    let timestamp = epoch.as_deref().and_then(unix_time);
    emitter.artifact(
        input,
        artifact_for_line(
            input,
            "os.shell_history",
            "shell history",
            &line,
            timestamp,
            attributes,
            "restricted",
        ),
        stats,
    )
}

fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn unix_time(raw: &str) -> Option<String> {
    let epoch = raw.parse::<i64>().ok()?;
    DateTime::<Utc>::from_timestamp(epoch, 0)
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn username_from_path(path: &str) -> Option<String> {
    if let Some(rest) = path.strip_prefix("/home/") {
        return rest
            .split('/')
            .next()
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned);
    }
    path.starts_with("/root/").then(|| "root".into())
}
