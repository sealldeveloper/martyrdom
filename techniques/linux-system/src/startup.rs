use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::{Value, json};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError, source_name},
    parser::{
        BoundedLineReader, Emitter, IniEntry, LineRecord, artifact_for_file, artifact_for_line,
        base_attributes, command_path, emit_unusual_startup, line_provenance, parse_ini,
        read_text_bounded, redact_command,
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
        let result = if systemd_path(&lower) || direct_systemd(&path, &basename) {
            handled.insert(input.input_id.clone());
            parse_systemd(input, config, cancelled.clone(), emitter, stats_by_input)
        } else if lower.contains("/etc/init.d/") || lower.contains("/etc/rc.d/") {
            handled.insert(input.input_id.clone());
            parse_startup_script(
                input,
                "sysv-init",
                config,
                cancelled.clone(),
                emitter,
                stats_by_input,
            )
        } else if basename == "rc.local" && lower.contains("/etc/") {
            handled.insert(input.input_id.clone());
            parse_startup_script(
                input,
                "rc-local",
                config,
                cancelled.clone(),
                emitter,
                stats_by_input,
            )
        } else if cron_path(&lower, &basename) {
            handled.insert(input.input_id.clone());
            parse_cron(input, config, cancelled.clone(), emitter, stats_by_input)
        } else if basename.ends_with(".desktop")
            && (lower.contains("/etc/xdg/autostart/") || lower.contains("/.config/autostart/"))
        {
            handled.insert(input.input_id.clone());
            parse_desktop(input, config, cancelled.clone(), emitter, stats_by_input)
        } else if shell_startup_path(&path, &basename) {
            handled.insert(input.input_id.clone());
            parse_startup_script(
                input,
                "shell-startup",
                config,
                cancelled.clone(),
                emitter,
                stats_by_input,
            )
        } else if basename == "config.v2.json" && lower.contains("/var/lib/docker/containers/") {
            handled.insert(input.input_id.clone());
            parse_container(
                input,
                "docker",
                config,
                cancelled.clone(),
                emitter,
                stats_by_input,
            )
        } else if basename == "config.json" && lower.contains("/overlay-containers/") {
            handled.insert(input.input_id.clone());
            parse_container(
                input,
                "oci",
                config,
                cancelled.clone(),
                emitter,
                stats_by_input,
            )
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

fn systemd_path(path: &str) -> bool {
    (path.contains("/systemd/") || path.contains("/.config/systemd/"))
        && [
            ".service",
            ".timer",
            ".socket",
            ".path",
            ".mount",
            ".automount",
        ]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

fn direct_systemd(path: &str, basename: &str) -> bool {
    path.matches('/').count() <= 2
        && [
            ".service",
            ".timer",
            ".socket",
            ".path",
            ".mount",
            ".automount",
        ]
        .iter()
        .any(|suffix| basename.ends_with(suffix))
}

fn parse_systemd(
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
    let basename = crate::model::input_basename(input);
    let kind = basename
        .rsplit_once('.')
        .map(|(_, extension)| extension)
        .unwrap_or("unit");
    let description = ini_first(&entries, "Unit", "Description");
    let commands = entries
        .iter()
        .filter(|entry| {
            entry.section.eq_ignore_ascii_case("Service") && entry.key.starts_with("Exec")
        })
        .collect::<Vec<_>>();

    if kind == "mount" || kind == "automount" {
        let mut attributes = base_attributes("os.volume_mount", input);
        attributes.insert("mount_name".into(), json!(basename));
        attributes.insert("mount_manager".into(), json!("systemd"));
        attributes.insert("configuration_path".into(), json!(source_name(input)));
        let section = if kind == "automount" {
            "Automount"
        } else {
            "Mount"
        };
        if let Some(value) = ini_first(&entries, "Mount", "What") {
            attributes.insert("source".into(), json!(value.value));
        }
        if let Some(value) = ini_first(&entries, section, "Where") {
            attributes.insert("mount_point".into(), json!(value.value));
        }
        if let Some(value) = ini_first(&entries, "Mount", "Type") {
            attributes.insert("filesystem_type".into(), json!(value.value));
        }
        if let Some(value) = ini_first(&entries, "Mount", "Options") {
            attributes.insert("options".into(), json!(value.value));
        }
        if let Some(value) = ini_first(&entries, "Automount", "TimeoutIdleSec") {
            attributes.insert("idle_timeout".into(), json!(value.value));
        }
        emitter.artifact(
            input,
            artifact_for_file(
                input,
                "os.volume_mount",
                "systemd unit",
                basename,
                None,
                attributes,
                "internal",
            ),
            stats,
        )?;
        return Ok(());
    }

    if kind == "timer" || kind == "path" {
        let mut attributes = base_attributes("os.scheduled_task", input);
        attributes.insert("name".into(), json!(basename));
        attributes.insert("scheduler".into(), json!("systemd"));
        attributes.insert("unit_kind".into(), json!(kind));
        attributes.insert("definition_path".into(), json!(source_name(input)));
        if let Some(description) = description {
            attributes.insert("description".into(), json!(description.value));
        }
        let schedules = entries
            .iter()
            .filter(|entry| entry.section.eq_ignore_ascii_case(if kind == "timer" { "Timer" } else { "Path" }))
            .filter(|entry| entry.key.starts_with("On") || entry.key.starts_with("Path"))
            .map(|entry| json!({"field":entry.key,"value":entry.value,"provenance":line_provenance(&entry.line, &entry.key)}))
            .collect::<Vec<_>>();
        attributes.insert("schedules".into(), Value::Array(schedules));
        if let Some(target) = ini_first(
            &entries,
            if kind == "timer" { "Timer" } else { "Path" },
            "Unit",
        ) {
            attributes.insert("target_unit".into(), json!(target.value));
        }
        attributes.insert(
            "enabled_state".into(),
            json!("unknown-unit-file-alone-does-not-prove-enable-symlink"),
        );
        emitter.artifact(
            input,
            artifact_for_file(
                input,
                "os.scheduled_task",
                "systemd unit",
                basename,
                None,
                attributes,
                "internal",
            ),
            stats,
        )?;
        return Ok(());
    }

    let mut attributes = base_attributes("os.service", input);
    attributes.insert("name".into(), json!(basename));
    attributes.insert("service_name".into(), json!(basename));
    attributes.insert("service_manager".into(), json!("systemd"));
    attributes.insert("unit_kind".into(), json!(kind));
    attributes.insert("service_path".into(), json!(source_name(input)));
    attributes.insert("definition_path".into(), json!(source_name(input)));
    attributes.insert(
        "enabled_state".into(),
        json!("unknown-unit-file-alone-does-not-prove-enable-symlink"),
    );
    if let Some(description) = description {
        attributes.insert("description".into(), json!(description.value));
    }
    if let Some(user) = ini_first(&entries, "Service", "User") {
        attributes.insert("account".into(), json!(user.value));
    }
    if let Some(restart) = ini_first(&entries, "Service", "Restart") {
        attributes.insert("restart_policy".into(), json!(restart.value));
    }
    let mut normalized_commands = Vec::new();
    for command in &commands {
        let (safe, redacted) =
            redact_command(command.value.trim_start_matches(['-', '@', ':', '+', '!']));
        normalized_commands.push(json!({
            "role": command.key,
            "command": safe,
            "redacted": redacted,
            "provenance": line_provenance(&command.line, &command.key)
        }));
    }
    attributes.insert("commands".into(), Value::Array(normalized_commands));
    if let Some(command) = commands.iter().find(|entry| entry.key == "ExecStart") {
        let raw = command.value.trim_start_matches(['-', '@', ':', '+', '!']);
        let (safe, redacted) = redact_command(raw);
        attributes.insert("command_line".into(), json!(safe));
        attributes.insert("command_redacted".into(), json!(redacted));
        if let Some(path) = command_path(raw) {
            attributes.insert("executable_path".into(), json!(path));
            attributes.insert("installation_path".into(), json!(path));
        }
    }
    emitter.artifact(
        input,
        artifact_for_file(
            input,
            "os.service",
            "systemd unit",
            basename.clone(),
            None,
            attributes,
            "internal",
        ),
        stats,
    )?;
    for command in commands {
        emit_unusual_startup(
            input,
            "systemd",
            &basename,
            command.value.trim_start_matches(['-', '@', ':', '+', '!']),
            Some(&command.line),
            emitter,
            stats,
        )?;
    }
    Ok(())
}

fn parse_startup_script(
    input: &InputMessage,
    kind: &str,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let mut commands = Vec::<LineRecord>::new();
    let mut description = None;
    while let Some(line) = reader.next_line()? {
        stats_by_input
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let trimmed = line.text.trim();
        if let Some(value) = trimmed.strip_prefix("# Short-Description:") {
            description = Some(value.trim().to_owned());
        }
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || variable_assignment(trimmed)
            || shell_control(trimmed)
        {
            continue;
        }
        commands.push(line);
        if commands.len() >= 256 {
            break;
        }
    }
    let stats = stats_by_input.entry(input.input_id.clone()).or_default();
    stats.bytes_read = reader.bytes_read();
    let artifact_type = if kind == "sysv-init" {
        "os.service"
    } else {
        "os.autorun_entry"
    };
    let mut attributes = base_attributes(artifact_type, input);
    attributes.insert("name".into(), json!(crate::model::input_basename(input)));
    attributes.insert("entry_kind".into(), json!(kind));
    attributes.insert("script_path".into(), json!(source_name(input)));
    attributes.insert("installation_path".into(), json!(source_name(input)));
    if kind == "sysv-init" {
        attributes.insert(
            "service_name".into(),
            json!(crate::model::input_basename(input)),
        );
        attributes.insert("service_manager".into(), json!("sysv-init"));
        attributes.insert("service_path".into(), json!(source_name(input)));
        attributes.insert(
            "enabled_state".into(),
            json!("unknown-rc-symlink-state-not-provided"),
        );
    } else {
        attributes.insert(
            "execution_state".into(),
            json!(if kind == "shell-startup" {
                "runs-when-corresponding-shell-profile-is-loaded"
            } else {
                "configured-startup-script-presence"
            }),
        );
    }
    if let Some(description) = description {
        attributes.insert("description".into(), json!(description));
    }
    let normalized = commands
        .iter()
        .map(|line| {
            let (command, redacted) = redact_command(line.text.trim());
            json!({"command":command,"redacted":redacted,"provenance":line_provenance(line,"command")})
        })
        .collect::<Vec<_>>();
    attributes.insert("commands".into(), Value::Array(normalized));
    attributes.insert("command_count".into(), json!(commands.len().to_string()));
    emitter.artifact(
        input,
        artifact_for_file(
            input,
            artifact_type,
            kind,
            source_name(input),
            None,
            attributes,
            "private",
        ),
        stats,
    )?;
    for line in commands {
        emit_unusual_startup(
            input,
            kind,
            &source_name(input),
            line.text.trim(),
            Some(&line),
            emitter,
            stats,
        )?;
    }
    Ok(())
}

fn parse_cron(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let path = source_name(input);
    let basename = crate::model::input_basename(input);
    if basename == "anacrontab" {
        return parse_anacron(input, config, cancelled, emitter, stats_by_input);
    }
    if path.contains("/cron.daily/")
        || path.contains("/cron.hourly/")
        || path.contains("/cron.weekly/")
        || path.contains("/cron.monthly/")
        || path.contains("/var/spool/at/")
        || path.contains("/atjobs/")
    {
        let schedule = if path.contains("/cron.daily/") {
            "daily"
        } else if path.contains("/cron.hourly/") {
            "hourly"
        } else if path.contains("/cron.weekly/") {
            "weekly"
        } else if path.contains("/cron.monthly/") {
            "monthly"
        } else {
            "at-job-time-encoded-outside-parser-contract"
        };
        let size = std::fs::metadata(&input.staged_path)?.len();
        let stats = stats_by_input.entry(input.input_id.clone()).or_default();
        stats.bytes_read = size;
        stats.records_seen += 1;
        let mut attributes = base_attributes("os.scheduled_task", input);
        attributes.insert("name".into(), json!(basename));
        attributes.insert(
            "scheduler".into(),
            json!(if path.contains("/at") {
                "at"
            } else {
                "cron-directory"
            }),
        );
        attributes.insert("schedule".into(), json!(schedule));
        attributes.insert("script_path".into(), json!(path));
        attributes.insert("executable_path".into(), json!(path));
        attributes.insert("enabled_state".into(), json!("configured-file-presence"));
        emitter.artifact(
            input,
            artifact_for_file(
                input,
                "os.scheduled_task",
                "cron script",
                basename,
                None,
                attributes,
                "private",
            ),
            stats,
        )?;
        emit_unusual_startup(input, "cron", &path, &path, None, emitter, stats)?;
        return Ok(());
    }

    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    while let Some(line) = reader.next_line()? {
        stats_by_input
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let text = line.text.trim();
        if text.is_empty() || text.starts_with('#') || variable_assignment(text) {
            continue;
        }
        let Some(record) = cron_record(text, &path) else {
            continue;
        };
        let stats = stats_by_input.entry(input.input_id.clone()).or_default();
        let (safe, redacted) = redact_command(record.command);
        let mut attributes = base_attributes("os.scheduled_task", input);
        attributes.insert(
            "name".into(),
            json!(format!("{} line {}", basename, line.number)),
        );
        attributes.insert("scheduler".into(), json!(record.scheduler));
        attributes.insert("schedule".into(), json!(record.schedule));
        attributes.insert("command_line".into(), json!(safe));
        attributes.insert("command_redacted".into(), json!(redacted));
        if let Some(user) = record.user {
            attributes.insert("account".into(), json!(user));
        }
        if let Some(executable) = command_path(record.command) {
            attributes.insert("executable_path".into(), json!(executable));
        }
        attributes.insert(
            "field_provenance".into(),
            json!({"record":line_provenance(&line,"cron-record")}),
        );
        emitter.artifact(
            input,
            artifact_for_line(
                input,
                "os.scheduled_task",
                "cron",
                &line,
                None,
                attributes,
                "private",
            ),
            stats,
        )?;
        emit_unusual_startup(
            input,
            "cron",
            &basename,
            record.command,
            Some(&line),
            emitter,
            stats,
        )?;
    }
    stats_by_input
        .entry(input.input_id.clone())
        .or_default()
        .bytes_read = reader.bytes_read();
    Ok(())
}

struct CronRecord<'a> {
    scheduler: &'static str,
    schedule: String,
    user: Option<&'a str>,
    command: &'a str,
}

fn cron_record<'a>(text: &'a str, path: &str) -> Option<CronRecord<'a>> {
    if text.starts_with('@') {
        let mut fields = text
            .splitn(3, char::is_whitespace)
            .filter(|value| !value.is_empty());
        let schedule = fields.next()?;
        let second = fields.next()?;
        let third = fields.next();
        let system = path.ends_with("/etc/crontab") || path.contains("/etc/cron.d/");
        return Some(CronRecord {
            scheduler: "cron",
            schedule: schedule.to_owned(),
            user: system.then_some(second),
            command: if system {
                third?
            } else {
                text.split_once(char::is_whitespace)?.1.trim()
            },
        });
    }
    let fields = text.split_whitespace().collect::<Vec<_>>();
    if fields.len() < 6 {
        return None;
    }
    let system = path.ends_with("/etc/crontab") || path.contains("/etc/cron.d/");
    let command_index = if system { 6 } else { 5 };
    if fields.len() <= command_index {
        return None;
    }
    let command = nth_whitespace_remainder(text, command_index)?;
    Some(CronRecord {
        scheduler: "cron",
        schedule: fields[..5].join(" "),
        user: system.then_some(fields[5]),
        command,
    })
}

fn nth_whitespace_remainder(text: &str, tokens: usize) -> Option<&str> {
    let mut in_token = false;
    let mut completed = 0usize;
    for (index, ch) in text.char_indices() {
        if ch.is_whitespace() {
            if in_token {
                completed += 1;
                in_token = false;
            }
        } else if !in_token {
            if completed == tokens {
                return Some(&text[index..]);
            }
            in_token = true;
        }
    }
    None
}

fn parse_anacron(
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
        let text = line.text.trim();
        if text.is_empty() || text.starts_with('#') || variable_assignment(text) {
            continue;
        }
        let fields = text.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 4 {
            continue;
        }
        let Some(command) = nth_whitespace_remainder(text, 3) else {
            continue;
        };
        let stats = stats_by_input.entry(input.input_id.clone()).or_default();
        let (safe, redacted) = redact_command(command);
        let mut attributes = base_attributes("os.scheduled_task", input);
        attributes.insert("name".into(), json!(fields[2]));
        attributes.insert("scheduler".into(), json!("anacron"));
        attributes.insert("period_raw".into(), json!(fields[0]));
        attributes.insert("delay_minutes_raw".into(), json!(fields[1]));
        attributes.insert(
            "schedule".into(),
            json!(format!("period={} delay_minutes={}", fields[0], fields[1])),
        );
        attributes.insert("command_line".into(), json!(safe));
        attributes.insert("command_redacted".into(), json!(redacted));
        if let Some(path) = command_path(command) {
            attributes.insert("executable_path".into(), json!(path));
        }
        attributes.insert(
            "field_provenance".into(),
            json!({"record":line_provenance(&line,"anacron-record")}),
        );
        emitter.artifact(
            input,
            artifact_for_line(
                input,
                "os.scheduled_task",
                "anacron",
                &line,
                None,
                attributes,
                "private",
            ),
            stats,
        )?;
        emit_unusual_startup(
            input,
            "anacron",
            fields[2],
            command,
            Some(&line),
            emitter,
            stats,
        )?;
    }
    stats_by_input
        .entry(input.input_id.clone())
        .or_default()
        .bytes_read = reader.bytes_read();
    Ok(())
}

fn parse_desktop(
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
    let Some(exec) = ini_first(&entries, "Desktop Entry", "Exec") else {
        return Ok(());
    };
    let hidden = ini_first(&entries, "Desktop Entry", "Hidden")
        .is_some_and(|entry| entry.value.eq_ignore_ascii_case("true"));
    let mut attributes = base_attributes("os.autorun_entry", input);
    attributes.insert(
        "name".into(),
        json!(
            ini_first(&entries, "Desktop Entry", "Name")
                .map(|entry| entry.value.clone())
                .unwrap_or_else(|| crate::model::input_basename(input))
        ),
    );
    attributes.insert("entry_kind".into(), json!("xdg-autostart"));
    attributes.insert("desktop_entry_path".into(), json!(source_name(input)));
    let (safe, redacted) = redact_command(&exec.value);
    attributes.insert("command_line".into(), json!(safe));
    attributes.insert("command_redacted".into(), json!(redacted));
    attributes.insert("enabled".into(), json!(!hidden));
    if let Some(path) = command_path(&exec.value) {
        attributes.insert("executable_path".into(), json!(path));
        attributes.insert("installation_path".into(), json!(path));
    }
    if let Some(value) = ini_first(&entries, "Desktop Entry", "OnlyShowIn") {
        attributes.insert("only_show_in".into(), json!(value.value));
    }
    attributes.insert(
        "field_provenance".into(),
        json!({"exec":line_provenance(&exec.line,"Exec")}),
    );
    emitter.artifact(
        input,
        artifact_for_file(
            input,
            "os.autorun_entry",
            "XDG desktop entry",
            "[Desktop Entry]",
            None,
            attributes,
            "private",
        ),
        stats,
    )?;
    emit_unusual_startup(
        input,
        "xdg-autostart",
        &crate::model::input_basename(input),
        &exec.value,
        Some(&exec.line),
        emitter,
        stats,
    )?;
    Ok(())
}

fn parse_container(
    input: &InputMessage,
    runtime: &str,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let text = read_text_bounded(input, config, cancelled)?;
    let document: Value = serde_json::from_str(&text)?;
    let (name, image, command) = if runtime == "docker" {
        let config_value = document.get("Config").unwrap_or(&Value::Null);
        (
            document
                .get("Name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            config_value
                .get("Image")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            json_command(config_value.get("Entrypoint"), config_value.get("Cmd")),
        )
    } else {
        let process = document.get("process").unwrap_or(&Value::Null);
        (
            document
                .pointer("/annotations/io.container.manager")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            document
                .pointer("/annotations/io.container.image.name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            json_command(process.get("args"), None),
        )
    };
    let stats = stats_by_input.entry(input.input_id.clone()).or_default();
    stats.bytes_read = text.len() as u64;
    stats.records_seen += 1;
    let Some(command) = command else {
        return Ok(());
    };
    let (safe, redacted) = redact_command(&command);
    let mut attributes = base_attributes("os.autorun_entry", input);
    attributes.insert(
        "name".into(),
        json!(name.unwrap_or_else(|| crate::model::input_basename(input))),
    );
    attributes.insert("entry_kind".into(), json!("container-startup"));
    attributes.insert("container_runtime".into(), json!(runtime));
    attributes.insert("configuration_path".into(), json!(source_name(input)));
    attributes.insert("command_line".into(), json!(safe));
    attributes.insert("command_redacted".into(), json!(redacted));
    attributes.insert("environment_emitted".into(), json!(false));
    if let Some(image) = image {
        attributes.insert("image".into(), json!(image));
    }
    if let Some(path) = command_path(&command) {
        attributes.insert("executable_path".into(), json!(path));
    }
    emitter.artifact(
        input,
        artifact_for_file(
            input,
            "os.autorun_entry",
            "container configuration",
            "startup-command",
            None,
            attributes,
            "private",
        ),
        stats,
    )?;
    emit_unusual_startup(
        input,
        "container-startup",
        runtime,
        &command,
        None,
        emitter,
        stats,
    )?;
    Ok(())
}

fn json_command(first: Option<&Value>, second: Option<&Value>) -> Option<String> {
    let mut parts = Vec::new();
    for value in [first, second].into_iter().flatten() {
        match value {
            Value::String(value) => parts.push(value.clone()),
            Value::Array(values) => {
                parts.extend(values.iter().filter_map(Value::as_str).map(shell_quote))
            }
            _ => {}
        }
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

fn shell_quote(value: &str) -> String {
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.=:".contains(&byte))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn ini_first<'a>(entries: &'a [IniEntry], section: &str, key: &str) -> Option<&'a IniEntry> {
    entries.iter().find(|entry| {
        entry.section.eq_ignore_ascii_case(section) && entry.key.eq_ignore_ascii_case(key)
    })
}

fn variable_assignment(text: &str) -> bool {
    let Some((name, _)) = text.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn shell_control(text: &str) -> bool {
    [
        "if ",
        "then",
        "else",
        "elif ",
        "fi",
        "case ",
        "esac",
        "for ",
        "while ",
        "do",
        "done",
        "function ",
        "{",
        "}",
    ]
    .iter()
    .any(|prefix| text == *prefix || text.starts_with(prefix))
}

fn cron_path(path: &str, basename: &str) -> bool {
    basename == "crontab"
        || basename == "anacrontab"
        || path.contains("/etc/cron.")
        || path.contains("/var/spool/cron/")
        || path.contains("/var/spool/at/")
        || path.contains("/atjobs/")
}

fn shell_startup_path(path: &str, basename: &str) -> bool {
    matches!(
        basename,
        "profile"
            | "bash.bashrc"
            | ".profile"
            | ".bash_profile"
            | ".bash_login"
            | ".bashrc"
            | ".zshrc"
            | ".zprofile"
            | ".zlogin"
            | ".xprofile"
            | ".xsession"
            | ".xinitrc"
    ) || path.contains("/etc/profile.d/")
}
