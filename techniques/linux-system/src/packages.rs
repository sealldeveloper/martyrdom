use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance, source_name,
    },
    parser::{BoundedLineReader, Emitter, LineRecord, base_attributes, line_provenance, parse_ini},
};

#[derive(Debug, Clone)]
struct PathEvidence {
    paths: Vec<String>,
    source: String,
}

#[derive(Debug, Clone)]
struct Package {
    input: InputMessage,
    locator: String,
    line: Option<LineRecord>,
    manager: String,
    name: String,
    version: Option<String>,
    architecture: Option<String>,
    description: Option<String>,
    publisher: Option<String>,
    package_url: Option<String>,
    install_timestamp_raw: Option<String>,
    install_timestamp: Option<String>,
    install_paths: Vec<String>,
    executable_paths: Vec<String>,
    path_evidence_sources: Vec<String>,
    extra: Map<String, Value>,
}

pub fn parse_and_emit(
    inputs: &[InputMessage],
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<BTreeSet<String>, PluginError> {
    let mut handled = BTreeSet::new();
    let mut dpkg_paths = BTreeMap::<String, PathEvidence>::new();
    let mut pacman_paths = BTreeMap::<String, PathEvidence>::new();
    let mut apt_auto = BTreeSet::new();

    for input in inputs {
        let path = source_name(input);
        let basename = crate::model::input_basename(input);
        if path.contains("/var/lib/dpkg/info/") && basename.ends_with(".list") {
            handled.insert(input.input_id.clone());
            let package = basename.trim_end_matches(".list").to_owned();
            let evidence = PathEvidence {
                paths: parse_path_list(input, config, cancelled.clone(), stats_by_input)?,
                source: source_name(input),
            };
            dpkg_paths.insert(package.clone(), evidence.clone());
            if let Some((name, _)) = package.split_once(':') {
                dpkg_paths.entry(name.to_owned()).or_insert(evidence);
            }
        } else if path.contains("/var/lib/pacman/local/") && basename == "files" {
            handled.insert(input.input_id.clone());
            if let Some(key) = parent_name(&path) {
                pacman_paths.insert(
                    key,
                    PathEvidence {
                        paths: parse_pacman_files(
                            input,
                            config,
                            cancelled.clone(),
                            stats_by_input,
                        )?,
                        source: source_name(input),
                    },
                );
            }
        } else if basename == "extended_states" && path.contains("/var/lib/apt/") {
            handled.insert(input.input_id.clone());
            parse_apt_extended(
                input,
                config,
                cancelled.clone(),
                &mut apt_auto,
                stats_by_input,
            )?;
        }
    }

    let mut packages = Vec::new();
    for input in inputs {
        let path = source_name(input);
        let basename = crate::model::input_basename(input);
        if basename == "status" && (path.ends_with("/var/lib/dpkg/status") || path == "/status") {
            handled.insert(input.input_id.clone());
            parse_dpkg_status(
                input,
                config,
                cancelled.clone(),
                &dpkg_paths,
                &apt_auto,
                &mut packages,
                stats_by_input,
            )?;
        } else if basename.eq_ignore_ascii_case("rpmdb.sqlite") && path.contains("/var/lib/rpm/") {
            handled.insert(input.input_id.clone());
            parse_rpm_sqlite(
                input,
                config,
                cancelled.clone(),
                &mut packages,
                stats_by_input,
            )?;
        } else if basename == "Packages" && path.contains("/var/lib/rpm/") {
            handled.insert(input.input_id.clone());
            let stats = stats_by_input.entry(input.input_id.clone()).or_default();
            stats.bytes_read = std::fs::metadata(&input.staged_path)?.len();
            emitter.warning(
                input,
                "LEGACY_RPMDB_UNSUPPORTED",
                "legacy Berkeley DB/NDB rpm Packages evidence is preserved but not decoded; rpmdb.sqlite is supported",
                stats,
            )?;
        } else if basename == "desc" && path.contains("/var/lib/pacman/local/") {
            handled.insert(input.input_id.clone());
            let key = parent_name(&path).unwrap_or_default();
            parse_pacman_desc(
                input,
                config,
                cancelled.clone(),
                pacman_paths.get(&key).cloned(),
                &mut packages,
                stats_by_input,
            )?;
        } else if basename == "installed"
            && (path.ends_with("/lib/apk/db/installed") || path == "/installed")
        {
            handled.insert(input.input_id.clone());
            parse_apk_installed(
                input,
                config,
                cancelled.clone(),
                &mut packages,
                stats_by_input,
            )?;
        } else if basename == "snap.yaml" && (path.contains("/snap/") || path == "/snap.yaml") {
            handled.insert(input.input_id.clone());
            parse_snap(
                input,
                config,
                cancelled.clone(),
                &mut packages,
                stats_by_input,
            )?;
        } else if basename == "metadata" && (path.contains("/flatpak/app/") || path == "/metadata")
        {
            handled.insert(input.input_id.clone());
            parse_flatpak(
                input,
                config,
                cancelled.clone(),
                &mut packages,
                stats_by_input,
            )?;
        }
    }

    for mut package in packages {
        emitter.check_cancelled()?;
        sanitize_paths(&mut package.install_paths, config.max_paths_per_artifact);
        sanitize_paths(&mut package.executable_paths, config.max_paths_per_artifact);
        let stats = stats_by_input
            .entry(package.input.input_id.clone())
            .or_default();
        let mut attributes = base_attributes("os.installed_application", &package.input);
        attributes.insert("name".into(), json!(package.name));
        attributes.insert("package_name".into(), json!(package.name));
        attributes.insert("package_manager".into(), json!(package.manager));
        if package.manager == "rpm" {
            attributes.insert("package_ecosystems".into(), json!(["rpm", "dnf", "yum"]));
        }
        put(&mut attributes, "version", package.version);
        put(&mut attributes, "architecture", package.architecture);
        put(&mut attributes, "description", package.description);
        put(&mut attributes, "publisher", package.publisher);
        put(&mut attributes, "package_url", package.package_url);
        if let Some(raw) = package.install_timestamp_raw {
            attributes.insert("install_time_raw".into(), json!(raw));
        }
        attributes.insert("installation_paths".into(), json!(package.install_paths));
        attributes.insert("executable_paths".into(), json!(package.executable_paths));
        let preferred_installation_path = if matches!(package.manager.as_str(), "snap" | "flatpak")
        {
            package.install_paths.first()
        } else {
            package
                .executable_paths
                .first()
                .or_else(|| package.install_paths.first())
        };
        if let Some(first) = preferred_installation_path {
            attributes.insert("installation_path".into(), json!(first));
        }
        if let Some(first) = package.executable_paths.first() {
            attributes.insert("executable_path".into(), json!(first));
        }
        attributes.insert(
            "path_evidence_sources".into(),
            json!(package.path_evidence_sources),
        );
        if let Some(line) = &package.line {
            attributes.insert(
                "record_provenance".into(),
                line_provenance(line, "package-record"),
            );
        }
        attributes.insert(
            "path_resolution".into(),
            json!(if package.install_paths.is_empty() {
                "not-present-in-selected-package-evidence"
            } else {
                "evidence-backed-file-list"
            }),
        );
        attributes.insert(
            "path_count".into(),
            json!(package.install_paths.len().to_string()),
        );
        attributes.insert(
            "executable_path_count".into(),
            json!(package.executable_paths.len().to_string()),
        );
        attributes.extend(package.extra);
        let (offset, length) = package
            .line
            .as_ref()
            .map(|line| (Some(line.offset), Some(line.byte_length)))
            .unwrap_or((None, None));
        emitter.artifact(
            &package.input,
            Artifact {
                artifact_type: "os.installed_application".into(),
                category: "data".into(),
                timestamp: package.install_timestamp,
                attributes,
                provenance: provenance(
                    &package.input,
                    &format!("{} package database", package.manager),
                    package.locator,
                    offset,
                    length,
                ),
                sensitivity: "public".into(),
            },
            stats,
        )?;
    }

    Ok(handled)
}

fn parse_path_list(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<Vec<String>, PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    let mut paths = Vec::new();
    while let Some(line) = reader.next_line()? {
        stat.records_seen += 1;
        let path = line.text.trim();
        if valid_absolute_path(path) {
            paths.push(path.to_owned());
        }
        if paths.len() >= config.max_paths_per_artifact {
            break;
        }
    }
    stat.bytes_read = reader.bytes_read();
    Ok(paths)
}

fn parse_dpkg_status(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    dpkg_paths: &BTreeMap<String, PathEvidence>,
    apt_auto: &BTreeSet<String>,
    packages: &mut Vec<Package>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    let mut fields = BTreeMap::<String, String>::new();
    let mut record_line = None;
    let mut last_key = None::<String>;
    while let Some(line) = reader.next_line()? {
        if line.text.is_empty() {
            emit_dpkg_record(
                input,
                &fields,
                record_line.take(),
                dpkg_paths,
                apt_auto,
                packages,
            );
            fields.clear();
            last_key = None;
            continue;
        }
        if record_line.is_none() {
            record_line = Some(line.clone());
        }
        stat.records_seen += 1;
        if line.text.starts_with(' ') {
            if let Some(key) = &last_key {
                if key == "Description" {
                    fields.entry(key.clone()).and_modify(|value| {
                        value.push('\n');
                        value.push_str(line.text.trim());
                    });
                }
            }
            continue;
        }
        if let Some((key, value)) = line.text.split_once(':') {
            let key = key.to_owned();
            fields.insert(key.clone(), value.trim().to_owned());
            last_key = Some(key);
        }
    }
    emit_dpkg_record(input, &fields, record_line, dpkg_paths, apt_auto, packages);
    stat.bytes_read = reader.bytes_read();
    Ok(())
}

fn emit_dpkg_record(
    input: &InputMessage,
    fields: &BTreeMap<String, String>,
    line: Option<LineRecord>,
    dpkg_paths: &BTreeMap<String, PathEvidence>,
    apt_auto: &BTreeSet<String>,
    packages: &mut Vec<Package>,
) {
    if fields.get("Status").map(String::as_str) != Some("install ok installed") {
        return;
    }
    let Some(name) = fields.get("Package").cloned() else {
        return;
    };
    let architecture = fields.get("Architecture").cloned();
    let qualified = architecture.as_ref().map(|arch| format!("{name}:{arch}"));
    let path_evidence = qualified
        .as_ref()
        .and_then(|key| dpkg_paths.get(key))
        .or_else(|| dpkg_paths.get(&name))
        .cloned();
    let paths = path_evidence
        .as_ref()
        .map(|evidence| evidence.paths.clone())
        .unwrap_or_default();
    let path_evidence_sources = path_evidence
        .map(|evidence| vec![evidence.source])
        .unwrap_or_else(|| vec![source_name(input)]);
    let executable_paths = executable_paths(&paths);
    let mut extra = Map::new();
    extra.insert("automatic_install".into(), json!(apt_auto.contains(&name)));
    if let Some(source) = fields.get("Source") {
        extra.insert("source_package".into(), json!(source));
    }
    packages.push(Package {
        input: input.clone(),
        locator: format!("Package:{name}"),
        line,
        manager: "dpkg".into(),
        name,
        version: fields.get("Version").cloned(),
        architecture,
        description: fields.get("Description").cloned(),
        publisher: fields.get("Maintainer").cloned(),
        package_url: fields.get("Homepage").cloned(),
        install_timestamp_raw: None,
        install_timestamp: None,
        install_paths: paths,
        executable_paths,
        path_evidence_sources,
        extra,
    });
}

fn parse_apt_extended(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    automatic: &mut BTreeSet<String>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    let mut package = None;
    let mut auto = false;
    while let Some(line) = reader.next_line()? {
        stat.records_seen += 1;
        if line.text.is_empty() {
            if auto {
                if let Some(package) = package.take() {
                    automatic.insert(package);
                }
            }
            package = None;
            auto = false;
        } else if let Some(value) = line.text.strip_prefix("Package:") {
            package = Some(value.trim().to_owned());
        } else if let Some(value) = line.text.strip_prefix("Auto-Installed:") {
            auto = value.trim() == "1";
        }
    }
    if auto {
        if let Some(package) = package {
            automatic.insert(package);
        }
    }
    stat.bytes_read = reader.bytes_read();
    Ok(())
}

fn parse_pacman_files(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<Vec<String>, PluginError> {
    let sections = parse_percent_sections(input, config, cancelled, stats)?;
    Ok(sections
        .get("FILES")
        .into_iter()
        .flatten()
        .filter(|path| !path.ends_with('/'))
        .map(|path| format!("/{}", path.trim_start_matches('/')))
        .take(config.max_paths_per_artifact)
        .collect())
}

fn parse_pacman_desc(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    path_evidence: Option<PathEvidence>,
    packages: &mut Vec<Package>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let sections = parse_percent_sections(input, config, cancelled, stats)?;
    let Some(name) = first_section(&sections, "NAME") else {
        return Ok(());
    };
    let install_raw = first_section(&sections, "INSTALLDATE");
    let install_timestamp = install_raw.as_deref().and_then(unix_time);
    let mut extra = Map::new();
    if let Some(reason) = first_section(&sections, "REASON") {
        extra.insert("install_reason_raw".into(), json!(reason));
    }
    if let Some(size) = first_section(&sections, "ISIZE") {
        extra.insert("installed_size_bytes".into(), json!(size));
    }
    let paths = path_evidence
        .as_ref()
        .map(|evidence| evidence.paths.clone())
        .unwrap_or_default();
    let path_evidence_sources = path_evidence
        .map(|evidence| vec![evidence.source])
        .unwrap_or_else(|| vec![source_name(input)]);
    packages.push(Package {
        input: input.clone(),
        locator: format!("%NAME%/{name}"),
        line: None,
        manager: "pacman".into(),
        name,
        version: first_section(&sections, "VERSION"),
        architecture: first_section(&sections, "ARCH"),
        description: first_section(&sections, "DESC"),
        publisher: first_section(&sections, "PACKAGER"),
        package_url: first_section(&sections, "URL"),
        install_timestamp_raw: install_raw,
        install_timestamp,
        executable_paths: executable_paths(&paths),
        install_paths: paths,
        path_evidence_sources,
        extra,
    });
    Ok(())
}

fn parse_percent_sections(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<BTreeMap<String, Vec<String>>, PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    let mut section = None;
    let mut values = BTreeMap::<String, Vec<String>>::new();
    while let Some(line) = reader.next_line()? {
        stat.records_seen += 1;
        let text = line.text.trim();
        if text.starts_with('%') && text.ends_with('%') && text.len() > 2 {
            section = Some(text.trim_matches('%').to_owned());
        } else if !text.is_empty() {
            if let Some(section) = &section {
                values
                    .entry(section.clone())
                    .or_default()
                    .push(text.to_owned());
            }
        }
    }
    stat.bytes_read = reader.bytes_read();
    Ok(values)
}

fn first_section(sections: &BTreeMap<String, Vec<String>>, key: &str) -> Option<String> {
    sections.get(key)?.first().cloned()
}

fn parse_apk_installed(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    packages: &mut Vec<Package>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    let mut fields = BTreeMap::<char, String>::new();
    let mut paths = Vec::new();
    let mut current_dir = String::new();
    let mut record_line = None;
    while let Some(line) = reader.next_line()? {
        if line.text.is_empty() {
            emit_apk_record(input, &fields, &paths, record_line.take(), packages);
            fields.clear();
            paths.clear();
            current_dir.clear();
            continue;
        }
        if record_line.is_none() {
            record_line = Some(line.clone());
        }
        stat.records_seen += 1;
        if line.text.len() >= 2 && line.text.as_bytes()[1] == b':' {
            let key = line.text.as_bytes()[0] as char;
            let value = &line.text[2..];
            match key {
                'F' => current_dir = value.trim_matches('/').to_owned(),
                'R' => {
                    if paths.len() < config.max_paths_per_artifact {
                        let path = if current_dir.is_empty() {
                            format!("/{}", value.trim_start_matches('/'))
                        } else {
                            format!("/{}/{}", current_dir, value.trim_start_matches('/'))
                        };
                        if valid_absolute_path(&path) {
                            paths.push(path);
                        }
                    }
                }
                _ => {
                    fields.insert(key, value.to_owned());
                }
            }
        }
    }
    emit_apk_record(input, &fields, &paths, record_line, packages);
    stat.bytes_read = reader.bytes_read();
    Ok(())
}

fn emit_apk_record(
    input: &InputMessage,
    fields: &BTreeMap<char, String>,
    paths: &[String],
    line: Option<LineRecord>,
    packages: &mut Vec<Package>,
) {
    let Some(name) = fields.get(&'P').cloned() else {
        return;
    };
    let mut extra = Map::new();
    if let Some(size) = fields.get(&'I') {
        extra.insert("installed_size_bytes".into(), json!(size));
    }
    packages.push(Package {
        input: input.clone(),
        locator: format!("P:{name}"),
        line,
        manager: "apk".into(),
        name,
        version: fields.get(&'V').cloned(),
        architecture: fields.get(&'A').cloned(),
        description: fields.get(&'T').cloned(),
        publisher: fields.get(&'m').cloned(),
        package_url: fields.get(&'U').cloned(),
        install_timestamp_raw: None,
        install_timestamp: None,
        install_paths: paths.to_vec(),
        executable_paths: executable_paths(paths),
        path_evidence_sources: vec![source_name(input)],
        extra,
    });
}

fn parse_snap(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    packages: &mut Vec<Package>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let mut fields = BTreeMap::new();
    let mut apps = BTreeMap::<String, String>::new();
    let mut in_apps = false;
    let mut current_app = None::<String>;
    while let Some(line) = reader.next_line()? {
        stats
            .entry(input.input_id.clone())
            .or_default()
            .records_seen += 1;
        let raw = &line.text;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len().saturating_sub(raw.trim_start().len());
        if indent == 0 {
            in_apps = trimmed == "apps:";
            current_app = None;
            if let Some((key, value)) = trimmed.split_once(':') {
                if !value.trim().is_empty() {
                    fields.insert(key.to_owned(), yaml_scalar(value));
                }
            }
        } else if in_apps && indent <= 2 && trimmed.ends_with(':') {
            current_app = Some(trimmed.trim_end_matches(':').to_owned());
        } else if in_apps && trimmed.starts_with("command:") {
            if let Some(app) = &current_app {
                apps.insert(
                    app.clone(),
                    yaml_scalar(trimmed.trim_start_matches("command:")),
                );
            }
        }
    }
    stats.entry(input.input_id.clone()).or_default().bytes_read = reader.bytes_read();
    let Some(name) = fields.get("name").cloned() else {
        return Ok(());
    };
    let source = source_name(input);
    let install_root = source
        .strip_suffix("/meta/snap.yaml")
        .map(ToOwned::to_owned);
    let install_paths = install_root.clone().into_iter().collect::<Vec<_>>();
    let executable_paths = install_root
        .as_ref()
        .into_iter()
        .flat_map(|root| {
            apps.values().filter_map(move |command| {
                let command = command.split_whitespace().next().unwrap_or_default();
                if command.is_empty() || command.starts_with('/') || command.contains("..") {
                    None
                } else {
                    Some(format!("{root}/{}", command.trim_start_matches('/')))
                }
            })
        })
        .collect::<Vec<_>>();
    let mut extra = Map::new();
    extra.insert("applications".into(), json!(apps));
    put(
        &mut extra,
        "confinement",
        fields.get("confinement").cloned(),
    );
    put(&mut extra, "base", fields.get("base").cloned());
    packages.push(Package {
        input: input.clone(),
        locator: "snap.yaml".into(),
        line: None,
        manager: "snap".into(),
        name,
        version: fields.get("version").cloned(),
        architecture: fields.get("architectures").cloned(),
        description: fields.get("summary").cloned(),
        publisher: fields.get("publisher").cloned(),
        package_url: fields.get("website").cloned(),
        install_timestamp_raw: None,
        install_timestamp: None,
        install_paths,
        executable_paths,
        path_evidence_sources: vec![source_name(input)],
        extra,
    });
    Ok(())
}

fn parse_flatpak(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    packages: &mut Vec<Package>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let (entries, bytes) = parse_ini(input, config, cancelled)?;
    let stats_entry = stats.entry(input.input_id.clone()).or_default();
    stats_entry.bytes_read = bytes;
    stats_entry.records_seen += entries.len() as u64;
    let mut fields = BTreeMap::new();
    for entry in entries {
        if entry.section.eq_ignore_ascii_case("Application") {
            fields.insert(entry.key, entry.value);
        }
    }
    let source = source_name(input);
    let path_id = source
        .split("/flatpak/app/")
        .nth(1)
        .and_then(|suffix| suffix.split('/').next())
        .map(ToOwned::to_owned);
    let name = fields.get("name").cloned().or(path_id).unwrap_or_default();
    if name.is_empty() {
        return Ok(());
    }
    let install_root = source
        .strip_suffix("/metadata")
        .unwrap_or(&source)
        .to_owned();
    let mut extra = Map::new();
    put(&mut extra, "runtime", fields.get("runtime").cloned());
    put(&mut extra, "sdk", fields.get("sdk").cloned());
    put(&mut extra, "command", fields.get("command").cloned());
    packages.push(Package {
        input: input.clone(),
        locator: "[Application]".into(),
        line: None,
        manager: "flatpak".into(),
        name,
        version: fields.get("branch").cloned(),
        architecture: fields.get("arch").cloned(),
        description: None,
        publisher: None,
        package_url: None,
        install_timestamp_raw: None,
        install_timestamp: None,
        install_paths: vec![install_root],
        executable_paths: Vec::new(),
        path_evidence_sources: vec![source_name(input)],
        extra,
    });
    Ok(())
}

fn has_sqlite_wal_or_shm_companion(input: &InputMessage) -> bool {
    let has_companion = |suffix: &str| {
        let mut candidate = input.staged_path.as_os_str().to_os_string();
        candidate.push(suffix);
        std::fs::symlink_metadata(std::path::Path::new(&candidate)).is_ok()
    };
    if has_companion("-wal") || has_companion("-shm") {
        return true;
    }
    input.companions.iter().any(|path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with("-wal") || name.ends_with("-shm"))
    })
}

fn sqlite_immutable_uri(path: &std::path::Path) -> Option<String> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let raw = path.to_str()?;
    if raw.starts_with("//") {
        return None;
    }
    let mut uri = String::with_capacity(raw.len() + 28);
    uri.push_str("file:");
    for byte in raw.bytes() {
        if byte < 0x20 || byte >= 0x7f || matches!(byte, b'%' | b'?' | b'#') {
            uri.push('%');
            uri.push(HEX[(byte >> 4) as usize] as char);
            uri.push(HEX[(byte & 0x0f) as usize] as char);
        } else {
            uri.push(byte as char);
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Some(uri)
}

fn parse_rpm_sqlite(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    packages: &mut Vec<Package>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let size = crate::parser::validate_regular_file(input, config)?;
    let mut header = [0_u8; 16];
    File::open(&input.staged_path)?.read_exact(&mut header)?;
    if &header != b"SQLite format 3\0" {
        return Err(PluginError::Malformed(
            "rpmdb.sqlite has no SQLite header".into(),
        ));
    }
    let mut connection = if !has_sqlite_wal_or_shm_companion(input)
        && let Some(uri) = sqlite_immutable_uri(&input.staged_path)
    {
        Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )
    } else {
        Connection::open_with_flags(
            &input.staged_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    }
    .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    let cancel = cancelled.clone();
    connection
        .progress_handler(10_000, Some(move || cancel.load(Ordering::Relaxed)))
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    let table = connection
        .query_row(
            "SELECT name FROM sqlite_schema WHERE type='table' AND lower(name)='packages' LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(|error| PluginError::Sqlite(format!("Packages table unavailable: {error}")))?;
    let sql = format!(
        "SELECT hnum, blob FROM \"{}\" ORDER BY hnum LIMIT {}",
        table.replace('"', "\"\""),
        config.max_records.saturating_add(1)
    );
    let mut statement = connection
        .prepare(&sql)
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    let mut rows = statement
        .query([])
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    stat.bytes_read = size;
    let source = source_name(input);
    while let Some(row) = rows
        .next()
        .map_err(|error| PluginError::Sqlite(error.to_string()))?
    {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        stat.records_seen += 1;
        if stat.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let hnum = row
            .get::<_, i64>(0)
            .map_err(|error| PluginError::Sqlite(error.to_string()))?;
        let blob = row
            .get_ref(1)
            .map_err(|error| PluginError::Sqlite(error.to_string()))?
            .as_blob()
            .map_err(|error| PluginError::Sqlite(error.to_string()))?;
        if let Some(package) =
            rpm_package(input, &source, hnum, blob, config.max_paths_per_artifact)?
        {
            packages.push(package);
        }
    }
    Ok(())
}

fn rpm_package(
    input: &InputMessage,
    source: &str,
    hnum: i64,
    blob: &[u8],
    max_paths: usize,
) -> Result<Option<Package>, PluginError> {
    let (index_count, store_size, indexes_start) = if let Some(header_start) = blob
        .windows(4)
        .take(64)
        .position(|window| window == [0x8e, 0xad, 0xe8, 0x01])
    {
        if header_start + 16 > blob.len() {
            return Ok(None);
        }
        (
            be_u32(blob, header_start + 8)? as usize,
            be_u32(blob, header_start + 12)? as usize,
            header_start + 16,
        )
    } else {
        // SQLite rpmdb stores the immutable header region without the
        // on-disk 8-byte magic/version/reserved prefix: nindex, hsize,
        // index entries, then the data store.
        if blob.len() < 8 {
            return Ok(None);
        }
        (be_u32(blob, 0)? as usize, be_u32(blob, 4)? as usize, 8)
    };
    if index_count > 1_000_000 {
        return Err(PluginError::Malformed(
            "rpm header index count is unreasonable".into(),
        ));
    }
    let store_start = indexes_start
        .checked_add(
            index_count
                .checked_mul(16)
                .ok_or_else(|| PluginError::Malformed("rpm header overflow".into()))?,
        )
        .ok_or_else(|| PluginError::Malformed("rpm header overflow".into()))?;
    let store_end = store_start
        .checked_add(store_size)
        .ok_or_else(|| PluginError::Malformed("rpm store overflow".into()))?;
    if store_end > blob.len() {
        return Ok(None);
    }
    let store = &blob[store_start..store_end];
    let mut tag_name = None;
    let mut tag_version = None;
    let mut tag_release = None;
    let mut tag_summary = None;
    let mut tag_installtime = None;
    let mut tag_size = None;
    let mut tag_vendor = None;
    let mut tag_license = None;
    let mut tag_packager = None;
    let mut tag_url = None;
    let mut tag_arch = None;
    let mut tag_dirindexes = None;
    let mut tag_basenames = None;
    let mut tag_dirnames = None;
    for index in 0..index_count {
        let offset = indexes_start + index * 16;
        let tag = be_u32(blob, offset)?;
        let kind = be_u32(blob, offset + 4)?;
        let data_offset = be_u32(blob, offset + 8)? as usize;
        let count = be_u32(blob, offset + 12)? as usize;
        if data_offset <= store.len() {
            let entry = Some((kind, data_offset, count));
            match tag {
                1000 => tag_name = entry,
                1001 => tag_version = entry,
                1002 => tag_release = entry,
                1004 => tag_summary = entry,
                1008 => tag_installtime = entry,
                1009 => tag_size = entry,
                1011 => tag_vendor = entry,
                1014 => tag_license = entry,
                1015 => tag_packager = entry,
                1020 => tag_url = entry,
                1022 => tag_arch = entry,
                1116 => tag_dirindexes = entry,
                1117 => tag_basenames = entry,
                1118 => tag_dirnames = entry,
                _ => {}
            }
        }
    }
    let Some(name) = rpm_string(store, tag_name) else {
        return Ok(None);
    };
    let version = rpm_string(store, tag_version);
    let release = rpm_string(store, tag_release);
    let version = match (version, release) {
        (Some(version), Some(release)) => Some(format!("{version}-{release}")),
        (version, _) => version,
    };
    let directories = rpm_strings(store, tag_dirnames, 1_000_000);
    let basenames = rpm_strings(store, tag_basenames, max_paths);
    let indexes = rpm_int32s(store, tag_dirindexes, max_paths);
    let mut install_paths = Vec::with_capacity(basenames.len().min(indexes.len()));
    for (position, basename) in basenames.into_iter().enumerate() {
        let Some(directory_index) = indexes.get(position).copied().map(|value| value as usize)
        else {
            break;
        };
        let Some(directory) = directories.get(directory_index) else {
            continue;
        };
        let path = format!("{directory}{basename}");
        if valid_absolute_path(&path) {
            install_paths.push(path);
        }
    }
    let install_raw = rpm_first_int32(store, tag_installtime).map(|value| value.to_string());
    let install_timestamp = install_raw.as_deref().and_then(unix_time);
    let mut extra = Map::new();
    if let Some(value) = rpm_string(store, tag_license) {
        extra.insert("license".into(), json!(value));
    }
    if let Some(value) = rpm_first_int32(store, tag_size) {
        extra.insert("installed_size_bytes".into(), json!(value.to_string()));
    }
    Ok(Some(Package {
        input: input.clone(),
        locator: format!("Packages.hnum={hnum}"),
        line: None,
        manager: "rpm".into(),
        name,
        version,
        architecture: rpm_string(store, tag_arch),
        description: rpm_string(store, tag_summary),
        publisher: rpm_string(store, tag_vendor).or_else(|| rpm_string(store, tag_packager)),
        package_url: rpm_string(store, tag_url),
        install_timestamp_raw: install_raw,
        install_timestamp,
        executable_paths: executable_paths(&install_paths),
        install_paths,
        path_evidence_sources: vec![source.to_owned()],
        extra,
    }))
}

fn rpm_string(store: &[u8], entry: Option<(u32, usize, usize)>) -> Option<String> {
    let (kind, offset, _) = entry?;
    if !matches!(kind, 6 | 8 | 9) || offset >= store.len() {
        return None;
    }
    let end = store[offset..]
        .iter()
        .position(|byte| *byte == 0)
        .map(|length| offset + length)
        .unwrap_or(store.len());
    Some(String::from_utf8_lossy(&store[offset..end]).into_owned())
        .filter(|value| !value.is_empty())
}

fn rpm_strings(store: &[u8], entry: Option<(u32, usize, usize)>, max_items: usize) -> Vec<String> {
    let Some((kind, mut offset, count)) = entry else {
        return Vec::new();
    };
    if !matches!(kind, 6 | 8 | 9) || offset >= store.len() {
        return Vec::new();
    }
    let take = count.min(max_items).min(1_000_000);
    let mut values = Vec::with_capacity(take.min(1024));
    for _ in 0..take {
        let Some(length) = store[offset..].iter().position(|byte| *byte == 0) else {
            break;
        };
        values.push(String::from_utf8_lossy(&store[offset..offset + length]).into_owned());
        offset += length + 1;
        if offset >= store.len() {
            break;
        }
    }
    values
}

fn rpm_first_int32(store: &[u8], entry: Option<(u32, usize, usize)>) -> Option<u32> {
    let (kind, offset, count) = entry?;
    if kind != 4 || count == 0 || offset >= store.len() {
        return None;
    }
    be_u32(store, offset).ok()
}

fn rpm_int32s(store: &[u8], entry: Option<(u32, usize, usize)>, max_items: usize) -> Vec<u32> {
    let Some((kind, offset, count)) = entry else {
        return Vec::new();
    };
    if kind != 4 || offset >= store.len() {
        return Vec::new();
    }
    let take = count.min(max_items).min(1_000_000);
    (0..take)
        .filter_map(|index| be_u32(store, offset.checked_add(index * 4)?).ok())
        .collect()
}

fn be_u32(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PluginError::Malformed("truncated rpm header".into()))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn executable_paths(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|path| {
            [
                "/bin/",
                "/sbin/",
                "/usr/bin/",
                "/usr/sbin/",
                "/usr/local/bin/",
                "/usr/local/sbin/",
                "/usr/libexec/",
            ]
            .iter()
            .any(|prefix| path.starts_with(prefix))
                && !path.ends_with('/')
        })
        .cloned()
        .collect()
}

fn valid_absolute_path(path: &str) -> bool {
    path.starts_with('/') && !path.contains('\0') && !path.split('/').any(|part| part == "..")
}

fn sanitize_paths(paths: &mut Vec<String>, maximum: usize) {
    paths.retain(|path| valid_absolute_path(path));
    paths.sort();
    paths.dedup();
    paths.truncate(maximum);
}

fn unix_time(raw: &str) -> Option<String> {
    let epoch = raw.parse::<i64>().ok()?;
    DateTime::<Utc>::from_timestamp(epoch, 0)
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn parent_name(path: &str) -> Option<String> {
    path.trim_end_matches('/')
        .rsplit_once('/')
        .and_then(|(parent, _)| parent.rsplit('/').next())
        .map(ToOwned::to_owned)
}

fn yaml_scalar(value: &str) -> String {
    value.trim().trim_matches(['\'', '"']).to_owned()
}

fn put(attributes: &mut Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        attributes.insert(key.into(), json!(value));
    }
}
