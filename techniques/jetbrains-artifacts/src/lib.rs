//! Offline JetBrains IDE forensic parser for Martyrdom.
//!
//! Supports:
//! - `recentProjects.xml` and `recentSolutions.xml` -> `dev.ide_project`
//! - `dataSources.xml` and `dataSources.local.xml` -> `db.saved_connection`
//! - `LocalHistory/changes.storageData` (+ optional `changes.storageRecordIndex`) -> `dev.local_history_event`

pub mod data_sources;
pub mod local_history;
pub mod model;
pub mod protocol;
pub mod recent_projects;
pub mod time;

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, json};
use sha2::{Digest, Sha256};

use crate::{
    data_sources::{JetBrainsDataSource, parse_data_sources},
    local_history::{LocalHistoryChange, LocalHistoryChangeSet, parse_local_history},
    model::{path_basename, resolve_source_path},
    recent_projects::{
        RecentProjectEntry, infer_ide_family_from_source, parse_recent_projects,
    },
};

pub use model::{
    Artifact, ArtifactSink, CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
    ParseStats, PluginError, Provenance, Warning,
};

pub const ARTIFACT_TYPE_IDE_PROJECT: &str = "dev.ide_project";
pub const ARTIFACT_TYPE_SAVED_CONNECTION: &str = "db.saved_connection";
pub const ARTIFACT_TYPE_LOCAL_HISTORY: &str = "dev.local_history_event";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    RecentProjects { is_rider_solutions: bool },
    DataSources { is_local: bool },
    LocalHistory,
}

/// Parses a single staged JetBrains IDE artifact file and streams normalized artifacts to `sink`.
pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;

    let source = resolve_source_path(input)?;
    let kind = detect_input_kind(&source, &input.staged_path)?;

    match kind {
        InputKind::RecentProjects { is_rider_solutions } => {
            parse_recent_projects_input(input, &source, is_rider_solutions, &config, &cancelled, sink)
        }
        InputKind::DataSources { is_local } => {
            parse_data_sources_input(input, &source, is_local, &config, &cancelled, sink)
        }
        InputKind::LocalHistory => {
            parse_local_history_input(input, &source, &config, &cancelled, sink)
        }
    }
}

fn detect_input_kind(source: &str, staged_path: &Path) -> Result<InputKind, PluginError> {
    let candidates = [
        Some(path_basename(source)),
        staged_path.file_name().and_then(|s| s.to_str()),
    ];
    for name in candidates.into_iter().flatten() {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "recentprojects.xml" => {
                return Ok(InputKind::RecentProjects {
                    is_rider_solutions: false,
                });
            }
            "recentsolutions.xml" => {
                return Ok(InputKind::RecentProjects {
                    is_rider_solutions: true,
                });
            }
            "datasources.xml" => {
                return Ok(InputKind::DataSources { is_local: false });
            }
            "datasources.local.xml" => {
                return Ok(InputKind::DataSources { is_local: true });
            }
            "changes.storagedata" => {
                return Ok(InputKind::LocalHistory);
            }
            _ => {}
        }
    }
    Err(PluginError::UnsupportedInput(format!(
        "unrecognized JetBrains input filename in {source:?}"
    )))
}

fn parse_recent_projects_input(
    input: &InputMessage,
    source: &str,
    is_rider_solutions: bool,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (bytes, sha256) =
        read_bounded_regular_file_with_sha256(&input.staged_path, config.max_xml_bytes, cancelled)?;
    let bytes_read = bytes.len() as u64;

    let parsed = parse_recent_projects(&bytes, source, config, cancelled)?;
    let mut stats = ParseStats {
        bytes_read,
        ..ParseStats::default()
    };

    for warning in parsed.warnings {
        sink.warning(warning)?;
        stats.warnings += 1;
    }

    let format = if is_rider_solutions {
        "jetbrains_recent_solutions_xml"
    } else {
        "jetbrains_recent_projects_xml"
    };
    let total = parsed.projects.len() as u64;

    for (idx, project) in parsed.projects.iter().enumerate() {
        check_cancelled(cancelled)?;
        let artifact = build_ide_project_artifact(
            input,
            source,
            &sha256,
            format,
            project,
            parsed.last_project_location.as_deref(),
        );
        sink.artifact(artifact)?;
        stats.record(ARTIFACT_TYPE_IDE_PROJECT);
        if ((idx + 1) as u64).is_multiple_of(config.progress_interval) {
            sink.progress(
                (idx + 1) as u64,
                Some(total),
                "extracting JetBrains recent projects",
            )?;
        }
    }

    sink.progress(total, Some(total), "JetBrains recent projects parsing complete")?;
    Ok(stats)
}

fn parse_data_sources_input(
    input: &InputMessage,
    source: &str,
    is_local: bool,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (bytes, sha256) =
        read_bounded_regular_file_with_sha256(&input.staged_path, config.max_xml_bytes, cancelled)?;
    let mut bytes_read = bytes.len() as u64;

    let companion_local = if !is_local {
        find_companion(&input.companions, "datasources.local.xml")
    } else {
        None
    };

    let mut stats = ParseStats::default();
    let companion_bytes = if let Some(comp_path) = companion_local {
        let (cb, _) =
            read_bounded_regular_file_with_sha256(&comp_path, config.max_xml_bytes, cancelled)?;
        bytes_read = bytes_read.saturating_add(cb.len() as u64);
        Some(cb)
    } else {
        None
    };
    stats.bytes_read = bytes_read;

    let parsed = parse_data_sources(
        &bytes,
        companion_bytes.as_deref(),
        is_local,
        source,
        config,
        cancelled,
    )?;

    for warning in parsed.warnings {
        sink.warning(warning)?;
        stats.warnings += 1;
    }

    let format = if is_local {
        "jetbrains_datasources_local_xml"
    } else {
        "jetbrains_datasources_xml"
    };
    let total = parsed.connections.len() as u64;

    for (idx, conn) in parsed.connections.iter().enumerate() {
        check_cancelled(cancelled)?;
        let artifact = build_data_source_artifact(input, source, &sha256, format, conn);
        sink.artifact(artifact)?;
        stats.record(ARTIFACT_TYPE_SAVED_CONNECTION);
        if ((idx + 1) as u64).is_multiple_of(config.progress_interval) {
            sink.progress(
                (idx + 1) as u64,
                Some(total),
                "extracting JetBrains data sources",
            )?;
        }
    }

    sink.progress(total, Some(total), "JetBrains data sources parsing complete")?;
    Ok(stats)
}

fn parse_local_history_input(
    input: &InputMessage,
    source: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (bytes, sha256) = read_bounded_regular_file_with_sha256(
        &input.staged_path,
        config.max_local_history_bytes,
        cancelled,
    )?;
    let mut bytes_read = bytes.len() as u64;

    let index_companion = find_companion(&input.companions, "changes.storagerecordindex");
    let index_bytes = if let Some(idx_path) = index_companion {
        let (ib, _) =
            read_bounded_regular_file_with_sha256(&idx_path, config.max_index_bytes, cancelled)?;
        bytes_read = bytes_read.saturating_add(ib.len() as u64);
        Some(ib)
    } else {
        None
    };

    let parsed = parse_local_history(&bytes, index_bytes.as_deref(), config, cancelled)?;
    let mut stats = ParseStats {
        bytes_read,
        ..ParseStats::default()
    };

    for warning in parsed.warnings {
        sink.warning(warning)?;
        stats.warnings += 1;
    }

    let ide_family = infer_ide_family_from_source(source).unwrap_or("JetBrains");
    let total_events: u64 = parsed
        .change_sets
        .iter()
        .map(|cs| cs.changes.len() as u64)
        .sum();
    let mut emitted = 0u64;

    for cs in &parsed.change_sets {
        check_cancelled(cancelled)?;
        for change in &cs.changes {
            check_cancelled(cancelled)?;
            let artifact =
                build_local_history_artifact(input, source, &sha256, ide_family, cs, change);
            sink.artifact(artifact)?;
            emitted += 1;
            stats.record(ARTIFACT_TYPE_LOCAL_HISTORY);
            if emitted.is_multiple_of(config.progress_interval) {
                sink.progress(
                    emitted,
                    Some(total_events),
                    "extracting JetBrains LocalHistory events",
                )?;
            }
        }
    }

    sink.progress(
        emitted,
        Some(total_events),
        "JetBrains LocalHistory parsing complete",
    )?;
    Ok(stats)
}

fn find_companion(companions: &[PathBuf], expected_lower_basename: &str) -> Option<PathBuf> {
    companions.iter().find_map(|p| {
        let name = p.file_name()?.to_str()?;
        if name.eq_ignore_ascii_case(expected_lower_basename) {
            Some(p.clone())
        } else {
            None
        }
    })
}

fn build_ide_project_artifact(
    input: &InputMessage,
    source: &str,
    sha256: &str,
    format: &str,
    project: &RecentProjectEntry,
    last_project_location: Option<&str>,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("ide_family".into(), json!(project.ide_family));
    attributes.insert("project_path".into(), json!(project.raw_path));
    attributes.insert("display_path".into(), json!(project.display_path));
    if let Some(ref note) = project.path_display_note {
        attributes.insert("path_display_note".into(), json!(note));
    }
    if let Some(ref code) = project.production_code {
        attributes.insert("production_code".into(), json!(code));
    }
    if let Some(ref build) = project.build {
        attributes.insert("build".into(), json!(build));
    }
    if let Some(ref bin) = project.bin_folder {
        attributes.insert("bin_folder".into(), json!(bin));
    }
    if let Some(ref title) = project.frame_title {
        attributes.insert("frame_title".into(), json!(title));
    }
    attributes.insert("frame_opened".into(), json!(project.frame_opened));
    if let Some(ref ws) = project.project_workspace_id {
        attributes.insert("project_workspace_id".into(), json!(ws));
    }
    if let Some(ref group) = project.project_group {
        attributes.insert("project_group".into(), json!(group));
    }
    attributes.insert("is_last_opened".into(), json!(project.is_last_opened));
    if let Some(eap) = project.eap {
        attributes.insert("eap".into(), json!(eap));
    }
    if let Some(ref ts) = project.open_timestamp {
        attributes.insert("open_timestamp".into(), json!(ts));
    }
    if let Some(raw) = project.open_timestamp_raw_ms {
        attributes.insert("open_timestamp_raw_ms".into(), json!(raw));
    }
    if let Some(ref ts) = project.activation_timestamp {
        attributes.insert("activation_timestamp".into(), json!(ts));
    }
    if let Some(raw) = project.activation_timestamp_raw_ms {
        attributes.insert("activation_timestamp_raw_ms".into(), json!(raw));
    }
    if let Some(ref ts) = project.build_timestamp {
        attributes.insert("build_timestamp".into(), json!(ts));
    }
    if let Some(raw) = project.build_timestamp_raw_ms {
        attributes.insert("build_timestamp_raw_ms".into(), json!(raw));
    }
    if let Some(loc) = last_project_location {
        attributes.insert("last_project_location".into(), json!(loc));
    }
    attributes.insert("source_section".into(), json!(project.source_section));

    let (timestamp, ts_source) = if let Some(ref ts) = project.activation_timestamp {
        (Some(ts.clone()), Some("activationTimestamp"))
    } else if let Some(ref ts) = project.open_timestamp {
        (Some(ts.clone()), Some("projectOpenTimestamp"))
    } else {
        (None, None)
    };
    if let Some(ts_src) = ts_source {
        attributes.insert("timestamp_source".into(), json!(ts_src));
    }

    Artifact {
        artifact_type: ARTIFACT_TYPE_IDE_PROJECT.into(),
        category: "developer".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            source_object_id: input.object_id.clone(),
            input_id: input.input_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: format.into(),
            locator: format!("{}:{}", project.source_section, project.entry_index),
            sha256: sha256.to_owned(),
            byte_offset: None,
            byte_length: None,
        },
        sensitivity: "private".into(),
    }
}

fn build_data_source_artifact(
    input: &InputMessage,
    source: &str,
    sha256: &str,
    format: &str,
    conn: &JetBrainsDataSource,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("client".into(), json!("JetBrains"));
    attributes.insert("ide_family".into(), json!(conn.ide_family));
    attributes.insert("storage_format".into(), json!(format));
    if let Some(ref uuid) = conn.uuid {
        attributes.insert("uuid".into(), json!(uuid));
        attributes.insert("connection_id".into(), json!(uuid));
    }
    if let Some(ref name) = conn.name {
        attributes.insert("name".into(), json!(name));
    }
    if let Some(ref sk) = conn.source_kind {
        attributes.insert("source_kind".into(), json!(sk));
    }
    if let Some(ref dr) = conn.driver_ref {
        attributes.insert("driver_ref".into(), json!(dr));
    }
    if let Some(ref provider) = conn.provider {
        attributes.insert("provider".into(), json!(provider));
    }
    if let Some(ref driver) = conn.jdbc_driver {
        attributes.insert("jdbc_driver".into(), json!(driver));
        attributes.insert("driver".into(), json!(driver));
    }
    if let Some(ref url) = conn.jdbc_url {
        attributes.insert("jdbc_url".into(), json!(url));
        attributes.insert("url".into(), json!(url));
    }
    if let Some(ref host) = conn.host {
        attributes.insert("host".into(), json!(host));
    }
    if let Some(port) = conn.port {
        attributes.insert("port".into(), json!(port));
    }
    if let Some(ref db) = conn.database {
        attributes.insert("database".into(), json!(db));
    }
    if let Some(ref user) = conn.user_name {
        attributes.insert("user_name".into(), json!(user));
        attributes.insert("username".into(), json!(user));
    }
    if let Some(ref auth) = conn.auth_provider {
        attributes.insert("auth_provider".into(), json!(auth));
    }
    if let Some(ref wd) = conn.working_dir {
        attributes.insert("working_dir".into(), json!(wd));
    }
    if let Some(ro) = conn.read_only {
        attributes.insert("read_only".into(), json!(ro));
    }
    if let Some(sync) = conn.synchronize {
        attributes.insert("synchronize".into(), json!(sync));
    }
    if let Some(ref ss) = conn.secret_storage {
        attributes.insert("secret_storage".into(), json!(ss));
    }
    if let Some(ref prod) = conn.database_product {
        attributes.insert("database_product".into(), json!(prod));
    }
    if let Some(ref ver) = conn.database_version {
        attributes.insert("database_version".into(), json!(ver));
    }
    if let Some(ref comment) = conn.comment {
        attributes.insert("comment".into(), json!(comment));
    }
    if let Some(ssh_en) = conn.ssh_enabled {
        attributes.insert("ssh_enabled".into(), json!(ssh_en));
    }
    if let Some(ref sh) = conn.ssh_host {
        attributes.insert("ssh_host".into(), json!(sh));
    }
    if let Some(sp) = conn.ssh_port {
        attributes.insert("ssh_port".into(), json!(sp));
    }
    if let Some(ref su) = conn.ssh_user {
        attributes.insert("ssh_user".into(), json!(su));
    }
    if let Some(ref created_in) = conn.created_in {
        attributes.insert("created_in".into(), json!(created_in));
    }
    attributes.insert(
        "companion_correlated".into(),
        json!(conn.companion_correlated),
    );
    if conn.is_local_only {
        attributes.insert("local_override_only".into(), json!(true));
    }

    let locator = match conn.uuid {
        Some(ref uuid) => format!("data-source:{uuid}"),
        None => format!("data-source:{}", conn.entry_index),
    };

    Artifact {
        artifact_type: ARTIFACT_TYPE_SAVED_CONNECTION.into(),
        category: "developer".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            source_object_id: input.object_id.clone(),
            input_id: input.input_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: format.into(),
            locator,
            sha256: sha256.to_owned(),
            byte_offset: None,
            byte_length: None,
        },
        sensitivity: "private".into(),
    }
}

fn build_local_history_artifact(
    input: &InputMessage,
    source: &str,
    sha256: &str,
    ide_family: &str,
    cs: &LocalHistoryChangeSet,
    change: &LocalHistoryChange,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("ide_family".into(), json!(ide_family));
    attributes.insert("change_set_id".into(), json!(cs.change_set_id));
    if let Some(cid) = change.change_id {
        attributes.insert("change_id".into(), json!(cid));
    }
    if let Some(ref action) = cs.action_name {
        attributes.insert("action_name".into(), json!(action));
    }
    attributes.insert("change_type".into(), json!(change.kind.as_str()));
    attributes.insert("change_type_id".into(), json!(change.kind as i32));
    if let Some(ref path) = change.path {
        attributes.insert("path".into(), json!(path));
    }
    if let Some(ref old_path) = change.old_path {
        attributes.insert("old_path".into(), json!(old_path));
    }
    if let Some(ref old_name) = change.old_name {
        attributes.insert("old_name".into(), json!(old_name));
    }
    if let Some(cid) = change.content_id {
        attributes.insert("content_id".into(), json!(cid));
    }
    if let Some(ref old_ts) = change.old_timestamp {
        attributes.insert("old_timestamp".into(), json!(old_ts));
    }
    if let Some(old_ts_raw) = change.old_timestamp_raw_ms {
        attributes.insert("old_timestamp_raw_ms".into(), json!(old_ts_raw));
    }
    attributes.insert("timestamp_raw_ms".into(), json!(cs.timestamp_raw_ms));
    if let Some(ro) = change.read_only {
        attributes.insert("read_only".into(), json!(ro));
    }
    if let Some(ref label) = change.label_name {
        attributes.insert("label_name".into(), json!(label));
    }
    if let Some(ref proj) = change.project_id {
        attributes.insert("project_id".into(), json!(proj));
    }
    if let Some(color) = change.label_color {
        attributes.insert("label_color".into(), json!(color));
    }
    if !change.deleted_entries.is_empty() {
        attributes.insert("deleted_entries".into(), json!(change.deleted_entries));
        attributes.insert(
            "deleted_entries_count".into(),
            json!(change.deleted_entries.len()),
        );
    }
    attributes.insert("indexed".into(), json!(cs.indexed));
    if let Some(rec_id) = cs.index_record_id {
        attributes.insert("index_record_id".into(), json!(rec_id));
    }

    let locator = match cs.index_record_id {
        Some(rec_id) => format!(
            "record:{rec_id}/changeset:{}/change:{}",
            cs.change_set_id, change.change_index
        ),
        None => format!(
            "changeset:{}/change:{}",
            cs.change_set_id, change.change_index
        ),
    };

    Artifact {
        artifact_type: ARTIFACT_TYPE_LOCAL_HISTORY.into(),
        category: "developer".into(),
        timestamp: cs.timestamp.clone(),
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            source_object_id: input.object_id.clone(),
            input_id: input.input_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: "jetbrains_local_history".into(),
            locator,
            sha256: sha256.to_owned(),
            byte_offset: Some(cs.byte_offset),
            byte_length: Some(cs.byte_length),
        },
        sensitivity: "private".into(),
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

/// Reads a bounded regular file while rejecting symlinks, non-regular files, and concurrent swaps,
/// and computes its SHA-256 hex digest in a single streaming pass.
pub(crate) fn read_bounded_regular_file_with_sha256(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(Vec<u8>, String), PluginError> {
    check_cancelled(cancelled)?;
    let before = std::fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(format!(
            "refusing to read symlink {}",
            path.display()
        )));
    }
    if !before.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if before.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: before.len(),
            limit,
        });
    }

    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || !same_file(&before, &opened) {
        return Err(PluginError::UnsupportedInput(format!(
            "{} changed or is not a regular file",
            path.display()
        )));
    }

    let mut buffer = Vec::with_capacity((opened.len() as usize).min(4 * 1024 * 1024));
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let next_len = buffer.len() as u64 + n as u64;
        if next_len > limit {
            return Err(PluginError::InputTooLarge {
                actual: next_len,
                limit,
            });
        }
        hasher.update(&chunk[..n]);
        buffer.extend_from_slice(&chunk[..n]);
    }

    let after = std::fs::symlink_metadata(path)?;
    if after.file_type().is_symlink() || !after.is_file() || !same_file(&opened, &after) {
        return Err(PluginError::UnsupportedInput(format!(
            "{} changed during read",
            path.display()
        )));
    }

    let sha256 = hex::encode(hasher.finalize());
    Ok((buffer, sha256))
}

#[cfg(unix)]
fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino() && left.len() == right.len()
}

#[cfg(not(unix))]
fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    left.len() == right.len()
}
