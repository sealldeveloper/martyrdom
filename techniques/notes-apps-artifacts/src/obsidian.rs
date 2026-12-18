//! Offline forensic parser for Obsidian vault `.obsidian/*.json` configuration files.

use crate::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseStats, ParserConfig,
    PluginError, Provenance, check_cancelled, sqlite_util::parent_dir_canonical,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    io::Read,
    path::Path,
    sync::atomic::AtomicBool,
};

pub const MAX_OBSIDIAN_JSON_BYTES: u64 = 16 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;
const MAX_LIST_ITEMS: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObsidianConfigKind {
    Workspace,
    CommunityPlugins,
    AppConfig,
    CorePlugins,
}

impl ObsidianConfigKind {
    pub fn as_filename(self) -> &'static str {
        match self {
            Self::Workspace => "workspace.json",
            Self::CommunityPlugins => "community-plugins.json",
            Self::AppConfig => "app.json",
            Self::CorePlugins => "core-plugins.json",
        }
    }
}

/// Detect whether the filename/path corresponds to a supported Obsidian `.obsidian` config file.
pub fn detect_obsidian_kind(source: &str, staged_path: &Path) -> Option<ObsidianConfigKind> {
    let base_from_source = source
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let base_from_staged = staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    for name in [base_from_source.as_str(), base_from_staged.as_str()] {
        match name {
            "workspace.json" | "workspace" => return Some(ObsidianConfigKind::Workspace),
            "community-plugins.json" => return Some(ObsidianConfigKind::CommunityPlugins),
            "app.json" => return Some(ObsidianConfigKind::AppConfig),
            "core-plugins.json" => return Some(ObsidianConfigKind::CorePlugins),
            _ => {}
        }
    }
    None
}

#[derive(Default)]
struct WorkspaceLayoutSummary {
    leaf_count: usize,
    active_leaf_id: Option<String>,
    active_file: Option<String>,
    pane_types: BTreeSet<String>,
    pinned_files: Vec<String>,
    left_collapsed: Option<bool>,
    right_collapsed: Option<bool>,
}

#[derive(Default)]
struct ParsedObsidian {
    recent_files: Vec<String>,
    open_files: Vec<String>,
    installed_plugins: Vec<String>,
    core_plugins_enabled: Vec<String>,
    core_plugins_disabled: Vec<String>,
    app_settings: Option<Map<String, Value>>,
    layout: Option<WorkspaceLayoutSummary>,
}

pub fn parse_obsidian(
    kind: ObsidianConfigKind,
    input: &InputMessage,
    source: &str,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let limit = config.max_input_bytes.min(MAX_OBSIDIAN_JSON_BYTES);
    let (raw, sha256) = read_bounded_and_hash(&input.staged_path, limit, cancelled)?;
    let mut total_bytes = raw.len() as u64;

    let parsed_json: Value = serde_json::from_slice(&raw).map_err(|_| PluginError::Malformed)?;
    let mut state = ParsedObsidian::default();
    apply_obsidian_json(kind, &parsed_json, &mut state)?;

    // Merge optional explicitly-supplied same-directory companions (rejecting symlinks).
    let staged_parent = parent_dir_canonical(&input.staged_path);
    for comp in &input.companions {
        check_cancelled(cancelled)?;
        let Some(comp_kind) = detect_obsidian_kind("", comp) else {
            continue;
        };
        if comp_kind == kind {
            continue;
        }
        let meta = match fs::symlink_metadata(comp) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(PluginError::Io(err)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::InputLimit);
        }
        let comp_parent = parent_dir_canonical(comp);
        if staged_parent.is_some() && comp_parent != staged_parent {
            return Err(PluginError::InputLimit);
        }
        let remaining = limit.saturating_sub(total_bytes);
        if remaining == 0 {
            return Err(PluginError::InputLimit);
        }
        let (comp_raw, _) = read_bounded_and_hash(comp, remaining, cancelled)?;
        total_bytes = total_bytes.saturating_add(comp_raw.len() as u64);
        if let Ok(val) = serde_json::from_slice::<Value>(&comp_raw) {
            let _ = apply_obsidian_json(comp_kind, &val, &mut state);
        }
    }

    let vault_path = infer_vault_path(source);

    let mut attrs = Map::new();
    attrs.insert("app".into(), json!("Obsidian"));
    attrs.insert("config_file".into(), json!(kind.as_filename()));
    if let Some(ref vp) = vault_path {
        attrs.insert("vault_path".into(), json!(vp));
    }
    attrs.insert("recent_files".into(), json!(state.recent_files));
    attrs.insert("open_files".into(), json!(state.open_files));
    attrs.insert("installed_plugins".into(), json!(state.installed_plugins));
    attrs.insert("workspace_names".into(), json!([]));
    attrs.insert("user_emails".into(), json!([]));

    if !state.installed_plugins.is_empty() || kind == ObsidianConfigKind::CommunityPlugins {
        attrs.insert(
            "community_plugin_count".into(),
            json!(state.installed_plugins.len()),
        );
        attrs.insert(
            "plugin_persistence_signal".into(),
            json!(!state.installed_plugins.is_empty()),
        );
    }

    if let Some(layout) = state.layout {
        let mut layout_map = Map::new();
        layout_map.insert("leaf_count".into(), json!(layout.leaf_count));
        if let Some(ref active_id) = layout.active_leaf_id {
            layout_map.insert("active_leaf_id".into(), json!(active_id));
        }
        if let Some(ref active_file) = layout.active_file {
            layout_map.insert("active_file".into(), json!(active_file));
        }
        if !layout.pane_types.is_empty() {
            let types: Vec<String> = layout.pane_types.into_iter().collect();
            layout_map.insert("pane_types".into(), json!(types));
        }
        if !layout.pinned_files.is_empty() {
            layout_map.insert("pinned_files".into(), json!(layout.pinned_files));
        }
        if let Some(collapsed) = layout.left_collapsed {
            layout_map.insert("left_collapsed".into(), json!(collapsed));
        }
        if let Some(collapsed) = layout.right_collapsed {
            layout_map.insert("right_collapsed".into(), json!(collapsed));
        }
        attrs.insert("workspace_layout".into(), Value::Object(layout_map));
    }

    if !state.core_plugins_enabled.is_empty() || kind == ObsidianConfigKind::CorePlugins {
        attrs.insert(
            "core_plugins_enabled".into(),
            json!(state.core_plugins_enabled),
        );
    }
    if !state.core_plugins_disabled.is_empty() {
        attrs.insert(
            "core_plugins_disabled".into(),
            json!(state.core_plugins_disabled),
        );
    }
    if let Some(app_settings) = state.app_settings {
        attrs.insert("app_settings".into(), Value::Object(app_settings));
    }

    sink.artifact(Artifact {
        artifact_type: "office.workspace_config".into(),
        category: "documents".into(),
        timestamp: None,
        attributes: attrs,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input.input_id.clone(),
            app: "Obsidian".into(),
            table: kind.as_filename().into(),
            record_id: vault_path.unwrap_or_else(|| kind.as_filename().to_owned()),
            operation: "json_parse".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256,
        },
        sensitivity: "private".into(),
    })?;

    sink.progress(1, Some(1), "Obsidian configuration parsing complete")?;

    Ok(ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_read: total_bytes,
        cancelled: false,
    })
}

fn apply_obsidian_json(
    kind: ObsidianConfigKind,
    val: &Value,
    state: &mut ParsedObsidian,
) -> Result<(), PluginError> {
    match kind {
        ObsidianConfigKind::Workspace => {
            let obj = val.as_object().ok_or(PluginError::Malformed)?;
            if let Some(arr) = obj.get("lastOpenFiles").and_then(Value::as_array) {
                let mut seen = HashSet::new();
                for item in arr.iter().take(MAX_LIST_ITEMS) {
                    if let Some(path) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                        && seen.insert(path.to_owned())
                    {
                        state.recent_files.push(path.to_owned());
                    }
                }
            }

            let mut layout = WorkspaceLayoutSummary {
                active_leaf_id: obj
                    .get("active")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                left_collapsed: obj
                    .get("left")
                    .and_then(|v| v.get("collapsed"))
                    .and_then(Value::as_bool),
                right_collapsed: obj
                    .get("right")
                    .and_then(|v| v.get("collapsed"))
                    .and_then(Value::as_bool),
                ..WorkspaceLayoutSummary::default()
            };

            let active_leaf_id = layout.active_leaf_id.clone();
            let mut seen_open = HashSet::new();
            let mut seen_pinned = HashSet::new();
            for root_key in ["main", "left", "right", "floating"] {
                if let Some(node) = obj.get(root_key) {
                    walk_workspace_node(
                        node,
                        active_leaf_id.as_deref(),
                        &mut state.open_files,
                        &mut seen_open,
                        &mut seen_pinned,
                        &mut layout,
                        0,
                    );
                }
            }
            state.layout = Some(layout);
            Ok(())
        }
        ObsidianConfigKind::CommunityPlugins => {
            let arr = val.as_array().ok_or(PluginError::Malformed)?;
            let mut seen = HashSet::new();
            for item in arr.iter().take(MAX_LIST_ITEMS) {
                if let Some(plugin_id) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                    && seen.insert(plugin_id.to_owned())
                {
                    state.installed_plugins.push(plugin_id.to_owned());
                }
            }
            Ok(())
        }
        ObsidianConfigKind::AppConfig => {
            let obj = val.as_object().ok_or(PluginError::Malformed)?;
            let mut bounded = Map::new();
            for (k, v) in obj.iter().take(256) {
                bounded.insert(k.clone(), v.clone());
            }
            state.app_settings = Some(bounded);
            Ok(())
        }
        ObsidianConfigKind::CorePlugins => {
            match val {
                Value::Array(arr) => {
                    let mut seen = HashSet::new();
                    for item in arr.iter().take(MAX_LIST_ITEMS) {
                        if let Some(name) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                            && seen.insert(name.to_owned())
                        {
                            state.core_plugins_enabled.push(name.to_owned());
                        }
                    }
                }
                Value::Object(obj) => {
                    for (name, enabled) in obj.iter().take(MAX_LIST_ITEMS) {
                        match enabled.as_bool() {
                            Some(true) => state.core_plugins_enabled.push(name.clone()),
                            Some(false) => state.core_plugins_disabled.push(name.clone()),
                            None => {}
                        }
                    }
                }
                _ => return Err(PluginError::Malformed),
            }
            Ok(())
        }
    }
}

fn walk_workspace_node(
    node: &Value,
    active_leaf_id: Option<&str>,
    open_files: &mut Vec<String>,
    seen_open: &mut HashSet<String>,
    seen_pinned: &mut HashSet<String>,
    layout: &mut WorkspaceLayoutSummary,
    depth: usize,
) {
    if depth >= MAX_JSON_DEPTH || open_files.len() >= MAX_LIST_ITEMS {
        return;
    }
    let Some(obj) = node.as_object() else {
        return;
    };

    let node_type = obj.get("type").and_then(Value::as_str);
    if node_type == Some("leaf") {
        layout.leaf_count += 1;
        let leaf_id = obj.get("id").and_then(Value::as_str);
        let state_obj = obj.get("state").and_then(Value::as_object);
        let pinned = state_obj
            .and_then(|s| s.get("pinned"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(pane_type) = state_obj
            .and_then(|s| s.get("type"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            layout.pane_types.insert(pane_type.to_owned());
        }
        let file = state_obj
            .and_then(|s| {
                s.get("state")
                    .and_then(|inner| inner.get("file"))
                    .or_else(|| s.get("file"))
            })
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(file_path) = file {
            if seen_open.insert(file_path.to_owned()) {
                open_files.push(file_path.to_owned());
            }
            if pinned && seen_pinned.insert(file_path.to_owned()) {
                layout.pinned_files.push(file_path.to_owned());
            }
            if active_leaf_id.is_some() && leaf_id == active_leaf_id {
                layout.active_file = Some(file_path.to_owned());
            }
        }
    }

    if let Some(children) = obj.get("children").and_then(Value::as_array) {
        for child in children {
            walk_workspace_node(
                child,
                active_leaf_id,
                open_files,
                seen_open,
                seen_pinned,
                layout,
                depth + 1,
            );
        }
    }
}

/// Infer the Obsidian vault path by trimming `/.obsidian/...` or `\.obsidian\...`.
pub fn infer_vault_path(source: &str) -> Option<String> {
    let normalized = source.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if let Some(pos) = lower.rfind("/.obsidian/") {
        let prefix = &normalized[..pos];
        if !prefix.is_empty() {
            return Some(prefix.to_owned());
        }
    } else if lower.starts_with(".obsidian/") {
        return Some(".".to_owned());
    }
    None
}

fn read_bounded_and_hash(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(Vec<u8>, String), PluginError> {
    check_cancelled(cancelled)?;
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PluginError::InputLimit
        } else {
            PluginError::Io(err)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }

    let mut file = fs::File::open(path)?;
    let mut data = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut total: u64 = 0;

    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
        data.extend_from_slice(&buf[..n]);
    }
    Ok((data, hex::encode(hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_vault_path_across_os_separators() {
        assert_eq!(
            infer_vault_path("/Users/alice/Vaults/Work/.obsidian/workspace.json").as_deref(),
            Some("/Users/alice/Vaults/Work")
        );
        assert_eq!(
            infer_vault_path(r"C:\Users\bob\Notes\SecOps\.obsidian\community-plugins.json")
                .as_deref(),
            Some("C:/Users/bob/Notes/SecOps")
        );
    }
}
