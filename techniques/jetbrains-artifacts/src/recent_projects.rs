//! Offline parser for JetBrains `recentProjects.xml` and `recentSolutions.xml`.

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicBool, Ordering},
};

use roxmltree::{Document, Node, ParsingOptions};

use crate::{
    model::{ParseConfig, PluginError, Warning, clamp_text},
    time::epoch_ms_to_rfc3339,
};

/// A single parsed JetBrains recent project or Rider solution entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentProjectEntry {
    pub raw_path: String,
    pub display_path: String,
    pub path_display_note: Option<String>,
    pub ide_family: String,
    pub production_code: Option<String>,
    pub build: Option<String>,
    pub bin_folder: Option<String>,
    pub frame_title: Option<String>,
    pub frame_opened: bool,
    pub project_workspace_id: Option<String>,
    pub project_group: Option<String>,
    pub is_last_opened: bool,
    pub eap: Option<bool>,
    pub open_timestamp_raw_ms: Option<i64>,
    pub open_timestamp: Option<String>,
    pub activation_timestamp_raw_ms: Option<i64>,
    pub activation_timestamp: Option<String>,
    pub build_timestamp_raw_ms: Option<i64>,
    pub build_timestamp: Option<String>,
    pub source_section: String,
    pub entry_index: usize,
}

#[derive(Debug, Default)]
pub struct RecentProjectsResult {
    pub projects: Vec<RecentProjectEntry>,
    pub warnings: Vec<Warning>,
    pub last_project_location: Option<String>,
}

/// Decodes raw XML bytes (UTF-8 with optional BOM, or UTF-16 LE/BE with BOM) into a Rust `String`.
pub(crate) fn decode_xml_text(raw: &[u8]) -> Result<String, PluginError> {
    if let Some(stripped) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return std::str::from_utf8(stripped)
            .map(str::to_owned)
            .map_err(|e| PluginError::Malformed(format!("invalid UTF-8 in XML: {e}")));
    }
    if let Some(stripped) = raw.strip_prefix(&[0xFF, 0xFE]) {
        if stripped.len() % 2 != 0 {
            return Err(PluginError::Malformed(
                "truncated UTF-16LE XML payload".into(),
            ));
        }
        let units: Vec<u16> = stripped
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units)
            .map_err(|e| PluginError::Malformed(format!("invalid UTF-16LE in XML: {e}")));
    }
    if let Some(stripped) = raw.strip_prefix(&[0xFE, 0xFF]) {
        if stripped.len() % 2 != 0 {
            return Err(PluginError::Malformed(
                "truncated UTF-16BE XML payload".into(),
            ));
        }
        let units: Vec<u16> = stripped
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units)
            .map_err(|e| PluginError::Malformed(format!("invalid UTF-16BE in XML: {e}")));
    }
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|e| PluginError::Malformed(format!("invalid UTF-8 in XML: {e}")))
}

/// Parses an XML document strictly rejecting DTD declarations (`allow_dtd: false`).
pub(crate) fn parse_xml_strict<'a>(
    text: &'a str,
    nodes_limit: u32,
) -> Result<Document<'a>, PluginError> {
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit,
    };
    Document::parse_with_options(text, options).map_err(|err| match err {
        roxmltree::Error::DtdDetected => {
            PluginError::Malformed("XML DTD declarations are forbidden".into())
        }
        roxmltree::Error::NodesLimitReached => {
            PluginError::Malformed(format!("XML exceeded node limit ({nodes_limit})"))
        }
        other => PluginError::Malformed(format!("invalid XML: {other}")),
    })
}

/// Maps a JetBrains product code (e.g. `IU`, `PY`, `WS`, `RD`, `AI`) to a human-readable IDE name.
pub fn production_code_to_ide_family(code: &str) -> Option<&'static str> {
    match code.trim().to_ascii_uppercase().as_str() {
        "IU" => Some("IntelliJ IDEA Ultimate"),
        "IC" => Some("IntelliJ IDEA Community"),
        "IE" => Some("IntelliJ IDEA Educational"),
        "PY" => Some("PyCharm Professional"),
        "PC" => Some("PyCharm Community"),
        "PE" => Some("PyCharm Educational"),
        "DS" => Some("DataSpell"),
        "WS" => Some("WebStorm"),
        "GO" => Some("GoLand"),
        "DB" => Some("DataGrip"),
        "CL" => Some("CLion"),
        "RD" => Some("Rider"),
        "PS" => Some("PhpStorm"),
        "RM" => Some("RubyMine"),
        "RR" => Some("RustRover"),
        "AI" => Some("Android Studio"),
        "OC" => Some("AppCode"),
        "GW" => Some("JetBrains Gateway"),
        "FL" => Some("Fleet"),
        "QA" => Some("Aqua"),
        _ => None,
    }
}

/// Infers a JetBrains IDE family from a build identifier like `IU-241.15989.150`.
pub fn ide_family_from_build(build: &str) -> Option<&'static str> {
    let prefix = build.split('-').next()?;
    production_code_to_ide_family(prefix)
}

/// Infers a JetBrains IDE family from a source path (e.g. `.../JetBrains/PyCharm2024.1/...`).
pub fn infer_ide_family_from_source(source_path: &str) -> Option<&'static str> {
    let lower = source_path.to_ascii_lowercase();
    let checks: &[(&str, &str)] = &[
        ("androidstudio", "Android Studio"),
        ("intellijidea", "IntelliJ IDEA"),
        ("ideac", "IntelliJ IDEA Community"),
        ("ideaic", "IntelliJ IDEA Community"),
        ("ideaiu", "IntelliJ IDEA Ultimate"),
        ("pycharmce", "PyCharm Community"),
        ("pycharm", "PyCharm"),
        ("webstorm", "WebStorm"),
        ("goland", "GoLand"),
        ("datagrip", "DataGrip"),
        ("dataspell", "DataSpell"),
        ("clion", "CLion"),
        ("rider", "Rider"),
        ("phpstorm", "PhpStorm"),
        ("rubymine", "RubyMine"),
        ("rustrover", "RustRover"),
        ("appcode", "AppCode"),
        ("recentsolutions.xml", "Rider"),
    ];
    for (needle, family) in checks {
        if lower.contains(needle) {
            return Some(family);
        }
    }
    None
}

/// Attempts to infer the OS user home directory from a staged forensic source path.
///
/// Supports POSIX (`/home/<user>/...`, `/Users/<user>/...`) and Windows (`C:/Users/<user>/...`,
/// `C:\Users\<user>\...`, or relative `Users/<user>/...`).
pub fn infer_user_home_from_source(source_path: &str) -> Option<String> {
    let normalized = source_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').collect();

    // Windows drive-letter form: C:/Users/<user>/...
    if parts.len() >= 3
        && parts[0].len() == 2
        && parts[0].as_bytes()[1] == b':'
        && parts[0].as_bytes()[0].is_ascii_alphabetic()
        && parts[1].eq_ignore_ascii_case("Users")
        && is_valid_username(parts[2])
    {
        return Some(format!("{}/Users/{}", parts[0], parts[2]));
    }

    // Leading slash POSIX form: /home/<user>/... or /Users/<user>/...
    if parts.len() >= 3 && parts[0].is_empty() {
        if (parts[1] == "home" || parts[1] == "Users") && is_valid_username(parts[2]) {
            return Some(format!("/{}/{}", parts[1], parts[2]));
        }
    }

    // Relative image path: Users/<user>/... or home/<user>/...
    if parts.len() >= 2
        && (parts[0].eq_ignore_ascii_case("Users") || parts[0] == "home")
        && is_valid_username(parts[1])
    {
        return Some(format!("{}/{}", parts[0], parts[1]));
    }

    None
}

fn is_valid_username(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.eq_ignore_ascii_case("Public")
        && !segment.eq_ignore_ascii_case("Default")
        && segment.len() <= 128
}

/// Produces a clean display path and optional expansion note while preserving the raw path.
pub fn expand_user_home_display(
    raw_path: &str,
    inferred_home: Option<&str>,
) -> (String, Option<String>) {
    if !raw_path.contains("$USER_HOME$") {
        return (raw_path.to_owned(), None);
    }
    match inferred_home {
        Some(home) => {
            let expanded = raw_path.replace("$USER_HOME$", home);
            let note = format!(
                "Expanded $USER_HOME$ to {home} (inferred from source path; raw path preserved)"
            );
            (expanded, Some(note))
        }
        None => {
            let expanded = raw_path.replace("$USER_HOME$", "~");
            let note =
                "Expanded $USER_HOME$ to ~ (user home placeholder; raw path preserved)".to_owned();
            (expanded, Some(note))
        }
    }
}

/// Parses a JetBrains `recentProjects.xml` or `recentSolutions.xml` file.
pub fn parse_recent_projects(
    raw: &[u8],
    source_path: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<RecentProjectsResult, PluginError> {
    check_cancelled(cancelled)?;
    let text = decode_xml_text(raw)?;
    let doc = parse_xml_strict(&text, config.max_xml_nodes)?;
    let root = doc.root_element();

    let component = find_recent_projects_component(root).ok_or_else(|| {
        PluginError::Malformed(
            "expected <component name=\"RecentProjectsManager\"> or RiderRecentProjectsManager"
                .into(),
        )
    })?;

    let inferred_home = infer_user_home_from_source(source_path);
    let source_ide_hint = infer_ide_family_from_source(source_path);

    let mut result = RecentProjectsResult::default();
    let mut order: Vec<String> = Vec::new();
    let mut entries: HashMap<String, RecentProjectEntry> = HashMap::new();
    let mut open_paths: HashSet<String> = HashSet::new();
    let mut group_by_path: HashMap<String, String> = HashMap::new();
    let mut last_opened_path: Option<String> = None;
    let mut truncated = false;

    for child in component.children().filter(|n| n.is_element()) {
        check_cancelled(cancelled)?;
        if child.tag_name().name() != "option" {
            continue;
        }
        let Some(opt_name) = child.attribute("name") else {
            continue;
        };
        match opt_name {
            "additionalInfo" => {
                parse_additional_info(
                    child,
                    inferred_home.as_deref(),
                    source_ide_hint,
                    config,
                    cancelled,
                    &mut order,
                    &mut entries,
                    &mut result.warnings,
                    &mut truncated,
                )?;
            }
            "recentPaths" => {
                for path in collect_list_option_values(child, config.max_text_bytes) {
                    check_cancelled(cancelled)?;
                    if !entries.contains_key(&path) {
                        if order.len() >= config.max_records {
                            truncated = true;
                            break;
                        }
                        let (display_path, path_display_note) =
                            expand_user_home_display(&path, inferred_home.as_deref());
                        let entry_index = order.len();
                        order.push(path.clone());
                        entries.insert(
                            path.clone(),
                            RecentProjectEntry {
                                raw_path: path,
                                display_path,
                                path_display_note,
                                ide_family: source_ide_hint.unwrap_or("JetBrains").to_owned(),
                                production_code: None,
                                build: None,
                                bin_folder: None,
                                frame_title: None,
                                frame_opened: false,
                                project_workspace_id: None,
                                project_group: None,
                                is_last_opened: false,
                                eap: None,
                                open_timestamp_raw_ms: None,
                                open_timestamp: None,
                                activation_timestamp_raw_ms: None,
                                activation_timestamp: None,
                                build_timestamp_raw_ms: None,
                                build_timestamp: None,
                                source_section: "recentPaths".into(),
                                entry_index,
                            },
                        );
                    }
                }
            }
            "openPaths" => {
                for path in collect_list_option_values(child, config.max_text_bytes) {
                    check_cancelled(cancelled)?;
                    open_paths.insert(path);
                }
            }
            "groups" => {
                parse_project_groups(child, config.max_text_bytes, &mut group_by_path);
            }
            "lastOpenedProject" | "lastPath" => {
                if let Some(val) = child.attribute("value").map(str::trim).filter(|s| !s.is_empty())
                {
                    last_opened_path = Some(clamp_text(val, config.max_text_bytes));
                }
            }
            "lastProjectLocation" => {
                if let Some(val) = child.attribute("value").map(str::trim).filter(|s| !s.is_empty())
                {
                    result.last_project_location = Some(clamp_text(val, config.max_text_bytes));
                }
            }
            _ => {}
        }
    }

    // Ensure paths listed only in `openPaths` are still emitted.
    let mut open_paths_sorted: Vec<String> = open_paths.iter().cloned().collect();
    open_paths_sorted.sort();
    for path in open_paths_sorted {
        if let Some(entry) = entries.get_mut(&path) {
            entry.frame_opened = true;
        } else if order.len() < config.max_records {
            let (display_path, path_display_note) =
                expand_user_home_display(&path, inferred_home.as_deref());
            let entry_index = order.len();
            order.push(path.clone());
            entries.insert(
                path.clone(),
                RecentProjectEntry {
                    raw_path: path,
                    display_path,
                    path_display_note,
                    ide_family: source_ide_hint.unwrap_or("JetBrains").to_owned(),
                    production_code: None,
                    build: None,
                    bin_folder: None,
                    frame_title: None,
                    frame_opened: true,
                    project_workspace_id: None,
                    project_group: None,
                    is_last_opened: false,
                    eap: None,
                    open_timestamp_raw_ms: None,
                    open_timestamp: None,
                    activation_timestamp_raw_ms: None,
                    activation_timestamp: None,
                    build_timestamp_raw_ms: None,
                    build_timestamp: None,
                    source_section: "openPaths".into(),
                    entry_index,
                },
            );
        } else {
            truncated = true;
        }
    }

    // Ensure `lastOpenedProject` / `lastPath` is flagged (and emitted if not seen elsewhere).
    if let Some(ref last_path) = last_opened_path {
        if let Some(entry) = entries.get_mut(last_path) {
            entry.is_last_opened = true;
        } else if order.len() < config.max_records {
            let (display_path, path_display_note) =
                expand_user_home_display(last_path, inferred_home.as_deref());
            let entry_index = order.len();
            order.push(last_path.clone());
            entries.insert(
                last_path.clone(),
                RecentProjectEntry {
                    raw_path: last_path.clone(),
                    display_path,
                    path_display_note,
                    ide_family: source_ide_hint.unwrap_or("JetBrains").to_owned(),
                    production_code: None,
                    build: None,
                    bin_folder: None,
                    frame_title: None,
                    frame_opened: false,
                    project_workspace_id: None,
                    project_group: None,
                    is_last_opened: true,
                    eap: None,
                    open_timestamp_raw_ms: None,
                    open_timestamp: None,
                    activation_timestamp_raw_ms: None,
                    activation_timestamp: None,
                    build_timestamp_raw_ms: None,
                    build_timestamp: None,
                    source_section: "lastOpenedProject".into(),
                    entry_index,
                },
            );
        } else {
            truncated = true;
        }
    }

    for key in order {
        if let Some(mut entry) = entries.remove(&key) {
            if let Some(group) = group_by_path.get(&entry.raw_path) {
                entry.project_group = Some(group.clone());
            }
            result.projects.push(entry);
        }
    }

    if truncated {
        result.warnings.push(Warning {
            code: "RECORD_LIMIT".into(),
            message: format!(
                "recent projects truncated at configured maxRecords ({})",
                config.max_records
            ),
        });
    }

    Ok(result)
}

fn find_recent_projects_component<'a, 'input>(
    root: Node<'a, 'input>,
) -> Option<Node<'a, 'input>> {
    if root.tag_name().name() == "component" && is_recent_projects_component_name(root) {
        return Some(root);
    }
    root.descendants().find(|node| {
        node.is_element()
            && node.tag_name().name() == "component"
            && is_recent_projects_component_name(*node)
    })
}

fn is_recent_projects_component_name(node: Node<'_, '_>) -> bool {
    matches!(
        node.attribute("name"),
        Some(
            "RecentProjectsManager"
                | "RiderRecentProjectsManager"
                | "RecentDirectoryProjectsManager"
        )
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_additional_info(
    option_node: Node<'_, '_>,
    inferred_home: Option<&str>,
    source_ide_hint: Option<&'static str>,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    order: &mut Vec<String>,
    entries: &mut HashMap<String, RecentProjectEntry>,
    warnings: &mut Vec<Warning>,
    truncated: &mut bool,
) -> Result<(), PluginError> {
    let Some(map_node) = option_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "map")
    else {
        return Ok(());
    };

    for entry_node in map_node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "entry")
    {
        check_cancelled(cancelled)?;
        let Some(raw_key) = entry_node
            .attribute("key")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let raw_path = clamp_text(raw_key, config.max_text_bytes);

        let is_new = !entries.contains_key(&raw_path);
        if is_new && order.len() >= config.max_records {
            *truncated = true;
            break;
        }

        let meta_node = entry_node.descendants().find(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "RecentProjectMetaInfo" | "RiderRecentProjectMetaInfo"
                )
        });

        let mut frame_title = None;
        let mut frame_opened = false;
        let mut project_workspace_id = None;
        let mut production_code = None;
        let mut build = None;
        let mut bin_folder = None;
        let mut eap = None;
        let mut open_ts_raw = None;
        let mut activation_ts_raw = None;
        let mut build_ts_raw = None;

        if let Some(meta) = meta_node {
            if let Some(ft) = meta.attribute("frameTitle").filter(|s| !s.is_empty()) {
                frame_title = Some(clamp_text(ft, config.max_text_bytes));
            }
            if let Some(opened) = meta.attribute("opened") {
                frame_opened = opened.eq_ignore_ascii_case("true");
            }
            if let Some(ws) = meta
                .attribute("projectWorkspaceId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                project_workspace_id = Some(clamp_text(ws, config.max_text_bytes));
            }
            for opt in meta
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "option")
            {
                let Some(name) = opt.attribute("name") else {
                    continue;
                };
                let Some(val) = opt.attribute("value") else {
                    continue;
                };
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match name {
                    "projectOpenTimestamp" => {
                        if let Ok(ms) = trimmed.parse::<i64>() {
                            open_ts_raw = Some(ms);
                        } else {
                            warnings.push(Warning {
                                code: "INVALID_TIMESTAMP".into(),
                                message: format!(
                                    "non-integer projectOpenTimestamp for {raw_path:?}"
                                ),
                            });
                        }
                    }
                    "activationTimestamp" => {
                        if let Ok(ms) = trimmed.parse::<i64>() {
                            activation_ts_raw = Some(ms);
                        } else {
                            warnings.push(Warning {
                                code: "INVALID_TIMESTAMP".into(),
                                message: format!(
                                    "non-integer activationTimestamp for {raw_path:?}"
                                ),
                            });
                        }
                    }
                    "buildTimestamp" => {
                        if let Ok(ms) = trimmed.parse::<i64>() {
                            build_ts_raw = Some(ms);
                        }
                    }
                    "productionCode" => {
                        production_code = Some(clamp_text(trimmed, 64));
                    }
                    "build" => {
                        build = Some(clamp_text(trimmed, 256));
                    }
                    "binFolder" => {
                        bin_folder = Some(clamp_text(trimmed, config.max_text_bytes));
                    }
                    "frameTitle" => {
                        if frame_title.is_none() {
                            frame_title = Some(clamp_text(val, config.max_text_bytes));
                        }
                    }
                    "opened" => {
                        frame_opened = trimmed.eq_ignore_ascii_case("true");
                    }
                    "eap" => {
                        eap = Some(trimmed.eq_ignore_ascii_case("true"));
                    }
                    _ => {}
                }
            }
        }

        let ide_family = production_code
            .as_deref()
            .and_then(production_code_to_ide_family)
            .or_else(|| build.as_deref().and_then(ide_family_from_build))
            .or(source_ide_hint)
            .unwrap_or("JetBrains")
            .to_owned();

        let (display_path, path_display_note) =
            expand_user_home_display(&raw_path, inferred_home);

        let open_timestamp = open_ts_raw.and_then(epoch_ms_to_rfc3339);
        let activation_timestamp = activation_ts_raw.and_then(epoch_ms_to_rfc3339);
        let build_timestamp = build_ts_raw.and_then(epoch_ms_to_rfc3339);

        let entry_index = if is_new {
            let idx = order.len();
            order.push(raw_path.clone());
            idx
        } else {
            entries.get(&raw_path).map_or(0, |e| e.entry_index)
        };

        entries.insert(
            raw_path.clone(),
            RecentProjectEntry {
                raw_path,
                display_path,
                path_display_note,
                ide_family,
                production_code,
                build,
                bin_folder,
                frame_title,
                frame_opened,
                project_workspace_id,
                project_group: None,
                is_last_opened: false,
                eap,
                open_timestamp_raw_ms: open_ts_raw,
                open_timestamp,
                activation_timestamp_raw_ms: activation_ts_raw,
                activation_timestamp,
                build_timestamp_raw_ms: build_ts_raw,
                build_timestamp,
                source_section: "additionalInfo".into(),
                entry_index,
            },
        );
    }

    Ok(())
}

fn collect_list_option_values(option_node: Node<'_, '_>, max_text_bytes: usize) -> Vec<String> {
    let mut values = Vec::new();
    let Some(list_node) = option_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "list")
    else {
        return values;
    };
    for item in list_node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "option")
    {
        if let Some(val) = item.attribute("value").map(str::trim).filter(|s| !s.is_empty()) {
            values.push(clamp_text(val, max_text_bytes));
        }
    }
    values
}

fn parse_project_groups(
    option_node: Node<'_, '_>,
    max_text_bytes: usize,
    group_by_path: &mut HashMap<String, String>,
) {
    for group in option_node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "ProjectGroup")
    {
        let mut group_name = None;
        let mut group_paths = Vec::new();
        for child in group
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "option")
        {
            match child.attribute("name") {
                Some("name") => {
                    if let Some(val) = child
                        .attribute("value")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        group_name = Some(clamp_text(val, 256));
                    }
                }
                Some("projects") => {
                    group_paths = collect_list_option_values(child, max_text_bytes);
                }
                _ => {}
            }
        }
        if let Some(name) = group_name {
            for path in group_paths {
                group_by_path.entry(path).or_insert_with(|| name.clone());
            }
        }
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
