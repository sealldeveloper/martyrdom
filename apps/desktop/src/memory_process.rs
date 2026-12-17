//! Offline process inventory. All indices refer to the caller's original slice.
use crate::ArtifactRecord;
use chrono::{DateTime, NaiveDateTime, Utc};
use eframe::egui;
use serde_json::Value;
use std::collections::HashMap;

const MAX_ROWS: usize = 32_768;
const PROCESS: &str = "memory.process";
const NETWORK: &str = "memory.network";

fn attrs(row: &ArtifactRecord) -> &Value {
    &row.details["attributes"]
}

fn number(value: &Value) -> Option<u32> {
    if let Some(s) = value.as_str() {
        let s = s.trim();
        return (s.len() <= 10 && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten();
    }
    value.as_u64()?.try_into().ok()
}

fn clean(s: &str) -> String {
    let mut text: String = s
        .chars()
        .take(160)
        .map(|c| match c {
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    if s.len() > text.len() {
        text.push('…');
    }
    text
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(clean(s.trim())),
        Value::Bool(_) | Value::Number(_) => Some(v.to_string()),
        _ => None,
    }
}

fn time(value: &Value) -> Option<DateTime<Utc>> {
    if let Some(seconds) = value.as_i64() {
        return DateTime::from_timestamp(seconds, 0).filter(|_| seconds > 0);
    }
    let s = value.as_str()?.trim();
    if s.len() > 64 {
        return None;
    }
    let s = s.replace(" UTC+", "+");
    DateTime::parse_from_rfc3339(&s)
        .or_else(|_| DateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f%z"))
        .map(|d| d.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f")
                .ok()
                .map(|d| d.and_utc())
        })
        .filter(|d| d.timestamp() > 0)
}

fn engine(row: &ArtifactRecord) -> Option<u32> {
    number(&attrs(row)["engine_version"])
}

fn compatible(process: &ArtifactRecord, event: &ArtifactRecord) -> bool {
    let a = attrs(process);
    let b = attrs(event);
    let network = event.artifact_type == NETWORK;
    if network
        && let (Some(left), Some(right)) = (a["process_name"].as_str(), b["process_name"].as_str())
        && !left.trim().eq_ignore_ascii_case(right.trim())
    {
        return false;
    }
    let Some(when) = time(&b[if network { "created" } else { "create_time" }]) else {
        return true;
    };
    !time(&a["create_time"]).is_some_and(|start| when < start)
        && !time(&a["exit_time"]).is_some_and(|end| when > end)
}

/// A PID is a candidate link only within one dump. Never break ties by row order.
pub fn owner(rows: &[ArtifactRecord], network_index: usize) -> Option<usize> {
    let net = rows.get(network_index)?;
    let snapshot_link = matches!(
        net.artifact_type.as_str(),
        "memory.module" | "memory.service"
    ) && attrs(net)["backend"] == "memprocfs";
    if (!snapshot_link && net.artifact_type != NETWORK)
        || rows.len() > MAX_ROWS
        || net.data_source_id.is_empty()
    {
        return None;
    }
    let pid = number(&attrs(net)["pid"]).filter(|&pid| pid != 0)?;
    let mut matches = rows.iter().enumerate().filter(|(_, row)| {
        row.artifact_type == PROCESS
            && row.case_id == net.case_id
            && engine(row) == engine(net)
            && (!snapshot_link || attrs(row)["backend"] == "memprocfs")
            && row.data_source_id == net.data_source_id
            && number(&attrs(row)["pid"]) == Some(pid)
    });
    let (i, process) = matches.next()?;
    (matches.next().is_none() && compatible(process, net)).then_some(i)
}

struct Tree {
    parent: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    order: Vec<(usize, usize)>,
    unique: HashMap<(Option<u32>, u32), Option<usize>>,
}

impl Tree {
    fn new(rows: &[ArtifactRecord]) -> Self {
        let mut unique = HashMap::new();
        let mut processes = Vec::new();
        for (i, row) in rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.artifact_type == PROCESS)
        {
            processes.push(i);
            if let Some(pid) = number(&attrs(row)["pid"]).filter(|&pid| pid != 0) {
                unique
                    .entry((engine(row), pid))
                    .and_modify(|v| *v = None)
                    .or_insert(Some(i));
            }
        }
        let mut parent = vec![None; rows.len()];
        for &i in &processes {
            parent[i] = number(&attrs(&rows[i])["ppid"])
                .and_then(|pid| unique.get(&(engine(&rows[i]), pid)).copied().flatten())
                .filter(|&p| p != i && compatible(&rows[p], &rows[i]));
        }
        // Iteratively cut every edge inside a cycle, retaining non-cyclic descendants.
        let mut done = vec![false; rows.len()];
        let mut path: Vec<usize> = Vec::new();
        let mut visiting = vec![None; rows.len()];
        for &start in &processes {
            let mut next = Some(start);
            while let Some(i) = next {
                if done[i] {
                    break;
                }
                if let Some(offset) = visiting[i] {
                    for &j in &path[offset..] {
                        parent[j] = None;
                    }
                    break;
                }
                visiting[i] = Some(path.len());
                path.push(i);
                next = parent[i];
            }
            for i in path.drain(..) {
                done[i] = true;
            }
        }
        let mut children = vec![Vec::new(); rows.len()];
        let mut stack = Vec::new();
        for i in processes {
            if let Some(p) = parent[i] {
                children[p].push(i);
            } else {
                stack.push((i, 0));
            }
        }
        stack.reverse();
        let mut order = Vec::new();
        while let Some((i, depth)) = stack.pop() {
            order.push((i, depth));
            stack.extend(children[i].iter().rev().map(|&child| (child, depth + 1)));
        }
        Self {
            parent,
            children,
            order,
            unique,
        }
    }

    fn connections(&self, rows: &[ArtifactRecord], i: usize) -> Vec<usize> {
        let Some(pid) = number(&attrs(&rows[i])["pid"]) else {
            return Vec::new();
        };
        if self.unique.get(&(engine(&rows[i]), pid)) != Some(&Some(i)) {
            return Vec::new();
        }
        rows.iter()
            .enumerate()
            .filter_map(|(j, row)| {
                (row.artifact_type == NETWORK
                    && engine(row) == engine(&rows[i])
                    && number(&attrs(row)["pid"]) == Some(pid)
                    && compatible(&rows[i], row))
                .then_some(j)
            })
            .collect()
    }
}

fn label(row: &ArtifactRecord) -> String {
    let a = attrs(row);
    let name = scalar(&a["process_name"]).unwrap_or_else(|| "Unnamed".into());
    let pid = number(&a["pid"]).map_or_else(|| "?".into(), |n| n.to_string());
    let status = if time(&a["exit_time"]).is_some() {
        " · exited"
    } else {
        ""
    };
    let backend = engine(row).map_or_else(String::new, |v| format!(" · Vol{v}"));
    format!("{pid}  {name}{status}{backend}")
}

#[derive(Clone, Default)]
struct View {
    query: String,
    terminated: bool,
    tab: usize,
    previous: Option<usize>,
}

impl View {
    fn visible(&self, rows: &[ArtifactRecord], tree: &Tree) -> Vec<(usize, usize)> {
        let query = self.query.trim().to_lowercase();
        if query.is_empty() && !self.terminated {
            return tree.order.clone();
        }
        // Filtered results are flat: hiding ancestors must not imply a different parent.
        tree.order
            .iter()
            .filter_map(|&(i, _)| {
                let a = attrs(&rows[i]);
                if self.terminated && time(&a["exit_time"]).is_none() {
                    return None;
                }
                (query.is_empty()
                    || number(&a["pid"]).is_some_and(|pid| pid.to_string().contains(&query))
                    || scalar(&a["process_name"])
                        .is_some_and(|name| name.to_lowercase().contains(&query)))
                .then_some((i, 0))
            })
            .collect()
    }
}

fn fields(ui: &mut egui::Ui, values: &Value, keys: &[(&str, &str)]) {
    for &(key, title) in keys {
        if let Some(value) = scalar(&values[key]) {
            ui.label(format!("{title}: {value}"));
        }
    }
}

#[derive(Default)]
pub(crate) struct Cache {
    tree_version: Option<u64>,
    valid_scope: bool,
    tree: Option<Tree>,
    visible_key: Option<(u64, String, bool)>,
    visible: Vec<(usize, usize)>,
    inspector_key: Option<(u64, usize, bool)>,
    inspector_links: Vec<usize>,
}

impl Cache {
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

fn inspector(
    ui: &mut egui::Ui,
    rows: &[ArtifactRecord],
    tree: &Tree,
    i: usize,
    tab: &mut usize,
    version: u64,
    inspector_key: &mut Option<(u64, usize, bool)>,
    inspector_links: &mut Vec<usize>,
) -> Option<usize> {
    let row = &rows[i];
    ui.strong(label(row));
    ui.horizontal_wrapped(|ui| {
        for (n, title) in ["Overview", "Relationships", "Network", "Provenance"]
            .iter()
            .enumerate()
        {
            let title = if n == 2 && attrs(row)["backend"] == "memprocfs" {
                "Modules & services"
            } else {
                *title
            };
            ui.selectable_value(tab, n, title);
        }
    });
    ui.separator();
    let mut jump = None;
    let scroll = egui::ScrollArea::vertical()
        .id_salt(("process-info", &row.id, *tab))
        .auto_shrink([false; 2]);
    match *tab {
        1 => {
            ui.weak("Inferred from unique PIDs in loaded records. PID reuse is possible.");
            if let Some(p) = tree.parent[i] {
                if ui.link(format!("Parent: {}", label(&rows[p]))).clicked() {
                    jump = Some(p);
                }
            } else {
                ui.label("No reliable parent link");
            }
            let children = &tree.children[i];
            ui.strong(format!("Children ({})", children.len()));
            scroll.show_rows(ui, 24., children.len(), |ui, range| {
                for &child in &children[range] {
                    if ui
                        .add_sized(
                            [ui.available_width(), 24.],
                            egui::Button::new(label(&rows[child])).truncate(),
                        )
                        .clicked()
                    {
                        jump = Some(child);
                    }
                }
            });
        }
        2 if attrs(row)["backend"] == "memprocfs" => {
            let pid = number(&attrs(row)["pid"]).filter(|pid| *pid != 0);
            let unique = pid.is_some_and(|p| tree.unique.get(&(engine(row), p)) == Some(&Some(i)));
            if !unique {
                ui.weak("No unique process ID for this snapshot.");
                return None;
            }
            if *inspector_key != Some((version, i, true)) {
                inspector_links.clear();
                inspector_links.extend(rows.iter().enumerate().filter_map(|(j, r)| {
                    (matches!(r.artifact_type.as_str(), "memory.module" | "memory.service")
                        && r.case_id == row.case_id
                        && r.data_source_id == row.data_source_id
                        && attrs(r)["backend"] == "memprocfs"
                        && number(&attrs(r)["pid"]) == pid)
                        .then_some(j)
                }));
                *inspector_key = Some((version, i, true));
            }
            ui.weak(format!(
                "{} records linked by PID in this snapshot",
                inspector_links.len()
            ));
            scroll.show_rows(ui, 24., inspector_links.len(), |ui, range| {
                for &j in &inspector_links[range] {
                    let record = &rows[j];
                    let (kind, key) = if record.artifact_type == "memory.module" {
                        ("Module", "module_name")
                    } else {
                        ("Service", "service_name")
                    };
                    let text = scalar(&attrs(record)[key]).unwrap_or_default();
                    ui.add(egui::Label::new(format!("{kind} · {text}")).truncate())
                        .on_hover_text(crate::artifact_display::redacted_record(record));
                }
            });
        }
        2 => {
            if *inspector_key != Some((version, i, false)) {
                *inspector_links = tree.connections(rows, i);
                *inspector_key = Some((version, i, false));
            }
            ui.weak(format!(
                "{} candidate connections by unique PID in loaded records",
                inspector_links.len()
            ));
            scroll.show_rows(ui, 26., inspector_links.len(), |ui, range| {
                for &j in &inspector_links[range] {
                    let a = attrs(&rows[j]);
                    let text = |key: &str| scalar(&a[key]).unwrap_or_else(|| "?".into());
                    let endpoint = |host: &str, port: &str| {
                        let host = text(host);
                        if host.contains(':') {
                            format!("[{host}]:{}", text(port))
                        } else {
                            format!("{host}:{}", text(port))
                        }
                    };
                    let summary = format!(
                        "{}  {} to {}  {}",
                        text("protocol"),
                        endpoint("local_address", "local_port"),
                        endpoint("remote_address", "remote_port"),
                        text("state")
                    );
                    ui.add_sized(
                        [ui.available_width(), 26.],
                        egui::Label::new(&summary).truncate(),
                    )
                    .on_hover_text(format!("{summary}\nCreated: {}", text("created")));
                }
            });
        }
        3 => {
            scroll.show(ui, |ui| {
                ui.label(format!("Source ID: {}", clean(&row.data_source_id)));
                ui.label(format!("Artifact ID: {}", clean(&row.id)));
                ui.label(format!(
                    "Parser: {} {}",
                    clean(&row.parser_id),
                    clean(&row.parser_version)
                ));
                fields(
                    ui,
                    attrs(row),
                    &[
                        ("engine_version", "Engine"),
                        ("backend", "Backend"),
                        ("volatility_version", "Volatility"),
                    ],
                );
                fields(
                    ui,
                    &row.provenance,
                    &[
                        ("volatility_plugin", "Plugin"),
                        ("output_line", "Line"),
                        ("output_row", "Row"),
                        ("inventory_sha256", "Inventory SHA-256"),
                    ],
                );
            });
        }
        _ => {
            scroll.show(ui, |ui| {
                fields(
                    ui,
                    attrs(row),
                    &[
                        ("pid", "PID"),
                        ("ppid", "Parent PID"),
                        ("threads", "Threads"),
                        ("handles", "Handles"),
                        ("session_id", "Session"),
                        ("wow64", "WOW64"),
                        ("create_time", "Created"),
                        ("exit_time", "Exited"),
                    ],
                );
                ui.weak("A missing exit time does not prove the process was running.");
            });
        }
    }
    jump
}

#[cfg(test)]
pub fn show(ui: &mut egui::Ui, rows: &[ArtifactRecord], selected: &mut Option<usize>) {
    let mut cache = Cache::default();
    show_cached(ui, rows, selected, 0, &mut cache);
}

pub(crate) fn show_cached(
    ui: &mut egui::Ui,
    rows: &[ArtifactRecord],
    selected: &mut Option<usize>,
    version: u64,
    cache: &mut Cache,
) {
    let Some(first) = rows.first() else {
        *selected = None;
        ui.weak("No memory inventory loaded.");
        return;
    };
    if cache.tree_version != Some(version) {
        let valid = rows.len() <= MAX_ROWS
            && !first.data_source_id.is_empty()
            && !rows
                .iter()
                .any(|row| row.data_source_id != first.data_source_id || row.case_id != first.case_id);
        cache.valid_scope = valid;
        cache.tree = valid.then(|| Tree::new(rows));
        cache.tree_version = Some(version);
        cache.visible_key = None;
        cache.visible.clear();
        cache.inspector_key = None;
        cache.inspector_links.clear();
    }
    if !cache.valid_scope {
        *selected = None;
        ui.label(format!(
            "Select one dump with at most {MAX_ROWS} loaded records."
        ));
        return;
    }
    let Some(tree) = cache.tree.as_ref() else {
        *selected = None;
        ui.weak("No process records loaded. Check process inventory coverage.");
        return;
    };
    if tree.order.is_empty() {
        *selected = None;
        ui.weak("No process records loaded. Check process inventory coverage.");
        return;
    }
    let id = ui.make_persistent_id(("memory-process", &first.case_id, &first.data_source_id));
    let mut view = ui
        .ctx()
        .data_mut(|d| d.get_temp::<View>(id).unwrap_or_default());
    let incoming = *selected != view.previous && selected.is_some();
    if incoming {
        view.query.clear();
        view.terminated = false;
        view.tab = 0;
    }
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut view.query)
                .hint_text("Process name or PID")
                .char_limit(128)
                .desired_width(180.),
        );
        ui.checkbox(&mut view.terminated, "Terminated only");
        if ui.small_button("Clear").clicked() {
            view.query.clear();
            view.terminated = false;
        }
    });
    let use_all = view.query.trim().is_empty() && !view.terminated;
    if !use_all {
        let needs_filter = cache.visible_key.as_ref().is_none_or(|(v, q, t)| {
            *v != version || *q != view.query || *t != view.terminated
        });
        if needs_filter {
            cache.visible = view.visible(rows, tree);
            cache.visible_key = Some((version, view.query.clone(), view.terminated));
        }
    }
    let visible_slice: &[(usize, usize)] = if use_all {
        &tree.order
    } else {
        &cache.visible
    };
    ui.weak(format!(
        "{} of {} processes · links inferred from loaded PIDs",
        visible_slice.len(),
        tree.order.len()
    ));
    let Some(&(first_visible, _)) = visible_slice.first() else {
        *selected = None;
        ui.weak("No matching processes.");
        view.previous = None;
        ui.ctx().data_mut(|d| d.insert_temp(id, view));
        return;
    };
    let current = selected
        .filter(|i| visible_slice.iter().any(|(j, _)| j == i))
        .unwrap_or(first_visible);
    *selected = Some(current);
    let panel = if ui.available_width() >= 610. {
        egui::Panel::right(id.with("side"))
            .default_size(350.)
            .min_size(235.)
            .max_size(ui.available_width() - 220.)
    } else {
        let max = (ui.available_height() * 0.68).max(85.);
        egui::Panel::bottom(id.with("bottom"))
            .default_size(max.min(215.))
            .min_size(85.)
            .max_size(max)
    };
    let jump = panel
        .resizable(true)
        .show(ui, |ui| {
            inspector(
                ui,
                rows,
                tree,
                current,
                &mut view.tab,
                version,
                &mut cache.inspector_key,
                &mut cache.inspector_links,
            )
        })
        .inner;
    let mut scroll = egui::ScrollArea::vertical()
        .id_salt(id.with("list"))
        .auto_shrink([false; 2]);
    if let Some(target) = jump {
        view.query.clear();
        view.terminated = false;
        *selected = Some(target);
    }
    let visible: &[(usize, usize)] = if jump.is_some() || use_all {
        &tree.order
    } else {
        &cache.visible
    };
    if (jump.is_some() || incoming)
        && let Some(pos) = visible.iter().position(|&(i, _)| Some(i) == *selected)
    {
        scroll = scroll.vertical_scroll_offset(pos as f32 * (26. + ui.spacing().item_spacing.y));
    }
    scroll.show_rows(ui, 26., visible.len(), |ui, range| {
        for &(i, depth) in &visible[range] {
            ui.horizontal(|ui| {
                let indent = (depth.min(12) as f32 * 12.).min(ui.available_width() * 0.35);
                ui.add_space(indent);
                let prefix = if depth == 0 {
                    ""
                } else if depth > 12 {
                    "… "
                } else {
                    "+ "
                };
                let text = format!("{prefix}{}", label(&rows[i]));
                let button =
                    egui::Button::selectable(*selected == Some(i), text.as_str()).truncate();
                if ui
                    .add_sized([ui.available_width(), 26.], button)
                    .on_hover_text(text)
                    .clicked()
                {
                    *selected = Some(i);
                }
            });
        }
    });
    view.previous = *selected;
    ui.ctx().data_mut(|d| d.insert_temp(id, view));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(kind: &str, attributes: Value) -> ArtifactRecord {
        ArtifactRecord {
            id: "fixture".into(),
            case_id: "case".into(),
            data_source_id: "dump".into(),
            file_id: None,
            artifact_type: kind.into(),
            title: "hidden".into(),
            value: "hidden".into(),
            source: String::new(),
            timestamp: None,
            domain: None,
            details: json!({"attributes": attributes}),
            parser_id: "test".into(),
            parser_version: "1".into(),
            provenance: Value::Null,
        }
    }

    #[test]
    fn snapshot_links_require_unique_owner_and_same_source() {
        let mut rows = vec![
            row(PROCESS, json!({"pid":4,"backend":"memprocfs"})),
            row("memory.module", json!({"pid":4,"backend":"memprocfs"})),
            row("memory.service", json!({"pid":4,"backend":"memprocfs"})),
        ];
        assert_eq!(owner(&rows, 1), Some(0));
        assert_eq!(owner(&rows, 2), Some(0));
        rows[1].data_source_id = "another".into();
        assert_eq!(owner(&rows, 1), None);
        rows.push(rows[0].clone());
        assert_eq!(owner(&rows, 2), None);
    }

    #[test]
    fn owner_respects_engine_when_both_report_the_same_pid() {
        let rows = vec![
            row(PROCESS, json!({"pid":7,"engine_version":2})),
            row(PROCESS, json!({"pid":7,"engine_version":3})),
            row(NETWORK, json!({"pid":7,"engine_version":3})),
        ];
        assert_eq!(owner(&rows, 2), Some(1));
        assert!(Tree::new(&rows).connections(&rows, 0).is_empty());
    }

    #[test]
    fn ownership_is_source_scoped_and_rejects_reuse() {
        let mut rows = vec![
            row(NETWORK, json!({"pid":"42"})),
            row(PROCESS, json!({"pid":42})),
        ];
        assert_eq!(owner(&rows, 0), Some(1));
        assert_eq!(owner(&rows, 1), None);
        assert_eq!(owner(&rows, 2), None);
        rows.push(row(PROCESS, json!({"pid":42})));
        assert_eq!(owner(&rows, 0), None);
        assert!(Tree::new(&rows).connections(&rows, 1).is_empty());
        rows[2].data_source_id = "other".into();
        assert_eq!(owner(&rows, 0), Some(1));
        rows[1].case_id = "different".into();
        assert_eq!(owner(&rows, 0), None);
    }

    #[test]
    fn conflicting_name_or_time_blocks_links_in_both_directions() {
        let rows = vec![
            row(
                PROCESS,
                json!({"pid":7,"process_name":"demo","create_time":100,"exit_time":200}),
            ),
            row(NETWORK, json!({"pid":7,"created":99})),
            row(NETWORK, json!({"pid":7,"created":201})),
            row(NETWORK, json!({"pid":7,"process_name":"other"})),
            row(
                NETWORK,
                json!({"pid":7,"process_name":"demo","created":150}),
            ),
        ];
        for i in 1..4 {
            assert_eq!(owner(&rows, i), None);
        }
        assert_eq!(owner(&rows, 4), Some(0));
        assert_eq!(Tree::new(&rows).connections(&rows, 0), vec![4]);
    }

    #[test]
    fn cycles_are_cut_without_losing_children_or_original_indices() {
        let rows = vec![
            row(PROCESS, json!({"pid":3,"ppid":2})),
            row(NETWORK, json!({"pid":3})),
            row(PROCESS, json!({"pid":1,"ppid":2})),
            row(PROCESS, json!({"pid":2,"ppid":1})),
            row(PROCESS, json!({"pid":4,"ppid":4})),
        ];
        let tree = Tree::new(&rows);
        assert_eq!(tree.order, vec![(2, 0), (3, 0), (0, 1), (4, 0)]);
        assert_eq!(tree.parent, vec![Some(3), None, None, None, None]);
    }

    #[test]
    fn deep_chain_does_not_recurse() {
        let rows: Vec<_> = (1..=4096)
            .rev()
            .map(|pid| row(PROCESS, json!({"pid":pid,"ppid":pid-1})))
            .collect();
        assert_eq!(Tree::new(&rows).order.last(), Some(&(0, 4095)));
    }

    #[test]
    fn filters_only_consider_inventory_fields_and_real_exit_times() {
        let rows = vec![
            row(
                PROCESS,
                json!({"pid":1,"process_name":"Demo","exit_time":"N/A"}),
            ),
            row(
                PROCESS,
                json!({"pid":2,"ppid":1,"process_name":"Demo","exit_time":"2024-02-01T10:00:00Z"}),
            ),
        ];
        let tree = Tree::new(&rows);
        let mut view = View {
            query: "demo".into(),
            terminated: true,
            ..Default::default()
        };
        assert_eq!(view.visible(&rows, &tree), vec![(1, 0)]);
        view.query = "hidden".into();
        assert!(view.visible(&rows, &tree).is_empty());
        view.query = "2".into();
        assert_eq!(view.visible(&rows, &tree), vec![(1, 0)]);
        assert!(!label(&rows[0]).contains("hidden"));
    }
}
