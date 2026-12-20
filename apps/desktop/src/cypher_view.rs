//! BloodHound-style Cypher query workbench and interactive graph view.

use std::collections::{BTreeMap, HashMap};

use eframe::egui::{self, Align, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, Vec2, pos2, vec2};
use egui_extras::{Column, TableBuilder};
use martyrdom_api::cypher::{CypherNode, CypherQueryResult};

use crate::theme;

const MAX_GRAPH_NODES: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CypherViewMode {
    Table,
    Graph,
}

#[derive(Debug, Clone)]
pub struct CypherPreset {
    pub name: &'static str,
    pub description: &'static str,
    pub query: &'static str,
    pub prefer_graph: bool,
}

pub const CYPHER_PRESETS: &[CypherPreset] = &[
    CypherPreset {
        name: "Logons (4624/4625)",
        description: "Successful and failed Windows logons",
        query: "MATCH (e:EventLog)\nWHERE e.event_id IN [4624, 4625]\nRETURN e.timestamp, e.event_id, e.channel, e.computer, e.title\nORDER BY e.timestamp DESC\nLIMIT 200",
        prefer_graph: false,
    },
    CypherPreset {
        name: "Priv Escalation",
        description: "Special privileges and account/group changes (4672, 4720, 4728, 4732, 4756)",
        query: "MATCH (e:EventLog)\nWHERE e.event_id IN [4672, 4720, 4728, 4732, 4756]\nRETURN e.timestamp, e.event_id, e.channel, e.computer, e.title\nORDER BY e.timestamp DESC\nLIMIT 200",
        prefer_graph: false,
    },
    CypherPreset {
        name: "Processes (4688)",
        description: "Windows process creation event log records",
        query: "MATCH (e:EventLog)\nWHERE e.event_id = 4688\nRETURN e.timestamp, e.event_id, e.computer, e.title, e.value\nORDER BY e.timestamp DESC\nLIMIT 200",
        prefer_graph: false,
    },
    CypherPreset {
        name: "New Services (7045)",
        description: "Newly installed Windows services",
        query: "MATCH (e:EventLog)\nWHERE e.event_id = 7045\nRETURN e.timestamp, e.event_id, e.computer, e.title, e.value\nORDER BY e.timestamp DESC\nLIMIT 200",
        prefer_graph: false,
    },
    CypherPreset {
        name: "Top Event IDs",
        description: "Aggregate event log counts by Event ID",
        query: "MATCH (e:EventLog)\nRETURN e.event_id, COUNT(e) AS count\nORDER BY count DESC\nLIMIT 50",
        prefer_graph: false,
    },
    CypherPreset {
        name: "Accounts -> Events",
        description: "Graph linking OS accounts to matching event log records",
        query: "MATCH (a:Account)-[:HAS_ARTIFACT]->(e:EventLog)\nRETURN a.title AS account, e.event_id, e.timestamp, e.title\nLIMIT 150",
        prefer_graph: true,
    },
    CypherPreset {
        name: "Executables -> Artifacts",
        description: "Graph linking executable files to extracted artifacts",
        query: "MATCH (f:File)-[:HAS_ARTIFACT]->(a:Artifact)\nWHERE f.extension IN ['exe', 'dll', 'ps1', 'bat', 'msi']\nRETURN f.name, a.type, a.title, f.path\nLIMIT 150",
        prefer_graph: true,
    },
    CypherPreset {
        name: "Downloads -> Files",
        description: "Graph linking indexed files to download origin records",
        query: "MATCH (f:File)-[:HAS_ARTIFACT]->(d:Download)\nRETURN f.name, d.domain, d.title, d.timestamp\nLIMIT 150",
        prefer_graph: true,
    },
    CypherPreset {
        name: "Derived Files",
        description: "Graph linking parent containers to extracted derived files",
        query: "MATCH (p:File)-[:DERIVED]->(c:File)\nRETURN p.name AS parent, c.name AS derived, c.size, c.path\nLIMIT 150",
        prefer_graph: true,
    },
];

#[derive(Debug, Default)]
pub struct CypherOutcome {
    pub run_query: Option<String>,
    pub open_source: Option<(String, String)>, // (data_source_id, file_id)
}

pub struct CypherView {
    pub query_text: String,
    pub mode: CypherViewMode,
    pub show_help: bool,
    pub loading: bool,
    pub active_request_id: u64,
    pub result: Option<Result<CypherQueryResult, String>>,
    pub selected_row: Option<usize>,
    pub selected_node_id: Option<String>,
    // Graph interaction state
    graph_pan: Vec2,
    graph_zoom: f32,
    node_positions: HashMap<String, Pos2>,
    dragging_node: Option<String>,
    layout_generation: u64,
}

impl Default for CypherView {
    fn default() -> Self {
        Self {
            query_text: CYPHER_PRESETS[0].query.to_owned(),
            mode: CypherViewMode::Table,
            show_help: false,
            loading: false,
            active_request_id: 0,
            result: None,
            selected_row: None,
            selected_node_id: None,
            graph_pan: Vec2::ZERO,
            graph_zoom: 1.0,
            node_positions: HashMap::new(),
            dragging_node: None,
            layout_generation: 0,
        }
    }
}

impl CypherView {
    pub fn reset_for_scope(&mut self) {
        self.loading = false;
        self.result = None;
        self.selected_row = None;
        self.selected_node_id = None;
        self.node_positions.clear();
        self.dragging_node = None;
        self.graph_pan = Vec2::ZERO;
        self.graph_zoom = 1.0;
    }

    pub fn begin_request(&mut self, request_id: u64) {
        self.active_request_id = request_id;
        self.loading = true;
    }

    pub fn apply_result(&mut self, request_id: u64, result: Result<CypherQueryResult, String>) {
        if request_id != self.active_request_id {
            return;
        }
        self.loading = false;
        self.selected_row = None;
        self.selected_node_id = None;
        self.dragging_node = None;
        self.node_positions.clear();
        self.graph_pan = Vec2::ZERO;
        self.graph_zoom = 1.0;
        self.layout_generation = self.layout_generation.wrapping_add(1);
        if let Ok(ref res) = result {
            self.compute_initial_layout(res);
            if !res.edges.is_empty() && res.nodes.len() <= MAX_GRAPH_NODES {
                // Keep user's explicit mode choice, or stay in Graph if already selected
            }
        }
        self.result = Some(result);
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, source_label: Option<&str>) -> CypherOutcome {
        let mut outcome = CypherOutcome::default();
        let compact = ui.available_width() < 640.;

        // Header toolbar
        ui.horizontal_wrapped(|ui| {
            ui.strong("Cypher query");
            if let Some(src) = source_label {
                ui.weak(format!("Scope: {src}"));
            } else {
                ui.weak("Scope: All sources");
            }
            ui.separator();
            ui.selectable_value(&mut self.mode, CypherViewMode::Table, "Table");
            let graph_label = match &self.result {
                Some(Ok(r)) if !r.nodes.is_empty() => format!("Graph ({})", r.nodes.len()),
                _ => "Graph".into(),
            };
            ui.selectable_value(&mut self.mode, CypherViewMode::Graph, graph_label);
            ui.separator();
            if ui
                .selectable_label(self.show_help, "Syntax")
                .on_hover_text("Toggle Cypher syntax reference")
                .clicked()
            {
                self.show_help = !self.show_help;
            }
        });

        // Presets strip
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 5.;
            ui.weak("Presets:");
            for preset in CYPHER_PRESETS {
                let btn = ui
                    .add(egui::Button::new(egui::RichText::new(preset.name).small()))
                    .on_hover_text(preset.description);
                if btn.clicked() {
                    self.query_text = preset.query.to_owned();
                    self.mode = if preset.prefer_graph {
                        CypherViewMode::Graph
                    } else {
                        CypherViewMode::Table
                    };
                    outcome.run_query = Some(self.query_text.clone());
                }
            }
        });

        if self.show_help {
            theme::panel().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.strong("Read-only Cypher syntax");
                ui.small("Labels: EventLog (Event, Evtx), File, DeletedFile, DerivedFile, Account (User), Artifact, Download, Web (Browser), Process, Service, Network, Registry, Persistence, Credential");
                ui.small("Relationships: [:HAS_ARTIFACT], [:FROM_FILE], [:DERIVED], [:DERIVED_FROM], [:SAME_FILE], [:SAME_DOMAIN], [:SAME_COMPUTER]");
                ui.small("Operators: =, !=, <>, <, <=, >, >=, IN [...], NOT IN [...], CONTAINS, STARTS WITH, ENDS WITH, =~, IS NULL, AND, OR, NOT, COUNT(...)");
                ui.small("Shortcut: Press Ctrl+Enter inside the editor to execute. Secret credential fields are blocked from querying.");
            });
        }

        // Query editor + Run controls
        let editor_rows = if compact { 3 } else { 4 };
        let editor_out = egui::ScrollArea::vertical()
            .id_salt("cypher-editor-scroll")
            .max_height(if compact { 76. } else { 98. })
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.query_text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(editor_rows)
                        .hint_text("MATCH (e:EventLog) WHERE e.event_id = 4624 RETURN e.timestamp, e.event_id, e.title LIMIT 200"),
                )
            })
            .inner;

        let ctrl_enter = editor_out.has_focus()
            && ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::Enter));

        ui.horizontal_wrapped(|ui| {
            let run_btn = ui.add_enabled(
                !self.loading && !self.query_text.trim().is_empty(),
                egui::Button::new("Run query")
                    .fill(theme::PRIMARY)
                    .stroke(Stroke::new(1.0, theme::ACCENT)),
            );
            if (run_btn.clicked() || ctrl_enter) && !self.query_text.trim().is_empty() {
                outcome.run_query = Some(self.query_text.clone());
            }
            if ui
                .add_enabled(!self.query_text.is_empty(), egui::Button::new("Clear"))
                .clicked()
            {
                self.query_text.clear();
            }

            if self.loading {
                ui.add(egui::Spinner::new().size(14.));
                ui.weak("Running query...");
            } else if let Some(Ok(res)) = &self.result {
                let cap_note = if res.truncated { " (capped at limit)" } else { "" };
                ui.weak(format!(
                    "{} rows · {} nodes · {} edges · {} ms{cap_note}",
                    res.total_returned,
                    res.nodes.len(),
                    res.edges.len(),
                    res.elapsed_ms,
                ));
            }
        });

        ui.separator();

        // Error or empty state
        match &self.result {
            None if self.loading => {
                ui.centered_and_justified(|ui| {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(18.));
                        ui.label("Executing Cypher query against DuckDB...");
                    });
                });
                return outcome;
            }
            None => {
                theme::placeholder(
                    ui,
                    "Run a Cypher query",
                    "Pick a preset above or write a MATCH query and press Ctrl+Enter to inspect ingested artifacts, files, and graph relationships.",
                    true,
                    24.,
                );
                return outcome;
            }
            Some(Err(err)) => {
                theme::panel().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.colored_label(ui.visuals().error_fg_color, "Query error");
                    ui.label(err);
                });
                return outcome;
            }
            Some(Ok(_)) => {}
        }

        // Borrow result cleanly for Table or Graph rendering
        let mode = self.mode;
        match mode {
            CypherViewMode::Table => self.render_table(ui, &mut outcome),
            CypherViewMode::Graph => self.render_graph(ui, &mut outcome),
        }
        outcome
    }

    fn render_table(&mut self, ui: &mut egui::Ui, outcome: &mut CypherOutcome) {
        let Some(Ok(res)) = &self.result else {
            return;
        };
        if res.rows.is_empty() {
            theme::placeholder(
                ui,
                "No matching records",
                "Try broadening the WHERE clause, choosing another preset, or clearing the source filter.",
                true,
                20.,
            );
            return;
        }

        // Action strip for selected row
        let selected_target = self
            .selected_row
            .and_then(|idx| res.row_targets.get(idx))
            .and_then(|t| t.as_ref())
            .cloned();

        if let Some(target) = selected_target {
            ui.horizontal_wrapped(|ui| {
                ui.weak(format!("Selected: {} ({})", target.title, target.label));
                if let Some(file_id) = target.file_id.clone() {
                    if ui
                        .button("Open source")
                        .on_hover_text("Locate and select this file in Source Explorer")
                        .clicked()
                    {
                        outcome.open_source = Some((target.data_source_id.clone(), file_id));
                    }
                }
            });
        }

        let col_count = res.columns.len().max(1);
        let avail_w = ui.available_width().max(320.);
        let base_col_w = ((avail_w - 36.) / col_count as f32).clamp(110., 340.);

        let mut next_selected = self.selected_row;
        let mut open_req: Option<(String, String)> = None;

        egui::ScrollArea::horizontal()
            .id_salt(("cypher-table-hscroll", self.layout_generation))
            .show(ui, |ui| {
                let mut builder = TableBuilder::new(ui)
                    .id_salt(("cypher-table", self.layout_generation))
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(Align::Center))
                    .sense(Sense::click());

                for idx in 0..col_count {
                    let col = if idx + 1 == col_count {
                        Column::remainder().at_least(base_col_w)
                    } else {
                        Column::initial(base_col_w).at_least(72.).clip(true)
                    };
                    builder = builder.column(col);
                }

                builder
                    .header(24.0, |mut header| {
                        for col_name in &res.columns {
                            header.col(|ui| {
                                ui.strong(col_name);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(23.0, res.rows.len(), |mut row| {
                            let row_idx = row.index();
                            let is_selected = next_selected == Some(row_idx);
                            row.set_selected(is_selected);
                            let cells = &res.rows[row_idx];
                            for c_idx in 0..col_count {
                                let text = cells.get(c_idx).map(String::as_str).unwrap_or("");
                                row.col(|ui| {
                                    let lbl = ui.add(egui::Label::new(text).truncate());
                                    if !text.is_empty() {
                                        lbl.on_hover_text(text);
                                    }
                                });
                            }
                            let resp = row.response();
                            if resp.clicked() {
                                next_selected = Some(row_idx);
                            }
                            if resp.double_clicked() {
                                if let Some(Some(target)) = res.row_targets.get(row_idx) {
                                    if let Some(fid) = &target.file_id {
                                        open_req =
                                            Some((target.data_source_id.clone(), fid.clone()));
                                    }
                                }
                            }
                        });
                    });
            });

        self.selected_row = next_selected;
        if let Some(req) = open_req {
            outcome.open_source = Some(req);
        }
    }

    fn compute_initial_layout(&mut self, res: &CypherQueryResult) {
        self.node_positions.clear();
        let display_nodes: Vec<&CypherNode> = res.nodes.iter().take(MAX_GRAPH_NODES).collect();
        if display_nodes.is_empty() {
            return;
        }

        // Group nodes by label into clean BloodHound-style layered columns.
        let mut by_label: BTreeMap<String, Vec<&CypherNode>> = BTreeMap::new();
        for node in &display_nodes {
            by_label.entry(node.label.clone()).or_default().push(*node);
        }

        // Order columns left-to-right: Account/File/Derived parents on left, EventLog/Artifact/Download on right.
        let mut groups: Vec<(String, Vec<&CypherNode>)> = by_label.into_iter().collect();
        groups.sort_by_key(|(label, _)| label_column_rank(label));

        if groups.len() == 1 {
            // Single-label query: arrange in a tidy grid so every node is readable.
            let nodes = &groups[0].1;
            let cols = (nodes.len() as f32).sqrt().ceil().max(1.) as usize;
            let spacing_x = 185.0_f32;
            let spacing_y = 92.0_f32;
            let rows = nodes.len().div_ceil(cols);
            let total_w = (cols.saturating_sub(1)) as f32 * spacing_x;
            let total_h = (rows.saturating_sub(1)) as f32 * spacing_y;
            for (i, node) in nodes.iter().enumerate() {
                let c = i % cols;
                let r = i / cols;
                let x = c as f32 * spacing_x - total_w * 0.5;
                let y = r as f32 * spacing_y - total_h * 0.5;
                self.node_positions.insert(node.id.clone(), pos2(x, y));
            }
        } else {
            let col_spacing = 300.0_f32;
            let row_spacing = 78.0_f32;
            let total_w = (groups.len().saturating_sub(1)) as f32 * col_spacing;
            for (col_idx, (_, nodes)) in groups.iter().enumerate() {
                let x = col_idx as f32 * col_spacing - total_w * 0.5;
                let total_h = (nodes.len().saturating_sub(1)) as f32 * row_spacing;
                for (row_idx, node) in nodes.iter().enumerate() {
                    let y = row_idx as f32 * row_spacing - total_h * 0.5;
                    self.node_positions.insert(node.id.clone(), pos2(x, y));
                }
            }
        }
    }

    fn render_graph(&mut self, ui: &mut egui::Ui, outcome: &mut CypherOutcome) {
        let Some(Ok(res)) = &self.result else {
            return;
        };
        if res.nodes.is_empty() {
            theme::placeholder(
                ui,
                "No graph nodes returned",
                "Queries using COUNT(...) aggregations produce table rows only. Try a node or relationship query such as 'Accounts -> Events' or 'Executables -> Artifacts'.",
                true,
                20.,
            );
            return;
        }

        let display_count = res.nodes.len().min(MAX_GRAPH_NODES);
        let display_nodes: Vec<CypherNode> = res.nodes.iter().take(display_count).cloned().collect();
        let display_ids: HashMap<String, usize> = display_nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.clone(), i))
            .collect();
        let display_edges: Vec<_> = res
            .edges
            .iter()
            .filter(|e| display_ids.contains_key(&e.from_id) && display_ids.contains_key(&e.to_id))
            .cloned()
            .collect();

        // Graph controls + legend strip
        let mut reset_layout = false;
        let mut fit_view = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Fit view").clicked() {
                fit_view = true;
            }
            if ui.button("Reset layout").clicked() {
                reset_layout = true;
            }
            ui.weak(format!("Zoom: {}%", (self.graph_zoom * 100.0).round() as i32));
            if res.nodes.len() > MAX_GRAPH_NODES {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    format!(
                        "Showing {MAX_GRAPH_NODES} of {} nodes; refine query or switch to Table",
                        res.nodes.len()
                    ),
                );
            }
            // Compact legend
            let mut seen_labels = Vec::new();
            for n in &display_nodes {
                if !seen_labels.contains(&n.label) {
                    seen_labels.push(n.label.clone());
                }
            }
            ui.separator();
            for label in &seen_labels {
                let (color, _) = node_style(label);
                let (dot_rect, _) = ui.allocate_exact_size(vec2(10., 10.), Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 4.5, color);
                ui.small(label);
            }
        });

        if reset_layout {
            if let Some(Ok(r)) = &self.result {
                let cloned = r.clone();
                self.compute_initial_layout(&cloned);
            }
            self.graph_pan = Vec2::ZERO;
            self.graph_zoom = 1.0;
        }

        // Reserve space for bottom selected-node inspector bar if a node is selected
        let inspector_h = if self.selected_node_id.is_some() {
            66.0
        } else {
            0.0
        };
        let canvas_h = (ui.available_height() - inspector_h - 6.0).max(180.0);
        let canvas_w = ui.available_width().max(240.0);

        let (rect, response) =
            ui.allocate_exact_size(vec2(canvas_w, canvas_h), Sense::click_and_drag());

        if fit_view {
            self.fit_graph_to_rect(rect);
        }

        // Mouse wheel zoom centered on cursor
        if response.hovered() {
            let scroll_y = ui.input(|i| i.smooth_scroll_delta.y);
            if scroll_y.abs() > 0.1 {
                let old_zoom = self.graph_zoom;
                let factor = (1.0 + scroll_y * 0.0022).clamp(0.75, 1.35);
                self.graph_zoom = (self.graph_zoom * factor).clamp(0.25, 3.0);
                if let Some(pointer) = ui.input(|i| i.pointer.hover_pos()) {
                    let center = rect.center();
                    let rel = pointer - center - self.graph_pan;
                    self.graph_pan += rel * (1.0 - self.graph_zoom / old_zoom);
                }
            }
        }

        let center = rect.center() + self.graph_pan;
        let zoom = self.graph_zoom;
        let to_screen = |world: Pos2| -> Pos2 {
            pos2(center.x + world.x * zoom, center.y + world.y * zoom)
        };
        let node_radius = (18.0 * zoom).clamp(9.0, 30.0);

        // Hit-test pointer against nodes
        let pointer_pos = ui.input(|i| i.pointer.interact_pos());
        let hit_node = pointer_pos.and_then(|ptr| {
            display_nodes.iter().rev().find_map(|node| {
                let world = self.node_positions.get(&node.id).copied().unwrap_or(Pos2::ZERO);
                let screen = to_screen(world);
                if screen.distance(ptr) <= (node_radius + 6.0) {
                    Some(node.id.clone())
                } else {
                    None
                }
            })
        });

        // Handle node click / drag / canvas pan
        if response.drag_started_by(egui::PointerButton::Primary) {
            self.dragging_node = hit_node.clone();
            if let Some(id) = &self.dragging_node {
                self.selected_node_id = Some(id.clone());
            }
        }
        if response.dragged_by(egui::PointerButton::Primary) {
            let delta = response.drag_delta();
            if let Some(drag_id) = &self.dragging_node {
                if let Some(pos) = self.node_positions.get_mut(drag_id) {
                    pos.x += delta.x / zoom;
                    pos.y += delta.y / zoom;
                }
            } else {
                self.graph_pan += delta;
            }
        }
        if response.drag_stopped() {
            self.dragging_node = None;
        }
        if response.clicked() {
            self.selected_node_id = hit_node.clone();
        }
        if response.double_clicked() {
            if let Some(hit_id) = &hit_node {
                if let Some(node) = display_nodes.iter().find(|n| &n.id == hit_id) {
                    if let Some(fid) = &node.file_id {
                        outcome.open_source = Some((node.data_source_id.clone(), fid.clone()));
                    }
                }
            }
        }

        // Paint canvas background & subtle dot grid
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(4), theme::BG);
        painter.rect_stroke(rect, CornerRadius::same(4), Stroke::new(1.0, theme::BORDER), egui::StrokeKind::Inside);

        let grid_step = (36.0 * zoom).clamp(18.0, 72.0);
        let ox = (self.graph_pan.x % grid_step + grid_step) % grid_step;
        let oy = (self.graph_pan.y % grid_step + grid_step) % grid_step;
        let dot_color = Color32::from_rgba_unmultiplied(120, 130, 125, 38);
        let mut gx = rect.left() + ox;
        while gx < rect.right() {
            let mut gy = rect.top() + oy;
            while gy < rect.bottom() {
                painter.circle_filled(pos2(gx, gy), 1.0, dot_color);
                gy += grid_step;
            }
            gx += grid_step;
        }

        // Paint directed edges
        for edge in &display_edges {
            let Some(&p1_w) = self.node_positions.get(&edge.from_id) else {
                continue;
            };
            let Some(&p2_w) = self.node_positions.get(&edge.to_id) else {
                continue;
            };
            let p1 = to_screen(p1_w);
            let p2 = to_screen(p2_w);
            let diff = p2 - p1;
            let len = diff.length();
            if len < 1.0 {
                continue;
            }
            let dir = diff / len;
            let start = p1 + dir * (node_radius + 2.0);
            let end = p2 - dir * (node_radius + 4.0);
            let highlighted = self.selected_node_id.as_deref() == Some(edge.from_id.as_str())
                || self.selected_node_id.as_deref() == Some(edge.to_id.as_str());
            let edge_color = if highlighted {
                theme::ACCENT
            } else {
                Color32::from_rgb(106, 118, 114)
            };
            let width = if highlighted { 2.0 } else { 1.3 };
            painter.line_segment([start, end], Stroke::new(width, edge_color));

            // Arrowhead
            let arrow_len = (9.0 * zoom).clamp(5.0, 13.0);
            let perp = vec2(-dir.y, dir.x);
            let tip = end;
            let left = tip - dir * arrow_len + perp * (arrow_len * 0.45);
            let right = tip - dir * arrow_len - perp * (arrow_len * 0.45);
            painter.add(egui::Shape::convex_polygon(
                vec![tip, left, right],
                edge_color,
                Stroke::NONE,
            ));

            // Relationship label pill when zoomed in or highlighted
            if (zoom >= 0.72 || highlighted) && len > 80.0 {
                let mid = pos2((start.x + end.x) * 0.5, (start.y + end.y) * 0.5);
                let font = FontId::proportional((10.0 * zoom).clamp(8.5, 11.5));
                let galley = painter.layout_no_wrap(edge.rel_type.clone(), font, theme::SECONDARY);
                let pill = Rect::from_center_size(mid, galley.size() + vec2(8.0, 4.0));
                painter.rect_filled(pill, CornerRadius::same(3), Color32::from_rgba_unmultiplied(24, 27, 26, 220));
                painter.galley(pill.min + vec2(4.0, 2.0), galley, theme::SECONDARY);
            }
        }

        // Paint nodes
        for node in &display_nodes {
            let world = self.node_positions.get(&node.id).copied().unwrap_or(Pos2::ZERO);
            let pos = to_screen(world);
            if !rect.expand(80.0).contains(pos) {
                continue;
            }
            let (fill_color, glyph) = node_style(&node.label);
            let is_selected = self.selected_node_id.as_deref() == Some(node.id.as_str());
            let is_hovered = hit_node.as_deref() == Some(node.id.as_str());

            if is_selected {
                painter.circle_stroke(
                    pos,
                    node_radius + 4.5,
                    Stroke::new(2.2, theme::ACCENT),
                );
            } else if is_hovered {
                painter.circle_stroke(
                    pos,
                    node_radius + 3.0,
                    Stroke::new(1.5, theme::TEXT),
                );
            }

            painter.circle_filled(pos, node_radius, fill_color.gamma_multiply(0.28));
            painter.circle_stroke(pos, node_radius, Stroke::new(2.0, fill_color));

            // Inner glyph letter
            painter.text(
                pos,
                egui::Align2::CENTER_CENTER,
                glyph,
                FontId::proportional((13.0 * zoom).clamp(9.0, 18.0)),
                theme::TEXT,
            );

            // Node caption below circle
            let caption = format_graph_node_caption(node);
            let cap_font = FontId::proportional((11.0 * zoom).clamp(8.5, 13.0));
            let galley = painter.layout_no_wrap(caption, cap_font, theme::TEXT);
            let cap_pos = pos2(pos.x - galley.size().x * 0.5, pos.y + node_radius + 4.0);
            let bg_rect = Rect::from_min_size(cap_pos - vec2(3.0, 1.0), galley.size() + vec2(6.0, 2.0));
            painter.rect_filled(
                bg_rect,
                CornerRadius::same(3),
                Color32::from_rgba_unmultiplied(23, 24, 23, 210),
            );
            painter.galley(cap_pos, galley, theme::TEXT);
        }

        // Selected node inspector bar
        if let Some(sel_id) = &self.selected_node_id {
            if let Some(node) = display_nodes.iter().find(|n| &n.id == sel_id) {
                let deg = display_edges
                    .iter()
                    .filter(|e| e.from_id == node.id || e.to_id == node.id)
                    .count();
                theme::panel().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        let (color, _) = node_style(&node.label);
                        ui.colored_label(color, format!("[{}]", node.label));
                        ui.strong(&node.title);
                        ui.weak(format!("({})", node.kind));
                        if deg > 0 {
                            ui.weak(format!("· {deg} edges"));
                        }
                        if let Some(fid) = &node.file_id {
                            if ui
                                .button("Open source")
                                .on_hover_text("Locate and select this file in Source Explorer")
                                .clicked()
                            {
                                outcome.open_source =
                                    Some((node.data_source_id.clone(), fid.clone()));
                            }
                        }
                    });
                    if !node.subtitle.is_empty() {
                        ui.add(egui::Label::new(egui::RichText::new(&node.subtitle).small().color(theme::SECONDARY)).truncate())
                            .on_hover_text(&node.subtitle);
                    }
                });
            }
        }
    }

    fn fit_graph_to_rect(&mut self, rect: Rect) {
        if self.node_positions.is_empty() {
            return;
        }
        let mut min_x = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for pos in self.node_positions.values() {
            min_x = min_x.min(pos.x);
            max_x = max_x.max(pos.x);
            min_y = min_y.min(pos.y);
            max_y = max_y.max(pos.y);
        }
        let span_x = (max_x - min_x).max(120.0) + 160.0;
        let span_y = (max_y - min_y).max(90.0) + 120.0;
        let zx = rect.width() / span_x;
        let zy = rect.height() / span_y;
        self.graph_zoom = zx.min(zy).clamp(0.3, 1.8);
        let mid_x = (min_x + max_x) * 0.5;
        let mid_y = (min_y + max_y) * 0.5;
        self.graph_pan = vec2(-mid_x * self.graph_zoom, -mid_y * self.graph_zoom);
    }
}

fn label_column_rank(label: &str) -> u8 {
    match label {
        "Account" | "User" => 0,
        "File" | "DeletedFile" | "DerivedFile" | "Directory" => 1,
        "Process" | "Service" | "Persistence" => 2,
        "Download" | "Web" | "Network" => 3,
        "EventLog" | "Registry" | "Credential" => 4,
        _ => 5,
    }
}

fn node_style(label: &str) -> (Color32, &'static str) {
    match label {
        "Account" | "User" => (Color32::from_rgb(88, 185, 112), "A"),
        "EventLog" | "Event" | "Evtx" => (Color32::from_rgb(229, 168, 75), "E"),
        "File" | "DeletedFile" | "DerivedFile" | "Directory" => {
            (Color32::from_rgb(94, 168, 230), "F")
        }
        "Download" | "Web" | "Browser" => (Color32::from_rgb(176, 132, 232), "D"),
        "Process" | "Service" | "Persistence" => (Color32::from_rgb(230, 126, 69), "P"),
        "Credential" => (Color32::from_rgb(224, 108, 117), "C"),
        "Registry" => (Color32::from_rgb(78, 205, 196), "R"),
        "Network" => (Color32::from_rgb(122, 198, 224), "N"),
        _ => (Color32::from_rgb(142, 158, 168), "*"),
    }
}

fn format_graph_node_caption(node: &CypherNode) -> String {
    if node.label == "EventLog" {
        if let Some((_, tail)) = node.title.rsplit_once(" · ") {
            let trimmed = tail.trim();
            if !trimmed.is_empty() {
                if !node.subtitle.is_empty() && !node.subtitle.contains('/') {
                    let sub = node
                        .subtitle
                        .split(" · ")
                        .next()
                        .unwrap_or(&node.subtitle)
                        .trim();
                    if !sub.is_empty() && sub.len() <= 14 {
                        return truncate_chars(&format!("{trimmed} ({sub})"), 26);
                    }
                }
                return truncate_chars(trimmed, 26);
            }
        }
    }
    truncate_chars(&node.title, 26)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use martyrdom_api::cypher::CypherEdge;

    #[test]
    fn cypher_presets_have_no_em_dashes_and_start_with_match() {
        for preset in CYPHER_PRESETS {
            assert!(!preset.name.contains('\u{2014}'));
            assert!(!preset.description.contains('\u{2014}'));
            assert!(preset.query.trim_start().starts_with("MATCH "));
        }
    }

    #[test]
    fn layout_assigns_distinct_positions_for_multi_label_graph() {
        let mut view = CypherView::default();
        let res = CypherQueryResult {
            columns: vec!["account".into(), "event".into()],
            rows: vec![vec!["alice".into(), "4624".into()]],
            row_targets: vec![None],
            nodes: vec![
                CypherNode {
                    id: "artifact:a1".into(),
                    label: "Account".into(),
                    kind: "os.user_account".into(),
                    title: "alice".into(),
                    subtitle: "S-1-5-21-1001".into(),
                    file_id: Some("f1".into()),
                    artifact_id: Some("a1".into()),
                    data_source_id: "s1".into(),
                },
                CypherNode {
                    id: "artifact:e1".into(),
                    label: "EventLog".into(),
                    kind: "os.event_log_record".into(),
                    title: "Security · Event 4624".into(),
                    subtitle: "Security".into(),
                    file_id: Some("f2".into()),
                    artifact_id: Some("e1".into()),
                    data_source_id: "s1".into(),
                },
            ],
            edges: vec![CypherEdge {
                from_id: "artifact:a1".into(),
                to_id: "artifact:e1".into(),
                rel_type: "HAS_ARTIFACT".into(),
            }],
            total_returned: 1,
            truncated: false,
            elapsed_ms: 4,
        };
        view.begin_request(1);
        view.apply_result(1, Ok(res));
        let p_acc = view.node_positions.get("artifact:a1").unwrap();
        let p_ev = view.node_positions.get("artifact:e1").unwrap();
        assert!(p_acc.x < p_ev.x, "Account column should be left of EventLog column");
    }
}
