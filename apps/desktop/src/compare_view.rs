//! Side-by-side image and source-group comparison workbench (files & artifacts).

use eframe::egui::{self, Align, Color32, RichText, Sense, Stroke, vec2};
use egui_extras::{Column, TableBuilder};
use martyrdom_api::{
    compare::{SourceComparisonQuery, SourceComparisonResult},
    models::DataSourceRecord,
};

use crate::{case_preferences::SourceGroup, theme};

const ADDED_COLOR: Color32 = Color32::from_rgb(108, 196, 134);
const REMOVED_COLOR: Color32 = Color32::from_rgb(224, 112, 118);
const MODIFIED_COLOR: Color32 = Color32::from_rgb(228, 178, 86);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompareSubTab {
    #[default]
    Overview,
    Files,
    Artifacts,
}

#[derive(Debug, Default)]
pub struct CompareOutcome {
    pub run: Option<SourceComparisonQuery>,
    pub open_source: Option<(String, String)>, // (data_source_id, file_id)
}

#[derive(Default)]
pub struct CompareView {
    pub baseline_ids: Vec<String>,
    pub target_ids: Vec<String>,
    pub subtab: CompareSubTab,
    pub search: String,
    pub file_status: Option<String>,
    pub artifact_status: Option<String>,
    pub artifact_type: Option<String>,
    pub loading: bool,
    pub active_request_id: u64,
    pub result: Option<Result<SourceComparisonResult, String>>,
    pub selected_file_row: Option<usize>,
    pub selected_artifact_row: Option<usize>,
}

impl CompareView {
    pub fn reset_for_case(&mut self) {
        self.baseline_ids.clear();
        self.target_ids.clear();
        self.search.clear();
        self.file_status = None;
        self.artifact_status = None;
        self.artifact_type = None;
        self.loading = false;
        self.result = None;
        self.selected_file_row = None;
        self.selected_artifact_row = None;
    }

    pub fn set_sides(&mut self, baseline: Vec<String>, target: Vec<String>) {
        self.baseline_ids = baseline;
        self.target_ids = target;
        self.selected_file_row = None;
        self.selected_artifact_row = None;
    }

    pub fn begin_request(&mut self, request_id: u64) {
        self.active_request_id = request_id;
        self.loading = true;
    }

    pub fn apply_result(
        &mut self,
        request_id: u64,
        result: Result<SourceComparisonResult, String>,
    ) {
        if request_id != self.active_request_id {
            return;
        }
        self.loading = false;
        self.selected_file_row = None;
        self.selected_artifact_row = None;
        self.result = Some(result);
    }

    pub fn build_query(&self) -> SourceComparisonQuery {
        SourceComparisonQuery {
            baseline_source_ids: self.baseline_ids.clone(),
            target_source_ids: self.target_ids.clone(),
            search: (!self.search.trim().is_empty()).then(|| self.search.trim().to_owned()),
            artifact_type: self.artifact_type.clone(),
            file_status: self.file_status.clone(),
            artifact_status: self.artifact_status.clone(),
            file_limit: Some(500),
            artifact_limit: Some(500),
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        sources: &[DataSourceRecord],
        groups: &[SourceGroup],
    ) -> CompareOutcome {
        let mut outcome = CompareOutcome::default();

        // Keep only existing source IDs
        self.baseline_ids
            .retain(|id| sources.iter().any(|s| &s.id == id));
        self.target_ids
            .retain(|id| sources.iter().any(|s| &s.id == id));

        // Smart initial defaults when opening Compare for the first time
        if self.baseline_ids.is_empty() && self.target_ids.is_empty() {
            if groups.len() >= 2 {
                self.baseline_ids = groups[0].source_ids.clone();
                self.target_ids = groups[1].source_ids.clone();
            } else if sources.len() >= 2 {
                self.baseline_ids = vec![sources[0].id.clone()];
                self.target_ids = vec![sources[1].id.clone()];
            }
        }

        // Top scope toolbar
        theme::strip(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong("Compare");
                ui.separator();
                side_selector(
                    ui,
                    "compare-baseline-picker",
                    "Baseline",
                    &mut self.baseline_ids,
                    sources,
                    groups,
                );
                if ui
                    .button("Swap")
                    .on_hover_text("Swap Baseline and Target selections")
                    .clicked()
                {
                    std::mem::swap(&mut self.baseline_ids, &mut self.target_ids);
                    if !self.baseline_ids.is_empty() && !self.target_ids.is_empty() {
                        outcome.run = Some(self.build_query());
                    }
                }
                side_selector(
                    ui,
                    "compare-target-picker",
                    "Target",
                    &mut self.target_ids,
                    sources,
                    groups,
                );
                let can_run = !self.loading
                    && !self.baseline_ids.is_empty()
                    && !self.target_ids.is_empty();
                if ui
                    .add_enabled(
                        can_run,
                        egui::Button::new("Compare")
                            .fill(theme::PRIMARY)
                            .stroke(Stroke::new(1.0, theme::ACCENT)),
                    )
                    .clicked()
                {
                    outcome.run = Some(self.build_query());
                }
                if self.loading {
                    ui.add(egui::Spinner::new().size(14.));
                    ui.weak("Comparing...");
                }
            });
        });

        if sources.len() < 2 {
            theme::placeholder(
                ui,
                "Add at least two data sources to compare",
                "Import two or more disk images or directories (for example initial and final drive images) to diff files and artifacts.",
                true,
                24.,
            );
            return outcome;
        }

        match &self.result {
            None if self.loading => {
                ui.centered_and_justified(|ui| {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(18.));
                        ui.label("Computing file and artifact differences in DuckDB...");
                    });
                });
                return outcome;
            }
            None => {
                theme::placeholder(
                    ui,
                    "Ready to compare images or groups",
                    "Choose Baseline (before) and Target (after) images or source groups above, then press Compare.",
                    true,
                    24.,
                );
                return outcome;
            }
            Some(Err(err)) => {
                theme::panel().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.colored_label(ui.visuals().error_fg_color, "Comparison failed");
                    ui.label(err);
                });
                return outcome;
            }
            Some(Ok(_)) => {}
        }

        let res = match &self.result {
            Some(Ok(r)) => r.clone(),
            _ => return outcome,
        };

        // Summary KPI cards
        let compact = ui.available_width() < 700.;
        ui.horizontal_wrapped(|ui| {
            theme::panel().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.strong("Files");
                    ui.weak(format!(
                        "{} -> {}",
                        res.baseline_file_count, res.target_file_count
                    ));
                    ui.separator();
                    ui.colored_label(ADDED_COLOR, format!("+{} added", res.files_added));
                    ui.colored_label(MODIFIED_COLOR, format!("~{} modified", res.files_modified));
                    ui.colored_label(REMOVED_COLOR, format!("-{} removed", res.files_removed));
                    if !compact {
                        ui.weak(format!("{} unchanged", res.files_unchanged));
                    }
                });
            });
            theme::panel().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.strong("Artifacts");
                    ui.weak(format!(
                        "{} -> {}",
                        res.baseline_artifact_count, res.target_artifact_count
                    ));
                    ui.separator();
                    ui.colored_label(ADDED_COLOR, format!("+{} added", res.artifacts_added));
                    ui.colored_label(REMOVED_COLOR, format!("-{} removed", res.artifacts_removed));
                    if !compact {
                        ui.weak(format!("{} unchanged", res.artifacts_unchanged));
                    }
                });
            });
        });

        // Sub-tabs + search bar
        let mut requery = false;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut self.subtab,
                CompareSubTab::Overview,
                format!("By artifact type ({})", res.by_type.len()),
            );
            ui.selectable_value(
                &mut self.subtab,
                CompareSubTab::Files,
                format!(
                    "Files diff ({})",
                    res.files_added + res.files_modified + res.files_removed
                ),
            );
            ui.selectable_value(
                &mut self.subtab,
                CompareSubTab::Artifacts,
                format!(
                    "Artifacts diff ({})",
                    res.artifacts_added + res.artifacts_removed
                ),
            );
            ui.separator();
            ui.weak(format!("{} ms", res.elapsed_ms));
            if self.subtab != CompareSubTab::Overview {
                let search_edit = ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Filter diff paths, titles, values")
                        .desired_width(if compact { 150. } else { 220. }),
                );
                if ui.button("Filter").clicked()
                    || (search_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    requery = true;
                }
                if !self.search.is_empty() && ui.button("Clear").clicked() {
                    self.search.clear();
                    requery = true;
                }
            }
        });

        ui.separator();

        match self.subtab {
            CompareSubTab::Overview => {
                if let Some(clicked_type) = self.render_overview(ui, &res) {
                    self.artifact_type = Some(clicked_type);
                    self.subtab = CompareSubTab::Artifacts;
                    requery = true;
                }
            }
            CompareSubTab::Files => {
                if self.render_files_diff(ui, &res, &mut outcome) {
                    requery = true;
                }
            }
            CompareSubTab::Artifacts => {
                if self.render_artifacts_diff(ui, &res, &mut outcome) {
                    requery = true;
                }
            }
        }

        if requery && !self.baseline_ids.is_empty() && !self.target_ids.is_empty() {
            outcome.run = Some(self.build_query());
        }
        outcome
    }

    fn render_overview(&self, ui: &mut egui::Ui, res: &SourceComparisonResult) -> Option<String> {
        if res.by_type.is_empty() {
            theme::placeholder(
                ui,
                "No artifacts indexed on either side",
                "Run analysis techniques on your Baseline and Target images to compare extracted artifacts by type, or switch to Files diff.",
                true,
                20.,
            );
            return None;
        }
        let mut clicked_type = None;
        ui.weak("Click any artifact type row to inspect added and removed entries.");
        TableBuilder::new(ui)
            .id_salt("compare-by-type-table")
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(Align::Center))
            .sense(Sense::click())
            .column(Column::remainder().at_least(180.).clip(true))
            .column(Column::initial(95.).at_least(70.))
            .column(Column::initial(95.).at_least(70.))
            .column(Column::initial(95.).at_least(70.))
            .column(Column::initial(95.).at_least(70.))
            .column(Column::initial(95.).at_least(70.))
            .header(24.0, |mut header| {
                header.col(|ui| { ui.strong("Artifact type"); });
                header.col(|ui| { ui.strong("Baseline"); });
                header.col(|ui| { ui.strong("Target"); });
                header.col(|ui| { ui.strong("Added"); });
                header.col(|ui| { ui.strong("Removed"); });
                header.col(|ui| { ui.strong("Net"); });
            })
            .body(|body| {
                body.rows(23.0, res.by_type.len(), |mut row| {
                    let item = &res.by_type[row.index()];
                    let net = item.target_count as i64 - item.baseline_count as i64;
                    row.col(|ui| {
                        ui.add(egui::Label::new(&item.artifact_type).selectable(false).truncate())
                            .on_hover_text(&item.artifact_type);
                    });
                    row.col(|ui| { ui.label(item.baseline_count.to_string()); });
                    row.col(|ui| { ui.label(item.target_count.to_string()); });
                    row.col(|ui| {
                        if item.added > 0 {
                            ui.colored_label(ADDED_COLOR, format!("+{}", item.added));
                        } else {
                            ui.weak("0");
                        }
                    });
                    row.col(|ui| {
                        if item.removed > 0 {
                            ui.colored_label(REMOVED_COLOR, format!("-{}", item.removed));
                        } else {
                            ui.weak("0");
                        }
                    });
                    row.col(|ui| {
                        if net > 0 {
                            ui.colored_label(ADDED_COLOR, format!("+{net}"));
                        } else if net < 0 {
                            ui.colored_label(REMOVED_COLOR, format!("{net}"));
                        } else {
                            ui.weak("0");
                        }
                    });
                    if row.response().clicked() {
                        clicked_type = Some(item.artifact_type.clone());
                    }
                });
            });
        clicked_type
    }

    fn render_files_diff(
        &mut self,
        ui: &mut egui::Ui,
        res: &SourceComparisonResult,
        outcome: &mut CompareOutcome,
    ) -> bool {
        let mut requery = false;
        ui.horizontal_wrapped(|ui| {
            ui.weak("Status:");
            for (val, label) in [
                (None, "All changes"),
                (Some("added"), "Added"),
                (Some("modified"), "Modified"),
                (Some("removed"), "Removed"),
            ] {
                let active = self.file_status.as_deref() == val;
                if ui.selectable_label(active, label).clicked() && !active {
                    self.file_status = val.map(str::to_owned);
                    requery = true;
                }
            }
            if res.files_truncated {
                ui.colored_label(
                    MODIFIED_COLOR,
                    format!("Showing first {} file differences; use Filter to narrow", res.file_diffs.len()),
                );
            }
        });

        if let Some(idx) = self.selected_file_row
            && let Some(row) = res.file_diffs.get(idx)
        {
            ui.horizontal_wrapped(|ui| {
                ui.weak(format!("Selected: {}", row.path));
                if let (Some(sid), Some(fid)) = (&row.target_source_id, &row.target_file_id)
                    && ui.button("Open target file").clicked()
                {
                    outcome.open_source = Some((sid.clone(), fid.clone()));
                }
                if let (Some(sid), Some(fid)) = (&row.baseline_source_id, &row.baseline_file_id)
                    && ui.button("Open baseline file").clicked()
                {
                    outcome.open_source = Some((sid.clone(), fid.clone()));
                }
            });
        }

        if res.file_diffs.is_empty() {
            theme::placeholder(
                ui,
                "No file differences",
                "Files match across Baseline and Target for the current filter.",
                true,
                18.,
            );
            return requery;
        }

        let mut next_selected = self.selected_file_row;
        let mut open_req = None;
        egui::ScrollArea::horizontal()
            .id_salt("compare-files-hscroll")
            .show(ui, |ui| {
                TableBuilder::new(ui)
                    .id_salt("compare-files-table")
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(Align::Center))
                    .sense(Sense::click())
                    .column(Column::initial(84.).at_least(68.))
                    .column(Column::initial(165.).at_least(90.).clip(true))
                    .column(Column::remainder().at_least(210.).clip(true))
                    .column(Column::initial(100.).at_least(70.))
                    .column(Column::initial(100.).at_least(70.))
                    .column(Column::initial(160.).at_least(100.).clip(true))
                    .header(24.0, |mut header| {
                        header.col(|ui| { ui.strong("Status"); });
                        header.col(|ui| { ui.strong("Name"); });
                        header.col(|ui| { ui.strong("Path"); });
                        header.col(|ui| { ui.strong("Baseline"); });
                        header.col(|ui| { ui.strong("Target"); });
                        header.col(|ui| { ui.strong("Modified"); });
                    })
                    .body(|body| {
                        body.rows(23.0, res.file_diffs.len(), |mut row| {
                            let r_idx = row.index();
                            let item = &res.file_diffs[r_idx];
                            row.set_selected(next_selected == Some(r_idx));
                            let (badge, color) = match item.status.as_str() {
                                "added" => ("+ Added", ADDED_COLOR),
                                "removed" => ("- Removed", REMOVED_COLOR),
                                _ => ("~ Modified", MODIFIED_COLOR),
                            };
                            row.col(|ui| { ui.colored_label(color, badge); });
                            row.col(|ui| {
                                ui.add(egui::Label::new(&item.name).selectable(false).truncate())
                                    .on_hover_text(&item.name);
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(&item.path).selectable(false).truncate())
                                    .on_hover_text(&item.path);
                            });
                            row.col(|ui| {
                                ui.label(format_opt_bytes(item.baseline_size));
                            });
                            row.col(|ui| {
                                ui.label(format_opt_bytes(item.target_size));
                            });
                            row.col(|ui| {
                                let ts = item
                                    .target_modified
                                    .as_deref()
                                    .or(item.baseline_modified.as_deref())
                                    .unwrap_or("-");
                                ui.add(egui::Label::new(ts).selectable(false).truncate())
                                    .on_hover_text(ts);
                            });
                            let resp = row.response();
                            if resp.clicked() {
                                next_selected = Some(r_idx);
                            }
                            if resp.double_clicked() {
                                if let (Some(sid), Some(fid)) =
                                    (&item.target_source_id, &item.target_file_id)
                                {
                                    open_req = Some((sid.clone(), fid.clone()));
                                } else if let (Some(sid), Some(fid)) =
                                    (&item.baseline_source_id, &item.baseline_file_id)
                                {
                                    open_req = Some((sid.clone(), fid.clone()));
                                }
                            }
                        });
                    });
            });
        self.selected_file_row = next_selected;
        if let Some(req) = open_req {
            outcome.open_source = Some(req);
        }
        requery
    }

    fn render_artifacts_diff(
        &mut self,
        ui: &mut egui::Ui,
        res: &SourceComparisonResult,
        outcome: &mut CompareOutcome,
    ) -> bool {
        let mut requery = false;
        ui.horizontal_wrapped(|ui| {
            ui.weak("Status:");
            for (val, label) in [
                (None, "All changes"),
                (Some("added"), "Added"),
                (Some("removed"), "Removed"),
            ] {
                let active = self.artifact_status.as_deref() == val;
                if ui.selectable_label(active, label).clicked() && !active {
                    self.artifact_status = val.map(str::to_owned);
                    requery = true;
                }
            }
            ui.separator();
            let prev_type = self.artifact_type.clone();
            egui::ComboBox::from_id_salt("compare-artifact-type")
                .width(190.)
                .selected_text(self.artifact_type.as_deref().unwrap_or("All artifact types"))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.artifact_type, None, "All artifact types");
                    for item in &res.by_type {
                        ui.selectable_value(
                            &mut self.artifact_type,
                            Some(item.artifact_type.clone()),
                            format!(
                                "{} (+{} / -{})",
                                item.artifact_type, item.added, item.removed
                            ),
                        );
                    }
                });
            if self.artifact_type != prev_type {
                requery = true;
            }
            if res.artifacts_truncated {
                ui.colored_label(
                    MODIFIED_COLOR,
                    format!(
                        "Showing first {} artifact differences; filter by type or search",
                        res.artifact_diffs.len()
                    ),
                );
            }
        });

        if let Some(idx) = self.selected_artifact_row
            && let Some(row) = res.artifact_diffs.get(idx)
        {
            ui.horizontal_wrapped(|ui| {
                ui.weak(format!("Selected: {} ({})", row.title, row.artifact_type));
                if let Some(fid) = &row.file_id
                    && ui.button("Open source").clicked()
                {
                    outcome.open_source = Some((row.data_source_id.clone(), fid.clone()));
                }
            });
        }

        if res.artifact_diffs.is_empty() {
            theme::placeholder(
                ui,
                "No artifact differences",
                "Artifacts match across Baseline and Target for the current filter.",
                true,
                18.,
            );
            return requery;
        }

        let mut next_selected = self.selected_artifact_row;
        let mut open_req = None;
        egui::ScrollArea::horizontal()
            .id_salt("compare-artifacts-hscroll")
            .show(ui, |ui| {
                TableBuilder::new(ui)
                    .id_salt("compare-artifacts-table")
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(Align::Center))
                    .sense(Sense::click())
                    .column(Column::initial(84.).at_least(68.))
                    .column(Column::initial(160.).at_least(100.).clip(true))
                    .column(Column::initial(190.).at_least(110.).clip(true))
                    .column(Column::remainder().at_least(180.).clip(true))
                    .column(Column::initial(155.).at_least(100.).clip(true))
                    .header(24.0, |mut header| {
                        header.col(|ui| { ui.strong("Status"); });
                        header.col(|ui| { ui.strong("Type"); });
                        header.col(|ui| { ui.strong("Title"); });
                        header.col(|ui| { ui.strong("Value"); });
                        header.col(|ui| { ui.strong("Timestamp"); });
                    })
                    .body(|body| {
                        body.rows(23.0, res.artifact_diffs.len(), |mut row| {
                            let r_idx = row.index();
                            let item = &res.artifact_diffs[r_idx];
                            row.set_selected(next_selected == Some(r_idx));
                            let (badge, color) = if item.status == "added" {
                                ("+ Added", ADDED_COLOR)
                            } else {
                                ("- Removed", REMOVED_COLOR)
                            };
                            row.col(|ui| { ui.colored_label(color, badge); });
                            row.col(|ui| {
                                ui.add(
                                    egui::Label::new(&item.artifact_type)
                                        .selectable(false)
                                        .truncate(),
                                )
                                .on_hover_text(&item.artifact_type);
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(&item.title).selectable(false).truncate())
                                    .on_hover_text(&item.title);
                            });
                            row.col(|ui| {
                                ui.add(egui::Label::new(&item.value).selectable(false).truncate())
                                    .on_hover_text(&item.value);
                            });
                            row.col(|ui| {
                                let ts = item.timestamp.as_deref().unwrap_or("-");
                                ui.add(egui::Label::new(ts).selectable(false).truncate())
                                    .on_hover_text(ts);
                            });
                            let resp = row.response();
                            if resp.clicked() {
                                next_selected = Some(r_idx);
                            }
                            if resp.double_clicked()
                                && let Some(fid) = &item.file_id
                            {
                                open_req = Some((item.data_source_id.clone(), fid.clone()));
                            }
                        });
                    });
            });
        self.selected_artifact_row = next_selected;
        if let Some(req) = open_req {
            outcome.open_source = Some(req);
        }
        requery
    }
}

fn side_selector(
    ui: &mut egui::Ui,
    id_salt: &str,
    role: &str,
    selected: &mut Vec<String>,
    sources: &[DataSourceRecord],
    groups: &[SourceGroup],
) {
    let summary = summarize_selection(selected, sources, groups);
    let label = format!("{role}: {summary}");
    let btn = ui.add(
        egui::Button::new(RichText::new(label).strong()).min_size(vec2(140., 24.)),
    );
    egui::Popup::from_toggle_button_response(&btn)
        .id(egui::Id::unique(id_salt))
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(250.);
            if !groups.is_empty() {
                ui.strong("Source groups");
                for grp in groups {
                    if ui
                        .button(format!("{} ({} sources)", grp.name, grp.source_ids.len()))
                        .clicked()
                    {
                        *selected = grp.source_ids.clone();
                        ui.close();
                    }
                }
                ui.separator();
            }
            ui.horizontal(|ui| {
                ui.strong("Individual sources");
                if ui.small_button("All").clicked() {
                    *selected = sources.iter().map(|s| s.id.clone()).collect();
                }
                if ui.small_button("Clear").clicked() {
                    selected.clear();
                }
            });
            egui::ScrollArea::vertical()
                .max_height(240.)
                .show(ui, |ui| {
                    for src in sources {
                        let mut checked = selected.iter().any(|id| id == &src.id);
                        if ui.checkbox(&mut checked, &src.name).changed() {
                            if checked {
                                if !selected.iter().any(|id| id == &src.id) {
                                    selected.push(src.id.clone());
                                }
                            } else {
                                selected.retain(|id| id != &src.id);
                            }
                        }
                    }
                });
        });
}

fn summarize_selection(
    selected: &[String],
    sources: &[DataSourceRecord],
    groups: &[SourceGroup],
) -> String {
    if selected.is_empty() {
        return "None".into();
    }
    for grp in groups {
        if grp.source_ids.len() == selected.len()
            && grp
                .source_ids
                .iter()
                .all(|id| selected.iter().any(|s| s == id))
        {
            return format!("{} ({})", grp.name, grp.source_ids.len());
        }
    }
    if selected.len() == 1 {
        return sources
            .iter()
            .find(|s| s.id == selected[0])
            .map(|s| s.name.clone())
            .unwrap_or_else(|| "1 source".into());
    }
    format!("{} sources", selected.len())
}

fn format_opt_bytes(size: Option<u64>) -> String {
    match size {
        None => "-".into(),
        Some(n) if n < 1024 => format!("{n} B"),
        Some(n) if n < 1024 * 1024 => format!("{:.1} KiB", n as f64 / 1024.0),
        Some(n) if n < 1024 * 1024 * 1024 => format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0)),
        Some(n) => format!("{:.2} GiB", n as f64 / (1024.0 * 1024.0 * 1024.0)),
    }
}
