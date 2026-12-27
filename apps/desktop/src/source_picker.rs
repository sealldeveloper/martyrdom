use super::{TechniqueSummary, analysis_picker, technique_selection, theme};
use eframe::egui::{self, Button, ScrollArea, Ui};
use std::collections::{BTreeMap, HashSet};

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug)]
pub enum TechniqueMode {
    #[default]
    Defaults,
    Compatible,
    CatalogOnly,
    Custom,
}

#[derive(Default)]
pub struct SourcePicker {
    pub expanded: bool,
    pub mode: TechniqueMode,
    pub bitlocker_open: bool,
    query: String,
    category: Option<String>,
    selected_only: bool,
    pub focus: String,
}

fn contains_ignore_case(
    haystack: &str,
    needle: &str,
    needle_non_ascii_lower: Option<&str>,
) -> bool {
    if needle.is_empty() {
        return true;
    }
    if let Some(lower) = needle_non_ascii_lower {
        haystack.to_lowercase().contains(lower)
    } else {
        haystack
            .as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    }
}

fn set_selected(ids: &mut Vec<String>, id: &str, enabled: bool) {
    if !enabled {
        ids.retain(|item| item != id);
    } else if !ids.iter().any(|item| item == id) {
        ids.push(id.to_owned());
    }
}

pub fn kind_label(kind: &str) -> &'static str {
    match kind {
        "directory" => "Directory",
        "disk-image" => "Disk image",
        "memory-dump" => "Memory dump",
        "firmware" => "Firmware dump",
        _ => "Data source",
    }
}

impl SourcePicker {
    pub fn reset(&mut self) {
        self.expanded = false;
        self.mode = TechniqueMode::Defaults;
        self.bitlocker_open = false;
        self.query.clear();
        self.category = None;
        self.selected_only = false;
        self.focus.clear();
    }

    pub fn set_custom_mode(&mut self) {
        self.mode = TechniqueMode::Custom;
        self.expanded = false;
    }

    pub fn sync_for_kind(
        &mut self,
        source_kind: &str,
        catalog: &[TechniqueSummary],
        custom: &mut bool,
        ids: &mut Vec<String>,
    ) {
        if let Some(cat) = &self.category {
            let exists = catalog.iter().any(|t| {
                &t.category == cat
                    && t.supported_source_kinds.iter().any(|k| k == source_kind)
            });
            if !exists {
                self.category = None;
            }
        }
        match self.mode {
            TechniqueMode::Defaults => {
                *custom = false;
                ids.clear();
            }
            TechniqueMode::Compatible => {
                *custom = true;
                *ids = catalog
                    .iter()
                    .filter(|t| t.supported_source_kinds.iter().any(|k| k == source_kind))
                    .map(|t| t.id.clone())
                    .collect();
            }
            TechniqueMode::CatalogOnly => {
                *custom = true;
                ids.clear();
            }
            TechniqueMode::Custom => {
                *custom = true;
            }
        }
    }

    /// Renders a compact single-row segmented source-type selector (falling back
    /// to a 2-column grid on narrow viewports) so source selection never crowds
    /// the two-column split modal.
    pub fn show_source_types(&self, ui: &mut Ui, source_kind: &mut String) -> bool {
        let mut changed = false;
        #[allow(unused_mut)]
        let mut options: Vec<(&'static str, &'static str, &'static str)> = vec![
            (
                "directory",
                "Directory",
                "Local folder or extracted evidence tree",
            ),
            (
                "disk-image",
                "Disk image",
                "Raw, NTFS, E01, VMDK, VHD, OVA, ISO, AD1, ZIP, 7z, or TAR",
            ),
            (
                "memory-dump",
                "Memory dump",
                "RAM acquisition for Volatility and MemProcFS",
            ),
        ];
        #[cfg(target_os = "linux")]
        options.push((
            "firmware",
            "Firmware dump",
            "Embedded firmware image or SquashFS snapshot",
        ));

        ui.horizontal(|ui| {
            ui.strong("Source type");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.weak("Auto-switches when a disk image or archive path is entered");
            });
        });
        ui.add_space(2.);

        egui::Frame::new()
            .inner_margin(4)
            .corner_radius(6)
            .fill(theme::SURFACE)
            .stroke((1., theme::BORDER))
            .show(ui, |ui| {
                let inner_w = ui.available_width().max(160.);
                let cols = if inner_w >= 460. {
                    options.len()
                } else {
                    2.min(options.len())
                };
                let spacing = 4.0_f32;
                let btn_w = ((inner_w - spacing * (cols.saturating_sub(1) as f32)) / (cols as f32))
                    .max(96.);

                for row_items in options.chunks(cols) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = spacing;
                        for &(kind_id, title, subtitle) in row_items {
                            let active = source_kind == kind_id;
                            let resp = ui
                                .add_sized(
                                    [btn_w, 30.],
                                    egui::Button::new(if active {
                                        egui::RichText::new(title).strong()
                                    } else {
                                        egui::RichText::new(title)
                                    })
                                    .fill(if active {
                                        theme::SELECTED
                                    } else {
                                        egui::Color32::TRANSPARENT
                                    })
                                    .stroke(if active {
                                        (1., theme::ACCENT)
                                    } else {
                                        (0., egui::Color32::TRANSPARENT)
                                    })
                                    .corner_radius(5),
                                )
                                .on_hover_text(subtitle);
                            if resp.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            if resp.clicked() && !active {
                                *source_kind = kind_id.to_owned();
                                changed = true;
                            }
                        }
                    });
                }
            });
        changed
    }

    pub fn show_presets(
        &mut self,
        ui: &mut Ui,
        source_kind: &str,
        catalog: &[TechniqueSummary],
        custom: &mut bool,
        ids: &mut Vec<String>,
    ) {
        let items: Vec<&TechniqueSummary> = catalog
            .iter()
            .filter(|t| t.supported_source_kinds.iter().any(|k| k == source_kind))
            .collect();
        let default_count = items.iter().filter(|t| t.enabled_by_default).count();
        let runnable_custom = if self.mode == TechniqueMode::Custom {
            Some(technique_selection::runnable_count(
                catalog,
                source_kind,
                ids,
            ))
        } else {
            None
        };
        let queued_count = match self.mode {
            TechniqueMode::Defaults => default_count,
            TechniqueMode::Compatible => items.len(),
            TechniqueMode::CatalogOnly => 0,
            TechniqueMode::Custom => runnable_custom.unwrap_or(0),
        };

        ui.horizontal(|ui| {
            ui.strong("Analysis scope");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.colored_label(
                    theme::ACCENT,
                    format!(
                        "{queued_count} technique{}",
                        if queued_count == 1 { "" } else { "s" }
                    ),
                );
            });
        });
        ui.add_space(4.);

        for (mode, title, hint, badge) in [
            (
                TechniqueMode::Defaults,
                "Source defaults",
                "Standard recommended parsers for this source.",
                default_count.to_string(),
            ),
            (
                TechniqueMode::Compatible,
                "All compatible",
                "Run every technique supported by this source.",
                items.len().to_string(),
            ),
            (
                TechniqueMode::CatalogOnly,
                "File catalog only",
                "Index files and metadata fast without parsers.",
                "0".to_owned(),
            ),
            (
                TechniqueMode::Custom,
                "Custom selection",
                "Browse categories, search and pick techniques.",
                runnable_custom.map_or_else(|| "Browse >".to_owned(), |n| format!("{n} selected >")),
            ),
        ] {
            let active = self.mode == mode;
            let enabled = mode == TechniqueMode::Custom
                || mode == TechniqueMode::CatalogOnly
                || (mode == TechniqueMode::Defaults && default_count > 0)
                || (mode == TechniqueMode::Compatible && !items.is_empty());
            let frame = egui::Frame::new()
                .inner_margin(9)
                .corner_radius(5)
                .fill(if active {
                    theme::SELECTED
                } else {
                    theme::SURFACE
                })
                .stroke((
                    1.,
                    if active {
                        theme::ACCENT
                    } else {
                        theme::BORDER
                    },
                ));
            let row = frame.show(ui, |ui| {
                ui.set_width((ui.available_width()).max(140.));
                ui.add_enabled_ui(enabled, |ui| {
                    let mut clicked = false;
                    ui.horizontal(|ui| {
                        clicked = ui
                            .radio(active, egui::RichText::new(title).strong())
                            .clicked();
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.colored_label(theme::ACCENT, &badge);
                        });
                    });
                    ui.add(egui::Label::new(egui::RichText::new(hint).small().weak()).wrap());
                    clicked
                })
                .inner
            });
            let hit = row.response.interact(egui::Sense::click());
            if enabled && hit.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if enabled && (hit.clicked() || row.inner) {
                match mode {
                    TechniqueMode::Defaults => {
                        *custom = false;
                        ids.clear();
                    }
                    TechniqueMode::Compatible => {
                        *custom = true;
                        *ids = items.iter().map(|t| t.id.clone()).collect();
                    }
                    TechniqueMode::CatalogOnly => {
                        *custom = true;
                        ids.clear();
                    }
                    TechniqueMode::Custom => {
                        if self.mode == TechniqueMode::Defaults && ids.is_empty() {
                            *ids = items
                                .iter()
                                .filter(|t| t.enabled_by_default)
                                .map(|t| t.id.clone())
                                .collect();
                        }
                        *custom = true;
                        self.expanded = true;
                    }
                }
                self.mode = mode;
            }
            ui.add_space(4.);
        }
    }

    pub fn show_workbench(
        &mut self,
        ui: &mut Ui,
        source_kind: &str,
        source_path: &str,
        catalog: &[TechniqueSummary],
        ids: &mut Vec<String>,
        memory_invalid: bool,
    ) -> Option<egui::Rect> {
        let items: Vec<&TechniqueSummary> = catalog
            .iter()
            .filter(|t| t.supported_source_kinds.iter().any(|k| k == source_kind))
            .collect();
        let mut groups = BTreeMap::new();
        for t in &items {
            *groups.entry(&t.category).or_insert(0usize) += 1;
        }
        let width = ui.available_width();
        let compact = width < 940.;
        let stacked = width < 670.;
        let height = (ui.ctx().content_rect().height() - 350.).clamp(160., 395.);
        let panel_width = (width * 0.44).clamp(340., 470.);

        ui.horizontal_wrapped(|ui| {
            if ui.button("Back to source setup").clicked() {
                self.expanded = false;
            }
            let summary = if source_path.trim().is_empty() {
                format!("{} · No path selected yet", kind_label(source_kind))
            } else {
                format!("{} · {}", kind_label(source_kind), source_path.trim())
            };
            ui.add(egui::Label::new(egui::RichText::new(&summary).weak()).truncate())
                .on_hover_text(&summary);
        });
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .desired_width(230.)
                    .hint_text("Search techniques"),
            );
            ui.checkbox(&mut self.selected_only, "Selected only");
            if compact {
                egui::ComboBox::from_id_salt("source-category")
                    .selected_text(self.category.as_deref().unwrap_or("All compatible"))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.category, None, "All compatible");
                        for name in groups.keys() {
                            ui.selectable_value(
                                &mut self.category,
                                Some((*name).clone()),
                                name.as_str(),
                            );
                        }
                    });
            }
        });
        technique_selection::review(ui, catalog, source_kind, ids);
        ui.separator();

        let mut detail = None;
        ui.horizontal_top(|ui| {
            if !compact {
                ui.vertical(|ui| {
                    ui.set_width(175.);
                    ui.strong("Categories");
                    ScrollArea::vertical()
                        .id_salt("source-categories")
                        .max_height(height)
                        .show(ui, |ui| {
                            ui.selectable_value(
                                &mut self.category,
                                None,
                                format!("All compatible  {}", items.len()),
                            );
                            for (name, count) in groups {
                                if ui
                                    .add(
                                        Button::selectable(
                                            self.category.as_ref() == Some(name),
                                            format!("{name}  {count}"),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(name)
                                    .clicked()
                                {
                                    self.category = Some(name.clone());
                                }
                            }
                        });
                });
                ui.separator();
            }
            ui.vertical(|ui| {
                ui.set_width(if stacked {
                    width
                } else {
                    (width - panel_width - if compact { 26. } else { 220. }).max(140.)
                });
                let q = self.query.trim();
                let q_non_ascii_lower = (!q.is_empty() && !q.is_ascii()).then(|| q.to_lowercase());
                let visible: Vec<&TechniqueSummary> = {
                    let selected_set: Option<HashSet<&str>> = self
                        .selected_only
                        .then(|| ids.iter().map(String::as_str).collect());
                    items
                        .iter()
                        .copied()
                        .filter(|t| {
                            self.category.as_ref().is_none_or(|c| c == &t.category)
                                && selected_set
                                    .as_ref()
                                    .is_none_or(|set| set.contains(t.id.as_str()))
                                && (q.is_empty()
                                    || contains_ignore_case(
                                        &t.name,
                                        q,
                                        q_non_ascii_lower.as_deref(),
                                    )
                                    || contains_ignore_case(
                                        &t.id,
                                        q,
                                        q_non_ascii_lower.as_deref(),
                                    ))
                        })
                        .collect()
                };
                ui.horizontal_wrapped(|ui| {
                    ui.strong(format!("{} techniques", visible.len()));
                    if ui.link("Select visible").clicked() {
                        let to_add: Vec<String> = {
                            let existing: HashSet<&str> = ids.iter().map(String::as_str).collect();
                            visible
                                .iter()
                                .filter(|t| !existing.contains(t.id.as_str()))
                                .map(|t| t.id.clone())
                                .collect()
                        };
                        ids.extend(to_add);
                    }
                    if ui.link("Clear visible").clicked() {
                        let to_remove: HashSet<&str> =
                            visible.iter().map(|t| t.id.as_str()).collect();
                        ids.retain(|id| !to_remove.contains(id.as_str()));
                    }
                });
                if visible.is_empty() {
                    ui.weak("No matches. Change the search or filters.");
                }
                if !visible.iter().any(|t| t.id == self.focus) {
                    self.focus = visible.first().map(|t| t.id.clone()).unwrap_or_default();
                }
                let row_height = ui.spacing().interact_size.y;
                let mut toggled: Option<(&str, bool)> = None;
                {
                    let selected_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
                    ScrollArea::vertical()
                        .id_salt(("source-techniques", &self.category, q, self.selected_only))
                        .max_height(if stacked { 125. } else { height })
                        .show_rows(ui, row_height, visible.len(), |ui, range| {
                            for &t in &visible[range] {
                                ui.horizontal(|ui| {
                                    let mut checked = selected_set.contains(t.id.as_str());
                                    if ui.checkbox(&mut checked, "").changed() {
                                        toggled = Some((t.id.as_str(), checked));
                                        self.focus = t.id.clone();
                                    }
                                    if t.id == analysis_picker::module::MEMORY
                                        && memory_invalid
                                        && checked
                                    {
                                        ui.colored_label(ui.visuals().warn_fg_color, "!")
                                            .on_hover_text("Configuration required");
                                    }
                                    if ui
                                        .add(
                                            Button::selectable(self.focus == t.id, &t.name)
                                                .truncate(),
                                        )
                                        .on_hover_text(&t.name)
                                        .clicked()
                                    {
                                        self.focus = t.id.clone();
                                    }
                                });
                            }
                        });
                }
                if let Some((id, checked)) = toggled {
                    set_selected(ids, id, checked);
                }
            });
            if !stacked {
                ui.separator();
                detail = Some(ui.allocate_space(egui::vec2(panel_width, height + 35.)).1);
            }
        });
        if stacked {
            ui.separator();
            detail = Some(ui.allocate_space(egui::vec2(width, 280.)).1);
        }
        detail
    }

    pub fn details(
        &self,
        ui: &mut Ui,
        catalog: &[TechniqueSummary],
        ids: &mut Vec<String>,
        memory_invalid: bool,
    ) {
        let Some(t) = catalog.iter().find(|t| t.id == self.focus) else {
            return;
        };
        ui.strong(&t.name);
        ui.weak(format!("{}  ·  v{}", t.category, t.version));
        if t.id == analysis_picker::module::MEMORY
            && memory_invalid
            && ids.iter().any(|id| id == &t.id)
        {
            ui.colored_label(ui.visuals().warn_fg_color, "Configuration required");
        }
        ui.label(&t.description);
        ui.separator();
        ui.label(format!(
            "Included in source defaults: {}",
            if t.enabled_by_default { "Yes" } else { "No" }
        ));
        let mut enabled = ids.iter().any(|id| id == &t.id);
        if ui
            .checkbox(&mut enabled, "Include when adding source")
            .changed()
        {
            set_selected(ids, &t.id, enabled);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(id: &str, kinds: &[&str], default: bool) -> TechniqueSummary {
        TechniqueSummary {
            id: id.into(),
            name: id.into(),
            description: format!("Description for {id}"),
            version: "1.0.0".into(),
            category: "General".into(),
            enabled_by_default: default,
            supported_source_kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
        }
    }

    #[test]
    fn sync_for_kind_tracks_mode_and_refreshes_compatible_selection() {
        let catalog = [
            fixture("dir-only", &["directory"], true),
            fixture("disk-only", &["disk-image"], true),
            fixture("both-opt", &["directory", "disk-image"], false),
        ];
        let mut picker = SourcePicker::default();
        let mut custom = false;
        let mut selected = Vec::new();

        picker.mode = TechniqueMode::Compatible;
        picker.sync_for_kind("disk-image", &catalog, &mut custom, &mut selected);
        assert!(custom);
        assert_eq!(selected, ["disk-only", "both-opt"]);

        picker.sync_for_kind("directory", &catalog, &mut custom, &mut selected);
        assert!(custom);
        assert_eq!(selected, ["dir-only", "both-opt"]);

        picker.mode = TechniqueMode::CatalogOnly;
        picker.sync_for_kind("disk-image", &catalog, &mut custom, &mut selected);
        assert!(custom);
        assert!(selected.is_empty());

        picker.mode = TechniqueMode::Defaults;
        picker.sync_for_kind("disk-image", &catalog, &mut custom, &mut selected);
        assert!(!custom);
        assert!(selected.is_empty());
    }
}
