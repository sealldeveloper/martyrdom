//! Page-local presentation. The backing page stays in evidence order for export.
use super::*;
use egui::Key;
use egui_extras::{Column, TableBuilder};

#[derive(Clone, Default)]
struct State {
    filter: String,
    sort: Option<usize>,
    descending: bool,
}

#[cfg(test)]
struct Row<'a> {
    source: usize,
    name: &'a str,
    ty: &'a str,
    data: String,
    size: u64,
}

#[cfg(test)]
impl Row<'_> {
    fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || [self.name, self.ty, &self.data]
                .iter()
                .any(|s| s.to_lowercase().contains(needle))
            || self.size.to_string().contains(needle)
    }

    fn metadata(&self) -> [(&'static str, String); 3] {
        [
            ("Copy name", self.name.to_owned()),
            ("Copy type", self.ty.to_owned()),
            ("Copy size (bytes)", self.size.to_string()),
        ]
    }
}

#[derive(Debug)]
struct OwnedRow {
    source: usize,
    name: String,
    name_lower: String,
    ty: String,
    ty_lower: String,
    data: String,
    data_lower: String,
    size: u64,
    size_text: String,
    size_label: String,
}

impl OwnedRow {
    fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || self.name_lower.contains(needle)
            || self.ty_lower.contains(needle)
            || self.data_lower.contains(needle)
            || self.size_text.contains(needle)
    }

    fn metadata(&self) -> [(&'static str, String); 3] {
        [
            ("Copy name", self.name.clone()),
            ("Copy type", self.ty.clone()),
            ("Copy size (bytes)", self.size_text.clone()),
        ]
    }
}

#[derive(Debug, Default)]
pub(super) struct GridCache {
    base_key: Option<(u128, Option<HiveKind>, usize, usize)>,
    base_rows: Vec<OwnedRow>,
    view_key: Option<(String, Option<usize>, bool)>,
    view_indices: Vec<usize>,
}

impl GridCache {
    pub(super) fn clear(&mut self) {
        self.base_key = None;
        self.base_rows.clear();
        self.view_key = None;
        self.view_indices.clear();
    }

    fn ensure(
        &mut self,
        values_version: u128,
        kind: Option<HiveKind>,
        values: &[RegistryValue],
        state: &State,
    ) {
        let base_key = (values_version, kind, values.as_ptr() as usize, values.len());
        if self.base_key != Some(base_key) {
            self.base_rows.clear();
            // Redact before filtering or sorting, not just while painting the cells.
            self.base_rows
                .extend(values.iter().enumerate().map(|(source, value)| {
                    let data = if restriction_reason(kind, value).is_some() {
                        "Content restricted".into()
                    } else {
                        value_summary(&value.data).replace(['\r', '\n'], " ")
                    };
                    let size = value_byte_length(&value.data).0;
                    let size_text = size.to_string();
                    let size_label = format!("{size_text} B");
                    OwnedRow {
                        source,
                        name_lower: value.display_name.to_lowercase(),
                        name: value.display_name.clone(),
                        ty_lower: value.registry_type.to_lowercase(),
                        ty: value.registry_type.clone(),
                        data_lower: data.to_lowercase(),
                        data,
                        size,
                        size_text,
                        size_label,
                    }
                }));
            self.base_key = Some(base_key);
            self.view_key = None;
        }
        let view_changed = self.view_key.as_ref().is_none_or(|(filter, sort, desc)| {
            *filter != state.filter || *sort != state.sort || *desc != state.descending
        });
        if view_changed {
            let needle = state.filter.trim().to_lowercase();
            self.view_indices.clear();
            self.view_indices.extend(
                self.base_rows
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, row)| row.matches(&needle).then_some(idx)),
            );
            if let Some(column) = state.sort {
                let rows = &self.base_rows;
                let descending = state.descending;
                self.view_indices.sort_by(|&a, &b| {
                    let a = &rows[a];
                    let b = &rows[b];
                    let order = match column {
                        0 => a.name.cmp(&b.name),
                        1 => a.ty.cmp(&b.ty),
                        2 => a.data.cmp(&b.data),
                        _ => a.size.cmp(&b.size),
                    };
                    if descending {
                        order.reverse()
                    } else {
                        order
                    }
                });
            }
            self.view_key = Some((state.filter.clone(), state.sort, state.descending));
        }
    }
}

impl State {
    fn toggle(&mut self, column: usize) {
        self.descending = self.sort == Some(column) && !self.descending;
        self.sort = Some(column);
    }

    #[cfg(test)]
    fn apply(&self, rows: &mut Vec<Row<'_>>) {
        let needle = self.filter.trim().to_lowercase();
        rows.retain(|row| row.matches(&needle));
        if let Some(column) = self.sort {
            rows.sort_by(|a, b| {
                let order = match column {
                    0 => a.name.cmp(b.name),
                    1 => a.ty.cmp(b.ty),
                    2 => a.data.cmp(&b.data),
                    _ => a.size.cmp(&b.size),
                };
                if self.descending {
                    order.reverse()
                } else {
                    order
                }
            });
        }
    }
}

fn navigate(current: Option<usize>, count: usize, key: Key) -> Option<usize> {
    let last = count.checked_sub(1)?;
    match key {
        Key::Home => Some(0),
        Key::End => Some(last),
        Key::ArrowDown => Some(current.map_or(0, |i| (i + 1).min(last))),
        Key::ArrowUp => Some(current.map_or(last, |i| i.saturating_sub(1))),
        _ => None,
    }
}

fn grid(
    ui: &mut egui::Ui,
    values: &[RegistryValue],
    kind: Option<HiveKind>,
    selected_value: Option<&(String, u64)>,
    values_version: u128,
    cache: &mut GridCache,
) -> Option<usize> {
    let id = ui.make_persistent_id("value-grid");
    let mut state = ui
        .ctx()
        .data_mut(|d| d.get_temp::<State>(id))
        .unwrap_or_default();
    let mut reset = false;
    ui.horizontal_wrapped(|ui| {
        let filter =
            ui.add(egui::TextEdit::singleline(&mut state.filter).hint_text("Filter this page"));
        reset = filter.changed();
        if ui.button("Clear").clicked() {
            state.filter.clear();
            reset = true;
        }
        if filter.lost_focus() && ui.ctx().input(|i| i.key_pressed(Key::Enter)) {
            ui.ctx().memory_mut(|m| m.request_focus(id));
        }
    });
    cache.ensure(values_version, kind, values, &state);
    let base_rows = &cache.base_rows;
    let view_indices = &cache.view_indices;
    let mut selected = view_indices.iter().position(|&idx| {
        let value = &values[base_rows[idx].source];
        selected_value.is_some_and(|id| id.0 == value.name && id.1 == value.cell.offset.0)
    });
    let status = ui.weak(format!(
        "{} of {} on this page · ↑ ↓ Home End",
        view_indices.len(),
        values.len()
    ));
    let focus = ui.interact(status.rect, id, egui::Sense::focusable_noninteractive());
    let mut pick = None;
    let mut scroll = reset.then_some(0);
    if focus.has_focus() {
        ui.ctx().memory_mut(|m| {
            m.set_focus_lock_filter(
                id,
                egui::EventFilter {
                    vertical_arrows: true,
                    ..Default::default()
                },
            )
        });
        let pressed = ui.ctx().input_mut(|input| {
            [Key::Home, Key::End, Key::ArrowUp, Key::ArrowDown]
                .into_iter()
                .find(|&key| input.consume_key(egui::Modifiers::NONE, key))
        });
        if let Some(index) = pressed.and_then(|key| navigate(selected, view_indices.len(), key)) {
            selected = Some(index);
            scroll = selected;
            pick = Some(base_rows[view_indices[index]].source);
        }
    }
    let width = ui.available_width();
    let max_table_h = (ui.available_height() * 0.56).clamp(120.0, 340.0);
    let mut table = TableBuilder::new(ui)
        .striped(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .min_scrolled_height(64.0)
        .max_scroll_height(max_table_h)
        .column(Column::exact(width * 0.26).clip(true))
        .column(Column::exact((width * 0.22).min(160.0)).clip(true))
        .column(Column::remainder().clip(true))
        .column(Column::exact((width * 0.16).min(92.0)).clip(true));
    if let Some(index) = scroll.filter(|_| !view_indices.is_empty()) {
        table = table.scroll_to_row(index, None);
    }
    table
        .header(24.0, |mut header| {
            for (column, title) in ["Name", "Type", "Data", "Size"].into_iter().enumerate() {
                header.col(|ui| {
                    let suffix = if state.sort != Some(column) {
                        ""
                    } else if state.descending {
                        " ↓"
                    } else {
                        " ↑"
                    };
                    if ui
                        .add_sized(
                            ui.available_size(),
                            egui::Button::new(format!("{title}{suffix}")).truncate(),
                        )
                        .clicked()
                    {
                        state.toggle(column);
                    }
                });
            }
        })
        .body(|body| {
            body.rows(24.0, view_indices.len(), |mut line| {
                let index = line.index();
                let row = &base_rows[view_indices[index]];
                line.set_selected(selected == Some(index));
                for text in [
                    row.name.as_str(),
                    row.ty.as_str(),
                    row.data.as_str(),
                    row.size_label.as_str(),
                ] {
                    line.col(|ui| {
                        ui.add(egui::Label::new(text).selectable(false).truncate());
                    });
                }
                let response = line.response();
                if response.clicked() || response.secondary_clicked() {
                    pick = Some(row.source);
                    focus.request_focus();
                }
                response.context_menu(|ui| {
                    for (label, text) in row.metadata() {
                        if ui.button(label).clicked() {
                            ui.ctx().copy_text(text);
                            ui.close();
                        }
                    }
                });
            });
        });
    ui.ctx().data_mut(|d| d.insert_temp(id, state));
    pick
}

pub(super) fn show(view: &mut RegistryView, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    let Some(key) = view.selected_key.clone() else {
        ui.weak("Select a registry key from the tree.");
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.add(egui::Label::new(egui::RichText::new(&key.path).strong()).truncate())
            .on_hover_text(&key.path);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let ready = view.open_pending.is_none()
                && view.open_error.is_none()
                && view.values.pending.is_none()
                && view.values.error.is_none()
                && view.values.page.is_some();
            if ui
                .add_enabled(ready, egui::Button::new("Export page"))
                .on_hover_text("Exports the full value page as redacted JSON.")
                .clicked()
            {
                match view.export_page() {
                    Ok(action) => actions.push(action),
                    Err(error) => view.input_error = Some(error),
                }
            }
            if ui.button("Copy path").clicked() {
                ui.ctx().copy_text(key.path.clone());
            }
        });
    });
    let utc = key.last_written.utc.as_deref().unwrap_or("n/a");
    ui.weak(format!(
        "Modified (UTC): {utc} · {} · {} · cell {} + {} B",
        crate::count_label(key.subkey_count.0, "subkey"),
        crate::count_label(key.value_count.0, "value"),
        key.cell.offset,
        key.cell.length,
    ))
    .on_hover_text(format!("Raw FILETIME: {}", key.last_written.raw_filetime));
    if key.values_restricted {
        ui.colored_label(WARNING, "This key contains restricted values.");
    }
    provenance(ui, &key.provenance);
    if view.values.pending.is_some() {
        ui.spinner();
        ui.label("Loading bounded values…");
    }
    if let Some(error) = &view.values.error {
        ui.colored_label(ERROR, error.as_str());
        if ui.button("Retry values").clicked()
            && let Some(request) = view.retry_values()
        {
            actions.push(Action::Request(request));
        }
    }
    let Some(page) = view.values.page.as_ref() else {
        return;
    };
    if page.items.is_empty() && page.previous_cursor.is_none() && page.next_cursor.is_none() {
        if view.values.pending.is_none() && view.values.error.is_none() && !key.values_restricted {
            ui.weak("No values on this page.");
        }
        return;
    }
    let scope = (
        &key.provenance.evidence.locator,
        &key.path,
        key.cell.offset.0,
    );
    let kind = view.opened.as_ref().map(|opened| opened.metadata.hive_kind);
    let pick = ui
        .push_id(scope, |ui| {
            grid(
                ui,
                &page.items,
                kind,
                view.selected_value.as_ref(),
                view.values_version,
                &mut view.grid_cache,
            )
        })
        .inner;
    if let Some(index) = pick {
        view.select_value(index);
    }
    if let Some(forward) = view.values.pager(ui, "value")
        && let Some(request) = view.more_values(forward)
    {
        actions.push(Action::Request(request));
    }
    if let Some(value) = view.values.page.as_ref().and_then(|page| {
        page.items.iter().find(|value| {
            view.selected_value
                .as_ref()
                .is_some_and(|id| id.0 == value.name && id.1 == value.cell.offset.0)
        })
    }) {
        ui.separator();
        ui.strong(&value.display_name);
        ui.label(format!(
            "{:?} · {} · cell {} + {} bytes",
            value.value_kind, value.registry_type, value.cell.offset, value.cell.length
        ));
        if let Some(reason) = restriction_reason(
            view.opened.as_ref().map(|opened| opened.metadata.hive_kind),
            value,
        ) {
            ui.colored_label(
                WARNING,
                format!("Value content blocked by policy: {reason}"),
            );
        } else {
            if let Some(text) = value_copy_text(&value.data)
                && ui.button("Copy value").clicked()
            {
                ui.ctx().copy_text(text);
            }
            egui::ScrollArea::vertical()
                .id_salt("registry-value-preview")
                .max_height(140.0)
                .show(ui, |ui| {
                    ui.monospace(value_summary(&value.data));
                });
        }
        ui.push_id("value-provenance", |ui| provenance(ui, &value.provenance));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_filter_and_numeric_sort_preserve_source_indices() {
        let mut rows = vec![
            Row {
                source: 0,
                name: "other",
                ty: "REG_SZ",
                data: String::new(),
                size: 1,
            },
            Row {
                source: 1,
                name: "Test",
                ty: "REG_SZ",
                data: String::new(),
                size: 12,
            },
            Row {
                source: 2,
                name: "test2",
                ty: "REG_SZ",
                data: String::new(),
                size: 2,
            },
        ];
        let mut state = State {
            filter: " TEST ".into(),
            ..Default::default()
        };
        state.toggle(3);
        state.apply(&mut rows);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].source, 2);
        state.toggle(3);
        state.apply(&mut rows);
        assert_eq!(rows[0].source, 1);
    }

    #[test]
    fn context_copy_excludes_data() {
        let row = Row {
            source: 0,
            name: "Example",
            ty: "REG_SZ",
            data: "private".into(),
            size: 14,
        };
        assert_eq!(
            row.metadata().map(|(_, text)| text),
            ["Example", "REG_SZ", "14"]
        );
    }

    #[test]
    fn traversal_stops_at_visible_bounds() {
        assert_eq!(navigate(None, 0, Key::Home), None);
        assert_eq!(navigate(None, 3, Key::ArrowDown), Some(0));
        assert_eq!(navigate(Some(0), 3, Key::ArrowUp), Some(0));
        assert_eq!(navigate(None, 3, Key::End), Some(2));
        assert_eq!(navigate(Some(2), 3, Key::ArrowDown), Some(2));
    }
}
