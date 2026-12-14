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

struct Row<'a> {
    source: usize,
    name: &'a str,
    ty: &'a str,
    data: String,
    size: u64,
}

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

impl State {
    fn toggle(&mut self, column: usize) {
        self.descending = self.sort == Some(column) && !self.descending;
        self.sort = Some(column);
    }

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

fn grid(ui: &mut egui::Ui, view: &RegistryView, values: &[RegistryValue]) -> Option<usize> {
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
    let kind = view.opened.as_ref().map(|opened| opened.metadata.hive_kind);
    // Redact before filtering or sorting, not just while painting the cells.
    let mut rows: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(source, value)| Row {
            source,
            name: &value.display_name,
            ty: &value.registry_type,
            data: if restriction_reason(kind, value).is_some() {
                "Content restricted".into()
            } else {
                value_summary(&value.data).replace(['\r', '\n'], " ")
            },
            size: value_byte_length(&value.data).0,
        })
        .collect();
    state.apply(&mut rows);
    let mut selected = rows.iter().position(|row| {
        let value = &values[row.source];
        view.selected_value
            .as_ref()
            .is_some_and(|id| id.0 == value.name && id.1 == value.cell.offset.0)
    });
    let status = ui.weak(format!(
        "{} of {} on this page · ↑ ↓ Home End",
        rows.len(),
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
        if let Some(index) = pressed.and_then(|key| navigate(selected, rows.len(), key)) {
            selected = Some(index);
            scroll = selected;
            pick = Some(rows[index].source);
        }
    }
    let width = ui.available_width();
    let mut table = TableBuilder::new(ui)
        .striped(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .min_scrolled_height(64.0)
        .max_scroll_height(260.0)
        .column(Column::exact(width * 0.26).clip(true))
        .column(Column::exact((width * 0.22).min(160.0)).clip(true))
        .column(Column::remainder().clip(true))
        .column(Column::exact((width * 0.16).min(92.0)).clip(true));
    if let Some(index) = scroll.filter(|_| !rows.is_empty()) {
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
            body.rows(24.0, rows.len(), |mut line| {
                let index = line.index();
                let row = &rows[index];
                line.set_selected(selected == Some(index));
                let size = format!("{} B", row.size);
                for text in [row.name, row.ty, &row.data, &size] {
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
        ui.label("Select a registry key.");
        return;
    };
    ui.strong(&key.path);
    last_written(ui, &key.last_written);
    ui.label(format!(
        "Key cell {} + {} bytes · {} · {}",
        key.cell.offset,
        key.cell.length,
        crate::count_label(key.subkey_count.0, "subkey"),
        crate::count_label(key.value_count.0, "value")
    ));
    ui.horizontal_wrapped(|ui| {
        if ui.button("Copy key path").clicked() {
            ui.ctx().copy_text(key.path.clone());
        }
        let ready = view.open_pending.is_none()
            && view.open_error.is_none()
            && view.values.pending.is_none()
            && view.values.error.is_none()
            && view.values.page.is_some();
        if ui
            .add_enabled(ready, egui::Button::new("Export current value page"))
            .on_hover_text("Exports the full page, regardless of the local filter or sort.")
            .clicked()
        {
            match view.export_page() {
                Ok(action) => actions.push(action),
                Err(error) => view.input_error = Some(error),
            }
        }
    });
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
    let pick = ui.push_id(scope, |ui| grid(ui, view, &page.items)).inner;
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
