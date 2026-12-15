//! Session-local layouts keyed by artifact type, including the mixed view.
use super::{ArtifactRecord, artifact_display, egui, theme};
use egui_extras::{Column, TableBody, TableBuilder};

type Heading = (&'static str, &'static str);
type Schema = [Heading; 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Field {
    Display(usize),
    Type,
    Title,
    Value,
    Source,
    Timestamp,
    Domain,
    Parser,
    Version,
    DataSource,
    File,
    Id,
}

use Field::*;
const DEFAULTS: [Field; 4] = [Display(0), Display(1), Display(2), Display(3)];
const METADATA: [Field; 11] = [
    Type, Title, Value, Source, Timestamp, Domain, Parser, Version, DataSource, File, Id,
];

impl Field {
    pub(super) fn is_path(self, schema: &Schema) -> bool {
        let (label, key) = self.heading(schema);
        key == "source" || matches!(label, "Original path" | "Trash path" | "Source path")
    }

    fn heading(self, schema: &Schema) -> Heading {
        match self {
            Display(i) => schema[i],
            Type => ("Artifact type", "type"),
            Title => ("Title", "title"),
            Value => ("Raw value", ""),
            Source => ("Source", "source"),
            Timestamp => ("Timestamp", "timestamp"),
            Domain => ("Record domain", ""),
            Parser => ("Parser ID", ""),
            Version => ("Parser version", ""),
            DataSource => ("Data source ID", ""),
            File => ("File ID", ""),
            Id => ("Artifact ID", ""),
        }
    }

    pub(super) fn value<'a>(self, row: &'a ArtifactRecord, cells: &[&'a str; 4]) -> &'a str {
        match self {
            Display(i) => cells[i],
            Type => &row.artifact_type,
            Title => artifact_display::table_title(row),
            Value => artifact_display::table_value(row),
            Source => &row.source,
            Timestamp => row.timestamp.as_deref().unwrap_or_default(),
            Domain => row.domain.as_deref().unwrap_or_default(),
            Parser => &row.parser_id,
            Version => &row.parser_version,
            DataSource => &row.data_source_id,
            File => row.file_id.as_deref().unwrap_or_default(),
            Id => &row.id,
        }
    }
}

#[derive(Clone)]
struct Layout {
    visible: Vec<Field>,
    reset_widths: bool,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            visible: DEFAULTS.to_vec(),
            reset_widths: true,
        }
    }
}

impl Layout {
    fn toggle(&mut self, field: Field) {
        if let Some(index) = self.visible.iter().position(|&f| f == field) {
            if self.visible.len() == 1 {
                return;
            }
            self.visible.remove(index);
        } else {
            self.visible.push(field);
        }
        self.reset_widths = true;
    }

    fn move_to(&mut self, field: Field, target: usize) {
        if let Some(from) = self.visible.iter().position(|&f| f == field)
            && from != target
            && target < self.visible.len()
        {
            self.visible.remove(from);
            self.visible.insert(target, field);
            self.reset_widths = true;
        }
    }

    fn menu(&mut self, ui: &mut egui::Ui, schema: &Schema, defaults: &[Field]) {
        ui.strong("Columns");
        for field in DEFAULTS.into_iter().chain(METADATA) {
            if field == Type {
                ui.separator();
                ui.strong("Add metadata");
            }
            let (name, key) = field.heading(schema);
            if matches!(field, Source | Timestamp) && schema.iter().any(|&(_, k)| k == key) {
                continue;
            }
            let mut checked = self.visible.contains(&field);
            if ui
                .add_enabled(
                    !checked || self.visible.len() > 1,
                    egui::Checkbox::new(&mut checked, name),
                )
                .changed()
            {
                self.toggle(field);
                ui.close();
            }
        }
        ui.separator();
        if ui.button("Reset columns").clicked() {
            *self = Self {
                visible: defaults.to_vec(),
                reset_widths: true,
            };
            ui.close();
        }
    }
}

struct Drag(egui::Id, Field);

// Column discovery can inspect every row. Keep its result with the immutable
// page, never with a query or row IDs (live refreshes can change values).
#[derive(Default)]
pub(super) struct ArtifactPage {
    records: Vec<ArtifactRecord>,
    account_fields: std::sync::OnceLock<Vec<Field>>,
    other_fields: std::sync::OnceLock<Vec<Field>>,
}

impl From<Vec<ArtifactRecord>> for ArtifactPage {
    fn from(records: Vec<ArtifactRecord>) -> Self {
        Self {
            records,
            ..Self::default()
        }
    }
}

impl std::ops::Deref for ArtifactPage {
    type Target = [ArtifactRecord];

    fn deref(&self) -> &Self::Target {
        &self.records
    }
}

impl ArtifactPage {
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    fn defaults(&self, kind: &str) -> &[Field] {
        // These are the only kind-dependent branches in default_fields.
        let cache = match kind {
            "" => return &DEFAULTS,
            "os.account" => &self.account_fields,
            _ => &self.other_fields,
        };
        cache.get_or_init(|| default_fields(kind, self))
    }
}

fn default_fields(kind: &str, records: &[ArtifactRecord]) -> Vec<Field> {
    if kind.is_empty() || records.is_empty() {
        return DEFAULTS.to_vec();
    }
    if kind == "os.account"
        && records.iter().all(|row| {
            row.parser_id == "org.martyrdom.linux.system"
                || row.details["attributes"]["platform"] == "linux"
                || matches!(
                    row.source.trim_start_matches('/'),
                    "etc/passwd" | "etc/group"
                )
        })
    {
        return vec![Display(0), Display(2)];
    }
    let mut useful = [true, false, false, false];
    for row in records {
        let cells = artifact_display::cells(row, false);
        for i in 1..4 {
            useful[i] |= !cells[i].trim().is_empty() && !cells[..i].contains(&cells[i]);
        }
        if useful.iter().all(|b| *b) {
            break;
        }
    }
    DEFAULTS
        .into_iter()
        .filter(|field| matches!(field, Display(i) if useful[*i]))
        .collect()
}

#[test]
fn linux_account_defaults_keep_item_and_rooted_source() {
    let row = ArtifactRecord {
        id: "id".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        file_id: None,
        artifact_type: "os.account".into(),
        title: "Account".into(),
        value: "account-42".into(),
        source: "etc/passwd".into(),
        timestamp: Some("2025-01-01".into()),
        domain: None,
        parser_id: "org.martyrdom.linux.system".into(),
        parser_version: "1".into(),
        provenance: serde_json::Value::Null,
        details: serde_json::json!({"attributes":{"username":"alex"}}),
    };
    let mut page = ArtifactPage::from(vec![row.clone()]);
    for kind in ["os.account", "", "other", "os.account"] {
        assert_eq!(page.defaults(kind), default_fields(kind, &page));
    }
    page.clear();
    assert_eq!(page.defaults("os.account"), DEFAULTS);
    let fields = default_fields("os.account", std::slice::from_ref(&row));
    assert_eq!(fields, [Display(0), Display(2)]);
    let cells = artifact_display::cells(&row, false);
    assert_eq!(fields[0].value(&row, &cells), "alex");
    assert!(fields[1].is_path(&artifact_display::columns("os.account")));
    assert_eq!(
        artifact_display::path(fields[1].value(&row, &cells)),
        "/etc/passwd"
    );
}

pub(super) fn table(
    ui: &mut egui::Ui,
    kind: &str,
    sort: (&str, bool),
    height: f32,
    reveal: Option<usize>,
    records: &ArtifactPage,
    rows: impl FnOnce(TableBody<'_>, &[Field], &Schema),
) -> Option<&'static str> {
    let schema = artifact_display::columns(kind);
    let id = ui.scope_id().with(("artifact-columns", kind));
    let defaults = records.defaults(kind);
    let mut saved = ui.ctx().data(|d| d.get_temp::<Layout>(id));
    let reset = saved
        .as_mut()
        .is_some_and(|layout| std::mem::take(&mut layout.reset_widths));
    // Borrow this frame's projection. Only copy it when a menu or drop needs an edit.
    let fields = saved
        .as_ref()
        .map_or(defaults, |layout| layout.visible.as_slice());
    let mut pending = None;
    let edit = || Layout {
        visible: fields.to_vec(),
        reset_widths: false,
    };
    let mut requested = None;
    let width = ui.available_width().max(fields.len() as f32 * 125.);
    egui::ScrollArea::horizontal()
        .id_salt(id)
        .min_scrolled_width(0.)
        .show(ui, |ui| {
            ui.set_width(width);
            let mut table = TableBuilder::new(ui)
                .id_salt(("artifact-table", kind, fields.len()))
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .sense(egui::Sense::click())
                .min_scrolled_height(0.)
                .max_scroll_height(height)
                .striped(true)
                .resizable(true)
                .vscroll(true);
            if reset {
                table.reset();
            }
            if let Some(index) = reveal {
                table = table.scroll_to_row(index, None);
            }
            for (i, field) in fields.iter().enumerate() {
                let fraction = match field {
                    _ if fields != DEFAULTS => 1.0 / fields.len() as f32,
                    Display(0) if kind.is_empty() || kind == "os.installed_application" => 0.20,
                    Display(0) => 0.36,
                    Display(1) if kind.is_empty() => 0.32,
                    Display(1) => 0.17,
                    _ => 0.21,
                };
                let column = if i + 1 == fields.len() {
                    Column::remainder()
                } else {
                    Column::initial((width - 50.) * fraction)
                };
                table = table.column(column.at_least(64.).clip(true));
            }
            table
                .header(24., |mut header| {
                    for (index, &field) in fields.iter().enumerate() {
                        header.col(|ui| {
                            let (name, key) = field.heading(&schema);
                            let mut label = egui::RichText::new(name).strong();
                            if !key.is_empty() && sort.0 == key {
                                label = label.color(theme::ACCENT);
                            }
                            let button = egui::Button::new(label)
                                .frame(false)
                                .truncate()
                                .sense(egui::Sense::click_and_drag());
                            let response = ui.add_sized(ui.available_size(), button);
                            if !key.is_empty() && sort.0 == key {
                                let center = response.rect.right_center() - egui::vec2(10., 0.);
                                let dy = if sort.1 { 2.5 } else { -2.5 };
                                ui.painter().add(egui::Shape::convex_polygon(
                                    vec![
                                        center + egui::vec2(-4., -dy),
                                        center + egui::vec2(4., -dy),
                                        center + egui::vec2(0., dy),
                                    ],
                                    theme::ACCENT,
                                    egui::Stroke::NONE,
                                ));
                            }
                            if !key.is_empty() && response.clicked() {
                                requested = Some(key);
                            }
                            response.context_menu(|ui| {
                                pending.get_or_insert_with(edit).menu(ui, &schema, defaults);
                            });
                            response.dnd_set_drag_payload(Drag(id, field));
                            if let Some(drag) = response.dnd_hover_payload::<Drag>()
                                && drag.0 == id
                                && drag.1 != field
                            {
                                let rect = response.rect;
                                let x = if fields[..index].contains(&drag.1) {
                                    rect.right() - 1.
                                } else {
                                    rect.left() + 1.
                                };
                                ui.painter().vline(x, rect.y_range(), (2., theme::ACCENT));
                                if response.dnd_release_payload::<Drag>().is_some() {
                                    pending.get_or_insert_with(edit).move_to(drag.1, index);
                                }
                            }
                            let hint = if key.is_empty() {
                                ""
                            } else {
                                "Click to sort · "
                            };
                            response.on_hover_text(format!(
                                "{name}\n{hint}Drag to reorder · Right-click for columns"
                            ));
                        });
                    }
                })
                .body(|body| rows(body, fields, &schema));
        });
    let changed = pending.as_ref().is_some_and(|layout| layout.reset_widths);
    if changed {
        ui.ctx().request_repaint();
    }
    if let Some(layout) = pending.or(saved)
        && (changed || reset || layout.visible == defaults)
    {
        ui.ctx().data_mut(|d| {
            if layout.visible == defaults {
                d.remove::<Layout>(id);
            } else {
                d.insert_temp(id, layout);
            }
        });
    }
    requested
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_column_cannot_be_hidden() {
        let mut layout = Layout::default();
        for field in DEFAULTS {
            layout.toggle(field);
        }
        assert_eq!(layout.visible, [Display(3)]);
        layout.toggle(Display(0));
        assert_eq!(layout.visible, [Display(3), Display(0)]);
    }

    #[test]
    fn sensitive_raw_columns_use_the_masked_projection() {
        let row = ArtifactRecord {
            id: "cookie".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: None,
            artifact_type: "web.cookie".into(),
            title: "cookie-secret".into(),
            value: "cookie-secret".into(),
            source: "Default/Cookies".into(),
            timestamp: None,
            domain: Some("example.test".into()),
            parser_id: "test".into(),
            parser_version: "1".into(),
            provenance: serde_json::Value::Null,
            details: serde_json::json!({"attributes":{"name":"session","value":"cookie-secret"}}),
        };
        let cells = artifact_display::cells(&row, false);
        assert_ne!(Title.value(&row, &cells), "cookie-secret");
        assert_ne!(Value.value(&row, &cells), "cookie-secret");
    }

    #[test]
    fn reorder_preserves_identity_and_reset_restores_schema() {
        let mut layout = Layout::default();
        layout.toggle(Parser);
        layout.move_to(Parser, 0);
        layout.move_to(Display(0), 4);
        assert_eq!(
            layout.visible,
            [Parser, Display(1), Display(2), Display(3), Display(0)]
        );
        let schema = artifact_display::columns("web.favicon");
        assert_eq!(layout.visible[3].heading(&schema).1, "timestamp");
        assert_eq!(layout.visible[4].heading(&schema).0, "Icon URL");
        layout = Layout::default();
        assert_eq!(layout.visible, DEFAULTS);
        assert!(layout.reset_widths);
    }
}
