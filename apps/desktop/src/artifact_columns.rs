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
        // Sensitive records use allowlisted projections. Custom/saved layouts
        // must not bypass them via source, IDs, parser metadata, domain or a
        // timestamp forged onto an un-zoned log or configuration-only record.
        if matches!(row.artifact_type.as_str(),
            "cloud.onedrive_odl_record" | "cloud.syncthing_configured_folder"
                | "security.keepass2_recent_vault" | "chat.telegram_log_lifecycle"
                | "app.filezilla_server_config" | "cloud.google_drive_sync_log_event"
                | "cloud.megasync_log_level" | "chat.mirc_log_session"
                | "chat.cline_message_structure" | "app.zoom_qos_observation"
                | "chat.opencode_log_event")
            || artifact_display::skype_classic_row(row) {
            match self {
                Source | Domain | Parser | Version | DataSource | File | Id => return "",
                Timestamp => return if matches!(row.artifact_type.as_str(),
                    "cloud.onedrive_odl_record" | "cloud.google_drive_sync_log_event"
                    | "chat.opencode_log_event")
                    || artifact_display::skype_classic_row(row) {
                    cells[3]
                } else {
                    ""
                },
                _ => {}
            }
        }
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

    fn menu(&mut self, ui: &mut egui::Ui, kind: &str, schema: &Schema, defaults: &[Field]) {
        ui.strong("Columns");
        for field in DEFAULTS.into_iter().chain(METADATA) {
            if matches!(kind, "cloud.onedrive_odl_record" | "cloud.syncthing_configured_folder"
                | "security.keepass2_recent_vault" | "chat.telegram_log_lifecycle"
                | "app.filezilla_server_config" | "cloud.google_drive_sync_log_event"
                | "cloud.megasync_log_level" | "chat.mirc_log_session"
                | "chat.cline_message_structure" | "app.zoom_qos_observation"
                | "chat.opencode_log_event")
                && matches!(field, Source | Domain | Parser | Version | DataSource | File | Id | Timestamp)
            {
                continue;
            }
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
    if kind == "geo.location" {
        return vec![Display(0), Display(1), Display(2), Display(3), Source];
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
                                pending.get_or_insert_with(edit).menu(ui, kind, &schema, defaults);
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
    fn telegram_saved_raw_columns_cannot_leak_private_log_or_invent_utc() {
        let row = ArtifactRecord {
            id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "chat.telegram_log_lifecycle".into(),
            title: "PRIVATE-TITLE".into(), value: "PRIVATE-CHAT-BODY".into(),
            source: "C:/Users/PRIVATE-USERNAME/AppData/Roaming/Telegram Desktop/log.txt".into(),
            timestamp: Some("2024-02-29T01:02:03Z".into()),
            domain: Some("PRIVATE-DOMAIN".into()), parser_id: "PRIVATE-PARSER".into(),
            parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"source":"PRIVATE-PROVENANCE",
                "record_path":"/line/PRIVATE-ID", "timezone":"PRIVATE-TIMEZONE"}),
            details: serde_json::json!({"attributes":{"event_kind":"logging_moved",
                "local_clock":"2024.02.29 01:02:03",
                "clock_basis":"device_local_without_timezone",
                "raw_body":"PRIVATE-PASSWORD", "peer_id":"PRIVATE-PEER-ID"}}),
        };
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Title.value(&row, &cells), "Telegram logging moved");
        assert_eq!(Value.value(&row, &cells), "2024.02.29 01:02:03");
        assert_eq!(Type.value(&row, &cells), "chat.telegram_log_lifecycle");
        for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
            assert_eq!(field.value(&row, &cells), "", "{field:?}");
        }
        let mixed = artifact_display::cells(&row, true);
        assert_eq!(mixed, ["chat.telegram_log_lifecycle", "Telegram logging moved", "", ""]);
        for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
            assert_eq!(field.value(&row, &mixed), "", "mixed {field:?}");
        }
    }

    #[test]
    fn skype_classic_saved_metadata_cannot_bypass_private_message_projection() {
        let row = ArtifactRecord {
            id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "chat.message".into(), title: "PRIVATE-TITLE".into(),
            value: "PRIVATE-VALUE".into(),
            source: "C:/Users/PRIVATE-PROFILE/AppData/Roaming/Skype/person/main.db".into(),
            timestamp: Some("2024-01-01T00:00:00Z".into()),
            domain: Some("PRIVATE-DOMAIN".into()),
            parser_id: "org.martyrdom.chat.skype-classic".into(),
            parser_version: "PRIVATE-PARSER-VERSION".into(),
            provenance: serde_json::json!({"source":"PRIVATE-PROVENANCE"}),
            details: serde_json::json!({"sensitivity":"private", "attributes": {
                "service":"skype_classic", "schema_version":"1", "message_id":"42",
                "timestamp_raw":"1704067200", "timestamp_format":"unix_seconds",
                "snapshot_scope":"main_db_only_no_wal_or_sidecars",
                "author":"alice", "conversation_id":"group-9",
                "body":"Meet at the café.", "content_format":"plain_text",
                "password":"PRIVATE-PASSWORD"
            }}),
        };
        for mixed in [false, true] {
            let cells = artifact_display::cells(&row, mixed);
            assert_eq!(Title.value(&row, &cells), "Skype classic message (offline snapshot)");
            assert_eq!(Value.value(&row, &cells), "Meet at the café.");
            assert_eq!(Timestamp.value(&row, &cells), "2024-01-01T00:00:00Z");
            for field in [Source, Domain, Parser, Version, DataSource, File, Id] {
                assert_eq!(field.value(&row, &cells), "", "{field:?} mixed={mixed}");
            }
            for field in [Display(0), Display(1), Display(2), Display(3)] {
                assert!(!field.value(&row, &cells).contains("PRIVATE"));
            }
        }
    }

    #[test]
    fn cline_saved_columns_hide_private_fields_and_forged_timestamp() {
        const ID: &str = "org.martyrdom.chat.cline-task-history";
        let mut row = ArtifactRecord {
            id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "chat.cline_message_structure".into(),
            title: "PRIVATE-TITLE".into(), value: "PRIVATE-SECRET".into(),
            source: "Users/PRIVATE-PROFILE/PRIVATE-TASK.json".into(),
            timestamp: None, domain: Some("PRIVATE-DOMAIN".into()), parser_id: ID.into(),
            parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"parser":ID,"techniqueId":ID,
                "source":"PRIVATE-PROVENANCE"}),
            details: serde_json::json!({"category":"communications","sensitivity":"private",
                "attributes":{"message_ordinal":1,"role":"user","text_blocks":2,
                    "tool_use_blocks":0,"tool_result_blocks":0,"other_blocks":1}}),
        };
        for mixed in [false, true] {
            let cells = artifact_display::cells(&row, mixed);
            assert_eq!(Title.value(&row, &cells), "Cline message structure (offline)");
            assert_eq!(Value.value(&row, &cells), "user");
            assert_eq!(Type.value(&row, &cells), "chat.cline_message_structure");
            for field in [Source, Timestamp, Domain, Parser, Version, DataSource, File, Id] {
                assert_eq!(field.value(&row, &cells), "", "{field:?} mixed={mixed}");
            }
            for field in [Display(0), Display(1), Display(2), Display(3)] {
                assert!(!field.value(&row, &cells).contains("PRIVATE"));
            }
        }
        row.timestamp = Some("2024-02-29T01:02:03Z".into());
        row.details["attributes"]["message"] = serde_json::json!("PRIVATE-CONTENT");
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Value.value(&row, &cells), "Unverified structure");
        assert_eq!(Timestamp.value(&row, &cells), "");
        assert!(!cells.join(" ").contains("PRIVATE"));
    }

    #[test]
    fn mirc_saved_columns_cannot_convert_local_marker_into_utc_or_chat_body() {
        const ID: &str = "org.martyrdom.chat.mirc-logs";
        let row = ArtifactRecord {
            id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "chat.mirc_log_session".into(),
            title: "PRIVATE-CHAT".into(), value: "PRIVATE-BODY".into(),
            source: "Users/PRIVATE-USER/AppData/Roaming/mIRC/logs/#PRIVATE-CHANNEL.log".into(),
            timestamp: Some("2024-02-29T01:02:03Z".into()),
            domain: Some("PRIVATE-DOMAIN".into()), parser_id: ID.into(),
            parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"parser":ID, "techniqueId":ID,
                "source":"PRIVATE-PROVENANCE"}),
            details: serde_json::json!({"category":"communications", "sensitivity":"private",
                "attributes":{"event_kind":"session_start",
                    "local_clock":"Thu Feb 29 01:02:03 2024",
                    "clock_basis":"source_wall_clock_without_timezone"}}),
        };
        for mixed in [false, true] {
            let cells = artifact_display::cells(&row, mixed);
            assert_eq!(Title.value(&row, &cells), "mIRC historical session header");
            assert_eq!(Value.value(&row, &cells), "Unverified marker");
            assert_eq!(Type.value(&row, &cells), "chat.mirc_log_session");
            for field in [Source, Timestamp, Domain, Parser, Version, DataSource, File, Id] {
                assert_eq!(field.value(&row, &cells), "", "{field:?} mixed={mixed}");
            }
            for field in [Display(0), Display(1), Display(2), Display(3)] {
                assert!(!field.value(&row, &cells).contains("PRIVATE"));
                assert!(!field.value(&row, &cells).contains("2024-02-29T"));
            }
        }
        let mut valid = row;
        valid.timestamp = None;
        let cells = artifact_display::cells(&valid, false);
        assert_eq!(Value.value(&valid, &cells), "Session start marker");
        assert_eq!(cells[2], "Thu Feb 29 01:02:03 2024");
        assert_eq!(Timestamp.value(&valid, &cells), "");
    }

    #[test]
    fn megasync_saved_metadata_never_creates_a_forged_year_or_raw_message() {
        const ID: &str = "org.martyrdom.cloud.megasync-logs";
        let row = ArtifactRecord {
            id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "cloud.megasync_log_level".into(), title: "PRIVATE-MESSAGE".into(),
            value: "PRIVATE-PASSWORD".into(),
            source: "Users/PRIVATE-USER/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log".into(),
            timestamp: Some("2024-03-01T12:00:00Z".into()),
            domain: Some("PRIVATE-DOMAIN".into()), parser_id: ID.into(),
            parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"parser":ID, "techniqueId":ID,
                "source":"PRIVATE-PROVENANCE"}),
            details: serde_json::json!({"category":"cloud", "sensitivity":"sensitive",
                "attributes":{"level":"WARN", "utc_clock":"03/01-12:00:00.000001"}}),
        };
        for mixed in [false, true] {
            let cells = artifact_display::cells(&row, mixed);
            assert_eq!(Title.value(&row, &cells), "MEGAsync log level marker");
            assert_eq!(Value.value(&row, &cells), "");
            assert_eq!(Type.value(&row, &cells), "cloud.megasync_log_level");
            for field in [Source, Timestamp, Domain, Parser, Version, DataSource, File, Id] {
                assert_eq!(field.value(&row, &cells), "", "{field:?} mixed={mixed}");
            }
            for field in [Display(0), Display(1), Display(2), Display(3)] {
                assert!(!field.value(&row, &cells).contains("PRIVATE"));
                assert!(!field.value(&row, &cells).contains("2024"));
            }
        }
        let mut valid = row;
        valid.timestamp = None;
        let cells = artifact_display::cells(&valid, false);
        assert_eq!(Value.value(&valid, &cells), "WARN");
        assert_eq!(cells[2], "03/01-12:00:00.000001");
        assert_eq!(Timestamp.value(&valid, &cells), "");
    }

    #[test]
    fn opencode_log_custom_columns_revalidate_utc_and_hide_raw_metadata() {
        const ID: &str = "org.martyrdom.chat.opencode-log";
        const TIME: &str = "2026-07-06T21:08:22.134Z";
        let mut row = ArtifactRecord {
            id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "chat.opencode_log_event".into(),
            title: "PRIVATE-PROMPT".into(), value: "PRIVATE-RAW".into(),
            source: "Users/PRIVATE-USER/.local/share/opencode/log/opencode.log".into(),
            timestamp: Some(TIME.into()), domain: Some("PRIVATE-DOMAIN".into()),
            parser_id: ID.into(), parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"parser":ID, "techniqueId":ID,
                "source":"opencode_v1_17_14_structured_log", "lineNumber":1, "byteOffset":0,
                "runId":"PRIVATE-RUN"}),
            details: serde_json::json!({"category":"chat", "sensitivity":"private",
                "attributes":{"level":"INFO"}, "body":"PRIVATE-CONTENT"}),
        };
        for mixed in [false, true] {
            let cells = artifact_display::cells(&row, mixed);
            assert_eq!(Type.value(&row, &cells), "chat.opencode_log_event");
            assert_eq!(Title.value(&row, &cells), "OpenCode log header (experimental)");
            assert_eq!(Value.value(&row, &cells), "INFO");
            assert_eq!(Timestamp.value(&row, &cells), if mixed { "" } else { TIME });
            for field in [Source, Domain, Parser, Version, DataSource, File, Id] {
                assert_eq!(field.value(&row, &cells), "", "{field:?}, mixed={mixed}");
            }
            for field in [Display(0), Display(1), Display(2), Display(3)] {
                assert!(!field.value(&row, &cells).contains("PRIVATE"));
            }
        }
        row.timestamp = Some("PRIVATE-FORGED-TIME".into());
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Value.value(&row, &cells), "Unverified header");
        assert_eq!(Timestamp.value(&row, &cells), "");
        row.timestamp = Some(TIME.into());
        row.details["attributes"]["secret"] = serde_json::json!("PRIVATE-SECRET");
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Value.value(&row, &cells), "Unverified header");
        assert_eq!(Timestamp.value(&row, &cells), "");
    }

    #[test]
    fn zoom_qos_custom_columns_never_expose_meeting_id_or_forged_time() {
        const ID: &str = "org.martyrdom.app.zoom-qos";
        let mut row = ArtifactRecord {
            id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "app.zoom_qos_observation".into(),
            title: "PRIVATE-MEETING".into(), value: "PRIVATE-RAW".into(),
            source: "Users/PRIVATE-USER/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123456_0.log".into(),
            timestamp: Some("2024-06-06T00:00:00Z".into()), domain: Some("PRIVATE-DOMAIN".into()),
            parser_id: ID.into(), parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"parser":ID, "techniqueId":ID,
                "source":"zoom_autosave_qos_jsonl", "lineNumber":1, "byteOffset":0,
                "meeting":"PRIVATE-MEETING"}),
            details: serde_json::json!({"category":"application", "sensitivity":"private",
                "attributes":{"rawTimeStamp":1717654324777_u64,
                    "audio":{"recv":{"jitterMs":4.0}}}}),
        };
        for mixed in [false, true] {
            let cells = artifact_display::cells(&row, mixed);
            assert_eq!(Type.value(&row, &cells), "app.zoom_qos_observation");
            assert_eq!(Title.value(&row, &cells), "Zoom QoS sample (experimental)");
            assert_eq!(Value.value(&row, &cells), "Unverified observation");
            for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
                assert_eq!(field.value(&row, &cells), "", "{field:?}, mixed={mixed}");
            }
            for field in [Display(0), Display(1), Display(2), Display(3)] {
                assert!(!field.value(&row, &cells).contains("PRIVATE"));
                assert!(!field.value(&row, &cells).contains("123456"));
            }
        }
        row.timestamp = None;
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Value.value(&row, &cells), "Offline metrics");
        assert_eq!(Timestamp.value(&row, &cells), "");
        row.details["attributes"]["audio"]["recv"]["password"] =
            serde_json::json!("PRIVATE-PASSWORD");
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Value.value(&row, &cells), "Unverified observation");
        assert_eq!(Timestamp.value(&row, &cells), "");
    }

    #[test]
    fn legacy_drive_log_custom_columns_cannot_reveal_private_log_fields() {
        const ID: &str = "org.martyrdom.cloud.google-drive-sync-log";
        let row = ArtifactRecord {
            id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "cloud.google_drive_sync_log_event".into(),
            title: "PRIVATE-LOG-MESSAGE".into(), value: "PRIVATE-PASSWORD".into(),
            source: "Users/PRIVATE-USER/AppData/Local/Google/Drive/user_default/sync_log.log".into(),
            timestamp: Some("2018-03-01T12:48:14.224-08:00".into()),
            domain: Some("PRIVATE-DOMAIN".into()),
            parser_id: ID.into(), parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"parser":ID, "techniqueId":ID,
                "source":"PRIVATE-PROVENANCE"}),
            details: serde_json::json!({"category":"cloud", "sensitivity":"sensitive",
                "attributes":{"level":"INFO", "code_filename":"sync_app.py",
                    "code_line":361}}),
        };
        for mixed in [false, true] {
            let cells = artifact_display::cells(&row, mixed);
            assert_eq!(Title.value(&row, &cells), "Legacy Google Drive log event");
            assert_eq!(Value.value(&row, &cells), "INFO");
            assert_eq!(Type.value(&row, &cells), "cloud.google_drive_sync_log_event");
            assert_eq!(Timestamp.value(&row, &cells), "2018-03-01T12:48:14.224-08:00");
            for field in [Source, Domain, Parser, Version, DataSource, File, Id] {
                assert_eq!(field.value(&row, &cells), "", "{field:?} mixed={mixed}");
            }
            for field in [Display(0), Display(1), Display(2), Display(3)] {
                assert!(!field.value(&row, &cells).contains("PRIVATE"));
            }
        }
        let mut forged = row;
        forged.details["attributes"]["message"] = serde_json::json!("PRIVATE-LOG-BODY");
        let cells = artifact_display::cells(&forged, false);
        for field in [Value, Timestamp, Source, Domain, Parser, Version, DataSource, File, Id] {
            assert_eq!(field.value(&forged, &cells), "", "{field:?}");
        }
    }

    #[test]
    fn filezilla_custom_columns_cannot_reveal_endpoint_path_or_forged_time() {
        let row = ArtifactRecord {
            id: "PRIVATE-ARTIFACT-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-SOURCE-ID".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "app.filezilla_server_config".into(),
            title: "PRIVATE-TITLE".into(), value: "PRIVATE-PASSWORD".into(),
            source: "C:/Users/PRIVATE-USER/AppData/Roaming/FileZilla/sitemanager.xml".into(),
            timestamp: Some("PRIVATE-FORGED-TIMESTAMP".into()),
            domain: Some("PRIVATE-DOMAIN".into()),
            parser_id: "PRIVATE-PARSER-ID".into(), parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"source":"PRIVATE-PROVENANCE"}),
            details: serde_json::json!({"attributes":{"source_kind":"site_manager",
                "protocol":"sftp", "host":"private.example.test", "port":22,
                "username":"PRIVATE-USER", "pass":"PRIVATE-PASSWORD"}}),
        };
        for mixed in [false, true] {
            let cells = artifact_display::cells(&row, mixed);
            assert_eq!(Title.value(&row, &cells), "FileZilla saved server setting");
            assert_eq!(Value.value(&row, &cells), "Site manager entry");
            assert_eq!(Type.value(&row, &cells), "app.filezilla_server_config");
            for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
                assert_eq!(field.value(&row, &cells), "", "{field:?} mixed={mixed}");
            }
            for field in [Display(0), Display(1), Display(2), Display(3)] {
                assert!(!field.value(&row, &cells).contains("PRIVATE"));
                assert!(!field.value(&row, &cells).contains("private.example.test"));
            }
        }
    }

    #[test]
    fn keepass2_saved_raw_columns_cannot_bypass_vault_projection() {
        let row = ArtifactRecord {
            id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "security.keepass2_recent_vault".into(),
            title: "PRIVATE-USERNAME".into(), value: "PRIVATE-PASSWORD".into(),
            source: "C:/Users/PRIVATE-USERNAME/AppData/Roaming/KeePass/KeePass.config.xml".into(),
            timestamp: Some("PRIVATE-TIME".into()), domain: Some("PRIVATE-DOMAIN".into()),
            parser_id: "PRIVATE-PARSER".into(), parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"source":"PRIVATE-PROVENANCE"}),
            details: serde_json::json!({"attributes":{"vault_path":"PRIVATE-VAULT.kdbx",
                "username":"PRIVATE-USERNAME", "password":"PRIVATE-PASSWORD"}}),
        };
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Title.value(&row, &cells), "KeePass 2 recent vault reference");
        assert_eq!(Value.value(&row, &cells), "Path hidden");
        assert_eq!(Type.value(&row, &cells), "security.keepass2_recent_vault");
        for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
            assert_eq!(field.value(&row, &cells), "", "{field:?}");
        }
        let mixed = artifact_display::cells(&row, true);
        assert_eq!(mixed, ["security.keepass2_recent_vault",
            "KeePass 2 recent vault reference", "", ""]);
        for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
            assert_eq!(field.value(&row, &mixed), "", "mixed {field:?}");
        }
    }

    #[test]
    fn syncthing_saved_raw_columns_cannot_bypass_folder_projection() {
        let row = ArtifactRecord {
            id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "cloud.syncthing_configured_folder".into(),
            title: "PRIVATE-TITLE".into(), value: "PRIVATE-API-KEY".into(),
            source: "C:/Users/PRIVATE-USERNAME/AppData/Local/Syncthing/config.xml".into(),
            timestamp: Some("PRIVATE-FORGED-TIME".into()),
            domain: Some("PRIVATE-DOMAIN".into()), parser_id: "PRIVATE-PARSER".into(),
            parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"source":"PRIVATE-PROVENANCE",
                "record_index":"PRIVATE-RECORD-INDEX"}),
            details: serde_json::json!({"attributes": {"folder_type":"receiveonly",
                "folder_id":"PRIVATE-FOLDER-ID", "label":"PRIVATE-LABEL",
                "folder_path":"C:/Users/PRIVATE-USERNAME/Documents",
                "api_key":"PRIVATE-API-KEY", "peer_id":"PRIVATE-PEER-ID"}}),
        };
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Title.value(&row, &cells), "Syncthing folder declaration");
        assert_eq!(Value.value(&row, &cells), "Receive only");
        assert_eq!(Type.value(&row, &cells), "cloud.syncthing_configured_folder");
        for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
            assert_eq!(field.value(&row, &cells), "", "{field:?}");
        }
        let mixed = artifact_display::cells(&row, true);
        for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
            assert_eq!(field.value(&row, &mixed), "", "mixed {field:?}");
        }
        assert_eq!(mixed, ["cloud.syncthing_configured_folder",
            "Syncthing folder declaration", "", ""]);
    }

    #[test]
    fn onedrive_saved_metadata_columns_cannot_bypass_allowlist() {
        let row = ArtifactRecord {
            id: "PRIVATE-ID".into(), case_id: "PRIVATE-CASE".into(),
            data_source_id: "PRIVATE-DATA-SOURCE".into(), file_id: Some("PRIVATE-FILE".into()),
            artifact_type: "cloud.onedrive_odl_record".into(), title: "PRIVATE-TITLE".into(),
            value: "PRIVATE-PARAMS".into(), source: "PRIVATE-SOURCE".into(),
            timestamp: Some("PRIVATE-TIME".into()), domain: Some("PRIVATE-DOMAIN".into()),
            parser_id: "PRIVATE-PARSER".into(), parser_version: "PRIVATE-VERSION".into(),
            provenance: serde_json::json!({"record_path":"PRIVATE-RECORD-PATH"}),
            details: serde_json::json!({"attributes":{"code_filename":"File.cpp",
                "code_function_name":"Worker::Event", "parameters":"PRIVATE-PARAMS"}}),
        };
        let cells = artifact_display::cells(&row, false);
        assert_eq!(Title.value(&row, &cells), "OneDrive log code event");
        assert_eq!(Value.value(&row, &cells), "File.cpp");
        assert_eq!(Type.value(&row, &cells), "cloud.onedrive_odl_record");
        for field in [Source, Domain, Parser, Version, DataSource, File, Id, Timestamp] {
            assert_eq!(field.value(&row, &cells), "", "{field:?}");
        }
        let mut valid = row;
        valid.timestamp = Some("2022-11-24T23:41:31.913Z".into());
        let cells = artifact_display::cells(&valid, true);
        assert_eq!(Timestamp.value(&valid, &cells), "2022-11-24T23:41:31.913Z");
        assert_eq!(Source.value(&valid, &cells), "");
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
