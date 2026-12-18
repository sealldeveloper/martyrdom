//! Bounded, on-demand analysis of the selected evidence file, never its host path.
use super::{FileRecord, NativeCore, Result, egui};
pub use martyrdom_workbench::lab::LabReport as Report;
pub(crate) mod media;
mod records;
pub(crate) mod vision;

#[derive(Clone, Debug)]
pub struct Request {
    pub epoch: u64,
    case: String,
    file: String,
    size: u64,
    name: String,
    mime: String,
    action: Action,
}
#[derive(Clone, Debug)]
enum Action {
    Schema,
    Rows(String, usize),
    Ocr,
    Barcode,
    Pdf(u32, bool),
    Video,
    Audio,
    Records(records::Reader),
}
#[derive(Default)]
pub struct Lab {
    epoch: u64,
    pdf_page: u32,
    texture: Option<egui::TextureHandle>,
    pending: bool,
    result: Option<(Request, Result<Report>)>,
    schema_tables: Vec<(String, String)>,
    auto_sqlite_file: Option<(String, String)>,
    filter: String,
    filter_cache_key: Option<(u64, String)>,
    filtered_indices: Vec<usize>,
    filtered_multiline: bool,
    reveal_report: bool,
}
impl Lab {
    pub fn clear(&mut self) {
        *self = Self {
            epoch: self.epoch.wrapping_add(1),
            ..Self::default()
        };
    }
    pub fn receive(&mut self, request: Request, result: Result<Report>) {
        if self.pending && request.epoch == self.epoch {
            self.pending = false;
            self.reveal_report = matches!(request.action, Action::Rows(..) | Action::Schema);
            if matches!(request.action, Action::Schema)
                && let Ok(report) = &result
            {
                self.schema_tables = report
                    .tables
                    .iter()
                    .enumerate()
                    .map(|(i, name)| {
                        (
                            name.clone(),
                            report.lines.get(i).cloned().unwrap_or_default(),
                        )
                    })
                    .collect();
            }
            self.filter_cache_key = None;
            self.filtered_indices.clear();
            self.filtered_multiline = false;
            self.result = Some((request, result));
        }
    }

    pub fn sqlite_explorer_ui(
        &mut self,
        ui: &mut egui::Ui,
        file: &FileRecord,
    ) -> (Option<Request>, bool) {
        let mut action: Option<Action> = None;
        let mut open_hex = false;
        let key = (file.case_id.clone(), file.id.clone());
        let has_current = self.result.as_ref().is_some_and(|(req, _)| {
            req.case == file.case_id
                && req.file == file.id
                && matches!(req.action, Action::Schema | Action::Rows(..))
        });
        if !has_current && !self.pending && self.auto_sqlite_file.as_ref() != Some(&key) {
            self.auto_sqlite_file = Some(key);
            action = Some(Action::Schema);
        }

        ui.horizontal_wrapped(|ui| {
            ui.strong("SQLite DB Explorer");
            ui.weak("Read-only main database (no WAL)");
            if !self.schema_tables.is_empty() {
                ui.weak(format!("· {}", crate::count_label(self.schema_tables.len() as u64, "table")));
            }
            if ui
                .add_enabled(!self.pending, egui::Button::new("Schema"))
                .clicked()
            {
                action = Some(Action::Schema);
            }
            if !self.schema_tables.is_empty() {
                let current_table = self.result.as_ref().and_then(|(req, _)| match &req.action {
                    Action::Rows(table, _) if req.case == file.case_id && req.file == file.id => {
                        Some(table.as_str())
                    }
                    _ => None,
                });
                let selected_label = current_table.unwrap_or("Select table...");
                egui::ComboBox::from_id_salt(("sqlite-preview-table", &file.id))
                    .selected_text(selected_label)
                    .width((ui.available_width() * 0.4).clamp(140., 280.))
                    .show_ui(ui, |ui| {
                        for (name, _) in &self.schema_tables {
                            let selected = current_table == Some(name.as_str());
                            if ui.selectable_label(selected, name).clicked() && !selected {
                                action = Some(Action::Rows(name.clone(), 0));
                            }
                        }
                    });
            }
        });
        ui.separator();

        if self.pending {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading SQLite database...");
            });
        }

        if let Some((request, result)) = &self.result
            && request.case == file.case_id
            && request.file == file.id
            && matches!(request.action, Action::Schema | Action::Rows(..))
        {
            match result {
                Err(err) => {
                    ui.colored_label(ui.visuals().error_fg_color, err);
                    ui.horizontal(|ui| {
                        if ui.button("Retry").clicked() {
                            action = Some(request.action.clone());
                        }
                        if ui.button("Open Hex").clicked() {
                            open_hex = true;
                        }
                    });
                }
                Ok(report) => {
                    if let Action::Rows(table, start) = &request.action {
                        let count = report.rows.len() as u64;
                        let range = if count == 0 {
                            "No rows".to_owned()
                        } else {
                            format!(
                                "Rows {}-{}",
                                crate::grouped_count(*start as u64 + 1),
                                crate::grouped_count(*start as u64 + count)
                            )
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(table.replace(['\n', '\r'], " "))
                                .on_hover_text(table);
                            ui.weak(format!("{range} · values abbreviated to 256 bytes"));
                            if *start > 0
                                && ui.add_enabled(!self.pending, egui::Button::new("Previous")).clicked()
                            {
                                action = Some(Action::Rows(table.clone(), start.saturating_sub(50)));
                            }
                            if report.more
                                && ui.add_enabled(!self.pending, egui::Button::new("Next")).clicked()
                            {
                                action = Some(Action::Rows(table.clone(), start + 50));
                            }
                        });
                        if let Some((_, sql)) = self.schema_tables.iter().find(|(n, _)| n == table)
                            && !sql.is_empty()
                        {
                            egui::CollapsingHeader::new("Table SQL")
                                .id_salt(("sqlite-preview-sql", &file.id, table))
                                .show(ui, |ui| {
                                    ui.add(egui::Label::new(egui::RichText::new(sql).monospace()).wrap());
                                });
                        }
                        ui.horizontal(|ui| {
                            let width = (ui.available_width() - 72.).clamp(100., 280.);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.filter)
                                    .desired_width(width)
                                    .hint_text("Filter rows on this page"),
                            );
                            if !self.filter.is_empty() && ui.button("Clear").clicked() {
                                self.filter.clear();
                            }
                        });
                        let query = self.filter.to_lowercase();
                        let col_count = report.columns.len().max(1);
                        egui::ScrollArea::both()
                            .id_salt(("sqlite-preview-grid", request.epoch, table, *start))
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                egui::Grid::new(("sqlite-grid-inner", request.epoch, table, *start))
                                    .striped(true)
                                    .num_columns(col_count)
                                    .spacing([12., 4.])
                                    .show(ui, |ui| {
                                        for col in &report.columns {
                                            ui.strong(col);
                                        }
                                        ui.end_row();
                                        let mut shown = 0usize;
                                        for row in &report.rows {
                                            if !query.is_empty()
                                                && !row.iter().any(|cell| cell.to_lowercase().contains(&query))
                                            {
                                                continue;
                                            }
                                            shown += 1;
                                            for cell in row {
                                                let single = cell.replace(['\r', '\n'], " ");
                                                let display = if single.chars().count() > 64 {
                                                    let prefix: String = single.chars().take(61).collect();
                                                    format!("{prefix}...")
                                                } else {
                                                    single
                                                };
                                                let resp = ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(display).monospace(),
                                                    )
                                                    .extend(),
                                                );
                                                resp.on_hover_text(cell);
                                            }
                                            ui.end_row();
                                        }
                                        if shown == 0 {
                                            ui.weak(if query.is_empty() {
                                                "No rows in this table."
                                            } else {
                                                "No rows match the current page filter."
                                            });
                                            ui.end_row();
                                        }
                                    });
                            });
                    } else {
                        // Schema view: list all tables with one-click Browse + SQL definition
                        ui.horizontal(|ui| {
                            let width = (ui.available_width() - 72.).clamp(100., 280.);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.filter)
                                    .desired_width(width)
                                    .hint_text("Filter tables"),
                            );
                            if !self.filter.is_empty() && ui.button("Clear").clicked() {
                                self.filter.clear();
                            }
                        });
                        let query = self.filter.to_lowercase();
                        egui::ScrollArea::vertical()
                            .id_salt(("sqlite-preview-schema", request.epoch))
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if report.tables.is_empty() {
                                    ui.weak("No ordinary tables found in this SQLite database.");
                                }
                                let mut matched = 0usize;
                                for (i, table) in report.tables.iter().enumerate() {
                                    let sql = report.lines.get(i).map(String::as_str).unwrap_or("");
                                    if !query.is_empty()
                                        && !table.to_lowercase().contains(&query)
                                        && !sql.to_lowercase().contains(&query)
                                    {
                                        continue;
                                    }
                                    matched += 1;
                                    ui.horizontal(|ui| {
                                        let title = format!("Browse {}", table.replace(['\n', '\r'], " "));
                                        if ui
                                            .add(egui::Button::new(title).truncate())
                                            .on_hover_text(table)
                                            .clicked()
                                        {
                                            action = Some(Action::Rows(table.clone(), 0));
                                        }
                                    });
                                    if !sql.is_empty() {
                                        egui::CollapsingHeader::new("Table definition")
                                            .id_salt(("sqlite-schema-def", request.epoch, i))
                                            .show(ui, |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(sql).monospace(),
                                                    )
                                                    .wrap(),
                                                );
                                            });
                                    }
                                }
                                if !report.tables.is_empty() && matched == 0 {
                                    ui.weak("No tables match the filter.");
                                }
                            });
                    }
                }
            }
        }

        let req = action.map(|action| {
            self.pending = true;
            Request {
                epoch: self.epoch,
                case: file.case_id.clone(),
                file: file.id.clone(),
                size: file.size.unwrap_or_default(),
                name: file.name.clone(),
                mime: file.mime_type.clone(),
                action,
            }
        });
        (req, open_hex)
    }
    pub fn ui(&mut self, ui: &mut egui::Ui, file: &FileRecord) -> Option<Request> {
        let mut action = None;
        if ui
            .add_enabled(!self.pending, egui::Button::new("SQLite Explorer"))
            .on_hover_text("Read-only main database · up to 512 MiB · WAL not included")
            .clicked()
        {
            action = Some(Action::Schema);
        }
        if file.mime_type == "application/pdf"
            || file
                .name
                .rsplit_once('.')
                .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("pdf"))
        {
            ui.add_enabled_ui(!self.pending, |ui| {
                ui.horizontal_wrapped(|ui| {
                    self.pdf_page = self.pdf_page.max(1);
                    ui.add(
                        egui::DragValue::new(&mut self.pdf_page)
                            .range(1..=100000)
                            .prefix("Page "),
                    );
                    if ui.button("OCR page").clicked() {
                        action = Some(Action::Pdf(self.pdf_page, false));
                    }
                    if ui.button("Scan page for codes").clicked() {
                        action = Some(Action::Pdf(self.pdf_page, true));
                    }
                })
            });
        }
        if file.mime_type.starts_with("image/") {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!self.pending, egui::Button::new("Read text · OCR"))
                    .clicked()
                {
                    action = Some(Action::Ocr);
                }
                if ui
                    .add_enabled(!self.pending, egui::Button::new("QR & barcodes"))
                    .clicked()
                {
                    action = Some(Action::Barcode);
                }
            });
        }
        if file.mime_type.starts_with("video/")
            && ui
                .add_enabled(
                    !self.pending,
                    egui::Button::new("Video analysis & contact sheet"),
                )
                .clicked()
        {
            action = Some(Action::Video);
        }
        if file.mime_type.starts_with("audio/") || file.mime_type.starts_with("video/") {
            // Some native file dialogs ignore custom titles, so show this before selection.
            ui.weak("Whisper: use a trusted local .pt model. Never select a model from evidence.");
            if ui
                .add_enabled(!self.pending, egui::Button::new("Transcribe audio locally"))
                .clicked()
            {
                action = Some(Action::Audio);
            }
        }
        ui.add_enabled_ui(!self.pending, |ui| {
            let layer = ui.layer_id();
            ui.menu_button("Record analyzers", |ui| {
                super::theme::popup_above_modal(layer, ui);
                let height = (ui.ctx().content_rect().height() - 62.).max(92.);
                egui::ScrollArea::vertical()
                    .id_salt("reader-options")
                    .max_height(height)
                    .show(ui, |ui| {
                        for reader in records::Reader::ALL {
                            if ui.button(reader.label()).clicked() {
                                action = Some(Action::Records(reader));
                                ui.close();
                            }
                        }
                    });
            });
        });
        if self.pending {
            ui.spinner();
        }
        if let Some((request, result)) = &self.result
            && request.case == file.case_id
            && request.file == file.id
        {
            let report_area = ui.group(|ui| {
                ui.strong(match &request.action {
                    Action::Records(reader) => reader.label(),
                    Action::Video => "Video analysis · sampled scenes",
                    Action::Audio => "Offline audio transcript · Whisper",
                    Action::Ocr => "OCR · Tesseract · verify against original",
                    Action::Barcode => "QR & barcodes · ZBar",
                    Action::Pdf(_, _) => "Scanned document · single page",
                    _ => "SQLite Explorer · main database only (no WAL)",
                });
                match result {
                    Err(e) => {
                        ui.label(e);
                    }
                    Ok(report) => {
                        if let Some((width, height, raw)) = &report.sheet_rgb {
                            let texture = self.texture.get_or_insert_with(|| {
                                ui.ctx().load_texture(
                                    "contact-sheet",
                                    egui::ColorImage::from_rgb(
                                        [*width as usize, *height as usize],
                                        raw,
                                    ),
                                    egui::TextureOptions::LINEAR,
                                )
                            });
                            ui.add(egui::Image::new(&*texture).max_width(ui.available_width()));
                        }
                        if let Action::Rows(table, start) = &request.action {
                            let count = report.lines.len().saturating_sub(1) as u64;
                            let range = if count == 0 {
                                "No rows".to_owned()
                            } else {
                                format!(
                                    "Rows {}-{}",
                                    crate::grouped_count(*start as u64 + 1),
                                    crate::grouped_count(*start as u64 + count)
                                )
                            };
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(table.replace(['\n', '\r'], " ")).strong(),
                                )
                                .truncate(),
                            )
                            .on_hover_text(table);
                            ui.weak(format!("{range} · values abbreviated to 256 bytes"));
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("Schema").clicked() {
                                    action = Some(Action::Schema);
                                }
                                if *start > 0 && ui.button("Previous").clicked() {
                                    action =
                                        Some(Action::Rows(table.clone(), start.saturating_sub(50)));
                                }
                                if report.more && ui.button("Next").clicked() {
                                    action = Some(Action::Rows(table.clone(), start + 50));
                                }
                            });
                        }
                        ui.horizontal(|ui| {
                            let width = (ui.available_width() - 72.).clamp(100., 280.);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.filter)
                                    .desired_width(width)
                                    .hint_text("Filter this page"),
                            );
                            if !self.filter.is_empty() && ui.button("Clear").clicked() {
                                self.filter.clear();
                            }
                        });
                        let schema = matches!(request.action, Action::Schema);
                        let row_page = matches!(request.action, Action::Rows(..));
                        let cache_hit = self
                            .filter_cache_key
                            .as_ref()
                            .is_some_and(|(ep, f)| *ep == request.epoch && f == &self.filter);
                        if !cache_hit {
                            self.filtered_indices.clear();
                            self.filtered_multiline = false;
                            let start_idx = usize::from(row_page);
                            if self.filter.is_empty() {
                                self.filtered_indices.extend(start_idx..report.lines.len());
                                self.filtered_multiline = report
                                    .lines
                                    .iter()
                                    .skip(start_idx)
                                    .any(|l| l.contains('\n'));
                            } else {
                                let query = self.filter.to_lowercase();
                                let ascii = query.is_ascii();
                                let needle = query.as_bytes();
                                for (i, line) in report.lines.iter().enumerate().skip(start_idx) {
                                    let matched = if ascii && line.is_ascii() {
                                        line.as_bytes()
                                            .windows(needle.len())
                                            .any(|w| w.eq_ignore_ascii_case(needle))
                                    } else {
                                        line.to_lowercase().contains(&query)
                                    };
                                    if matched {
                                        if line.contains('\n') {
                                            self.filtered_multiline = true;
                                        }
                                        self.filtered_indices.push(i);
                                    }
                                }
                            }
                            self.filter_cache_key = Some((request.epoch, self.filter.clone()));
                        }
                        if schema {
                            egui::ScrollArea::vertical()
                                .id_salt(("lab-results", request.epoch))
                                .max_height(320.)
                                .show(ui, |ui| {
                                    for &i in &self.filtered_indices {
                                        let line = &report.lines[i];
                                        if let Some(t) = report.tables.get(i) {
                                            ui.horizontal(|ui| {
                                                let title = format!(
                                                    "Browse {}",
                                                    t.replace(['\n', '\r'], " ")
                                                );
                                                if ui
                                                    .add(egui::Button::new(title).truncate())
                                                    .on_hover_text(t)
                                                    .clicked()
                                                {
                                                    action = Some(Action::Rows(t.clone(), 0));
                                                }
                                            });
                                            egui::CollapsingHeader::new("Table definition")
                                                .id_salt((request.epoch, i))
                                                .show(ui, |ui| {
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(line).monospace(),
                                                        )
                                                        .wrap(),
                                                    );
                                                });
                                        } else {
                                            ui.monospace(line);
                                        }
                                    }
                                    if self.filtered_indices.is_empty() && !self.filter.is_empty() {
                                        ui.weak("No matches on this page.");
                                    }
                                });
                        } else if !self.filtered_multiline && !row_page {
                            if self.filtered_indices.is_empty() && !self.filter.is_empty() {
                                ui.weak("No matches on this page.");
                            } else {
                                let row_height =
                                    ui.text_style_height(&egui::TextStyle::Monospace);
                                egui::ScrollArea::both()
                                    .id_salt(("lab-results", request.epoch))
                                    .max_height(320.)
                                    .show_rows(
                                        ui,
                                        row_height,
                                        self.filtered_indices.len(),
                                        |ui, range| {
                                            for &i in &self.filtered_indices[range] {
                                                ui.monospace(&report.lines[i]);
                                            }
                                        },
                                    );
                            }
                        } else {
                            egui::ScrollArea::both()
                                .id_salt(("lab-results", request.epoch))
                                .max_height(320.)
                                .show(ui, |ui| {
                                    if row_page && let Some(header) = report.lines.first() {
                                        ui.monospace(egui::RichText::new(header).strong());
                                        ui.separator();
                                    }
                                    for &i in &self.filtered_indices {
                                        ui.monospace(&report.lines[i]);
                                    }
                                    if self.filtered_indices.is_empty() && !self.filter.is_empty() {
                                        ui.weak("No matches on this page.");
                                    }
                                });
                        }
                    }
                }
            });
            // The metadata toolbar can fill a short Inspector. Bring new
            // results into view once, then leave scrolling to the user.
            if std::mem::take(&mut self.reveal_report) {
                report_area.response.scroll_to_me(Some(egui::Align::TOP));
            }
        }
        action.map(|action| {
            self.clear();
            if let Action::Pdf(page, _) = &action {
                self.pdf_page = *page;
            }
            self.pending = true;
            Request {
                epoch: self.epoch,
                case: file.case_id.clone(),
                file: file.id.clone(),
                size: file.size.unwrap_or_default(),
                name: file.name.clone(),
                mime: file.mime_type.clone(),
                action,
            }
        })
    }
}

fn read_bytes(core: &NativeCore, cap: u64, r: &Request) -> Result<(Vec<u8>, String)> {
    if r.size == 0 || r.size > 512 * 1024 * 1024 || cap == 0 {
        return Err("Requires a known, nonzero file size up to 512 MiB".into());
    }
    let mut data = Vec::with_capacity(r.size as usize);
    let mut mime = String::new();
    while (data.len() as u64) < r.size {
        let offset = data.len() as u64;
        let len = (r.size - offset).min(cap).min(4 * 1024 * 1024);
        let part = core
            .read_file_range(&r.case, &r.file, offset, len)
            .map_err(|e| e.to_string())?;
        if part.total != r.size
            || part.offset != offset
            || part.bytes.is_empty()
            || part.bytes.len() as u64 > len
        {
            return Err("Incomplete or changed evidence range".into());
        }
        if offset == 0 {
            mime = part.mime_type;
        } else if mime != part.mime_type {
            return Err("Evidence MIME changed".into());
        }
        data.extend_from_slice(&part.bytes);
    }
    Ok((data, mime))
}

pub fn run(core: &NativeCore, cap: u64, r: &Request) -> Result<Report> {
    if matches!(r.action, Action::Audio) {
        // Do not read or retain evidence while the model chooser is open.
        let model = media::local_model()?;
        let (data, _) = read_bytes(core, cap, r)?;
        return Ok(Report::from_lines(media::transcribe(&data, &model)?));
    }
    let (data, mime) = read_bytes(core, cap, r)?;
    match &r.action {
        Action::Video => {
            let (lines, sheet) = media::video(&data)?;
            Ok(Report::with_sheet(lines, sheet))
        }
        Action::Pdf(page, codes) => vision::pdf(&data, *page, *codes),
        Action::Ocr => vision::analyze(false, &data, &r.name, &r.mime, &mime),
        Action::Barcode => vision::analyze(true, &data, &r.name, &r.mime, &mime),
        Action::Records(reader) => reader.read(&data),
        Action::Schema => martyrdom_workbench::lab::run_sqlite_schema(&data),
        Action::Rows(table, offset) => {
            martyrdom_workbench::lab::run_sqlite_rows(&data, table, *offset)
        }
        Action::Audio => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn native_file_reader_round_trip() {
        use crate::{Config, CreateCase, CreateDataSource, FileQuery};
        let temp = tempfile::tempdir().unwrap();
        let mut config = Config::for_data_dir(temp.path().join("workspace"));
        config.technique_root =
            Some(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../techniques"));
        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: "Reader fixture".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();
        let folder = temp.path().join("input");
        std::fs::create_dir(&folder).unwrap();
        let path = folder.join("catalog.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE Files(fileID,relativePath); INSERT INTO Files VALUES (42,'Documents/Example.txt');",
            )
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        let source = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: None,
                    path: folder.to_string_lossy().into_owned(),
                    kind: "directory".into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        let start = std::time::Instant::now();
        let file = loop {
            let page = core
                .list_files(
                    &case.id,
                    FileQuery {
                        data_source_id: Some(source.id.clone()),
                        ..Default::default()
                    },
                )
                .unwrap();
            if let Some(file) = page.items.into_iter().find(|f| f.name == "catalog.db") {
                break file;
            }
            assert!(start.elapsed().as_secs() < 15, "Fixture not indexed");
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let mut request = Request {
            case: case.id,
            file: file.id.clone(),
            size: file.size.unwrap(),
            name: file.name.clone(),
            mime: file.mime_type.clone(),
            epoch: 1,
            action: Action::Schema,
        };
        let schema = run(&core, 1024, &request).unwrap();
        assert_eq!(schema.tables, ["Files"]);
        let mut lab = Lab {
            epoch: 1,
            pending: true,
            ..Default::default()
        };
        lab.receive(request.clone(), Ok(schema));
        assert!(!lab.pending && lab.result.is_some() && lab.reveal_report);
        egui::__run_test_ui(|ui| {
            assert!(lab.ui(ui, &file).is_none());
        });
        assert!(!lab.reveal_report);
        lab.clear();
        lab.pending = true;
        lab.receive(request.clone(), Err("stale reply".into()));
        assert!(
            lab.pending && lab.result.is_none() && !lab.reveal_report,
            "a stale request replaced the new inspector state"
        );
        request.action = Action::Rows("Files".into(), 0);
        assert!(run(&core, 1024, &request).unwrap().lines[1].contains("Example.txt"));
        request.action = Action::Records(records::Reader::Backup);
        assert!(
            run(&core, 1024, &request).unwrap().lines[1]
                .contains("relativePath: Documents/Example.txt")
        );
        request.size += 1;
        assert!(run(&core, 1024, &request).is_err());
        assert_eq!(std::fs::read(path).unwrap(), original);
    }

    #[test]
    fn quoted_table_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE \"a\"\"b\"(n); WITH RECURSIVE t(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM t WHERE x<51) INSERT INTO \"a\"\"b\" SELECT x FROM t;",
            )
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        let schema = martyrdom_workbench::lab::run_sqlite_schema(&bytes).unwrap();
        assert_eq!(schema.tables, ["a\"b"]);
        assert!(
            martyrdom_workbench::lab::run_sqlite_rows(&bytes, "a\"b", 0)
                .unwrap()
                .more
        );
        assert_eq!(
            martyrdom_workbench::lab::run_sqlite_rows(&bytes, "a\"b", 50)
                .unwrap()
                .lines,
            ["n", "51"]
        );
        assert!(martyrdom_workbench::lab::run_sqlite_schema(b"invalid").is_err());
    }
}
