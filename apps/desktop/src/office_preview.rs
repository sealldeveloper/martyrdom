//! Read-only paginated document preview for PDF and office files
//! (`.pdf`, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.rtf`,
//! and legacy `.doc`/`.xls`/`.ppt`).
//!
//! All parsing and optional PDF page rasterization runs off the UI thread on
//! bounded in-memory byte buffers read through `NativeCore::read_file_range`.

use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    io::{Cursor, Read},
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use eframe::egui;
use martyrdom_api::{NativeCore, models::FileRecord};
use zip::ZipArchive;

use crate::{Result, theme};

const MAX_OFFICE_BYTES: u64 = 24 * 1024 * 1024;
const MAX_XML_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PAGES: usize = 500;
const MAX_BLOCKS_PER_AUTO_PAGE: usize = 40;
const MAX_SHEET_ROWS: usize = 5_000;
const MAX_SHEET_COLS: usize = 64;
const ROWS_PER_PAGE: usize = 100;
const PDF_RENDER_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OfficeKind {
    Pdf,
    Docx,
    Xlsx,
    Pptx,
    Odt,
    Ods,
    Odp,
    Rtf,
    LegacyDoc,
    LegacyXls,
    LegacyPpt,
}

impl OfficeKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Pdf => "PDF document",
            Self::Docx => "Word document (DOCX)",
            Self::Xlsx => "Excel workbook (XLSX)",
            Self::Pptx => "PowerPoint presentation (PPTX)",
            Self::Odt => "OpenDocument text (ODT)",
            Self::Ods => "OpenDocument spreadsheet (ODS)",
            Self::Odp => "OpenDocument presentation (ODP)",
            Self::Rtf => "Rich Text Format (RTF)",
            Self::LegacyDoc => "Legacy Word document (DOC)",
            Self::LegacyXls => "Legacy Excel workbook (XLS)",
            Self::LegacyPpt => "Legacy PowerPoint (PPT)",
        }
    }

    pub(crate) fn unit_singular(self) -> &'static str {
        match self {
            Self::Pptx | Self::Odp | Self::LegacyPpt => "Slide",
            _ => "Page",
        }
    }
}

pub(crate) fn detect_kind(name: &str, mime: &str) -> Option<OfficeKind> {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    if let Some(ext) = ext.as_deref() {
        match ext {
            "pdf" => return Some(OfficeKind::Pdf),
            "docx" | "docm" | "dotx" | "dotm" => return Some(OfficeKind::Docx),
            "xlsx" | "xlsm" | "xltx" | "xltm" => return Some(OfficeKind::Xlsx),
            "pptx" | "pptm" | "ppsx" | "potx" => return Some(OfficeKind::Pptx),
            "odt" | "ott" => return Some(OfficeKind::Odt),
            "ods" | "ots" => return Some(OfficeKind::Ods),
            "odp" | "otp" => return Some(OfficeKind::Odp),
            "rtf" => return Some(OfficeKind::Rtf),
            "doc" | "dot" => return Some(OfficeKind::LegacyDoc),
            "xls" | "xlt" => return Some(OfficeKind::LegacyXls),
            "ppt" | "pps" => return Some(OfficeKind::LegacyPpt),
            _ => {}
        }
    }
    let m = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match m.as_str() {
        "application/pdf" => Some(OfficeKind::Pdf),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        | "application/vnd.ms-word.document.macroenabled.12" => Some(OfficeKind::Docx),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        | "application/vnd.ms-excel.sheet.macroenabled.12" => Some(OfficeKind::Xlsx),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        | "application/vnd.ms-powerpoint.presentation.macroenabled.12" => Some(OfficeKind::Pptx),
        "application/vnd.oasis.opendocument.text" => Some(OfficeKind::Odt),
        "application/vnd.oasis.opendocument.spreadsheet" => Some(OfficeKind::Ods),
        "application/vnd.oasis.opendocument.presentation" => Some(OfficeKind::Odp),
        "application/rtf" | "text/rtf" => Some(OfficeKind::Rtf),
        "application/msword" => Some(OfficeKind::LegacyDoc),
        "application/vnd.ms-excel" => Some(OfficeKind::LegacyXls),
        "application/vnd.ms-powerpoint" => Some(OfficeKind::LegacyPpt),
        _ => None,
    }
}

pub(crate) fn supports(name: &str, mime: &str) -> bool {
    detect_kind(name, mime).is_some()
}

#[derive(Debug, Clone)]
pub(crate) enum ContentBlock {
    Heading(u8, String),
    Paragraph(String),
    Table(Vec<Vec<String>>),
    Notes(String),
}

#[derive(Debug, Clone)]
pub(crate) struct DocumentPage {
    pub label: String,
    pub blocks: Vec<ContentBlock>,
}

#[derive(Debug, Clone)]
pub(crate) struct SpreadsheetSheet {
    pub name: String,
    pub rows: Vec<Vec<String>>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum OfficeContent {
    Pages(Vec<DocumentPage>),
    Sheets(Vec<SpreadsheetSheet>),
}

#[derive(Clone)]
pub(crate) struct OfficeDocument {
    pub file_id: String,
    pub kind: OfficeKind,
    pub metadata: Vec<(String, String)>,
    pub notice: Option<String>,
    pub content: OfficeContent,
    pub pdf_bytes: Option<Arc<Vec<u8>>>,
    pub pdf_raster_available: bool,
    pub initial_pdf_page: Option<(usize, egui::ColorImage)>,
}

#[derive(Debug, Clone)]
pub(crate) struct PdfPageRenderRequest {
    pub file_id: String,
    pub request_id: u64,
    pub page_index: usize,
    pub pdf_bytes: Arc<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PdfRasterizer {
    PdfToPpm,
    MuTool,
}

#[allow(unused_mut)]
fn bg_cmd(program: impl AsRef<std::ffi::OsStr>) -> ProcessCommand {
    let mut cmd = ProcessCommand::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

fn detect_pdf_rasterizer() -> Option<(PdfRasterizer, OsString)> {
    static CACHE: OnceLock<Option<(PdfRasterizer, OsString)>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            for (kind, name) in [
                (PdfRasterizer::PdfToPpm, "pdftoppm"),
                (PdfRasterizer::MuTool, "mutool"),
            ] {
                if bg_cmd(name)
                    .arg("-v")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok()
                {
                    return Some((kind, OsString::from(name)));
                }
            }
            None
        })
        .clone()
}

pub(crate) fn render_pdf_page_image(
    pdf_bytes: &[u8],
    page_index: usize,
) -> Result<egui::ColorImage> {
    let Some((tool, prog)) = detect_pdf_rasterizer() else {
        return Err("No local PDF page renderer (pdftoppm or mutool) found".into());
    };
    let page_num = page_index.saturating_add(1);
    let tmp = tempfile::tempdir().map_err(|e| format!("temp dir failed: {e}"))?;
    let input = tmp.path().join("doc.pdf");
    std::fs::write(&input, pdf_bytes).map_err(|e| format!("stage PDF failed: {e}"))?;
    let output_png = tmp.path().join("page.png");
    let mut cmd = bg_cmd(&prog);
    match tool {
        PdfRasterizer::PdfToPpm => {
            let prefix = tmp.path().join("out");
            cmd.args([
                "-png",
                "-r",
                "130",
                "-singlefile",
                "-f",
                &page_num.to_string(),
                "-l",
                &page_num.to_string(),
            ])
            .arg(&input)
            .arg(&prefix);
            run_with_timeout(cmd, PDF_RENDER_TIMEOUT)?;
            let generated = tmp.path().join("out.png");
            if !generated.is_file() {
                return Err("PDF page renderer produced no image for this page".into());
            }
            decode_png_to_color_image(&generated)
        }
        PdfRasterizer::MuTool => {
            cmd.args(["draw", "-r", "130", "-o"])
                .arg(&output_png)
                .arg(&input)
                .arg(page_num.to_string());
            run_with_timeout(cmd, PDF_RENDER_TIMEOUT)?;
            if !output_png.is_file() {
                return Err("PDF page renderer produced no image for this page".into());
            }
            decode_png_to_color_image(&output_png)
        }
    }
}

fn run_with_timeout(mut cmd: ProcessCommand, timeout: Duration) -> Result<()> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch PDF renderer: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err("PDF page renderer exited with an error".into())
                };
            }
            Ok(None) if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("PDF page rendering timed out".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("PDF renderer wait failed: {e}"));
            }
        }
    }
}

fn decode_png_to_color_image(path: &Path) -> Result<egui::ColorImage> {
    let bytes = std::fs::read(path).map_err(|e| format!("read rendered page failed: {e}"))?;
    let img = image::load_from_memory(&bytes)
        .map_err(|e| format!("decode rendered page failed: {e}"))?
        .to_rgba8();
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 || w > 8192 || h > 8192 {
        return Err("Rendered PDF page dimensions out of bounds".into());
    }
    Ok(egui::ColorImage::from_rgba_unmultiplied(
        [w as usize, h as usize],
        img.as_raw(),
    ))
}

/// Reads the bounded file bytes through `NativeCore` and parses the office/PDF
/// document into paginated pages or sheets.
pub(crate) fn load(core: &NativeCore, file: &FileRecord, max_chunk: u64) -> Result<OfficeDocument> {
    let kind = detect_kind(&file.name, &file.mime_type)
        .ok_or_else(|| "Unsupported document format".to_owned())?;
    let total = file.size.unwrap_or(0);
    if total == 0 {
        return Err("Document file is empty".into());
    }
    if total > MAX_OFFICE_BYTES {
        return Err(format!(
            "Document size ({:.1} MiB) exceeds the {:.0} MiB read-only preview limit. Extract the file to inspect externally.",
            total as f64 / (1024.0 * 1024.0),
            MAX_OFFICE_BYTES as f64 / (1024.0 * 1024.0)
        ));
    }
    let bytes = read_complete_bounded(core, file, total, max_chunk.max(64 * 1024))?;
    parse_bytes(file.id.clone(), kind, bytes)
}

fn read_complete_bounded(
    core: &NativeCore,
    file: &FileRecord,
    total: u64,
    chunk_cap: u64,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(total as usize);
    let mut offset = 0u64;
    let step = chunk_cap.clamp(64 * 1024, 4 * 1024 * 1024);
    while offset < total {
        let want = (total - offset).min(step);
        let slice = core
            .read_file_range(&file.case_id, &file.id, offset, want)
            .map_err(|e| e.to_string())?;
        if slice.bytes.is_empty() {
            break;
        }
        offset = offset.saturating_add(slice.bytes.len() as u64);
        out.extend_from_slice(&slice.bytes);
    }
    if out.is_empty() {
        return Err("No bytes returned for document".into());
    }
    Ok(out)
}

pub(crate) fn parse_bytes(
    file_id: String,
    kind: OfficeKind,
    bytes: Vec<u8>,
) -> Result<OfficeDocument> {
    match kind {
        OfficeKind::Pdf => parse_pdf(file_id, bytes),
        OfficeKind::Docx => parse_docx(file_id, &bytes),
        OfficeKind::Xlsx => parse_xlsx(file_id, &bytes),
        OfficeKind::Pptx => parse_pptx(file_id, &bytes),
        OfficeKind::Odt => parse_odt(file_id, &bytes),
        OfficeKind::Ods => parse_ods(file_id, &bytes),
        OfficeKind::Odp => parse_odp(file_id, &bytes),
        OfficeKind::Rtf => parse_rtf(file_id, &bytes),
        OfficeKind::LegacyDoc | OfficeKind::LegacyXls | OfficeKind::LegacyPpt => {
            parse_legacy_office(file_id, kind, &bytes)
        }
    }
}

// ===========================================================================
// Interactive Preview State & Renderer
// ===========================================================================

#[derive(Default)]
pub(crate) struct OfficePreviewView {
    pub doc: Option<Result<OfficeDocument>>,
    pub loading: bool,
    pub request_id: u64,
    pub page_index: usize,
    pub sheet_index: usize,
    pub sheet_page: usize,
    pub page_jump_text: String,
    pub search_query: String,
    pub show_metadata: bool,
    pub pdf_text_mode: bool,
    pub pdf_zoom: f32,
    pub pdf_rendered_page: Option<usize>,
    pub pdf_texture: Option<egui::TextureHandle>,
    pub pdf_render_loading: bool,
    pub pdf_render_error: Option<String>,
}

impl OfficePreviewView {
    pub(crate) fn clear(&mut self) {
        self.doc = None;
        self.loading = false;
        self.page_index = 0;
        self.sheet_index = 0;
        self.sheet_page = 0;
        self.page_jump_text.clear();
        self.search_query.clear();
        self.show_metadata = false;
        self.pdf_text_mode = false;
        self.pdf_zoom = 1.0;
        self.pdf_rendered_page = None;
        self.pdf_texture = None;
        self.pdf_render_loading = false;
        self.pdf_render_error = None;
    }

    pub(crate) fn apply_loaded(&mut self, ctx: &egui::Context, result: Result<OfficeDocument>) {
        self.loading = false;
        self.page_index = 0;
        self.sheet_index = 0;
        self.sheet_page = 0;
        self.page_jump_text = "1".into();
        self.pdf_zoom = 1.0;
        self.pdf_rendered_page = None;
        self.pdf_texture = None;
        self.pdf_render_loading = false;
        self.pdf_render_error = None;
        match result {
            Ok(mut doc) => {
                if let Some((idx, img)) = doc.initial_pdf_page.take() {
                    self.pdf_texture = Some(ctx.load_texture(
                        format!("pdf-page-{}-{idx}", doc.file_id),
                        img,
                        egui::TextureOptions::LINEAR,
                    ));
                    self.pdf_rendered_page = Some(idx);
                    self.pdf_text_mode = false;
                } else {
                    self.pdf_text_mode = true;
                }
                self.doc = Some(Ok(doc));
            }
            Err(e) => {
                self.doc = Some(Err(e));
            }
        }
    }

    pub(crate) fn apply_pdf_page(
        &mut self,
        ctx: &egui::Context,
        file_id: &str,
        page_index: usize,
        result: Result<egui::ColorImage>,
    ) {
        let matches = self
            .doc
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .is_some_and(|d| d.file_id == file_id);
        if !matches || self.page_index != page_index {
            return;
        }
        self.pdf_render_loading = false;
        match result {
            Ok(img) => {
                self.pdf_render_error = None;
                self.pdf_rendered_page = Some(page_index);
                self.pdf_texture = Some(ctx.load_texture(
                    format!("pdf-page-{file_id}-{page_index}"),
                    img,
                    egui::TextureOptions::LINEAR,
                ));
            }
            Err(e) => {
                self.pdf_render_error = Some(e);
                self.pdf_text_mode = true;
            }
        }
    }

    /// Renders the paginated document preview. Returns an optional PDF page
    /// render request when the examiner switches to an unrendered PDF page.
    pub(crate) fn show(&mut self, ui: &mut egui::Ui) -> (Option<PdfPageRenderRequest>, bool) {
        let mut pdf_req = None;
        let mut open_hex = false;

        if self.loading {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Parsing document preview on worker thread...");
            });
            return (None, false);
        }

        let Some(doc_res) = &self.doc else {
            return (None, false);
        };

        let doc = match doc_res {
            Ok(d) => d.clone(),
            Err(err) => {
                ui.colored_label(egui::Color32::LIGHT_RED, err);
                if ui.button("Open Hex").clicked() {
                    open_hex = true;
                }
                return (None, open_hex);
            }
        };

        // Top toolbar: format badge, metadata toggle, search, PDF mode/zoom
        ui.horizontal_wrapped(|ui| {
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(7, 2))
                .corner_radius(4)
                .fill(theme::SELECTED)
                .stroke((1., theme::ACCENT))
                .show(ui, |ui| {
                    ui.small(egui::RichText::new(doc.kind.label()).strong());
                });

            if !doc.metadata.is_empty()
                && ui
                    .selectable_label(self.show_metadata, "Properties")
                    .clicked()
            {
                self.show_metadata = !self.show_metadata;
            }

            if doc.kind == OfficeKind::Pdf && doc.pdf_raster_available {
                ui.separator();
                if ui
                    .selectable_label(!self.pdf_text_mode, "Page view")
                    .clicked()
                {
                    self.pdf_text_mode = false;
                }
                if ui.selectable_label(self.pdf_text_mode, "Text").clicked() {
                    self.pdf_text_mode = true;
                }
                if !self.pdf_text_mode {
                    if ui.small_button("-").clicked() {
                        self.pdf_zoom = (self.pdf_zoom - 0.15).clamp(0.4, 2.5);
                    }
                    ui.small(format!("{}%", (self.pdf_zoom * 100.0).round() as i32));
                    if ui.small_button("+").clicked() {
                        self.pdf_zoom = (self.pdf_zoom + 0.15).clamp(0.4, 2.5);
                    }
                    if ui.small_button("Fit").clicked() {
                        self.pdf_zoom = 1.0;
                    }
                }
            }

            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.search_query)
                    .hint_text("Find in document...")
                    .desired_width(170.),
            );
            if !self.search_query.trim().is_empty() {
                let q = self.search_query.trim().to_ascii_lowercase();
                match &doc.content {
                    OfficeContent::Pages(pages) => {
                        let matching: Vec<usize> = pages
                            .iter()
                            .enumerate()
                            .filter(|(_, p)| page_contains(p, &q))
                            .map(|(i, _)| i)
                            .collect();
                        ui.small(format!(
                            "{} matching {}",
                            matching.len(),
                            doc.kind.unit_singular().to_ascii_lowercase()
                        ));
                        if !matching.is_empty() && ui.small_button("Next match").clicked() {
                            let next = matching
                                .iter()
                                .copied()
                                .find(|&i| i > self.page_index)
                                .unwrap_or(matching[0]);
                            self.page_index = next;
                            self.page_jump_text = (next + 1).to_string();
                        }
                    }
                    OfficeContent::Sheets(sheets) => {
                        if let Some(sheet) = sheets.get(self.sheet_index) {
                            let matching_rows: Vec<usize> = sheet
                                .rows
                                .iter()
                                .enumerate()
                                .filter(|(_, r)| {
                                    r.iter().any(|c| c.to_ascii_lowercase().contains(&q))
                                })
                                .map(|(i, _)| i)
                                .collect();
                            ui.small(format!("{} matching rows", matching_rows.len()));
                            if !matching_rows.is_empty() && ui.small_button("Next match").clicked()
                            {
                                let cur_start = self.sheet_page * ROWS_PER_PAGE;
                                let next_row = matching_rows
                                    .iter()
                                    .copied()
                                    .find(|&r| r >= cur_start + ROWS_PER_PAGE)
                                    .unwrap_or(matching_rows[0]);
                                self.sheet_page = next_row / ROWS_PER_PAGE;
                                self.page_jump_text = (self.sheet_page + 1).to_string();
                            }
                        }
                    }
                }
            }
        });

        if let Some(notice) = &doc.notice {
            ui.small(egui::RichText::new(notice).weak());
        }

        if self.show_metadata && !doc.metadata.is_empty() {
            egui::Frame::new()
                .inner_margin(8)
                .corner_radius(5)
                .fill(theme::SURFACE)
                .stroke((1., theme::BORDER))
                .show(ui, |ui| {
                    egui::Grid::new(("office-meta-grid", &doc.file_id))
                        .num_columns(2)
                        .spacing([12., 3.])
                        .show(ui, |ui| {
                            for (k, v) in &doc.metadata {
                                ui.strong(k);
                                ui.add(egui::Label::new(v).wrap());
                                ui.end_row();
                            }
                        });
                });
        }

        ui.separator();

        match &doc.content {
            OfficeContent::Pages(pages) => {
                let total_pages = pages.len().max(1);
                self.page_index = self.page_index.min(total_pages - 1);
                let unit = doc.kind.unit_singular();

                // Pagination bar
                ui.horizontal_wrapped(|ui| {
                    let prev_enabled = self.page_index > 0;
                    let next_enabled = self.page_index + 1 < total_pages;
                    if ui.add_enabled(prev_enabled, egui::Button::new("|<")).clicked() {
                        self.page_index = 0;
                        self.page_jump_text = "1".into();
                    }
                    if ui
                        .add_enabled(prev_enabled, egui::Button::new("< Prev"))
                        .clicked()
                    {
                        self.page_index -= 1;
                        self.page_jump_text = (self.page_index + 1).to_string();
                    }
                    ui.label(unit);
                    let jump_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.page_jump_text)
                            .desired_width(44.),
                    );
                    if jump_resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                        && let Ok(n) = self.page_jump_text.trim().parse::<usize>()
                        && n >= 1
                        && n <= total_pages
                    {
                        self.page_index = n - 1;
                    }
                    ui.label(format!("of {total_pages}"));
                    if ui
                        .add_enabled(next_enabled, egui::Button::new("Next >"))
                        .clicked()
                    {
                        self.page_index += 1;
                        self.page_jump_text = (self.page_index + 1).to_string();
                    }
                    if ui.add_enabled(next_enabled, egui::Button::new(">|")).clicked() {
                        self.page_index = total_pages - 1;
                        self.page_jump_text = total_pages.to_string();
                    }
                    if let Some(page) = pages.get(self.page_index)
                        && !page.label.is_empty()
                    {
                        ui.weak(format!("· {}", page.label));
                    }
                });
                ui.add_space(4.);

                // Trigger on-demand PDF page rasterization when needed
                if doc.kind == OfficeKind::Pdf
                    && doc.pdf_raster_available
                    && !self.pdf_text_mode
                    && self.pdf_rendered_page != Some(self.page_index)
                    && !self.pdf_render_loading
                    && self.pdf_render_error.is_none()
                    && let Some(pdf_bytes) = doc.pdf_bytes.clone()
                {
                    self.pdf_render_loading = true;
                    self.pdf_texture = None;
                    pdf_req = Some(PdfPageRenderRequest {
                        file_id: doc.file_id.clone(),
                        request_id: self.request_id,
                        page_index: self.page_index,
                        pdf_bytes,
                    });
                }

                egui::ScrollArea::both()
                    .id_salt(("office-page-scroll", &doc.file_id, self.page_index, self.pdf_text_mode))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if doc.kind == OfficeKind::Pdf
                            && doc.pdf_raster_available
                            && !self.pdf_text_mode
                        {
                            if self.pdf_render_loading {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(format!(
                                        "Rendering page {} of {total_pages}...",
                                        self.page_index + 1
                                    ));
                                });
                            } else if let Some(tex) = &self.pdf_texture {
                                let size = tex.resolution_vec2();
                                let avail_w = (ui.available_width() - 16.).max(200.);
                                let fit_scale = (avail_w / size.x.max(1.0)).min(1.0);
                                let draw_size = size * fit_scale * self.pdf_zoom;
                                ui.image(egui::load::SizedTexture::new(tex.id(), draw_size));
                            } else if let Some(err) = &self.pdf_render_error {
                                ui.colored_label(ui.visuals().warn_fg_color, err);
                                if ui.button("Switch to extracted text").clicked() {
                                    self.pdf_text_mode = true;
                                }
                            }
                            return;
                        }

                        if let Some(page) = pages.get(self.page_index) {
                            render_page_blocks(ui, &doc.file_id, self.page_index, page, &self.search_query);
                        }
                    });
            }
            OfficeContent::Sheets(sheets) => {
                if sheets.is_empty() {
                    ui.weak("Workbook contains no readable worksheets.");
                    return (None, false);
                }
                self.sheet_index = self.sheet_index.min(sheets.len() - 1);

                // Sheet tab selector
                ui.horizontal_wrapped(|ui| {
                    ui.weak("Sheets:");
                    for (idx, sheet) in sheets.iter().enumerate() {
                        if ui
                            .selectable_label(
                                self.sheet_index == idx,
                                format!("{} ({})", sheet.name, sheet.rows.len()),
                            )
                            .clicked()
                        {
                            self.sheet_index = idx;
                            self.sheet_page = 0;
                            self.page_jump_text = "1".into();
                        }
                    }
                });

                let sheet = &sheets[self.sheet_index];
                let total_rows = sheet.rows.len();
                let total_pages = total_rows.div_ceil(ROWS_PER_PAGE).max(1);
                self.sheet_page = self.sheet_page.min(total_pages - 1);
                let start_row = self.sheet_page * ROWS_PER_PAGE;
                let end_row = (start_row + ROWS_PER_PAGE).min(total_rows);

                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(self.sheet_page > 0, egui::Button::new("< Prev"))
                        .clicked()
                    {
                        self.sheet_page -= 1;
                        self.page_jump_text = (self.sheet_page + 1).to_string();
                    }
                    ui.label(format!("Page {} of {total_pages}", self.sheet_page + 1));
                    if ui
                        .add_enabled(self.sheet_page + 1 < total_pages, egui::Button::new("Next >"))
                        .clicked()
                    {
                        self.sheet_page += 1;
                        self.page_jump_text = (self.sheet_page + 1).to_string();
                    }
                    if total_rows > 0 {
                        ui.weak(format!(
                            "· Rows {} to {} of {total_rows}{}",
                            start_row + 1,
                            end_row,
                            if sheet.truncated { " (capped)" } else { "" }
                        ));
                    }
                });
                ui.add_space(4.);

                if total_rows == 0 {
                    ui.weak("This worksheet is empty.");
                } else {
                    let max_cols = sheet.rows[start_row..end_row]
                        .iter()
                        .map(Vec::len)
                        .max()
                        .unwrap_or(1)
                        .min(MAX_SHEET_COLS);
                    let q = self.search_query.trim().to_ascii_lowercase();
                    egui::ScrollArea::both()
                        .id_salt(("office-sheet-scroll", &doc.file_id, self.sheet_index, self.sheet_page))
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            egui::Grid::new(("office-sheet-grid", &doc.file_id, self.sheet_index, self.sheet_page))
                                .striped(true)
                                .spacing([10., 4.])
                                .show(ui, |ui| {
                                    // Column header row (A, B, C...)
                                    ui.strong("#");
                                    for c in 0..max_cols {
                                        ui.strong(col_letters(c));
                                    }
                                    ui.end_row();
                                    for (offset, row) in sheet.rows[start_row..end_row].iter().enumerate() {
                                        let row_num = start_row + offset + 1;
                                        ui.weak(row_num.to_string());
                                        for c in 0..max_cols {
                                            let val = row.get(c).map(String::as_str).unwrap_or("");
                                            if !q.is_empty() && val.to_ascii_lowercase().contains(&q) {
                                                ui.colored_label(theme::ACCENT, val);
                                            } else {
                                                ui.label(val);
                                            }
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
            }
        }

        (pdf_req, open_hex)
    }
}

fn page_contains(page: &DocumentPage, needle_lower: &str) -> bool {
    page.blocks.iter().any(|b| match b {
        ContentBlock::Heading(_, s) | ContentBlock::Paragraph(s) | ContentBlock::Notes(s) => {
            s.to_ascii_lowercase().contains(needle_lower)
        }
        ContentBlock::Table(rows) => rows
            .iter()
            .any(|r| r.iter().any(|c| c.to_ascii_lowercase().contains(needle_lower))),
    })
}

fn render_page_blocks(
    ui: &mut egui::Ui,
    file_id: &str,
    page_idx: usize,
    page: &DocumentPage,
    search_query: &str,
) {
    let q = search_query.trim().to_ascii_lowercase();
    egui::Frame::new()
        .inner_margin(14)
        .corner_radius(6)
        .fill(theme::SURFACE)
        .stroke((1., theme::BORDER))
        .show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 8.).max(220.));
            if page.blocks.is_empty() {
                ui.weak("No extractable text on this page.");
                return;
            }
            for (b_idx, block) in page.blocks.iter().enumerate() {
                match block {
                    ContentBlock::Heading(level, text) => {
                        let size = match level {
                            1 => 18.0,
                            2 => 15.5,
                            _ => 13.5,
                        };
                        let mut rt = egui::RichText::new(text).strong().size(size);
                        if !q.is_empty() && text.to_ascii_lowercase().contains(&q) {
                            rt = rt.color(theme::ACCENT);
                        }
                        ui.add(egui::Label::new(rt).wrap());
                        ui.add_space(4.);
                    }
                    ContentBlock::Paragraph(text) => {
                        let rt = if !q.is_empty() && text.to_ascii_lowercase().contains(&q) {
                            egui::RichText::new(text).color(theme::ACCENT)
                        } else {
                            egui::RichText::new(text)
                        };
                        ui.add(egui::Label::new(rt).wrap());
                        ui.add_space(4.);
                    }
                    ContentBlock::Notes(text) => {
                        ui.add_space(6.);
                        ui.separator();
                        ui.small(egui::RichText::new("Speaker notes").strong().weak());
                        ui.add(egui::Label::new(egui::RichText::new(text).weak()).wrap());
                    }
                    ContentBlock::Table(rows) => {
                        if rows.is_empty() {
                            continue;
                        }
                        ui.add_space(4.);
                        let max_cols = rows.iter().map(Vec::len).max().unwrap_or(1).min(24);
                        egui::Frame::new()
                            .inner_margin(6)
                            .corner_radius(4)
                            .fill(theme::SUBTLE)
                            .stroke((1., theme::BORDER))
                            .show(ui, |ui| {
                                egui::Grid::new(("doc-tbl", file_id, page_idx, b_idx))
                                    .striped(true)
                                    .min_col_width(88.)
                                    .spacing([12., 4.])
                                    .show(ui, |ui| {
                                        for (r_idx, row) in rows.iter().enumerate() {
                                            for c in 0..max_cols {
                                                let cell =
                                                    row.get(c).map(String::as_str).unwrap_or("");
                                                let rt = if r_idx == 0 {
                                                    egui::RichText::new(cell).strong()
                                                } else if !q.is_empty()
                                                    && cell.to_ascii_lowercase().contains(&q)
                                                {
                                                    egui::RichText::new(cell).color(theme::ACCENT)
                                                } else {
                                                    egui::RichText::new(cell)
                                                };
                                                ui.add(egui::Label::new(rt).wrap());
                                            }
                                            ui.end_row();
                                        }
                                    });
                            });
                        ui.add_space(6.);
                    }
                }
            }
        });
}

fn col_letters(mut idx: usize) -> String {
    let mut out = Vec::new();
    loop {
        out.push((b'A' + (idx % 26) as u8) as char);
        if idx < 26 {
            break;
        }
        idx = idx / 26 - 1;
    }
    out.into_iter().rev().collect()
}

// ===========================================================================
// ZIP / XML Helper
// ===========================================================================

fn read_zip_xml(archive: &mut ZipArchive<Cursor<&[u8]>>, name: &str) -> Option<String> {
    let mut entry = archive.by_name(name).ok()?;
    let mut buf = Vec::new();
    entry
        .by_ref()
        .take(MAX_XML_ENTRY_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_ooxml_core_metadata(archive: &mut ZipArchive<Cursor<&[u8]>>) -> Vec<(String, String)> {
    let Some(xml) = read_zip_xml(archive, "docProps/core.xml") else {
        return Vec::new();
    };
    let Ok(doc) = roxmltree::Document::parse(&xml) else {
        return Vec::new();
    };
    let mut meta = Vec::new();
    for (tag, label) in [
        ("title", "Title"),
        ("subject", "Subject"),
        ("creator", "Author"),
        ("lastModifiedBy", "Last modified by"),
        ("created", "Created"),
        ("modified", "Modified"),
    ] {
        if let Some(node) = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == tag)
            && let Some(text) = node.text().map(str::trim).filter(|s| !s.is_empty())
        {
            meta.push((label.into(), text.into()));
        }
    }
    meta
}

fn parse_odf_metadata(archive: &mut ZipArchive<Cursor<&[u8]>>) -> Vec<(String, String)> {
    let Some(xml) = read_zip_xml(archive, "meta.xml") else {
        return Vec::new();
    };
    let Ok(doc) = roxmltree::Document::parse(&xml) else {
        return Vec::new();
    };
    let mut meta = Vec::new();
    for (tag, label) in [
        ("title", "Title"),
        ("subject", "Subject"),
        ("initial-creator", "Initial creator"),
        ("creator", "Author"),
        ("creation-date", "Created"),
        ("date", "Modified"),
        ("generator", "Generator"),
    ] {
        if let Some(node) = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == tag)
            && let Some(text) = node.text().map(str::trim).filter(|s| !s.is_empty())
        {
            meta.push((label.into(), text.into()));
        }
    }
    meta
}

fn auto_paginate(blocks: Vec<ContentBlock>, unit: &str) -> Vec<DocumentPage> {
    if blocks.is_empty() {
        return vec![DocumentPage {
            label: format!("{unit} 1"),
            blocks: Vec::new(),
        }];
    }
    let mut pages = Vec::new();
    for (i, chunk) in blocks.chunks(MAX_BLOCKS_PER_AUTO_PAGE).take(MAX_PAGES).enumerate() {
        pages.push(DocumentPage {
            label: format!("{unit} {}", i + 1),
            blocks: chunk.to_vec(),
        });
    }
    pages
}

// ===========================================================================
// DOCX Parser
// ===========================================================================

fn parse_docx(file_id: String, bytes: &[u8]) -> Result<OfficeDocument> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("Invalid DOCX archive: {e}"))?;
    let mut metadata = parse_ooxml_core_metadata(&mut archive);
    let xml = read_zip_xml(&mut archive, "word/document.xml")
        .ok_or_else(|| "DOCX archive is missing word/document.xml".to_owned())?;
    let doc = roxmltree::Document::parse(&xml)
        .map_err(|e| format!("Invalid word/document.xml: {e}"))?;

    let mut pages: Vec<DocumentPage> = Vec::new();
    let mut current: Vec<ContentBlock> = Vec::new();
    let mut saw_explicit_break = false;

    let body = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "body");

    if let Some(body) = body {
        for child in body.children().filter(|n| n.is_element()) {
            match child.tag_name().name() {
                "p" => {
                    let mut text = String::new();
                    let mut heading_level: Option<u8> = None;
                    let mut page_break_before = false;
                    let mut page_break_after = false;

                    for desc in child.descendants().filter(|n| n.is_element()) {
                        match desc.tag_name().name() {
                            "pStyle" => {
                                if let Some(val) = desc
                                    .attributes()
                                    .find(|a| a.name() == "val")
                                    .map(|a| a.value())
                                {
                                    let low = val.to_ascii_lowercase();
                                    if let Some(rest) = low.strip_prefix("heading") {
                                        heading_level = rest.trim().parse::<u8>().ok().or(Some(1));
                                    } else if low == "title" {
                                        heading_level = Some(1);
                                    } else if low == "subtitle" {
                                        heading_level = Some(2);
                                    }
                                }
                            }
                            "pageBreakBefore" => page_break_before = true,
                            "lastRenderedPageBreak" => {
                                if text.trim().is_empty() {
                                    page_break_before = true;
                                } else {
                                    page_break_after = true;
                                }
                            }
                            "br" => {
                                let is_page = desc
                                    .attributes()
                                    .find(|a| a.name() == "type")
                                    .is_some_and(|a| a.value().eq_ignore_ascii_case("page"));
                                if is_page {
                                    if text.trim().is_empty() {
                                        page_break_before = true;
                                    } else {
                                        page_break_after = true;
                                    }
                                } else {
                                    text.push('\n');
                                }
                            }
                            "tab" => text.push('\t'),
                            "t" => {
                                if let Some(t) = desc.text() {
                                    text.push_str(t);
                                }
                            }
                            _ => {}
                        }
                    }

                    if page_break_before && !current.is_empty() {
                        saw_explicit_break = true;
                        let idx = pages.len() + 1;
                        pages.push(DocumentPage {
                            label: format!("Page {idx}"),
                            blocks: std::mem::take(&mut current),
                        });
                    }
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        if let Some(lvl) = heading_level {
                            current.push(ContentBlock::Heading(lvl, trimmed.to_owned()));
                        } else {
                            current.push(ContentBlock::Paragraph(trimmed.to_owned()));
                        }
                    }
                    if page_break_after && !current.is_empty() {
                        saw_explicit_break = true;
                        let idx = pages.len() + 1;
                        pages.push(DocumentPage {
                            label: format!("Page {idx}"),
                            blocks: std::mem::take(&mut current),
                        });
                    }
                }
                "tbl" => {
                    let mut rows = Vec::new();
                    for tr in child
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "tr")
                    {
                        let mut cells = Vec::new();
                        for tc in tr
                            .children()
                            .filter(|n| n.is_element() && n.tag_name().name() == "tc")
                        {
                            let mut cell_text = String::new();
                            for p in tc
                                .descendants()
                                .filter(|n| n.is_element() && n.tag_name().name() == "p")
                            {
                                if !cell_text.is_empty() {
                                    cell_text.push('\n');
                                }
                                for t in p
                                    .descendants()
                                    .filter(|n| n.is_element() && n.tag_name().name() == "t")
                                {
                                    if let Some(s) = t.text() {
                                        cell_text.push_str(s);
                                    }
                                }
                            }
                            cells.push(cell_text.trim().to_owned());
                        }
                        if !cells.is_empty() {
                            rows.push(cells);
                        }
                    }
                    if !rows.is_empty() {
                        current.push(ContentBlock::Table(rows));
                    }
                }
                _ => {}
            }
        }
    }

    let pages = if saw_explicit_break {
        if !current.is_empty() || pages.is_empty() {
            let idx = pages.len() + 1;
            pages.push(DocumentPage {
                label: format!("Page {idx}"),
                blocks: current,
            });
        }
        pages.truncate(MAX_PAGES);
        pages
    } else {
        auto_paginate(current, "Page")
    };

    metadata.push(("Pages".into(), pages.len().to_string()));
    Ok(OfficeDocument {
        file_id,
        kind: OfficeKind::Docx,
        metadata,
        notice: None,
        content: OfficeContent::Pages(pages),
        pdf_bytes: None,
        pdf_raster_available: false,
        initial_pdf_page: None,
    })
}

// ===========================================================================
// XLSX Parser
// ===========================================================================

fn parse_xlsx(file_id: String, bytes: &[u8]) -> Result<OfficeDocument> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("Invalid XLSX archive: {e}"))?;
    let mut metadata = parse_ooxml_core_metadata(&mut archive);

    // 1. Shared strings table
    let mut shared_strings = Vec::new();
    if let Some(ss_xml) = read_zip_xml(&mut archive, "xl/sharedStrings.xml")
        && let Ok(doc) = roxmltree::Document::parse(&ss_xml)
    {
        for si in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "si")
        {
            let mut s = String::new();
            for t in si
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "t")
            {
                if let Some(txt) = t.text() {
                    s.push_str(txt);
                }
            }
            shared_strings.push(s);
        }
    }

    // 2. Map sheet names to target paths via workbook.xml + workbook.xml.rels
    let mut rel_targets: HashMap<String, String> = HashMap::new();
    if let Some(rels_xml) = read_zip_xml(&mut archive, "xl/_rels/workbook.xml.rels")
        && let Ok(doc) = roxmltree::Document::parse(&rels_xml)
    {
        for rel in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Relationship")
        {
            if let (Some(id), Some(target)) = (rel.attribute("Id"), rel.attribute("Target")) {
                let norm = if target.starts_with('/') {
                    target.trim_start_matches('/').to_owned()
                } else if target.starts_with("xl/") {
                    target.to_owned()
                } else {
                    format!("xl/{target}")
                };
                rel_targets.insert(id.to_owned(), norm);
            }
        }
    }

    let mut sheet_entries: Vec<(String, String)> = Vec::new();
    if let Some(wb_xml) = read_zip_xml(&mut archive, "xl/workbook.xml")
        && let Ok(doc) = roxmltree::Document::parse(&wb_xml)
    {
        for sheet in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "sheet")
        {
            let name = sheet.attribute("name").unwrap_or("Sheet").to_owned();
            let rid = sheet
                .attributes()
                .find(|a| a.name() == "id")
                .map(|a| a.value());
            if let Some(rid) = rid
                && let Some(target) = rel_targets.get(rid)
            {
                sheet_entries.push((name, target.clone()));
            }
        }
    }

    if sheet_entries.is_empty() {
        let mut fallback: Vec<(usize, String)> = Vec::new();
        for i in 0..archive.len() {
            if let Ok(entry) = archive.by_index(i)
                && let Ok(name) = entry.name()
            {
                let n = name.into_owned();
                if n.starts_with("xl/worksheets/sheet") && n.ends_with(".xml") {
                    let num = n
                        .trim_start_matches("xl/worksheets/sheet")
                        .trim_end_matches(".xml")
                        .parse::<usize>()
                        .unwrap_or(9999);
                    fallback.push((num, n));
                }
            }
        }
        fallback.sort_by_key(|(num, _)| *num);
        for (idx, path) in fallback {
            sheet_entries.push((format!("Sheet{idx}"), path));
        }
    }

    let mut sheets = Vec::new();
    for (sheet_name, path) in sheet_entries {
        let Some(xml) = read_zip_xml(&mut archive, &path) else {
            continue;
        };
        let Ok(doc) = roxmltree::Document::parse(&xml) else {
            continue;
        };
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut truncated = false;
        for row_node in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "row")
        {
            if rows.len() >= MAX_SHEET_ROWS {
                truncated = true;
                break;
            }
            let mut row_vals: Vec<String> = Vec::new();
            for cell in row_node
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "c")
            {
                let col_idx = cell
                    .attribute("r")
                    .and_then(parse_cell_col)
                    .unwrap_or(row_vals.len());
                if col_idx >= MAX_SHEET_COLS {
                    continue;
                }
                if row_vals.len() <= col_idx {
                    row_vals.resize(col_idx + 1, String::new());
                }
                let cell_type = cell.attribute("t").unwrap_or("");
                let val = match cell_type {
                    "s" => cell
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "v")
                        .and_then(|n| n.text())
                        .and_then(|t| t.trim().parse::<usize>().ok())
                        .and_then(|idx| shared_strings.get(idx))
                        .cloned()
                        .unwrap_or_default(),
                    "inlineStr" => {
                        let mut s = String::new();
                        for t in cell
                            .descendants()
                            .filter(|n| n.is_element() && n.tag_name().name() == "t")
                        {
                            if let Some(txt) = t.text() {
                                s.push_str(txt);
                            }
                        }
                        s
                    }
                    "b" => match cell
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "v")
                        .and_then(|n| n.text())
                        .map(str::trim)
                    {
                        Some("1") => "TRUE".into(),
                        Some("0") => "FALSE".into(),
                        _ => String::new(),
                    },
                    _ => cell
                        .children()
                        .find(|n| n.is_element() && n.tag_name().name() == "v")
                        .and_then(|n| n.text())
                        .map(|s| s.trim().to_owned())
                        .unwrap_or_default(),
                };
                row_vals[col_idx] = val;
            }
            rows.push(row_vals);
        }
        sheets.push(SpreadsheetSheet {
            name: sheet_name,
            rows,
            truncated,
        });
    }

    metadata.push(("Worksheets".into(), sheets.len().to_string()));
    Ok(OfficeDocument {
        file_id,
        kind: OfficeKind::Xlsx,
        metadata,
        notice: None,
        content: OfficeContent::Sheets(sheets),
        pdf_bytes: None,
        pdf_raster_available: false,
        initial_pdf_page: None,
    })
}

fn parse_cell_col(cell_ref: &str) -> Option<usize> {
    let mut col = 0usize;
    let mut seen = false;
    for b in cell_ref.bytes() {
        if b.is_ascii_alphabetic() {
            seen = true;
            col = col
                .checked_mul(26)?
                .checked_add((b.to_ascii_uppercase() - b'A') as usize + 1)?;
        } else {
            break;
        }
    }
    seen.then(|| col - 1)
}

// ===========================================================================
// PPTX Parser
// ===========================================================================

fn parse_pptx(file_id: String, bytes: &[u8]) -> Result<OfficeDocument> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("Invalid PPTX archive: {e}"))?;
    let mut metadata = parse_ooxml_core_metadata(&mut archive);

    let mut slide_paths: Vec<(usize, String)> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index(i)
            && let Ok(name) = entry.name()
        {
            let n = name.into_owned();
            if n.starts_with("ppt/slides/slide") && n.ends_with(".xml") {
                if let Ok(num) = n
                    .trim_start_matches("ppt/slides/slide")
                    .trim_end_matches(".xml")
                    .parse::<usize>()
                {
                    slide_paths.push((num, n));
                }
            }
        }
    }
    slide_paths.sort_by_key(|(num, _)| *num);

    let mut pages = Vec::new();
    for (num, path) in slide_paths.into_iter().take(MAX_PAGES) {
        let Some(xml) = read_zip_xml(&mut archive, &path) else {
            continue;
        };
        let Ok(doc) = roxmltree::Document::parse(&xml) else {
            continue;
        };
        let mut blocks = Vec::new();
        let mut first_para = true;
        for p in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "p")
        {
            let mut text = String::new();
            for t in p
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "t")
            {
                if let Some(s) = t.text() {
                    text.push_str(s);
                }
            }
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if first_para {
                    blocks.push(ContentBlock::Heading(1, trimmed.to_owned()));
                    first_para = false;
                } else {
                    blocks.push(ContentBlock::Paragraph(trimmed.to_owned()));
                }
            }
        }

        // Speaker notes (ppt/notesSlides/notesSlideN.xml)
        let notes_path = format!("ppt/notesSlides/notesSlide{num}.xml");
        if let Some(notes_xml) = read_zip_xml(&mut archive, &notes_path)
            && let Ok(ndoc) = roxmltree::Document::parse(&notes_xml)
        {
            let mut notes = String::new();
            for p in ndoc
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "p")
            {
                let mut line = String::new();
                for t in p
                    .descendants()
                    .filter(|n| n.is_element() && n.tag_name().name() == "t")
                {
                    if let Some(s) = t.text() {
                        line.push_str(s);
                    }
                }
                let lt = line.trim();
                if !lt.is_empty() && lt != num.to_string() {
                    if !notes.is_empty() {
                        notes.push('\n');
                    }
                    notes.push_str(lt);
                }
            }
            if !notes.is_empty() {
                blocks.push(ContentBlock::Notes(notes));
            }
        }

        pages.push(DocumentPage {
            label: format!("Slide {num}"),
            blocks,
        });
    }

    if pages.is_empty() {
        pages.push(DocumentPage {
            label: "Slide 1".into(),
            blocks: Vec::new(),
        });
    }
    metadata.push(("Slides".into(), pages.len().to_string()));
    Ok(OfficeDocument {
        file_id,
        kind: OfficeKind::Pptx,
        metadata,
        notice: None,
        content: OfficeContent::Pages(pages),
        pdf_bytes: None,
        pdf_raster_available: false,
        initial_pdf_page: None,
    })
}

// ===========================================================================
// OpenDocument (ODT / ODS / ODP)
// ===========================================================================

fn collect_odf_text(node: roxmltree::Node<'_, '_>) -> String {
    let mut out = String::new();
    for desc in node.descendants() {
        if desc.is_text() {
            if let Some(t) = desc.text() {
                out.push_str(t);
            }
        } else if desc.is_element() {
            match desc.tag_name().name() {
                "tab" => out.push('\t'),
                "line-break" => out.push('\n'),
                "s" => {
                    let count = desc
                        .attributes()
                        .find(|a| a.name() == "c")
                        .and_then(|a| a.value().parse::<usize>().ok())
                        .unwrap_or(1)
                        .min(32);
                    for _ in 0..count {
                        out.push(' ');
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn parse_odt(file_id: String, bytes: &[u8]) -> Result<OfficeDocument> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("Invalid ODT archive: {e}"))?;
    let mut metadata = parse_odf_metadata(&mut archive);
    let xml = read_zip_xml(&mut archive, "content.xml")
        .ok_or_else(|| "ODT archive is missing content.xml".to_owned())?;
    let doc = roxmltree::Document::parse(&xml).map_err(|e| format!("Invalid content.xml: {e}"))?;
    let mut blocks = Vec::new();
    if let Some(body) = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "text")
    {
        for child in body.children().filter(|n| n.is_element()) {
            match child.tag_name().name() {
                "h" => {
                    let lvl = child
                        .attributes()
                        .find(|a| a.name() == "outline-level")
                        .and_then(|a| a.value().parse::<u8>().ok())
                        .unwrap_or(1);
                    let txt = collect_odf_text(child);
                    if !txt.trim().is_empty() {
                        blocks.push(ContentBlock::Heading(lvl, txt.trim().to_owned()));
                    }
                }
                "p" => {
                    let txt = collect_odf_text(child);
                    if !txt.trim().is_empty() {
                        blocks.push(ContentBlock::Paragraph(txt.trim().to_owned()));
                    }
                }
                "table" => {
                    let rows = extract_odf_table_rows(child, MAX_SHEET_ROWS).0;
                    if !rows.is_empty() {
                        blocks.push(ContentBlock::Table(rows));
                    }
                }
                _ => {}
            }
        }
    }
    let pages = auto_paginate(blocks, "Page");
    metadata.push(("Pages".into(), pages.len().to_string()));
    Ok(OfficeDocument {
        file_id,
        kind: OfficeKind::Odt,
        metadata,
        notice: None,
        content: OfficeContent::Pages(pages),
        pdf_bytes: None,
        pdf_raster_available: false,
        initial_pdf_page: None,
    })
}

fn extract_odf_table_rows(
    table: roxmltree::Node<'_, '_>,
    max_rows: usize,
) -> (Vec<Vec<String>>, bool) {
    let mut rows = Vec::new();
    let mut truncated = false;
    for tr in table
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "table-row")
    {
        if rows.len() >= max_rows {
            truncated = true;
            break;
        }
        let mut cells = Vec::new();
        for tc in tr
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "table-cell")
        {
            let repeat = tc
                .attributes()
                .find(|a| a.name() == "number-columns-repeated")
                .and_then(|a| a.value().parse::<usize>().ok())
                .unwrap_or(1)
                .min(MAX_SHEET_COLS.saturating_sub(cells.len()));
            let txt = collect_odf_text(tc).trim().to_owned();
            // Avoid expanding trailing empty repeated cells across 1024 columns
            if txt.is_empty() && repeat > 8 {
                break;
            }
            for _ in 0..repeat {
                if cells.len() >= MAX_SHEET_COLS {
                    break;
                }
                cells.push(txt.clone());
            }
        }
        if cells.iter().any(|c| !c.is_empty()) {
            rows.push(cells);
        }
    }
    (rows, truncated)
}

fn parse_ods(file_id: String, bytes: &[u8]) -> Result<OfficeDocument> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("Invalid ODS archive: {e}"))?;
    let mut metadata = parse_odf_metadata(&mut archive);
    let xml = read_zip_xml(&mut archive, "content.xml")
        .ok_or_else(|| "ODS archive is missing content.xml".to_owned())?;
    let doc = roxmltree::Document::parse(&xml).map_err(|e| format!("Invalid content.xml: {e}"))?;
    let mut sheets = Vec::new();
    for (idx, tbl) in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "table")
        .enumerate()
    {
        let name = tbl
            .attributes()
            .find(|a| a.name() == "name")
            .map(|a| a.value().to_owned())
            .unwrap_or_else(|| format!("Sheet{}", idx + 1));
        let (rows, truncated) = extract_odf_table_rows(tbl, MAX_SHEET_ROWS);
        sheets.push(SpreadsheetSheet {
            name,
            rows,
            truncated,
        });
    }
    metadata.push(("Worksheets".into(), sheets.len().to_string()));
    Ok(OfficeDocument {
        file_id,
        kind: OfficeKind::Ods,
        metadata,
        notice: None,
        content: OfficeContent::Sheets(sheets),
        pdf_bytes: None,
        pdf_raster_available: false,
        initial_pdf_page: None,
    })
}

fn parse_odp(file_id: String, bytes: &[u8]) -> Result<OfficeDocument> {
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("Invalid ODP archive: {e}"))?;
    let mut metadata = parse_odf_metadata(&mut archive);
    let xml = read_zip_xml(&mut archive, "content.xml")
        .ok_or_else(|| "ODP archive is missing content.xml".to_owned())?;
    let doc = roxmltree::Document::parse(&xml).map_err(|e| format!("Invalid content.xml: {e}"))?;
    let mut pages = Vec::new();
    for (idx, slide) in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "page")
        .take(MAX_PAGES)
        .enumerate()
    {
        let mut blocks = Vec::new();
        let mut first = true;
        for p in slide
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "p")
        {
            let txt = collect_odf_text(p);
            let trimmed = txt.trim();
            if !trimmed.is_empty() {
                if first {
                    blocks.push(ContentBlock::Heading(1, trimmed.to_owned()));
                    first = false;
                } else {
                    blocks.push(ContentBlock::Paragraph(trimmed.to_owned()));
                }
            }
        }
        let name = slide
            .attributes()
            .find(|a| a.name() == "name")
            .map(|a| a.value().to_owned())
            .unwrap_or_else(|| format!("Slide {}", idx + 1));
        pages.push(DocumentPage {
            label: name,
            blocks,
        });
    }
    if pages.is_empty() {
        pages.push(DocumentPage {
            label: "Slide 1".into(),
            blocks: Vec::new(),
        });
    }
    metadata.push(("Slides".into(), pages.len().to_string()));
    Ok(OfficeDocument {
        file_id,
        kind: OfficeKind::Odp,
        metadata,
        notice: None,
        content: OfficeContent::Pages(pages),
        pdf_bytes: None,
        pdf_raster_available: false,
        initial_pdf_page: None,
    })
}

// ===========================================================================
// RTF Parser
// ===========================================================================

fn parse_rtf(file_id: String, bytes: &[u8]) -> Result<OfficeDocument> {
    let text = decode_rtf(bytes);
    let mut blocks = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            blocks.push(ContentBlock::Paragraph(trimmed.to_owned()));
        }
    }
    let pages = auto_paginate(blocks, "Page");
    let metadata = vec![("Pages".into(), pages.len().to_string())];
    Ok(OfficeDocument {
        file_id,
        kind: OfficeKind::Rtf,
        metadata,
        notice: None,
        content: OfficeContent::Pages(pages),
        pdf_bytes: None,
        pdf_raster_available: false,
        initial_pdf_page: None,
    })
}

fn decode_rtf(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut skip_depth: Option<usize> = None;
    let mut uc_skip = 1usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'{' => {
                depth += 1;
                i += 1;
                // Check for ignorable destination `\*` or header tables
                if i + 1 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'*' {
                    if skip_depth.is_none() {
                        skip_depth = Some(depth);
                    }
                    i += 2;
                }
            }
            b'}' => {
                if skip_depth == Some(depth) {
                    skip_depth = None;
                }
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                let next = bytes[i];
                if next == b'\'' && i + 2 < bytes.len() {
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                    if let Ok(v) = u8::from_str_radix(hex, 16)
                        && skip_depth.is_none()
                    {
                        out.push(v as char);
                    }
                    i += 3;
                } else if matches!(next, b'\\' | b'{' | b'}') {
                    if skip_depth.is_none() {
                        out.push(next as char);
                    }
                    i += 1;
                } else if next == b'~' {
                    if skip_depth.is_none() {
                        out.push(' ');
                    }
                    i += 1;
                } else if next == b'\n' || next == b'\r' {
                    if skip_depth.is_none() {
                        out.push('\n');
                    }
                    i += 1;
                } else if next.is_ascii_alphabetic() {
                    let start = i;
                    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    let word = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
                    let num_start = i;
                    if i < bytes.len() && bytes[i] == b'-' {
                        i += 1;
                    }
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    let num: Option<i32> = std::str::from_utf8(&bytes[num_start..i])
                        .ok()
                        .filter(|s| !s.is_empty())
                        .and_then(|s| s.parse().ok());
                    if i < bytes.len() && bytes[i] == b' ' {
                        i += 1;
                    }
                    if matches!(
                        word,
                        "fonttbl"
                            | "colortbl"
                            | "stylesheet"
                            | "info"
                            | "pict"
                            | "object"
                            | "header"
                            | "footer"
                            | "listtable"
                            | "listoverridetable"
                    ) {
                        if skip_depth.is_none() {
                            skip_depth = Some(depth);
                        }
                    } else if skip_depth.is_none() {
                        match word {
                            "par" | "line" | "page" => out.push('\n'),
                            "tab" => out.push('\t'),
                            "uc" => {
                                if let Some(n) = num {
                                    uc_skip = n.max(0) as usize;
                                }
                            }
                            "u" => {
                                if let Some(n) = num {
                                    let cp = if n < 0 { (n + 65536) as u32 } else { n as u32 };
                                    if let Some(ch) = char::from_u32(cp) {
                                        out.push(ch);
                                    }
                                    i = (i + uc_skip).min(bytes.len());
                                }
                            }
                            _ => {}
                        }
                    }
                } else {
                    i += 1;
                }
            }
            b'\r' | b'\n' => {
                i += 1;
            }
            other => {
                if skip_depth.is_none() {
                    out.push(other as char);
                }
                i += 1;
            }
        }
    }
    out
}

// ===========================================================================
// Legacy Binary Office (.doc / .xls / .ppt) Fallback Text Extractor
// ===========================================================================

fn parse_legacy_office(
    file_id: String,
    kind: OfficeKind,
    bytes: &[u8],
) -> Result<OfficeDocument> {
    let is_ole = bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    let mut blocks = Vec::new();
    let mut utf16_runs = extract_utf16le_paragraphs(bytes);
    if utf16_runs.len() < 3 {
        utf16_runs.extend(extract_ascii_paragraphs(bytes));
    }
    let mut seen = std::collections::HashSet::new();
    for line in utf16_runs {
        if blocks.len() >= MAX_PAGES * MAX_BLOCKS_PER_AUTO_PAGE {
            break;
        }
        if seen.insert(line.clone()) {
            blocks.push(ContentBlock::Paragraph(line));
        }
    }
    let pages = auto_paginate(blocks, kind.unit_singular());
    let mut metadata = vec![
        (
            "Container".into(),
            if is_ole {
                "OLE2 / Compound Binary File".into()
            } else {
                "Legacy binary Office".into()
            },
        ),
        ("Pages".into(), pages.len().to_string()),
    ];
    metadata.push(("Size".into(), format!("{} bytes", bytes.len())));
    Ok(OfficeDocument {
        file_id,
        kind,
        metadata,
        notice: Some(
            "Legacy binary Office format: showing extracted text paragraphs. Use Hex or Extract for raw binary inspection."
                .into(),
        ),
        content: OfficeContent::Pages(pages),
        pdf_bytes: None,
        pdf_raster_available: false,
        initial_pdf_page: None,
    })
}

fn extract_utf16le_paragraphs(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let ch = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if (0x20..=0x7E).contains(&ch) || ch == 0x09 {
            cur.push(ch as u8 as char);
            i += 2;
        } else if ch == 0x0D || ch == 0x0A {
            if cur.trim().len() >= 8 {
                out.push(cur.trim().to_owned());
            }
            cur.clear();
            i += 2;
        } else {
            if cur.trim().len() >= 12 {
                out.push(cur.trim().to_owned());
            }
            cur.clear();
            i += 2;
        }
    }
    if cur.trim().len() >= 12 {
        out.push(cur.trim().to_owned());
    }
    out
}

fn extract_ascii_paragraphs(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) || b == b'\t' {
            cur.push(b as char);
        } else {
            if cur.trim().len() >= 14 && cur.chars().filter(|c| c.is_alphabetic()).count() >= 6 {
                out.push(cur.trim().to_owned());
            }
            cur.clear();
        }
    }
    if cur.trim().len() >= 14 {
        out.push(cur.trim().to_owned());
    }
    out
}

// ===========================================================================
// Pure-Rust PDF Parser (Per-Page Text + Metadata + Optional Page Rasterizer)
// ===========================================================================

struct PdfObject {
    dict: String,
    stream: Option<Vec<u8>>,
}

fn parse_pdf(file_id: String, bytes: Vec<u8>) -> Result<OfficeDocument> {
    let header_ok = bytes.windows(5).take(1024).any(|w| w == b"%PDF-");
    if !header_ok {
        return Err("File does not start with a valid %PDF- header".into());
    }

    let version = bytes
        .windows(8)
        .take(64)
        .find(|w| w.starts_with(b"%PDF-"))
        .map(|w| String::from_utf8_lossy(&w[5..8]).trim().to_owned())
        .unwrap_or_else(|| "1.x".into());

    let encrypted = bytes.windows(8).any(|w| w == b"/Encrypt");
    let objects = parse_pdf_objects(&bytes);
    let mut metadata = vec![("PDF version".into(), version)];
    if encrypted {
        metadata.push(("Encrypted".into(), "Yes".into()));
    }

    // Extract /Info metadata from objects containing Title/Author/Producer/Creator
    for obj in objects.values() {
        if obj.dict.contains("/Title")
            || obj.dict.contains("/Author")
            || obj.dict.contains("/Producer")
            || obj.dict.contains("/Creator")
        {
            for (key, label) in [
                ("/Title", "Title"),
                ("/Author", "Author"),
                ("/Subject", "Subject"),
                ("/Creator", "Creator"),
                ("/Producer", "Producer"),
                ("/CreationDate", "Created"),
                ("/ModDate", "Modified"),
            ] {
                if let Some(val) = extract_pdf_dict_string(&obj.dict, key)
                    && !val.trim().is_empty()
                    && !metadata.iter().any(|(k, _)| k == label)
                {
                    metadata.push((label.into(), val.trim().to_owned()));
                }
            }
        }
    }

    // Collect /Type /Page objects in document order (walking /Pages /Kids if available)
    let page_ids = collect_pdf_page_ids(&objects);
    let mut pages = Vec::new();
    for (idx, obj_id) in page_ids.iter().take(MAX_PAGES).enumerate() {
        let mut page_text = String::new();
        if let Some(page_obj) = objects.get(obj_id) {
            let content_refs = extract_pdf_content_refs(&page_obj.dict);
            for cref in content_refs {
                if let Some(cobj) = objects.get(&cref)
                    && let Some(raw) = &cobj.stream
                {
                    let decoded = decode_pdf_stream(&cobj.dict, raw);
                    let extracted = extract_pdf_text_from_stream(&decoded);
                    if !extracted.is_empty() {
                        if !page_text.is_empty() {
                            page_text.push('\n');
                        }
                        page_text.push_str(&extracted);
                    }
                }
            }
        }
        let blocks = text_to_blocks(&page_text);
        pages.push(DocumentPage {
            label: format!("Page {}", idx + 1),
            blocks,
        });
    }

    // Fallback: if page tree didn't yield pages (e.g. ObjStm-only PDF), scan streams
    if pages.is_empty() {
        for obj in objects.values() {
            if pages.len() >= MAX_PAGES {
                break;
            }
            if let Some(raw) = &obj.stream
                && !obj.dict.contains("/Subtype /Image")
                && !obj.dict.contains("/Subtype/Image")
            {
                let decoded = decode_pdf_stream(&obj.dict, raw);
                let extracted = extract_pdf_text_from_stream(&decoded);
                if !extracted.trim().is_empty() {
                    let idx = pages.len() + 1;
                    pages.push(DocumentPage {
                        label: format!("Page {idx}"),
                        blocks: text_to_blocks(&extracted),
                    });
                }
            }
        }
    }

    if pages.is_empty() {
        pages.push(DocumentPage {
            label: "Page 1".into(),
            blocks: Vec::new(),
        });
    }

    metadata.push(("Pages".into(), pages.len().to_string()));
    let pdf_raster_available = !encrypted && detect_pdf_rasterizer().is_some();
    let initial_pdf_page = if pdf_raster_available {
        render_pdf_page_image(&bytes, 0).ok().map(|img| (0, img))
    } else {
        None
    };

    let notice = if encrypted {
        Some(
            "PDF is encrypted: page content may be unreadable without decryption."
                .into(),
        )
    } else if !pdf_raster_available {
        Some(
            "Showing pure-Rust per-page extracted text (install pdftoppm or mutool for rendered page images)."
                .into(),
        )
    } else {
        None
    };

    Ok(OfficeDocument {
        file_id,
        kind: OfficeKind::Pdf,
        metadata,
        notice,
        content: OfficeContent::Pages(pages),
        pdf_bytes: Some(Arc::new(bytes)),
        pdf_raster_available,
        initial_pdf_page,
    })
}

fn text_to_blocks(text: &str) -> Vec<ContentBlock> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| ContentBlock::Paragraph(l.to_owned()))
        .collect()
}

fn parse_pdf_objects(bytes: &[u8]) -> BTreeMap<u32, PdfObject> {
    let mut map = BTreeMap::new();
    let mut i = 0usize;
    while i < bytes.len() {
        // Look for `<num> <gen> obj`
        if bytes[i].is_ascii_digit()
            && (i == 0 || matches!(bytes[i - 1], b'\n' | b'\r' | b' ' | b'\t'))
        {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let obj_num_str = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
            if i < bytes.len() && bytes[i] == b' ' {
                let mut j = i + 1;
                let gstart = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j > gstart
                    && bytes.get(j..j + 4) == Some(b" obj")
                    && matches!(
                        bytes.get(j + 4),
                        Some(b'\r' | b'\n' | b' ' | b'<' | b'[' | b'/')
                    )
                    && let Ok(obj_num) = obj_num_str.parse::<u32>()
                {
                    let body_start = j + 4;
                    if let Some(end_rel) = find_bytes(&bytes[body_start..], b"endobj") {
                        let body = &bytes[body_start..body_start + end_rel];
                        let (dict, stream) = split_pdf_obj_stream(body);
                        map.insert(obj_num, PdfObject { dict, stream });
                        i = body_start + end_rel + 6;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    // Unpack PDF 1.5+ /ObjStm compressed object streams into `map` too!
    let objstms: Vec<(String, Vec<u8>)> = map
        .values()
        .filter(|o| {
            (o.dict.contains("/Type /ObjStm") || o.dict.contains("/Type/ObjStm"))
                && o.stream.is_some()
        })
        .map(|o| (o.dict.clone(), o.stream.clone().unwrap()))
        .collect();
    for (dict, raw) in objstms {
        let n = extract_pdf_int(&dict, "/N").unwrap_or(0) as usize;
        let first = extract_pdf_int(&dict, "/First").unwrap_or(0) as usize;
        if n == 0 || n > 10_000 || first == 0 {
            continue;
        }
        let decoded = decode_pdf_stream(&dict, &raw);
        if first >= decoded.len() {
            continue;
        }
        let header = String::from_utf8_lossy(&decoded[..first]);
        let nums: Vec<usize> = header
            .split_whitespace()
            .filter_map(|t| t.parse::<usize>().ok())
            .collect();
        let pairs: Vec<(u32, usize)> = nums
            .chunks_exact(2)
            .take(n)
            .map(|c| (c[0] as u32, c[1]))
            .collect();
        for (idx, &(oid, rel_off)) in pairs.iter().enumerate() {
            let abs_start = first.saturating_add(rel_off);
            let abs_end = pairs
                .get(idx + 1)
                .map(|&(_, next_off)| first.saturating_add(next_off))
                .unwrap_or(decoded.len())
                .min(decoded.len());
            if abs_start < abs_end {
                let slice = String::from_utf8_lossy(&decoded[abs_start..abs_end]).into_owned();
                map.entry(oid).or_insert(PdfObject {
                    dict: slice,
                    stream: None,
                });
            }
        }
    }

    map
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn split_pdf_obj_stream(body: &[u8]) -> (String, Option<Vec<u8>>) {
    if let Some(st_pos) = find_bytes(body, b"stream") {
        let dict = String::from_utf8_lossy(&body[..st_pos]).into_owned();
        let mut data_start = st_pos + 6;
        if body.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if body.get(data_start) == Some(&b'\n') {
            data_start += 1;
        }
        let data_end = find_bytes(&body[data_start..], b"endstream")
            .map(|rel| data_start + rel)
            .unwrap_or(body.len());
        let trimmed = body[data_start..data_end]
            .strip_suffix(b"\r\n")
            .or_else(|| body[data_start..data_end].strip_suffix(b"\n"))
            .unwrap_or(&body[data_start..data_end]);
        (dict, Some(trimmed.to_vec()))
    } else {
        (String::from_utf8_lossy(body).into_owned(), None)
    }
}

fn decode_pdf_stream(dict: &str, raw: &[u8]) -> Vec<u8> {
    if dict.contains("/FlateDecode") || dict.contains("/Fl") {
        martyrdom_api::inflate_zlib(raw, 4 * 1024 * 1024).unwrap_or_else(|_| raw.to_vec())
    } else {
        raw.to_vec()
    }
}

fn extract_pdf_int(dict: &str, key: &str) -> Option<i64> {
    let pos = dict.find(key)?;
    let rest = dict[pos + key.len()..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn collect_pdf_page_ids(objects: &BTreeMap<u32, PdfObject>) -> Vec<u32> {
    // Find root /Pages node (has /Type /Pages and no /Parent)
    let root_pages = objects
        .iter()
        .find(|(_, o)| {
            (o.dict.contains("/Type /Pages") || o.dict.contains("/Type/Pages"))
                && !o.dict.contains("/Parent")
        })
        .or_else(|| {
            objects
                .iter()
                .find(|(_, o)| o.dict.contains("/Type /Pages") || o.dict.contains("/Type/Pages"))
        })
        .map(|(&id, _)| id);

    let mut out = Vec::new();
    let mut visited = std::collections::HashSet::new();
    if let Some(root) = root_pages {
        walk_pdf_pages(objects, root, &mut visited, &mut out);
    }
    if out.is_empty() {
        for (&id, obj) in objects {
            if is_pdf_leaf_page(&obj.dict) {
                out.push(id);
            }
        }
    }
    out
}

fn is_pdf_leaf_page(dict: &str) -> bool {
    for pat in ["/Type /Page", "/Type/Page"] {
        if let Some(pos) = dict.find(pat) {
            let after = dict.as_bytes().get(pos + pat.len()).copied();
            if after != Some(b's') {
                return true;
            }
        }
    }
    false
}

fn walk_pdf_pages(
    objects: &BTreeMap<u32, PdfObject>,
    id: u32,
    visited: &mut std::collections::HashSet<u32>,
    out: &mut Vec<u32>,
) {
    if out.len() >= MAX_PAGES || !visited.insert(id) {
        return;
    }
    let Some(obj) = objects.get(&id) else {
        return;
    };
    if is_pdf_leaf_page(&obj.dict) {
        out.push(id);
        return;
    }
    if let Some(kids_pos) = obj.dict.find("/Kids") {
        let rest = &obj.dict[kids_pos + 5..];
        if let Some(lb) = rest.find('[')
            && let Some(rb) = rest[lb..].find(']')
        {
            for kid in parse_pdf_obj_refs(&rest[lb + 1..lb + rb]) {
                walk_pdf_pages(objects, kid, visited, out);
            }
        }
    }
}

fn parse_pdf_obj_refs(text: &str) -> Vec<u32> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut refs = Vec::new();
    let mut i = 0;
    while i + 2 < tokens.len() {
        if tokens[i + 2] == "R"
            && let Ok(num) = tokens[i].parse::<u32>()
            && tokens[i + 1].parse::<u32>().is_ok()
        {
            refs.push(num);
            i += 3;
            continue;
        }
        i += 1;
    }
    refs
}

fn extract_pdf_content_refs(dict: &str) -> Vec<u32> {
    let Some(pos) = dict.find("/Contents") else {
        return Vec::new();
    };
    let rest = dict[pos + 9..].trim_start();
    if let Some(stripped) = rest.strip_prefix('[') {
        let end = stripped.find(']').unwrap_or(stripped.len());
        return parse_pdf_obj_refs(&stripped[..end]);
    }
    parse_pdf_obj_refs(&rest[..rest.len().min(32)])
        .into_iter()
        .take(1)
        .collect()
}

fn extract_pdf_dict_string(dict: &str, key: &str) -> Option<String> {
    let pos = dict.find(key)?;
    let rest = dict[pos + key.len()..].trim_start();
    if rest.starts_with('(') {
        let (s, _) = parse_pdf_literal_string(rest.as_bytes(), 0);
        Some(s)
    } else if rest.starts_with('<') && !rest.starts_with("<<") {
        let (s, _) = parse_pdf_hex_string(rest.as_bytes(), 0);
        Some(s)
    } else {
        None
    }
}

fn parse_pdf_literal_string(data: &[u8], start: usize) -> (String, usize) {
    let mut out = Vec::new();
    let mut i = start + 1;
    let mut depth = 1usize;
    while i < data.len() && depth > 0 {
        match data[i] {
            b'\\' => {
                i += 1;
                if i >= data.len() {
                    break;
                }
                match data[i] {
                    b'n' => {
                        out.push(b'\n');
                        i += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        i += 1;
                    }
                    b'b' => {
                        out.push(0x08);
                        i += 1;
                    }
                    b'f' => {
                        out.push(0x0C);
                        i += 1;
                    }
                    b'(' | b')' | b'\\' => {
                        out.push(data[i]);
                        i += 1;
                    }
                    b'\r' | b'\n' => {
                        i += 1;
                    }
                    c if (b'0'..=b'7').contains(&c) => {
                        let mut val = (c - b'0') as u16;
                        i += 1;
                        for _ in 0..2 {
                            if i < data.len() && (b'0'..=b'7').contains(&data[i]) {
                                val = val * 8 + (data[i] - b'0') as u16;
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        out.push((val & 0xFF) as u8);
                    }
                    other => {
                        out.push(other);
                        i += 1;
                    }
                }
            }
            b'(' => {
                depth += 1;
                out.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    out.push(b')');
                }
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    (decode_pdf_bytes_to_string(&out), i)
}

fn parse_pdf_hex_string(data: &[u8], start: usize) -> (String, usize) {
    let mut hex = Vec::new();
    let mut i = start + 1;
    while i < data.len() && data[i] != b'>' {
        if data[i].is_ascii_hexdigit() {
            hex.push(data[i]);
        }
        i += 1;
    }
    if i < data.len() && data[i] == b'>' {
        i += 1;
    }
    if hex.len() % 2 == 1 {
        hex.push(b'0');
    }
    let bytes: Vec<u8> = hex
        .chunks_exact(2)
        .filter_map(|pair| {
            let s = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect();
    (decode_pdf_bytes_to_string(&bytes), i)
}

fn decode_pdf_bytes_to_string(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t') {
                b as char
            } else if b >= 0xA0 {
                b as char
            } else {
                ' '
            }
        })
        .collect()
}

fn extract_pdf_text_from_stream(data: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    let mut in_text = false;
    let mut pending = String::new();

    while i < data.len() {
        let b = data[i];
        if b == b'(' && in_text {
            let (s, next) = parse_pdf_literal_string(data, i);
            pending.push_str(&s);
            i = next;
            continue;
        }
        if b == b'<' && data.get(i + 1) != Some(&b'<') && in_text {
            let (s, next) = parse_pdf_hex_string(data, i);
            pending.push_str(&s);
            i = next;
            continue;
        }
        if b == b'[' && in_text {
            // TJ array: collect strings and insert spaces for large negative kerning
            i += 1;
            let mut arr_text = String::new();
            while i < data.len() && data[i] != b']' {
                if data[i] == b'(' {
                    let (s, next) = parse_pdf_literal_string(data, i);
                    arr_text.push_str(&s);
                    i = next;
                } else if data[i] == b'<' && data.get(i + 1) != Some(&b'<') {
                    let (s, next) = parse_pdf_hex_string(data, i);
                    arr_text.push_str(&s);
                    i = next;
                } else if data[i] == b'-' || data[i].is_ascii_digit() {
                    let nstart = i;
                    if data[i] == b'-' {
                        i += 1;
                    }
                    while i < data.len() && (data[i].is_ascii_digit() || data[i] == b'.') {
                        i += 1;
                    }
                    if let Ok(num) = std::str::from_utf8(&data[nstart..i])
                        .unwrap_or("")
                        .parse::<f32>()
                        && num < -160.0
                        && !arr_text.ends_with(' ')
                    {
                        arr_text.push(' ');
                    }
                } else {
                    i += 1;
                }
            }
            if i < data.len() && data[i] == b']' {
                i += 1;
            }
            pending.push_str(&arr_text);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'\'' || b == b'"' {
            let start = i;
            if b == b'\'' || b == b'"' {
                i += 1;
            } else {
                while i < data.len() && (data[i].is_ascii_alphanumeric() || data[i] == b'*') {
                    i += 1;
                }
            }
            let op = std::str::from_utf8(&data[start..i]).unwrap_or("");
            match op {
                "BT" => {
                    in_text = true;
                    pending.clear();
                }
                "ET" => {
                    if !pending.trim().is_empty() {
                        out.push_str(pending.trim_end());
                        out.push('\n');
                    }
                    pending.clear();
                    in_text = false;
                }
                "Tj" | "TJ" => {
                    if in_text && !pending.is_empty() {
                        out.push_str(&pending);
                        pending.clear();
                    }
                }
                "'" | "\"" => {
                    if in_text {
                        out.push('\n');
                        out.push_str(&pending);
                        pending.clear();
                    }
                }
                "Td" | "TD" | "T*" => {
                    if in_text && !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                }
                _ => {}
            }
            continue;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut cursor);
            for &(name, data) in entries {
                z.start_file(name, SimpleFileOptions::default()).unwrap();
                z.write_all(data).unwrap();
            }
            z.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn detects_pdf_and_office_extensions() {
        assert_eq!(detect_kind("report.pdf", "application/octet-stream"), Some(OfficeKind::Pdf));
        assert_eq!(detect_kind("memo.docx", "application/octet-stream"), Some(OfficeKind::Docx));
        assert_eq!(detect_kind("ledger.xlsx", "application/octet-stream"), Some(OfficeKind::Xlsx));
        assert_eq!(detect_kind("deck.pptx", "application/octet-stream"), Some(OfficeKind::Pptx));
        assert_eq!(detect_kind("notes.odt", "application/octet-stream"), Some(OfficeKind::Odt));
        assert_eq!(detect_kind("sheet.ods", "application/octet-stream"), Some(OfficeKind::Ods));
        assert_eq!(detect_kind("slides.odp", "application/octet-stream"), Some(OfficeKind::Odp));
        assert_eq!(detect_kind("letter.rtf", "application/octet-stream"), Some(OfficeKind::Rtf));
        assert_eq!(detect_kind("image.png", "image/png"), None);
    }

    #[test]
    fn parses_multipage_docx_with_table_and_metadata() {
        let core = br#"<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Incident Brief</dc:title><dc:creator>Analyst</dc:creator></cp:coreProperties>"#;
        let body = br#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Executive Summary</w:t></w:r></w:p><w:p><w:r><w:t>First page text.</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:r><w:t>Host</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Status</w:t></w:r></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>DC01</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Clean</w:t></w:r></w:p></w:tc></w:tr></w:tbl><w:p><w:r><w:br w:type="page"/><w:t>Second page text.</w:t></w:r></w:p></w:body></w:document>"#;
        let bytes = make_zip(&[("docProps/core.xml", core), ("word/document.xml", body)]);
        let doc = parse_bytes("f1".into(), OfficeKind::Docx, bytes).unwrap();
        assert!(doc.metadata.iter().any(|(k, v)| k == "Title" && v == "Incident Brief"));
        let OfficeContent::Pages(pages) = doc.content else {
            panic!("expected pages");
        };
        assert_eq!(pages.len(), 2);
        assert!(page_contains(&pages[0], "executive summary"));
        assert!(page_contains(&pages[0], "dc01"));
        assert!(page_contains(&pages[1], "second page text"));
    }

    #[test]
    fn parses_xlsx_sheets_and_shared_strings() {
        let ss = br#"<?xml version="1.0"?><sst><si><t>Username</t></si><si><t>renekton</t></si></sst>"#;
        let wb = br#"<?xml version="1.0"?><workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Accounts" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let rels = br#"<?xml version="1.0"?><Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>"#;
        let s1 = br#"<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>42</v></c></row><row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" t="b"><v>1</v></c></row></sheetData></worksheet>"#;
        let bytes = make_zip(&[
            ("xl/sharedStrings.xml", ss),
            ("xl/workbook.xml", wb),
            ("xl/_rels/workbook.xml.rels", rels),
            ("xl/worksheets/sheet1.xml", s1),
        ]);
        let doc = parse_bytes("f2".into(), OfficeKind::Xlsx, bytes).unwrap();
        let OfficeContent::Sheets(sheets) = doc.content else {
            panic!("expected sheets");
        };
        assert_eq!(sheets.len(), 1);
        assert_eq!(sheets[0].name, "Accounts");
        assert_eq!(sheets[0].rows[0], vec!["Username", "42"]);
        assert_eq!(sheets[0].rows[1], vec!["renekton", "TRUE"]);
    }

    #[test]
    fn parses_multipage_pdf_text_and_metadata() {
        let pdf = b"%PDF-1.4\n\
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
2 0 obj << /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >> endobj\n\
3 0 obj << /Type /Page /Parent 2 0 R /Contents 5 0 R >> endobj\n\
4 0 obj << /Type /Page /Parent 2 0 R /Contents 6 0 R >> endobj\n\
5 0 obj << /Length 44 >> stream\nBT /F1 12 Tf (Hello Page One) Tj ET\nendstream endobj\n\
6 0 obj << /Length 44 >> stream\nBT /F1 12 Tf (Secret Page Two) Tj ET\nendstream endobj\n\
7 0 obj << /Title (Forensic Report) /Author (Examiner) >> endobj\n\
%%EOF\n";
        let doc = parse_bytes("f3".into(), OfficeKind::Pdf, pdf.to_vec()).unwrap();
        assert!(doc.metadata.iter().any(|(k, v)| k == "Title" && v == "Forensic Report"));
        let OfficeContent::Pages(pages) = doc.content else {
            panic!("expected pages");
        };
        assert_eq!(pages.len(), 2);
        assert!(page_contains(&pages[0], "hello page one"));
        assert!(page_contains(&pages[1], "secret page two"));
    }

    #[test]
    fn parses_rtf_text() {
        let rtf = br"{\rtf1\ansi{\fonttbl\f0 Arial;}Hello \b World\b0\par Second line.\par}";
        let doc = parse_bytes("f4".into(), OfficeKind::Rtf, rtf.to_vec()).unwrap();
        let OfficeContent::Pages(pages) = doc.content else {
            panic!("expected pages");
        };
        assert!(page_contains(&pages[0], "hello world"));
        assert!(page_contains(&pages[0], "second line"));
    }
}
