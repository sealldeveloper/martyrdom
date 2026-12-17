//! Native strings inspector presentation and bounded page navigation.
//!
//! No filesystem access, network request, or extraction occurs here. The
//! desktop's dedicated worker executes each [`StringsRequest`] through
//! `NativeCore::read_strings_page`, then returns it unchanged to `apply_page`
//! or `apply_error`. Generation and complete request checks discard stale
//! responses, including a file A -> B -> A switch. CSV contains ONLY the
//! current page; the caller may copy it to the clipboard or use a guarded,
//! user-selected destination (never an evidence path).

use std::collections::{HashSet, VecDeque};

use eframe::egui::{self, RichText};
use martyrdom_api::strings::{StringEncoding, StringsPage, StringsQuery};

const MAX_HISTORY: usize = 64;
const MAX_PAGE_ROWS: usize = 500;
const MAX_ROW_PREVIEW: usize = 160;
const SCRIPT_OPTIONS: [(&str, &str); 12] = [
    ("latin", "Latin"),
    ("cyrillic", "Cyrillic"),
    ("greek", "Greek"),
    ("arabic", "Arabic"),
    ("hebrew", "Hebrew"),
    ("devanagari", "Devanagari"),
    ("han", "Han"),
    ("hiragana", "Hiragana"),
    ("katakana", "Katakana"),
    ("hangul", "Hangul"),
    ("common", "Common / numeric"),
    ("other", "Other scripts"),
];
const ENCODING_OPTIONS: [(StringEncoding, &str); 4] = [
    (StringEncoding::Latin1, "Latin / ASCII"),
    (StringEncoding::Utf8, "UTF-8"),
    (StringEncoding::Utf16Le, "UTF-16 LE"),
    (StringEncoding::Utf16Be, "UTF-16 BE"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringsRequest {
    pub generation: u64,
    pub case_id: String,
    pub file_id: String,
    pub query: StringsQuery,
    pub cursor: Option<String>,
}

#[derive(Debug, Default)]
pub struct StringsUiOutcome {
    pub request: Option<StringsRequest>,
    /// Only the current, bounded page; the caller copies it to the clipboard.
    pub export_csv: Option<String>,
}

#[derive(Debug)]
struct CachedRow {
    preview: String,
    escaped: bool,
    offset: String,
    stacked_meta: String,
}

#[derive(Debug)]
struct CachedPageDisplay {
    font_size_bits: u32,
    digits: usize,
    rows: Vec<CachedRow>,
}

#[derive(Debug)]
pub struct StringsView {
    scope: Option<(String, String)>,
    query: StringsQuery,
    search_draft: String,
    history: VecDeque<Option<String>>,
    page_number: u64,
    page: Option<StringsPage>,
    cached_display: Option<CachedPageDisplay>,
    selected: HashSet<usize>,
    generation: u64,
    pending: Option<StringsRequest>,
    error: Option<String>,
    notice: Option<String>,
}

impl Default for StringsView {
    fn default() -> Self {
        let query = StringsQuery::default();
        Self {
            search_draft: query.search.clone(),
            query,
            scope: None,
            history: VecDeque::new(),
            page_number: 0,
            page: None,
            cached_display: None,
            selected: HashSet::new(),
            generation: 0,
            pending: None,
            error: None,
            notice: None,
        }
    }
}

impl StringsView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn scope(&self) -> Option<(&str, &str)> {
        self.scope
            .as_ref()
            .map(|(case, file)| (case.as_str(), file.as_str()))
    }

    pub fn page(&self) -> Option<&StringsPage> {
        self.page.as_ref()
    }
    pub fn is_loading(&self) -> bool {
        self.pending.is_some()
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    pub fn pending_request(&self) -> Option<&StringsRequest> {
        self.pending.as_ref()
    }

    /// Invalidate all queued replies, even if the next file has the same ID.
    pub fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.scope = None;
        self.pending = None;
        self.page = None;
        self.cached_display = None;
        self.history.clear();
        self.page_number = 0;
        self.selected.clear();
        self.error = None;
        self.notice = None;
    }

    /// First page for an indexed regular file. Calling with the same scope
    /// preserves the existing page; use `refresh` for explicit revalidation.
    pub fn select_file(
        &mut self,
        case_id: impl Into<String>,
        file_id: impl Into<String>,
    ) -> Option<StringsRequest> {
        let case_id = case_id.into();
        let file_id = file_id.into();
        if self
            .scope
            .as_ref()
            .is_some_and(|scope| *scope == (case_id.clone(), file_id.clone()))
        {
            return None;
        }
        self.clear();
        if case_id.is_empty() || file_id.is_empty() {
            return None;
        }
        self.scope = Some((case_id, file_id));
        self.restart()
    }

    /// Refresh starts over at byte zero. Prior cursor history is not treated
    /// as a snapshot if ingest, evidence size, or deletion state changed.
    pub fn refresh(&mut self) -> Option<StringsRequest> {
        self.restart()
    }

    fn restart(&mut self) -> Option<StringsRequest> {
        self.history.clear();
        self.history.push_back(None);
        self.page_number = 1;
        self.request()
    }

    fn request(&mut self) -> Option<StringsRequest> {
        let (case_id, file_id) = self.scope.as_ref()?;
        self.generation = self.generation.wrapping_add(1);
        let request = StringsRequest {
            generation: self.generation,
            case_id: case_id.clone(),
            file_id: file_id.clone(),
            query: self.query.clone(),
            cursor: self.history.back().cloned().flatten(),
        };
        self.pending = Some(request.clone());
        self.page = None;
        self.cached_display = None;
        self.error = None;
        self.notice = None;
        self.selected.clear();
        Some(request)
    }

    pub fn apply_page(&mut self, request: &StringsRequest, page: StringsPage) -> bool {
        if self.pending.as_ref() != Some(request) {
            return false;
        }
        self.pending = None;
        if page.items.len() > request.query.page_size.min(MAX_PAGE_ROWS)
            || page
                .next_cursor
                .as_ref()
                .is_some_and(|cursor| cursor.len() > 128)
            || page
                .items
                .iter()
                .any(|item| item.text.chars().count() > 4096 || item.byte_length > 98_304)
        {
            self.page = None;
            self.cached_display = None;
            self.error =
                Some("The strings worker exceeded the bounded native page contract".into());
            return false;
        }
        self.page = Some(page);
        self.cached_display = None;
        true
    }

    pub fn apply_error(&mut self, request: &StringsRequest, error: impl Into<String>) -> bool {
        if self.pending.as_ref() != Some(request) {
            return false;
        }
        self.pending = None;
        self.page = None;
        self.cached_display = None;
        self.error = Some(error.into());
        true
    }

    pub fn next_page(&mut self) -> Option<StringsRequest> {
        if self.is_loading() {
            return None;
        }
        let next = self.page.as_ref()?.next_cursor.clone()?;
        self.history.push_back(Some(next));
        if self.history.len() > MAX_HISTORY {
            self.history.pop_front();
        }
        self.page_number = self.page_number.saturating_add(1);
        self.request()
    }

    pub fn previous_page(&mut self) -> Option<StringsRequest> {
        if self.is_loading() || self.history.len() <= 1 {
            return None;
        }
        self.history.pop_back();
        self.page_number = self.page_number.saturating_sub(1);
        self.request()
    }

    pub fn update_query(&mut self, mut query: StringsQuery) -> Option<StringsRequest> {
        query.minimum_length = query.minimum_length.clamp(2, 4096);
        query.page_size = query.page_size.clamp(1, MAX_PAGE_ROWS);
        query.search = query.search.trim().chars().take(512).collect();
        if query.encodings.is_empty() {
            query.encodings.push(StringEncoding::Latin1);
        }
        if self.query == query {
            return None;
        }
        self.query = query;
        self.search_draft = self.query.search.clone();
        self.restart()
    }

    /// A changed filter wins over simultaneous refresh: only one request is
    /// sent, and it always carries the new query. If nothing changed, refresh
    /// still restarts from byte zero with the existing query.
    fn apply_controls(
        &mut self,
        query: Option<StringsQuery>,
        refresh: bool,
    ) -> Option<StringsRequest> {
        if let Some(query) = query {
            if let Some(request) = self.update_query(query) {
                return Some(request);
            }
        }
        if refresh { self.refresh() } else { None }
    }

    /// CSV is explicitly a snapshot of this one <=500-row page; never label
    /// it a whole-file search export. Fields are spreadsheet-formula guarded.
    pub fn current_page_csv(&self) -> Option<String> {
        let page = self.page.as_ref()?;
        if page.items.is_empty() {
            return None;
        }
        let mut csv =
            String::from("byte_offset,hex_offset,byte_length,encoding,scripts,truncated,text\r\n");
        for item in &page.items {
            let fields = [
                item.byte_offset.to_string(),
                format!("0x{:016X}", item.byte_offset),
                item.byte_length.to_string(),
                item.encoding.label().to_owned(),
                item.scripts.join(";"),
                item.truncated.to_string(),
                item.text.clone(),
            ];
            csv.push_str(
                &fields
                    .iter()
                    .map(|field| csv_field(field))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            csv.push_str("\r\n");
        }
        Some(csv)
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> StringsUiOutcome {
        let mut outcome = StringsUiOutcome::default();
        ui.horizontal_wrapped(|ui| {
            ui.strong("Strings");
            ui.label("64 KiB preview · not a whole-file search")
                .on_hover_text("Each window uses 16 KiB of boundary context. Later windows may contain more matches.");
        });
        if self.scope.is_none() {
            ui.label("Select an indexed regular file to inspect strings.");
            return outcome;
        }
        let mut proposed = self.query.clone();
        let mut apply = false;
        let mut refresh_clicked = false;
        ui.horizontal_wrapped(|ui| {
            let width = (ui.available_width() - 175.).clamp(90., 230.);
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.search_draft)
                    .hint_text("Filter strings")
                    .desired_width(width),
            );
            if ui.button("Apply").clicked()
                || (field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                apply = true;
            }
            apply |= ui
                .add(
                    egui::DragValue::new(&mut proposed.minimum_length)
                        .prefix("Min: ")
                        .range(2..=4096),
                )
                .on_hover_text("Minimum string length in characters")
                .changed();
            let layer = ui.layer_id();
            ui.menu_button("Encodings", |ui| {
                super::theme::popup_above_modal(layer, ui);
                for (encoding, name) in ENCODING_OPTIONS {
                    let mut checked = proposed.encodings.contains(&encoding);
                    if ui.checkbox(&mut checked, name).changed() {
                        if checked {
                            proposed.encodings.push(encoding);
                        } else if proposed.encodings.len() > 1 {
                            proposed.encodings.retain(|value| *value != encoding);
                        }
                        apply = true;
                    }
                }
            });
            ui.menu_button("Scripts", |ui| {
                super::theme::popup_above_modal(layer, ui);
                let height = (ui.ctx().content_rect().height() - 62.).max(92.);
                egui::ScrollArea::vertical()
                    .id_salt("script-options")
                    .max_height(height)
                    .show(ui, |ui| {
                        for (script, name) in SCRIPT_OPTIONS {
                            let mut checked =
                                proposed.scripts.iter().any(|selected| selected == script);
                            if ui.checkbox(&mut checked, name).changed() {
                                if checked {
                                    proposed.scripts.push(script.to_owned());
                                } else {
                                    proposed.scripts.retain(|value| value != script);
                                }
                                apply = true;
                            }
                        }
                    });
            });
            refresh_clicked = ui
                .button("Refresh")
                .on_hover_text("Restart at byte zero")
                .clicked();
        });
        if apply {
            proposed.search = self.search_draft.trim().chars().take(512).collect();
            proposed.minimum_length = proposed.minimum_length.clamp(2, 4096);
        }
        outcome.request = self.apply_controls(apply.then_some(proposed), refresh_clicked);
        if let Some(error) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        if let Some(notice) = &self.notice {
            ui.label(notice);
        }
        if self.is_loading() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Reading strings…");
            });
        }
        let Some(page) = self.page.as_ref() else {
            return outcome;
        };
        let item_count = page.items.len();
        let has_next = page.next_cursor.is_some();
        if item_count == 0 {
            ui.label(
                "No matches in this window; this does not establish absence elsewhere in the file.",
            );
        }
        let scanned_bytes = page.scanned_bytes;
        ui.horizontal_wrapped(|ui| {
            let noun = if item_count == 1 { "match" } else { "matches" };
            ui.label(format!(
                "Page {} · {item_count} {noun} here · scanned to byte {}",
                self.page_number,
                crate::grouped_count(scanned_bytes)
            ));
            let can_previous = self.history.len() > 1 && !self.is_loading();
            let can_next = has_next && !self.is_loading();
            if ui
                .add_enabled(can_previous, egui::Button::new("Previous"))
                .clicked()
            {
                outcome.request = self.previous_page();
            }
            if ui
                .add_enabled(can_next, egui::Button::new("Next window"))
                .clicked()
            {
                outcome.request = self.next_page();
            }
        });
        if outcome.request.is_some() {
            return outcome;
        }
        let mut export_current = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !self.selected.is_empty(),
                    egui::Button::new("Copy selected"),
                )
                .clicked()
            {
                let selected = self
                    .page
                    .as_ref()
                    .map(|page| {
                        page.items
                            .iter()
                            .enumerate()
                            .filter(|(index, _)| self.selected.contains(index))
                            .map(|(_, item)| item.text.as_str())
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                ui.ctx().copy_text(selected);
                self.notice = Some(format!(
                    "Copied {} from this page",
                    crate::count_label(self.selected.len() as u64, "string")
                ));
            }
            export_current = ui
                .add_enabled(item_count > 0, egui::Button::new("Copy current page CSV"))
                .clicked();
        });
        if export_current {
            outcome.export_csv = self.current_page_csv();
        }
        let Some(page) = self.page.as_ref() else {
            return outcome;
        };
        if page.items.is_empty() {
            return outcome;
        }
        // The inspector already scrolls. Let the bounded page and each wrapped
        // preview take their natural height instead of nesting a fixed viewport.
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let font_size_bits = font.size.to_bits();
        let cache_valid = self.cached_display.as_ref().is_some_and(|cached| {
            cached.font_size_bits == font_size_bits && cached.rows.len() == page.items.len()
        });
        if !cache_valid {
            let max_offset = page
                .items
                .iter()
                .map(|item| item.byte_offset)
                .max()
                .unwrap_or(0);
            let digits = format!("{max_offset:08X}").len();
            let rows = ui.fonts_mut(|fonts| {
                page.items
                    .iter()
                    .map(|item| {
                        let (mut preview, escaped) =
                            string_preview(&item.text, |ch| fonts.has_glyph(&font, ch));
                        if item.truncated {
                            preview.push_str(" [window/length truncated]");
                        }
                        let offset = format!("0x{:0digits$X}", item.byte_offset);
                        let stacked_meta = format!("{offset} · {}", item.encoding.label());
                        CachedRow {
                            preview,
                            escaped,
                            offset,
                            stacked_meta,
                        }
                    })
                    .collect()
            });
            self.cached_display = Some(CachedPageDisplay {
                font_size_bits,
                digits,
                rows,
            });
        }
        let cached = self.cached_display.as_ref().unwrap();
        let digits = cached.digits;
        let offset_width = font.size * (digits + 2) as f32 * 0.7;
        let encoding_width = font.size * 5.8;
        let stacked = ui.available_width() < offset_width + encoding_width + font.size * 15.;
        ui.separator();
        if !stacked {
            ui.horizontal(|ui| {
                ui.add_sized([offset_width, 0.], egui::Label::new("Offset"));
                ui.add_sized([encoding_width, 0.], egui::Label::new("Encoding"));
                ui.strong("String");
            });
        }
        for (index, (item, cached_row)) in page.items.iter().zip(cached.rows.iter()).enumerate() {
            let encoding = item.encoding.label();
            let selected = self.selected.contains(&index);
            let fill = if selected {
                ui.visuals().selection.bg_fill
            } else if index % 2 == 1 {
                ui.visuals().faint_bg_color
            } else {
                egui::Color32::TRANSPARENT
            };
            let response = egui::Frame::new()
                .fill(fill)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let preview =
                        egui::Label::new(RichText::new(cached_row.preview.as_str()).monospace())
                            .selectable(false)
                            .wrap();
                    if stacked {
                        ui.add(
                            egui::Label::new(
                                RichText::new(cached_row.stacked_meta.as_str())
                                    .monospace()
                                    .weak(),
                            )
                            .selectable(false)
                            .wrap(),
                        );
                        ui.add(preview);
                    } else {
                        ui.horizontal(|ui| {
                            let cell = |s: &str| {
                                egui::Label::new(RichText::new(s).monospace()).selectable(false)
                            };
                            ui.add_sized([offset_width, 0.], cell(&cached_row.offset));
                            ui.add_sized([encoding_width, 0.], cell(encoding));
                            ui.add(preview);
                        });
                    }
                })
                .response;
            let row = response
                .interact(egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if cached_row.escaped {
                row.clone().on_hover_text("Unsupported characters are shown as Unicode code points [U+…]. Copy selected keeps the original text.");
            }
            if row.clicked() && !self.selected.insert(index) {
                self.selected.remove(&index);
            }
        }
        outcome
    }
}

// The bundled fonts cannot render every script. Keep the preview bounded
// even for a window of unrenderable UTF-16, and never alter the copied value.
fn string_preview(value: &str, mut has_glyph: impl FnMut(char) -> bool) -> (String, bool) {
    let mut text = String::new();
    let mut remaining = MAX_ROW_PREVIEW;
    let mut escaped = false;
    for ch in value.chars() {
        if remaining == 0 {
            text.push('…');
            break;
        }
        if !ch.is_control() && (ch.is_ascii() || has_glyph(ch)) {
            text.push(ch);
            remaining -= 1;
        } else {
            let code = format!("[U+{:04X}]", ch as u32);
            if code.len() > remaining {
                text.push('…');
                break;
            }
            text.push_str(&code);
            remaining -= code.len();
            escaped = true;
        }
    }
    (text, escaped)
}

fn csv_field(value: &str) -> String {
    let guarded = if matches!(
        value.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    ) {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use martyrdom_api::strings::ExtractedString;

    fn page(next: Option<&str>) -> StringsPage {
        StringsPage {
            items: vec![ExtractedString {
                byte_offset: 42,
                byte_length: 6,
                text: "=CMD()".into(),
                encoding: StringEncoding::Latin1,
                scripts: vec!["latin".into()],
                truncated: false,
            }],
            next_cursor: next.map(str::to_owned),
            scanned_bytes: 65_536,
        }
    }

    #[test]
    fn missing_glyphs_are_identifiable_without_changing_copied_values() {
        let value = "Café月😀";
        let (label, escaped) = string_preview(value, |c| c == 'é');
        assert!(escaped);
        assert_eq!(label, "Café[U+6708][U+1F600]");
        assert_eq!(string_preview(value, |_| true), (value.to_owned(), false));
        let (label, _) = string_preview(&"月".repeat(500), |_| false);
        assert!(label.ends_with("]…") && label.chars().count() <= MAX_ROW_PREVIEW + 1);
        let mut view = StringsView::new();
        let request = view.select_file("case", "file").unwrap();
        let mut data = page(None);
        data.items[0].text = value.to_owned();
        assert!(view.apply_page(&request, data));
        assert!(view.current_page_csv().unwrap().contains(value));
    }

    #[test]
    fn rejects_late_response_after_case_file_aba_and_filter_changes() {
        let mut view = StringsView::new();
        let old = view.select_file("case", "file").unwrap();
        let other = view.select_file("case", "other").unwrap();
        let current = view.select_file("case", "file").unwrap();
        assert!(!view.apply_page(&old, page(None)));
        assert!(!view.apply_page(&other, page(None)));
        assert!(view.apply_page(&current, page(Some("cursor"))));
        let next = view.next_page().unwrap();
        let changed = view
            .update_query(StringsQuery {
                search: "needle".into(),
                ..Default::default()
            })
            .unwrap();
        assert!(!view.apply_page(&next, page(None)));
        assert!(view.apply_page(&changed, page(None)));
        assert!(view.page().is_some());
    }

    #[test]
    fn cursors_retain_only_bounded_history_and_refresh_starts_over() {
        let mut view = StringsView::new();
        let mut request = view.select_file("c", "f").unwrap();
        for page_number in 0..70 {
            assert!(view.apply_page(&request, page(Some(&format!("cursor-{page_number}")))));
            request = view.next_page().unwrap();
        }
        assert_eq!(view.history.len(), MAX_HISTORY);
        assert!(
            view.previous_page().is_none(),
            "an active worker request blocks competing navigation"
        );
        assert!(view.apply_page(&request, page(None)));
        assert!(view.previous_page().is_some());
        let refreshed = view.refresh().unwrap();
        assert!(refreshed.cursor.is_none());
        assert_eq!(view.history.len(), 1);
    }

    #[test]
    fn simultaneous_filter_change_and_refresh_dispatches_only_new_query() {
        let mut view = StringsView::new();
        let old = view.select_file("case", "file").unwrap();
        let mut changed = StringsQuery::default();
        changed.search = "new needle".into();
        let request = view.apply_controls(Some(changed.clone()), true).unwrap();
        assert_eq!(request.query, changed);
        assert!(request.cursor.is_none());
        assert_eq!(view.pending_request(), Some(&request));
        assert!(!view.apply_page(&old, page(None)));
        assert!(view.apply_page(&request, page(None)));
        // An unchanged filter with a simultaneous refresh still reloads.
        let refresh = view.apply_controls(Some(changed), true).unwrap();
        assert_ne!(refresh.generation, request.generation);
        assert!(refresh.cursor.is_none());
    }

    #[test]
    fn rejects_oversize_pages_and_spreadsheet_escape_is_page_only() {
        let mut view = StringsView::new();
        let request = view.select_file("c", "f").unwrap();
        let mut oversized = page(None);
        oversized.items = vec![oversized.items[0].clone(); request.query.page_size + 1];
        assert!(!view.apply_page(&request, oversized));
        assert!(view.page().is_none());
        let request = view.refresh().unwrap();
        assert!(view.apply_page(&request, page(None)));
        let csv = view.current_page_csv().unwrap();
        assert!(csv.contains("\"'=CMD()\""));
        assert!(csv.starts_with("byte_offset,hex_offset,byte_length"));
        assert_eq!(csv.lines().count(), 2);
        assert!(view.current_page_csv().is_some());
    }
}
