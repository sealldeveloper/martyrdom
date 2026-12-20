//! Bounded, transport-free native view of the indexed Deleted files projection.
//!
//! The production web "Deleted files" entry is a `FileQuery` with exact
//! `allocation = deleted`, not a carving or unallocated-space analysis. The
//! ordinary Files filter also supports all / allocated / derived; those modes
//! are explicit here rather than conflating `derived` with deleted. No extent,
//! slack, recovery, or filesystem provenance beyond indexed file metadata is
//! claimed. The caller sends each request to a worker running
//! `NativeCore::list_files(&request.case_id, request.query())`, and echoes the
//! *entire request* with its `Page<FileRecord>` or error. Never run I/O in `ui`.

use std::borrow::Cow;
use std::collections::{HashSet, VecDeque};

use eframe::egui::{self, Color32};
use martyrdom_api::models::{FileQuery, FileRecord, Page};

const PAGE_SIZE: u64 = 50;
const MAX_HISTORY: usize = 64;
const MAX_SOURCES: usize = 1024;
const MAX_ID: usize = 512;
const MAX_NAME: usize = 1024;
const MAX_PATH: usize = 4096;
const MAX_CURSOR: usize = 8192; // opaque, never generated or interpreted here
const MAX_ERROR: usize = 512;
const ERROR_COLOR: Color32 = Color32::from_rgb(223, 98, 98);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationMode {
    Deleted,
    Allocated,
    Derived,
    All,
}

impl AllocationMode {
    fn filter(self) -> Option<&'static str> {
        match self {
            Self::Deleted => Some("deleted"),
            Self::Allocated => Some("allocated"),
            Self::Derived => Some("derived"),
            Self::All => None,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Deleted => "Deleted",
            Self::Allocated => "Allocated",
            Self::Derived => "Derived allocation",
            Self::All => "All indexed allocations",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileSort {
    Name,
    Path,
    MimeType,
    Size,
    ModifiedAt,
    ArtifactCount,
}

impl FileSort {
    fn key(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Path => "path",
            Self::MimeType => "mimeType",
            Self::Size => "size",
            Self::ModifiedAt => "modifiedAt",
            Self::ArtifactCount => "artifactCount",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Path => "Path",
            Self::MimeType => "Type",
            Self::Size => "Size",
            Self::ModifiedAt => "Modified",
            Self::ArtifactCount => "Artifacts",
        }
    }
}

const SORTS: [FileSort; 6] = [
    FileSort::Name,
    FileSort::Path,
    FileSort::MimeType,
    FileSort::Size,
    FileSort::ModifiedAt,
    FileSort::ArtifactCount,
];

/// Echo this complete typed token on success and error, even after A -> B -> A.
/// The `source_ids` catalog must have been verified for this exact case by the
/// caller, and is part of the reply fence (including source deletion/recreation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedFilesRequest {
    pub generation: u128,
    pub case_id: String,
    pub source_id: Option<String>,
    pub source_ids: Vec<String>,
    pub allocation: AllocationMode,
    pub sort: FileSort,
    pub descending: bool,
    pub page: u64,
    pub cursor: Option<String>,
}

impl DeletedFilesRequest {
    pub fn query(&self) -> FileQuery {
        FileQuery {
            page: Some(self.page),
            limit: Some(PAGE_SIZE),
            cursor: self.cursor.clone(),
            data_source_id: self.source_id.clone(),
            allocation: self.allocation.filter().map(str::to_owned),
            sort_by: Some(self.sort.key().into()),
            sort_direction: Some(if self.descending { "desc" } else { "asc" }.into()),
            ..FileQuery::default()
        }
    }
}

/// Intent only: the host must clear unrelated Files filters, enter Files,
/// issue this *bounded* query and select `file_id` only when that page returns.
/// Opening a directory is likewise a Files navigation, not a claim that the
/// deleted row's parent hierarchy can be independently recovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesNavigation {
    pub case_id: String,
    pub source_id: String,
    pub file_id: String,
    pub request: DeletedFilesRequest,
}

impl FilesNavigation {
    pub fn query(&self) -> FileQuery {
        self.request.query()
    }
}

#[derive(Debug, Default)]
pub struct DeletedFilesUiOutcome {
    pub request: Option<DeletedFilesRequest>,
    pub open_in_files: Option<FilesNavigation>,
}

#[derive(Debug, Clone)]
struct Position {
    page: u64,
    cursor: Option<String>,
}

/// Holds only one checked page, a small cursor history, and a verified catalog.
#[derive(Debug)]
pub struct DeletedFilesView {
    scope: Option<(String, Option<String>, Vec<String>)>,
    allocation: AllocationMode,
    sort: FileSort,
    descending: bool,
    generation: u128,
    pending: Option<DeletedFilesRequest>,
    history: VecDeque<Position>,
    page: Option<Page<FileRecord>>,
    highlighted: Option<usize>,
    error: Option<String>,
}

impl Default for DeletedFilesView {
    fn default() -> Self {
        Self {
            scope: None,
            allocation: AllocationMode::Deleted,
            sort: FileSort::Name,
            descending: false,
            generation: 0,
            pending: None,
            history: VecDeque::new(),
            page: None,
            highlighted: None,
            error: None,
        }
    }
}

impl DeletedFilesView {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn scope(&self) -> Option<(&str, Option<&str>)> {
        self.scope
            .as_ref()
            .map(|(case, source, _)| (case.as_str(), source.as_deref()))
    }
    pub fn allocation(&self) -> AllocationMode {
        self.allocation
    }
    pub fn page(&self) -> Option<&Page<FileRecord>> {
        self.page.as_ref()
    }
    pub fn pending_request(&self) -> Option<&DeletedFilesRequest> {
        self.pending.as_ref()
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    pub fn is_loading(&self) -> bool {
        self.pending.is_some()
    }

    fn bump(&mut self) {
        self.highlighted = None;
        self.generation = self
            .generation
            .checked_add(1)
            .expect("deleted files request generation exhausted");
    }
    pub fn clear(&mut self) {
        self.bump();
        self.scope = None;
        self.pending = None;
        self.page = None;
        self.history.clear();
        self.error = None;
    }

    /// An empty source catalog is valid for an empty case. Do not pass a
    /// global source catalog: it must be freshly verified for this case.
    pub fn select_scope(
        &mut self,
        case_id: &str,
        source_id: Option<&str>,
        source_ids: &[String],
    ) -> Option<DeletedFilesRequest> {
        if source_ids.len() > MAX_SOURCES {
            self.clear();
            self.error = Some("Case source catalog exceeds native limit".into());
            return None;
        }
        let mut ids = source_ids.to_vec();
        ids.sort_unstable();
        let next = (case_id.to_owned(), source_id.map(str::to_owned), ids);
        if self.scope.as_ref() == Some(&next) {
            return None;
        }
        self.clear();
        if !identifier(case_id)
            || next.2.iter().any(|id| !identifier(id))
            || next.2.windows(2).any(|pair| pair[0] == pair[1])
            || source_id.is_some_and(|id| !next.2.iter().any(|known| known == id))
        {
            self.error = Some("Select a valid case and verified source catalog".into());
            return None;
        }
        self.scope = Some(next);
        self.refresh()
    }

    /// Requery page one; old opaque cursors are not snapshots across ingest.
    pub fn refresh(&mut self) -> Option<DeletedFilesRequest> {
        self.history.clear();
        self.history.push_back(Position {
            page: 1,
            cursor: None,
        });
        self.request()
    }
    fn request(&mut self) -> Option<DeletedFilesRequest> {
        let (case_id, source_id, source_ids) = self.scope.as_ref()?.clone();
        let position = self.history.back()?.clone();
        self.bump();
        let request = DeletedFilesRequest {
            generation: self.generation,
            case_id,
            source_id,
            source_ids,
            allocation: self.allocation,
            sort: self.sort,
            descending: self.descending,
            page: position.page,
            cursor: position.cursor,
        };
        self.pending = Some(request.clone());
        self.page = None;
        self.error = None;
        Some(request)
    }
    pub fn set_allocation(&mut self, allocation: AllocationMode) -> Option<DeletedFilesRequest> {
        if self.allocation == allocation {
            return None;
        }
        self.allocation = allocation;
        self.refresh()
    }
    /// Same column toggles asc/desc; a different column starts ascending.
    pub fn sort_by(&mut self, sort: FileSort) -> Option<DeletedFilesRequest> {
        if self.sort == sort {
            self.descending = !self.descending;
        } else {
            self.sort = sort;
            self.descending = false;
        }
        self.refresh()
    }
    pub fn next_page(&mut self) -> Option<DeletedFilesRequest> {
        if self.is_loading() || self.error.is_some() {
            return None;
        }
        let cursor = self.page.as_ref()?.next_cursor.clone()?;
        if cursor.is_empty() || cursor.len() > MAX_CURSOR {
            return None;
        }
        let next = self.history.back()?.page.checked_add(1)?;
        self.history.push_back(Position {
            page: next,
            cursor: Some(cursor),
        });
        if self.history.len() > MAX_HISTORY {
            self.history.pop_front();
        }
        self.request()
    }
    pub fn previous_page(&mut self) -> Option<DeletedFilesRequest> {
        if self.is_loading() || self.error.is_some() || self.history.len() < 2 {
            return None;
        }
        self.history.pop_back();
        self.request()
    }
    fn matches_pending(&self, request: &DeletedFilesRequest) -> bool {
        self.pending.as_ref() == Some(request)
            && self.scope.as_ref().is_some_and(|(case, source, ids)| {
                case == &request.case_id
                    && source == &request.source_id
                    && ids == &request.source_ids
            })
    }
    /// Invalid current pages become errors; stale replies never touch state.
    pub fn apply_page(
        &mut self,
        request: &DeletedFilesRequest,
        mut page: Page<FileRecord>,
    ) -> bool {
        if !self.matches_pending(request) {
            return false;
        }
        self.pending = None;
        let mut seen = HashSet::new();
        if page.page != request.page
            || page.page_size != PAGE_SIZE
            || page.items.len() > PAGE_SIZE as usize
            || page.total < page.items.len() as u64
            || page
                .next_cursor
                .as_ref()
                .is_some_and(|cursor| cursor.is_empty() || cursor.len() > MAX_CURSOR)
            || page
                .previous_cursor
                .as_ref()
                .is_some_and(|cursor| cursor.len() > MAX_CURSOR)
            || page.items.iter().any(|file| {
                !identifier(&file.id)
                    || !seen.insert(&file.id)
                    || file.case_id != request.case_id
                    || !request
                        .source_ids
                        .iter()
                        .any(|source| source == &file.data_source_id)
                    || request
                        .source_id
                        .as_ref()
                        .is_some_and(|source| source != &file.data_source_id)
                    || request
                        .allocation
                        .filter()
                        .is_some_and(|mode| mode != file.allocation)
                    || file.name.len() > MAX_NAME
                    || file.path.len() > MAX_PATH
                    || file.kind.len() > MAX_NAME
                    || file.allocation.len() > MAX_NAME
                    || file.mime_type.len() > MAX_NAME
                    || file
                        .modified_at
                        .as_ref()
                        .is_some_and(|time| time.len() > MAX_NAME)
                    || file.tags.len() > 64
                    || file.tags.iter().any(|tag| tag.len() > MAX_NAME)
            })
        {
            self.page = None;
            self.error = Some("Invalid or unbounded deleted files page; retry from start".into());
            return false;
        }
        // This view must not retain raw previews or a backing content path.
        for file in &mut page.items {
            file.preview_text = None;
            file.content_path = None;
            file.ancestry_hashes.clear();
            file.content_sha256 = None;
            file.parent_id = None;
            file.extension.clear();
            file.acquisition_mime_type.clear();
            file.detected_mime_type = None;
            file.detected_mime_parser = None;
            file.detected_mime_version = None;
            file.created_at = None;
            file.accessed_at = None;
            file.hash = None;
            file.owner = None;
            file.permissions = None;
            file.tags.clear();
        }
        self.error = None;
        self.page = Some(page);
        true
    }
    pub fn apply_error(&mut self, request: &DeletedFilesRequest, error: impl ToString) -> bool {
        if !self.matches_pending(request) {
            return false;
        }
        self.pending = None;
        self.page = None;
        self.error = Some(error.to_string().chars().take(MAX_ERROR).collect());
        true
    }
    pub fn open_in_files(&self, file_id: &str) -> Option<FilesNavigation> {
        if self.pending.is_some() || self.error.is_some() {
            return None;
        }
        let page = self.page.as_ref()?;
        let file = page.items.iter().find(|file| file.id == file_id)?;
        let (case_id, _, _) = self.scope.as_ref()?;
        let position = self.history.back()?;
        Some(FilesNavigation {
            case_id: case_id.clone(),
            source_id: file.data_source_id.clone(),
            file_id: file.id.clone(),
            request: DeletedFilesRequest {
                generation: self.generation,
                case_id: case_id.clone(),
                source_id: self.scope.as_ref()?.1.clone(),
                source_ids: self.scope.as_ref()?.2.clone(),
                allocation: self.allocation,
                sort: self.sort,
                descending: self.descending,
                page: position.page,
                cursor: position.cursor.clone(),
            },
        })
    }

    /// Rendering emits only typed query/navigation intents; no storage access.
    pub fn ui(&mut self, ui: &mut egui::Ui, keys: bool) -> DeletedFilesUiOutcome {
        egui::ScrollArea::vertical()
            .id_salt(("deleted-files-page", self.scope()))
            .auto_shrink([false, false])
            .show(ui, |ui| self.show_page(ui, keys))
            .inner
    }

    fn show_page(&mut self, ui: &mut egui::Ui, keys: bool) -> DeletedFilesUiOutcome {
        use egui_extras::{Column, TableBuilder};
        let mut result = DeletedFilesUiOutcome::default();
        let compact = ui.clip_rect().height() < 180.;
        let help = "Filters indexed records only. Counts may change as indexing continues.";
        if self.scope.is_none() {
            ui.label("Select a case or an indexed source.");
            if let Some(error) = &self.error {
                ui.colored_label(ERROR_COLOR, error);
            }
            return result;
        }
        if matches!(
            self.allocation,
            AllocationMode::Deleted | AllocationMode::All
        ) {
            ui.small("Read-only · Deleted files may be recoverable, but the index cannot confirm whether their contents are intact.");
        } else {
            ui.small("Read-only · Indexed files");
        }
        let mut previous = false;
        let mut next = false;
        let mut allocation = self.allocation;
        let mut refresh = false;
        crate::theme::strip(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if !compact {
                ui.strong("Deleted files");
                ui.separator();
                ui.label("Allocation");
            }
            egui::ComboBox::from_id_salt("deleted-files-allocation")
                .selected_text(if compact {
                    match allocation {
                        AllocationMode::Derived => "Derived",
                        AllocationMode::All => "All states",
                        mode => mode.label(),
                    }
                } else {
                    allocation.label()
                })
                .show_ui(ui, |ui| {
                    for mode in [
                        AllocationMode::Deleted,
                        AllocationMode::Allocated,
                        AllocationMode::Derived,
                        AllocationMode::All,
                    ] {
                        ui.selectable_value(&mut allocation, mode, mode.label());
                    }
                })
                .response
                .on_hover_text(help);
            refresh = ui
                .button("Refresh")
                .on_hover_text("Refresh from the first page")
                .clicked();
            if !self.is_loading()
                && self.error.is_none()
                && let Some(page) = &self.page
            {
                previous = ui
                    .add_enabled(self.history.len() > 1, egui::Button::new("Previous"))
                    .clicked();
                ui.label(format!("Page {}", page.page));
                next = ui
                    .add_enabled(page.next_cursor.is_some(), egui::Button::new("Next"))
                    .clicked();
                ui.small(format!(
                    "{} of {}",
                    page.items.len(),
                    super::count_label(page.total, "file")
                ))
                .on_hover_ui(|ui| {
                    ui.label(format!("Index snapshot {} · {help}", page.as_of_watermark));
                });
            }
        });
        });
        // A changed filter wins over a simultaneous refresh: one request only.
        result.request = if allocation != self.allocation {
            self.set_allocation(allocation)
        } else if refresh {
            self.refresh()
        } else {
            None
        };
        if result.request.is_some() {
            return result;
        }
        if self.is_loading() {
            ui.spinner();
            ui.label("Loading indexed file page…");
        }
        if let Some(error) = &self.error {
            ui.colored_label(ERROR_COLOR, error);
            if ui.button("Retry from start").clicked() {
                result.request = self.refresh();
            }
        }
        if self.is_loading() || self.error.is_some() {
            return result;
        }
        let Some(page) = self.page.as_ref() else {
            return result;
        };
        let count = page.items.len();
        if previous || next {
            result.request = if previous {
                self.previous_page()
            } else {
                self.next_page()
            };
            return result;
        }
        if count == 0 {
            ui.label("No matching indexed files in this scope. Try a different source or allocation state.");
            return result;
        }
        let mut sort = None;
        let mut activate = None;
        let mut reveal = false;
        if keys {
            ui.input_mut(|input| {
                input.events.retain(|event| {
                    let egui::Event::Key {
                        key,
                        pressed: true,
                        modifiers,
                        repeat,
                        ..
                    } = event
                    else {
                        return true;
                    };
                    if modifiers.any() {
                        return true;
                    }
                    let last = count - 1;
                    self.highlighted = Some(match key {
                        egui::Key::ArrowDown => self.highlighted.map_or(0, |i| (i + 1).min(last)),
                        egui::Key::ArrowUp => {
                            self.highlighted.map_or(last, |i| i.saturating_sub(1))
                        }
                        egui::Key::Enter if !repeat && self.highlighted.is_some() => {
                            activate = self.highlighted;
                            return false;
                        }
                        _ => return true,
                    });
                    reveal = true;
                    false
                });
            });
        }
        // Separate horizontal panning from vertical row scrolling so the
        // sortable headers stay visible and long paths never widen a column.
        let height = (ui.available_height() - 48.0).max(100.0);
        egui::ScrollArea::horizontal()
            .id_salt("deleted-files-columns")
            .show(ui, |ui| {
                let mut table = TableBuilder::new(ui)
                    .id_salt("deleted-files-grid")
                    .sense(egui::Sense::click());
                if reveal && let Some(index) = self.highlighted {
                    table = table.scroll_to_row(index, None);
                }
                table
                    .striped(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .max_scroll_height(height)
                    .column(Column::exact(170.0))
                    .column(Column::exact(240.0))
                    .column(Column::exact(145.0))
                    .column(Column::exact(100.0))
                    .column(Column::exact(170.0))
                    .column(Column::exact(105.0))
                    .column(Column::exact(220.0))
                    .header(if compact { 24. } else { 30. }, |mut header| {
                        for key in SORTS {
                            header.col(|ui| {
                                if super::Desktop::column_heading(
                                    ui,
                                    key.label(),
                                    self.sort == key,
                                    self.descending,
                                ) {
                                    sort = Some(key);
                                }
                            });
                        }
                        header.col(|ui| {
                            ui.strong("Source / allocation");
                        });
                    })
                    .body(|body| {
                        body.rows(if compact { 26. } else { 30. }, count, |mut row| {
                            let index = row.index();
                            let file = &page.items[index];
                            row.set_selected(self.highlighted == Some(index));
                            row.col(|ui| {
                                let label = file_label(&file.name);
                                ui.add(
                                    egui::Label::new(label.as_ref())
                                        .selectable(false)
                                        .truncate(),
                                )
                                .on_hover_ui(|ui| {
                                    ui.label(format!(
                                        "{}\n{} · {}\nClick or press Enter to view in Files",
                                        short(&file.name, 256),
                                        short(&file.kind, 24),
                                        short(&file.path, 512)
                                    ));
                                });
                            });
                            let path = short(&file.path, 512);
                            let mime = short(&file.mime_type, 128);
                            let mut size_buf = [0u8; 20];
                            let size_text = file
                                .size
                                .map_or("", |size| format_u64(size, &mut size_buf));
                            let modified = file
                                .modified_at
                                .as_deref()
                                .map_or(Cow::Borrowed(""), |v| short(v, 64));
                            let mut art_buf = [0u8; 20];
                            let art_text = format_u64(file.artifact_count, &mut art_buf);
                            let source_alloc = format!(
                                "{} · {}",
                                short(&file.data_source_id, 128),
                                short(&file.allocation, 20)
                            );
                            for text in [
                                path.as_ref(),
                                mime.as_ref(),
                                size_text,
                                modified.as_ref(),
                                art_text,
                                source_alloc.as_str(),
                            ] {
                                row.col(|ui| {
                                    ui.add(egui::Label::new(text).selectable(false).truncate())
                                        .on_hover_ui(|ui| {
                                            ui.label(text);
                                        });
                                });
                            }
                            if row
                                .response()
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                activate = Some(index);
                            }
                        })
                    });
            });
        if let Some(key) = sort {
            result.request = self.sort_by(key);
            return result;
        }
        if let Some(index) = activate {
            self.highlighted = Some(index);
            result.open_in_files = self.open_in_files(&page.items[index].id);
        }
        result
    }
}

fn identifier(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && !id.chars().any(char::is_control)
}
fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    std::str::from_utf8(&buf[i..]).unwrap()
}

fn file_label(name: &str) -> Cow<'_, str> {
    let truncated = short(super::display_file_name(name), 72);
    if truncated.contains(['\r', '\n']) {
        Cow::Owned(truncated.replace(['\r', '\n'], " "))
    } else {
        truncated
    }
}

fn short(text: &str, chars: usize) -> Cow<'_, str> {
    if let Some((idx, _)) = text.char_indices().nth(chars) {
        let mut value = String::with_capacity(idx + '…'.len_utf8());
        value.push_str(&text[..idx]);
        value.push('…');
        Cow::Owned(value)
    } else {
        Cow::Borrowed(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_whitespace_names_remain_visible_navigation_targets() {
        assert_eq!(file_label(""), "(unnamed)");
        assert_eq!(file_label(" \t"), "(whitespace only)");
        assert_eq!(file_label(" file "), " file ");
        assert_eq!(file_label("file\nname"), "file name");
    }

    fn sources() -> Vec<String> {
        vec!["source-1".into(), "source-2".into()]
    }
    fn file(id: &str, source: &str, allocation: &str) -> FileRecord {
        FileRecord {
            id: id.into(),
            case_id: "case-a".into(),
            data_source_id: source.into(),
            parent_id: None,
            name: "record".into(),
            path: "/record".into(),
            extension: "".into(),
            mime_type: "application/octet-stream".into(),
            acquisition_mime_type: "application/octet-stream".into(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: Some(10),
            modified_at: None,
            created_at: None,
            accessed_at: None,
            hash: None,
            kind: "file".into(),
            allocation: allocation.into(),
            artifact_count: 0,
            tags: vec![],
            owner: None,
            permissions: None,
            preview_text: Some("private preview".into()),
            content_path: Some("private path".into()),
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: vec![],
        }
    }
    fn page(
        request: &DeletedFilesRequest,
        items: Vec<FileRecord>,
        next: Option<&str>,
    ) -> Page<FileRecord> {
        Page {
            items,
            total: 3,
            page: request.page,
            page_size: PAGE_SIZE,
            next_cursor: next.map(str::to_owned),
            previous_cursor: None,
            as_of_watermark: 11,
        }
    }
    fn selected() -> (DeletedFilesView, DeletedFilesRequest) {
        let mut view = DeletedFilesView::new();
        let req = view.select_scope("case-a", None, &sources()).unwrap();
        (view, req)
    }
    #[test]
    fn exact_backend_contract_and_modes() {
        let (mut view, first) = selected();
        let query = first.query();
        assert_eq!(query.page, Some(1));
        assert_eq!(query.limit, Some(50));
        assert_eq!(query.allocation.as_deref(), Some("deleted"));
        assert_eq!(query.sort_by.as_deref(), Some("name"));
        assert_eq!(query.sort_direction.as_deref(), Some("asc"));
        assert!(query.derived.is_none());
        for (mode, expected) in [
            (AllocationMode::Allocated, Some("allocated")),
            (AllocationMode::Derived, Some("derived")),
            (AllocationMode::All, None),
        ] {
            assert_eq!(
                view.set_allocation(mode)
                    .unwrap()
                    .query()
                    .allocation
                    .as_deref(),
                expected
            );
        }
        let changed = view.sort_by(FileSort::ArtifactCount).unwrap();
        assert_eq!(changed.query().sort_by.as_deref(), Some("artifactCount"));
        assert_eq!(changed.query().sort_direction.as_deref(), Some("asc"));
        assert_eq!(
            view.sort_by(FileSort::ArtifactCount)
                .unwrap()
                .query()
                .sort_direction
                .as_deref(),
            Some("desc")
        );
        assert_eq!(
            view.sort_by(FileSort::MimeType)
                .unwrap()
                .query()
                .sort_by
                .as_deref(),
            Some("mimeType")
        );
    }
    #[test]
    fn stale_aba_case_scope_catalog_and_retry_are_fenced() {
        let (mut view, first_a) = selected();
        let b = view.select_scope("case-b", None, &[]).unwrap();
        let second_a = view.select_scope("case-a", None, &sources()).unwrap();
        assert!(first_a.generation < b.generation && b.generation < second_a.generation);
        assert!(!view.apply_page(&first_a, page(&first_a, vec![], None)));
        assert!(!view.apply_error(&b, "late"));
        assert!(view.apply_error(&second_a, "unavailable"));
        assert!(view.page().is_none() && view.error().is_some());
        let retry = view.refresh().unwrap();
        assert_ne!(retry.generation, second_a.generation);
        assert!(!view.apply_page(&second_a, page(&second_a, vec![], None)));
        assert!(view.apply_page(&retry, page(&retry, vec![], None)));
        let catalog_changed = view
            .select_scope("case-a", None, &["source-1".into()])
            .unwrap();
        assert!(!view.apply_page(&retry, page(&retry, vec![], None)));
        assert!(view.apply_page(&catalog_changed, page(&catalog_changed, vec![], None)));
        view.clear();
        assert!(!view.apply_error(&catalog_changed, "late after clear"));
    }
    #[test]
    fn cursor_history_and_sort_refresh_are_bounded() {
        let (mut view, mut req) = selected();
        for n in 0..70 {
            let cursor = format!("next-{n}");
            assert!(view.apply_page(
                &req,
                page(&req, vec![file("id", "source-1", "deleted")], Some(&cursor))
            ));
            req = view.next_page().unwrap();
            assert_eq!(req.page, (n + 2) as u64);
            assert_eq!(req.cursor.as_deref(), Some(cursor.as_str()));
        }
        assert_eq!(view.history.len(), MAX_HISTORY);
        assert!(view.apply_page(&req, page(&req, vec![], None)));
        assert_eq!(view.previous_page().unwrap().page, 70);
        let changed = view.sort_by(FileSort::Size).unwrap();
        assert_eq!(changed.page, 1);
        assert!(changed.cursor.is_none());
        assert_eq!(view.history.len(), 1);
        assert!(view.page().is_none());
    }
    #[test]
    fn rejects_invalid_pages_and_prevents_navigation_on_error() {
        let (mut view, req) = selected();
        let alien = page(&req, vec![file("id", "foreign", "deleted")], None);
        assert!(!view.apply_page(&req, alien));
        assert!(view.error().is_some());
        assert!(view.open_in_files("id").is_none());
        let req = view.refresh().unwrap();
        let wrong_allocation = page(&req, vec![file("id", "source-1", "allocated")], None);
        assert!(!view.apply_page(&req, wrong_allocation));
        let req = view.refresh().unwrap();
        let mut wrong_case = file("id", "source-1", "deleted");
        wrong_case.case_id = "other-case".into();
        assert!(!view.apply_page(&req, page(&req, vec![wrong_case], None)));
        let req = view.refresh().unwrap();
        let mut missing_case = file("id", "source-1", "deleted");
        missing_case.case_id.clear();
        assert!(!view.apply_page(&req, page(&req, vec![missing_case], None)));
        let req = view.refresh().unwrap();
        let mut wrong_page = page(&req, vec![], None);
        wrong_page.page_size = 500;
        assert!(!view.apply_page(&req, wrong_page));
        let req = view.refresh().unwrap();
        let mut bad_cursor = page(&req, vec![], Some(""));
        bad_cursor.total = 0;
        assert!(!view.apply_page(&req, bad_cursor));
    }
    #[test]
    fn navigation_only_from_current_checked_page_and_strips_private_paths() {
        let (mut view, req) = selected();
        assert!(view.apply_page(
            &req,
            page(&req, vec![file("id", "source-2", "deleted")], None)
        ));
        assert!(view.page().unwrap().items[0].preview_text.is_none());
        assert!(view.page().unwrap().items[0].content_path.is_none());
        assert!(view.open_in_files("alien").is_none());
        let intent = view.open_in_files("id").unwrap();
        assert_eq!(
            (
                intent.case_id.as_str(),
                intent.source_id.as_str(),
                intent.file_id.as_str()
            ),
            ("case-a", "source-2", "id")
        );
        assert_eq!(intent.query().allocation.as_deref(), Some("deleted"));
        let next = view.refresh().unwrap();
        assert!(view.open_in_files("id").is_none());
        assert!(!view.apply_page(&req, page(&req, vec![], None)));
        assert!(view.apply_page(&next, page(&next, vec![], None)));
        assert!(view.open_in_files("id").is_none());
    }
    #[test]
    fn stale_filter_and_cursor_replies_cannot_cross_current_request() {
        let (mut view, first) = selected();
        let allocated = view.set_allocation(AllocationMode::Allocated).unwrap();
        assert!(!view.apply_page(
            &first,
            page(&first, vec![file("id", "source-1", "deleted")], None)
        ));
        assert!(view.apply_page(
            &allocated,
            page(
                &allocated,
                vec![file("id", "source-1", "allocated")],
                Some("opaque")
            )
        ));
        let next = view.next_page().unwrap();
        assert_eq!(next.query().cursor.as_deref(), Some("opaque"));
        assert_eq!(next.query().page, Some(2));
        assert!(!view.apply_error(&allocated, "late first page error"));
        assert!(view.apply_page(
            &next,
            page(&next, vec![file("second", "source-2", "allocated")], None)
        ));
        let intent = view.open_in_files("second").unwrap();
        assert_eq!(intent.query().cursor.as_deref(), Some("opaque"));
        assert_eq!(intent.query().page, Some(2));
        assert!(view.open_in_files("id").is_none());
    }
    #[test]
    fn rejects_duplicate_ids_and_oversized_cursors() {
        let (mut view, req) = selected();
        assert!(!view.apply_page(
            &req,
            page(
                &req,
                vec![
                    file("id", "source-1", "deleted"),
                    file("id", "source-2", "deleted")
                ],
                None
            )
        ));
        let req = view.refresh().unwrap();
        let oversize = "x".repeat(MAX_CURSOR + 1);
        assert!(!view.apply_page(&req, page(&req, vec![], Some(&oversize))));
        assert!(view.error().is_some() && view.next_page().is_none());
    }
    #[test]
    fn invalid_scope_and_unscoped_reply_are_not_accepted() {
        let mut view = DeletedFilesView::new();
        assert!(
            view.select_scope("case", Some("unknown"), &sources())
                .is_none()
        );
        assert!(view.error().is_some());
        let req = view
            .select_scope("case-a", Some("source-1"), &sources())
            .unwrap();
        let invalid = page(&req, vec![file("id", "source-2", "deleted")], None);
        assert!(!view.apply_page(&req, invalid));
        assert!(view.error().is_some());
        assert!(
            view.select_scope("case-a", None, &["source-1".into(), "source-1".into()])
                .is_none()
        );
    }
}
