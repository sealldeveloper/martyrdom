//! Navigation state for the native source-file explorer.
//!
//! This module performs no I/O. Hand an [`ExplorerRequest`] to a worker, then
//! deliver its response with [`SourceExplorer::apply_page`] or
//! [`SourceExplorer::apply_error`]. In particular, do not fetch pages while
//! rendering the UI. Only the displayed rows, directory breadcrumbs and a
//! bounded number of opaque cursors are retained; previous pages are fetched
//! again rather than cached.

use std::{collections::VecDeque, sync::Arc};

use martyrdom_api::models::{FileHierarchyQuery, FileRecord, Page};

pub const EXPLORER_PAGE_SIZE: u64 = 50;
pub const MAX_CURSOR_HISTORY: usize = 64;
pub const MAX_DIRECTORY_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub struct ExplorerRequest {
    pub sidebar: bool,
    /// Return this request unchanged with the result, including its generation.
    pub generation: u64,
    pub case_id: String,
    pub source_id: String,
    /// `None` requests the source root; otherwise request this file's children.
    pub parent_id: Option<String>,
    pub query: FileHierarchyQuery,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageMetadata {
    pub total: u64,
    pub page: u64,
    pub page_size: u64,
    pub next_cursor: Option<String>,
    pub previous_cursor: Option<String>,
    pub as_of_watermark: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavigationError {
    NoSource,
    WrongSource,
    WrongCase,
    NotDirectory,
    NotCurrentChild,
    DepthLimit,
}

#[derive(Debug, Clone)]
struct CursorPosition {
    page: u64,
    cursor: Option<String>,
}

#[derive(Debug, Clone)]
struct DirectoryCrumb {
    id: String,
    name: String,
    /// Only cursor positions, not the previous directory's rows, are saved.
    history: VecDeque<CursorPosition>,
}

/// A source-scoped, bounded-row explorer. Its pending request is invalidated
/// on every navigation, refresh, and case switch.
#[derive(Debug, Clone)]
pub struct SourceExplorer {
    case_id: String,
    source_id: Option<String>,
    // Menu bookmarks share the complete ancestor path and its saved page cursors.
    breadcrumbs: Arc<Vec<DirectoryCrumb>>,
    history: VecDeque<CursorPosition>,
    entries: Arc<[FileRecord]>,
    metadata: Option<PageMetadata>,
    loading: bool,
    error: Option<String>,
    generation: u64,
    pending: Option<ExplorerRequest>,
}

impl SourceExplorer {
    pub fn new(case_id: impl Into<String>) -> Self {
        Self {
            case_id: case_id.into(),
            source_id: None,
            breadcrumbs: Arc::default(),
            history: VecDeque::new(),
            entries: Arc::default(),
            metadata: None,
            loading: false,
            error: None,
            generation: 0,
            pending: None,
        }
    }

    pub fn case_id(&self) -> &str {
        &self.case_id
    }

    pub fn source_id(&self) -> Option<&str> {
        self.source_id.as_deref()
    }

    pub fn parent_id(&self) -> Option<&str> {
        self.breadcrumbs.last().map(|crumb| crumb.id.as_str())
    }

    /// Directory IDs and labels, from source root to the current directory.
    pub fn breadcrumbs(&self) -> impl ExactSizeIterator<Item = (&str, &str)> + DoubleEndedIterator {
        self.breadcrumbs
            .iter()
            .map(|crumb| (crumb.id.as_str(), crumb.name.as_str()))
    }

    // A row action can update the explorer while its current frame is rendering.
    pub fn page_snapshot(&self) -> Arc<[FileRecord]> {
        Arc::clone(&self.entries)
    }

    pub fn entries(&self) -> &[FileRecord] {
        &self.entries
    }

    pub fn metadata(&self) -> Option<&PageMetadata> {
        self.metadata.as_ref()
    }

    pub fn requested_page(&self) -> Option<u64> {
        self.history.back().map(|position| position.page)
    }

    pub fn is_loading(&self) -> bool {
        self.loading
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn pending_request(&self) -> Option<&ExplorerRequest> {
        self.pending.as_ref()
    }

    pub fn can_go_up(&self) -> bool {
        !self.breadcrumbs.is_empty()
    }

    pub fn can_previous_page(&self) -> bool {
        !self.loading && self.history.len() > 1
    }

    pub fn can_next_page(&self) -> bool {
        !self.loading
            && self
                .metadata
                .as_ref()
                .is_some_and(|metadata| metadata.next_cursor.is_some())
    }

    /// Discard all state (including the selected source) and invalidate any
    /// response from the previous case, even when the new case ID is identical.
    pub fn reset_for_case(&mut self, case_id: impl Into<String>) {
        self.invalidate();
        self.case_id = case_id.into();
        self.source_id = None;
        self.breadcrumbs = Arc::default();
        self.history.clear();
    }

    /// Select a source and request its first root page. An empty ID deselects
    /// the source and returns no request.
    pub fn select_source(&mut self, source_id: impl Into<String>) -> Option<ExplorerRequest> {
        self.invalidate();
        self.source_id = None;
        self.breadcrumbs = Arc::default();
        self.history.clear();
        let source_id = source_id.into();
        if source_id.is_empty() {
            return None;
        }
        self.source_id = Some(source_id);
        self.first_page();
        self.request()
    }

    /// Jump directly to a preloaded folder page inside `source_id` with full
    /// ancestor breadcrumbs and pagination history (used when opening a linked
    /// source file from an artifact or registry hive).
    pub fn open_at_location(
        &mut self,
        source_id: String,
        breadcrumbs: Vec<(String, String)>,
        history: Vec<(u64, Option<String>)>,
        page: Page<FileRecord>,
    ) -> bool {
        if source_id.is_empty() || breadcrumbs.len() > MAX_DIRECTORY_DEPTH {
            return false;
        }
        let parent_id = breadcrumbs.last().map(|(id, _)| id.as_str());
        if page.items.len() > EXPLORER_PAGE_SIZE as usize
            || page.page_size != EXPLORER_PAGE_SIZE
            || page.items.iter().any(|item| {
                item.data_source_id != source_id
                    || item.parent_id.as_deref() != parent_id
                    || (!item.case_id.is_empty() && item.case_id != self.case_id)
            })
        {
            return false;
        }
        self.invalidate();
        self.source_id = Some(source_id);
        let crumbs = breadcrumbs
            .into_iter()
            .map(|(id, name)| {
                let mut h = VecDeque::with_capacity(1);
                h.push_back(CursorPosition {
                    page: 1,
                    cursor: None,
                });
                DirectoryCrumb {
                    id,
                    name,
                    history: h,
                }
            })
            .collect();
        self.breadcrumbs = Arc::new(crumbs);
        self.history.clear();
        if history.is_empty() {
            self.history.push_back(CursorPosition {
                page: page.page.max(1),
                cursor: None,
            });
        } else {
            let skip = history.len().saturating_sub(MAX_CURSOR_HISTORY);
            for (p, c) in history.into_iter().skip(skip) {
                self.history.push_back(CursorPosition { page: p, cursor: c });
            }
        }
        self.entries = page.items.into();
        self.metadata = Some(PageMetadata {
            total: page.total,
            page: page.page,
            page_size: page.page_size,
            next_cursor: page.next_cursor,
            previous_cursor: page.previous_cursor,
            as_of_watermark: page.as_of_watermark,
        });
        self.loading = false;
        self.error = None;
        self.pending = None;
        true
    }

    /// Prepare a sidebar selection without replacing the current view on failure.
    pub(super) fn sidebar_target(
        &self,
        folder: &Self,
        entry: &FileRecord,
    ) -> Result<(Self, Option<ExplorerRequest>), NavigationError> {
        if folder.case_id != self.case_id {
            return Err(NavigationError::WrongCase);
        }
        let mut target = folder.clone();
        // The sidebar has its own request sequence. Continue the main sequence
        // even for file selections, so a subsequent refresh cannot reuse an ID.
        target.generation = self.generation;
        let request = if entry.kind == "directory" {
            Some(target.enter_directory(entry)?)
        } else {
            None
        };
        Ok((target, request))
    }

    /// Enter a directory visible on this page. A record from another source,
    /// case, directory, or page cannot change the current navigation path.
    pub fn enter_directory(
        &mut self,
        directory: &FileRecord,
    ) -> Result<ExplorerRequest, NavigationError> {
        let source = self.source_id.as_deref().ok_or(NavigationError::NoSource)?;
        if directory.data_source_id != source {
            return Err(NavigationError::WrongSource);
        }
        // case_id is omitted when FileRecord is deserialized from the API.
        if !directory.case_id.is_empty() && directory.case_id != self.case_id {
            return Err(NavigationError::WrongCase);
        }
        if directory.kind != "directory" {
            return Err(NavigationError::NotDirectory);
        }
        if directory.parent_id.as_deref() != self.parent_id() {
            return Err(NavigationError::NotCurrentChild);
        }
        let current = self
            .entries
            .iter()
            .find(|entry| entry.id == directory.id && entry.kind == "directory")
            .ok_or(NavigationError::NotCurrentChild)?;
        if self.breadcrumbs.len() >= MAX_DIRECTORY_DEPTH {
            return Err(NavigationError::DepthLimit);
        }
        let id = current.id.clone();
        let name = current.name.clone();
        let history = std::mem::take(&mut self.history);
        Arc::make_mut(&mut self.breadcrumbs).push(DirectoryCrumb { id, name, history });
        self.first_page();
        Ok(self.request().expect("a selected source exists"))
    }

    /// Go to the parent directory and re-fetch its prior page. No full pages
    /// are retained in breadcrumbs.
    pub fn go_up(&mut self) -> Option<ExplorerRequest> {
        let crumb = Arc::make_mut(&mut self.breadcrumbs).pop()?;
        self.history = crumb.history;
        self.request()
    }

    /// Return to the source root and fetch its first page.
    pub fn root(&mut self) -> Option<ExplorerRequest> {
        self.source_id.as_ref()?;
        self.breadcrumbs = Arc::default();
        self.first_page();
        self.request()
    }

    /// Re-fetch the current directory and cursor position, including after an
    /// error. A caller may use `root` instead to start from a fresh cursor.
    pub(super) fn bookmark(&self) -> Self {
        Self {
            source_id: self.source_id.clone(),
            breadcrumbs: self.breadcrumbs.clone(),
            history: self.history.clone(),
            ..Self::new(self.case_id.clone())
        }
    }

    pub(super) fn restore_bookmark(&mut self, mut saved: Self) -> Option<ExplorerRequest> {
        if saved.case_id != self.case_id {
            return None;
        }
        saved.generation = self.generation;
        *self = saved;
        self.request()
    }

    pub fn refresh(&mut self) -> Option<ExplorerRequest> {
        self.request()
    }

    pub fn next_page(&mut self) -> Option<ExplorerRequest> {
        if !self.can_next_page() {
            return None;
        }
        let cursor = self.metadata.as_ref()?.next_cursor.clone()?;
        let page = self.history.back()?.page.checked_add(1)?;
        self.history.push_back(CursorPosition {
            page,
            cursor: Some(cursor),
        });
        if self.history.len() > MAX_CURSOR_HISTORY {
            self.history.pop_front();
        }
        self.request()
    }

    /// API hierarchy cursors are forward-only; the previous request's cursor
    /// is saved locally and the page is re-fetched rather than cached.
    pub fn previous_page(&mut self) -> Option<ExplorerRequest> {
        if !self.can_previous_page() {
            return None;
        }
        self.history.pop_back();
        self.request()
    }

    /// Returns false for stale/out-of-order or malformed pages. An invalid
    /// *current* response instead records an error and stops loading.
    pub fn apply_page(&mut self, request: &ExplorerRequest, page: Page<FileRecord>) -> bool {
        if !self.matches_pending(request) {
            return false;
        }
        let expected_page = self.history.back().map(|position| position.page);
        if page.items.len() > EXPLORER_PAGE_SIZE as usize
            || page.page_size != EXPLORER_PAGE_SIZE
            || Some(page.page) != expected_page
            || page.items.iter().any(|item| {
                item.data_source_id != request.source_id
                    || item.parent_id != request.parent_id
                    || (!item.case_id.is_empty() && item.case_id != request.case_id)
            })
        {
            self.finish_error("invalid source explorer page".into());
            return false;
        }
        self.entries = page.items.into();
        self.metadata = Some(PageMetadata {
            total: page.total,
            page: page.page,
            page_size: page.page_size,
            next_cursor: page.next_cursor,
            previous_cursor: page.previous_cursor,
            as_of_watermark: page.as_of_watermark,
        });
        self.loading = false;
        self.error = None;
        self.pending = None;
        true
    }

    /// Returns false if this error belongs to a stale request.
    pub fn apply_error(&mut self, request: &ExplorerRequest, error: impl ToString) -> bool {
        if !self.matches_pending(request) {
            return false;
        }
        self.finish_error(error.to_string());
        true
    }

    fn first_page(&mut self) {
        self.history.clear();
        self.history.push_back(CursorPosition {
            page: 1,
            cursor: None,
        });
    }

    fn invalidate(&mut self) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("source explorer request generation exhausted");
        self.pending = None;
        self.entries = Arc::default();
        self.metadata = None;
        self.loading = false;
        self.error = None;
    }

    fn request(&mut self) -> Option<ExplorerRequest> {
        let source_id = self.source_id.clone()?;
        let position = self.history.back()?.clone();
        self.invalidate();
        let request = ExplorerRequest {
            sidebar: false,
            generation: self.generation,
            case_id: self.case_id.clone(),
            source_id: source_id.clone(),
            parent_id: self.parent_id().map(str::to_owned),
            query: FileHierarchyQuery {
                cursor: position.cursor,
                page: Some(position.page),
                limit: Some(EXPLORER_PAGE_SIZE),
                page_size: None,
                data_source_id: Some(source_id),
            },
        };
        self.pending = Some(request.clone());
        self.loading = true;
        Some(request)
    }

    fn matches_pending(&self, request: &ExplorerRequest) -> bool {
        self.loading
            && self.pending.as_ref().is_some_and(|pending| {
                pending.generation == request.generation
                    && pending.case_id == request.case_id
                    && pending.source_id == request.source_id
                    && pending.parent_id == request.parent_id
                    && pending.query.cursor == request.query.cursor
                    && pending.query.page == request.query.page
                    && pending.query.limit == request.query.limit
                    && pending.query.page_size == request.query.page_size
                    && pending.query.data_source_id == request.query.data_source_id
            })
            && self.case_id == request.case_id
            && self.source_id.as_deref() == Some(request.source_id.as_str())
            && self.parent_id() == request.parent_id.as_deref()
    }

    fn finish_error(&mut self, error: String) {
        self.entries = Arc::default();
        self.metadata = None;
        self.loading = false;
        self.error = Some(error);
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(id: &str, source: &str, parent: Option<&str>, kind: &str) -> FileRecord {
        FileRecord {
            id: id.into(),
            case_id: "case-a".into(),
            data_source_id: source.into(),
            parent_id: parent.map(str::to_owned),
            name: id.into(),
            path: id.into(),
            extension: String::new(),
            mime_type: String::new(),
            acquisition_mime_type: String::new(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: None,
            modified_at: None,
            created_at: None,
            accessed_at: None,
            hash: None,
            kind: kind.into(),
            allocation: "allocated".into(),
            artifact_count: 0,
            tags: Vec::new(),
            owner: None,
            permissions: None,
            preview_text: None,
            content_path: None,
            derivation_depth: 0,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
        }
    }

    fn page(items: Vec<FileRecord>, number: u64, next: Option<&str>) -> Page<FileRecord> {
        Page {
            items,
            total: 5000,
            page: number,
            page_size: EXPLORER_PAGE_SIZE,
            next_cursor: next.map(str::to_owned),
            previous_cursor: None,
            as_of_watermark: number * 10,
        }
    }

    #[test]
    fn validates_source_kind_and_current_parent_before_entering() {
        let mut state = SourceExplorer::new("case-a");
        assert_eq!(
            state
                .enter_directory(&file("dir", "one", None, "directory"))
                .err(),
            Some(NavigationError::NoSource)
        );
        let root = state.select_source("one").unwrap();
        assert_eq!(root.query.limit, Some(50));
        assert_eq!(root.query.data_source_id.as_deref(), Some("one"));
        assert!(state.apply_page(
            &root,
            page(
                vec![
                    file("dir", "one", None, "directory"),
                    file("f", "one", None, "file")
                ],
                1,
                None
            )
        ));
        assert_eq!(
            state
                .enter_directory(&file("dir", "two", None, "directory"))
                .err(),
            Some(NavigationError::WrongSource)
        );
        assert_eq!(
            state.enter_directory(&file("f", "one", None, "file")).err(),
            Some(NavigationError::NotDirectory)
        );
        assert_eq!(
            state
                .enter_directory(&file("unseen", "one", None, "directory"))
                .err(),
            Some(NavigationError::NotCurrentChild)
        );
        let mut other_case = file("dir", "one", None, "directory");
        other_case.case_id = "case-b".into();
        assert_eq!(
            state.enter_directory(&other_case).err(),
            Some(NavigationError::WrongCase)
        );
        let child = state
            .enter_directory(&file("dir", "one", None, "directory"))
            .unwrap();
        assert_eq!(child.parent_id.as_deref(), Some("dir"));
        assert_eq!(
            state.breadcrumbs().collect::<Vec<_>>(),
            vec![("dir", "dir")]
        );
    }

    #[test]
    fn sidebar_reopen_rejects_old_requests_and_failed_entry_preserves_location() {
        let mut folder = SourceExplorer::new("case-a");
        let root = folder.select_source("one").unwrap();
        let dir = file("dir", "one", None, "directory");
        let item = file("item", "one", None, "file");
        assert!(folder.apply_page(&root, page(vec![dir.clone(), item.clone()], 1, None)));
        let (main, old) = folder.sidebar_target(&folder, &dir).unwrap();
        let (main, request) = main.sidebar_target(&folder, &item).unwrap();
        assert!(request.is_none());
        let (mut main, current) = main.sidebar_target(&folder, &dir).unwrap();
        assert!(!main.apply_error(&old.unwrap(), "stale"));
        let missing = file("missing", "one", None, "directory");
        assert!(matches!(
            main.sidebar_target(&folder, &missing),
            Err(NavigationError::NotCurrentChild)
        ));
        assert_eq!(main.parent_id(), Some("dir"));
        assert!(main.apply_page(&current.unwrap(), page(vec![], 1, None)));
    }

    #[test]
    fn drops_out_of_order_cross_source_and_case_responses() {
        let mut state = SourceExplorer::new("case-a");
        let first = state.select_source("one").unwrap();
        let second = state.refresh().unwrap();
        assert!(!state.apply_error(&first, "old failure"));
        assert!(!state.apply_page(&first, page(vec![], 1, None)));
        assert!(state.is_loading());
        assert!(state.apply_page(&second, page(vec![], 1, None)));
        let old_source = state.refresh().unwrap();
        let new_source = state.select_source("two").unwrap();
        assert!(!state.apply_page(&old_source, page(vec![], 1, None)));
        assert!(!state.apply_page(
            &new_source,
            page(vec![file("wrong", "one", None, "file")], 1, None)
        ));
        assert_eq!(state.error(), Some("invalid source explorer page"));
        let pending = state.refresh().unwrap();
        state.reset_for_case("case-b");
        assert!(!state.apply_page(&pending, page(vec![], 1, None)));
        assert!(!state.is_loading());
        assert_eq!(state.source_id(), None);
        assert!(state.entries().is_empty());
        assert!(state.metadata().is_none());
    }

    #[test]
    fn back_restores_parent_cursor_without_retaining_rows() {
        let mut state = SourceExplorer::new("case-a");
        let first = state.select_source("one").unwrap();
        assert!(state.apply_page(
            &first,
            page(vec![file("first", "one", None, "file")], 1, Some("next"))
        ));
        let second = state.next_page().unwrap();
        assert_eq!(second.query.page, Some(2));
        assert_eq!(second.query.cursor.as_deref(), Some("next"));
        assert!(state.entries().is_empty());
        let directory = file("dir", "one", None, "directory");
        assert!(state.apply_page(&second, page(vec![directory.clone()], 2, None)));
        let children = state.enter_directory(&directory).unwrap();
        assert_eq!(state.entries().len(), 0);
        assert_eq!(children.query.cursor, None);
        assert!(state.apply_page(
            &children,
            page(vec![file("child", "one", Some("dir"), "file")], 1, None)
        ));
        let mut saved = state.bookmark();
        assert!(Arc::ptr_eq(&state.breadcrumbs, &saved.breadcrumbs));
        let back = state.go_up().unwrap();
        assert_eq!(saved.parent_id(), Some("dir"));
        assert_eq!(saved.go_up().unwrap().query.cursor, back.query.cursor);
        assert_eq!(back.parent_id, None);
        assert_eq!(back.query.page, Some(2));
        assert_eq!(back.query.cursor.as_deref(), Some("next"));
        assert!(!state.apply_page(&children, page(vec![], 1, None)));
        assert!(state.apply_page(&back, page(vec![directory], 2, None)));
        let previous = state.previous_page().unwrap();
        assert_eq!(previous.query.page, Some(1));
        assert_eq!(previous.query.cursor, None);
        assert!(state.apply_page(&previous, page(vec![], 1, None)));
        assert!(state.previous_page().is_none());
        let root = state.root().unwrap();
        assert_eq!(root.query.page, Some(1));
    }

    #[test]
    fn frame_snapshot_is_shared_and_stays_bound_to_its_page() {
        let mut state = SourceExplorer::new("case-a");
        let request = state.select_source("one").unwrap();
        let rows = vec![file("first", "one", None, "file")];
        assert!(state.apply_page(&request, page(rows, 1, None)));
        let frame = state.page_snapshot();
        assert!(std::sync::Arc::ptr_eq(&frame, &state.page_snapshot()));
        let refresh = state.refresh().unwrap();
        assert!(state.entries().is_empty());
        let updated = vec![file("updated", "one", None, "file")];
        assert!(state.apply_page(&refresh, page(updated, 1, None)));
        assert_eq!(frame[0].id, "first");
        assert_eq!(state.entries()[0].id, "updated");
    }

    #[test]
    fn caps_rows_and_cursor_history_for_large_sources() {
        let mut state = SourceExplorer::new("case-a");
        let mut request = state.select_source("one").unwrap();
        for number in 1..=100 {
            let rows = (0..50)
                .map(|index| file(&format!("{number}-{index}"), "one", None, "file"))
                .collect();
            assert!(state.apply_page(&request, page(rows, number, Some("cursor"))));
            assert_eq!(state.entries().len(), 50);
            assert_eq!(state.metadata().unwrap().as_of_watermark, number * 10);
            if number < 100 {
                request = state.next_page().unwrap();
            }
            assert!(state.history.len() <= MAX_CURSOR_HISTORY);
        }
        assert_eq!(state.history.len(), MAX_CURSOR_HISTORY);
        assert_eq!(state.entries().len(), 50);
        let before = state.refresh().unwrap();
        assert!(!state.apply_page(
            &before,
            page(vec![file("oversize", "one", None, "file"); 51], 100, None)
        ));
        assert!(state.entries().is_empty());
        assert_eq!(state.error(), Some("invalid source explorer page"));
    }

    #[test]
    fn open_at_location_loads_folder_breadcrumbs_page_and_fences_stale_requests() {
        let mut state = SourceExplorer::new("case-a");
        let stale = state.select_source("other").unwrap();
        let target = file("target-file", "src-1", Some("dir-sub"), "file");
        let sibling = file("sibling-file", "src-1", Some("dir-sub"), "file");
        let ok = state.open_at_location(
            "src-1".into(),
            vec![
                ("dir-root".into(), "Users".into()),
                ("dir-sub".into(), "alice".into()),
            ],
            vec![(1, None), (2, Some("c2".into()))],
            page(vec![sibling, target], 2, Some("c3")),
        );
        assert!(ok);
        assert_eq!(state.source_id(), Some("src-1"));
        assert_eq!(state.parent_id(), Some("dir-sub"));
        let crumbs: Vec<_> = state.breadcrumbs().collect();
        assert_eq!(crumbs, vec![("dir-root", "Users"), ("dir-sub", "alice")]);
        assert_eq!(state.entries().len(), 2);
        assert_eq!(state.entries()[1].id, "target-file");
        assert_eq!(state.metadata().unwrap().page, 2);
        assert!(state.can_previous_page());
        assert!(state.can_next_page());
        assert!(!state.is_loading());
        // Stale in-flight request from before open_at_location must be ignored.
        assert!(!state.apply_page(&stale, page(vec![], 1, None)));
        assert_eq!(state.entries().len(), 2);
        // Going up navigates cleanly to the parent crumb.
        let up = state.go_up().unwrap();
        assert_eq!(up.source_id, "src-1");
        assert_eq!(up.parent_id.as_deref(), Some("dir-root"));
        assert_eq!(up.query.page, Some(1));
    }
}
