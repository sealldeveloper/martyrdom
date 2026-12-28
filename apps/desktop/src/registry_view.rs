//! Read-only native Registry workspace. No HTTP, filesystem, or database access
//! occurs on the render thread. The caller sends `Request` to a coordinator
//! worker and echoes that exact request in `apply_reply`.
//!
//! The worker must implement case/source-scoped hive discovery, hold a scoped
//! deletion activity lease through each evidence operation, and use the existing
//! `martyrdom_registry_view::RegistryViewerService` for open/keys/values/search.
//! A file name or MIME hint is not proof of a valid hive: opening verifies bytes.
//! Allocated directory hives and LOG companions use pinned, bounded reads in
//! `apps/api/src/registry.rs`; the locator-only parsed cache was removed. For
//! original bytes without an indexed digest, in-place changes cannot be proved
//! absent. Derived/image reads, admission-time identity and Windows/macOS
//! behavior require separate verification before claiming provenance or parity.

#[path = "registry_grid.rs"]
mod registry_grid;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use eframe::egui::{self, Color32};
use martyrdom_api::{NativeCore, models::FileRecord};
use martyrdom_registry_view::{
    CancellationToken, CursorPage, DefaultExposurePolicy, EvidenceAllocation, ExposureDecision,
    HiveKind, HiveLocator, HiveOpenResponse, KeyPageRequest, MAX_CURSOR_BYTES, MAX_PAGE_LIMIT,
    MAX_SEARCH_BYTES, OpaqueCursor, PageQuery, RegistryExposurePolicy, RegistryKeySummary,
    RegistryProvenance, RegistrySearchHit, RegistryValue, RegistryValueData, SearchRequest,
    SearchScope, ValuePageRequest,
};

#[path = "registry_navigation.rs"]
mod registry_navigation;
use registry_navigation::Navigation;

const PAGE_LIMIT: u16 = 100;
const MAX_CATALOG_ROWS: usize = 250;
const MAX_TREE_ROWS: usize = 2_048;
const MAX_TREE_DEPTH: usize = 256;
const ERROR: Color32 = Color32::from_rgb(220, 98, 98);
const WARNING: Color32 = Color32::from_rgb(224, 167, 69);

/// Bounded, case-owned candidate from the native coordinator. The backend
/// MUST NOT promise that a candidate parses successfully until `Open` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryHiveReference {
    pub locator: HiveLocator,
    pub display_name: String,
    pub source_path: String,
    pub hive_kind: HiveKind,
    /// Unindexed legacy candidates have no known size; never present zero as
    /// a measured length. Open validates the actual bounded evidence bytes.
    pub byte_length: Option<u64>,
    pub allocation: EvidenceAllocation,
    pub profile_name: Option<String>,
}

/// The generation is unique across all requests in one view lifetime, including
/// case/source A → B → A and hive A → B → A. Workers must return this same value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub generation: u128,
    pub case_id: String,
    pub source_id: Option<String>,
    pub operation: Operation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Catalog { cursor: Option<String>, limit: u16 },
    Inspect(HiveLocator),
    Open(HiveLocator),
    Keys(KeyPageRequest),
    Values(ValuePageRequest),
    Search(SearchRequest),
}

/// Candidate-only keyset page. Discovery does not have a parsed-hive snapshot,
/// exact total, or a reverse backend cursor.
#[derive(Debug)]
pub struct CatalogPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

#[derive(Debug)]
pub enum Reply {
    Catalog(CatalogPage<RegistryHiveReference>),
    Inspect(FileRecord),
    Open(HiveOpenResponse),
    Keys(CursorPage<RegistryKeySummary>),
    Values(CursorPage<RegistryValue>),
    Search(CursorPage<RegistrySearchHit>),
}

impl Request {
    pub fn locator(&self) -> Option<&HiveLocator> {
        match &self.operation {
            Operation::Catalog { .. } => None,
            Operation::Open(locator) | Operation::Inspect(locator) => Some(locator),
            Operation::Keys(query) => Some(&query.locator),
            Operation::Values(query) => Some(&query.locator),
            Operation::Search(query) => Some(&query.locator),
        }
    }

    /// Called only on the existing coordinator worker. Never open a path from a widget.
    pub fn execute(&self, core: &NativeCore, token: &CancellationToken) -> Result<Reply, String> {
        // Catalog reads are scope-bound, not canceled by changing the selected hive.
        // A stale bounded read cannot schedule another page (pending request guard).
        if !matches!(&self.operation, Operation::Catalog { .. }) {
            token.check().map_err(|error| error.to_string())?;
        }
        if self.locator().is_some_and(|locator| {
            locator.case_id != self.case_id
                || self
                    .source_id
                    .as_ref()
                    .is_some_and(|id| id != &locator.data_source_id)
        }) {
            return Err("Registry request is outside the selected scope.".into());
        }
        match &self.operation {
            Operation::Catalog { cursor, limit } => core
                .registry_hive_candidates(
                    &self.case_id,
                    self.source_id.as_deref(),
                    cursor.as_deref(),
                    *limit,
                )
                .map(|(rows, next_cursor)| {
                    Reply::Catalog(CatalogPage {
                        items: rows
                            .into_iter()
                            .map(|row| RegistryHiveReference {
                                locator: row.locator,
                                display_name: row.display_name,
                                source_path: row.source_path,
                                hive_kind: row.hive_kind,
                                byte_length: row.byte_length.map(|length| length.0),
                                allocation: row.allocation,
                                profile_name: row.profile_name,
                            })
                            .collect(),
                        next_cursor,
                    })
                }),
            Operation::Inspect(locator) => core.registry_file(locator).map(Reply::Inspect),
            Operation::Open(locator) => core.open_registry_hive(locator, token).map(Reply::Open),
            Operation::Keys(query) => core.registry_subkeys(query, token).map(Reply::Keys),
            Operation::Values(query) => core.registry_values(query, token).map(Reply::Values),
            Operation::Search(query) => core.registry_search(query, token).map(Reply::Search),
        }
        .map_err(|error| error.to_string())
    }
}

/// Navigation is not a pathname read. The workbench must resolve this exact
/// indexed file through its existing case/source-scoped file inspector command.
#[derive(Debug)]
pub enum Action {
    Request(Request),
    OpenIndexedFile(HiveLocator),
    /// Bounded and redacted JSON of only the loaded value page. The host must
    /// use a no-clobber save dialog, never an original evidence path.
    ExportCurrentKeyPage {
        locator: HiveLocator,
        key_path: String,
        filename: String,
        contents: String,
        redacted_values: usize,
    },
}

#[derive(Debug)]
struct PageState<T> {
    page: Option<CursorPage<T>>,
    pending: Option<Request>,
    error: Option<String>,
}

impl<T> PageState<T> {
    /// Render navigation only when the server supplied another page in either direction.
    fn pager(&self, ui: &mut egui::Ui, noun: &str) -> Option<bool> {
        let page = self.page.as_ref()?;
        ui.horizontal_wrapped(|ui| {
            let mut forward = None;
            let previous = page.previous_cursor.is_some();
            let next = page.next_cursor.is_some();
            if previous || next {
                for (label, enabled, direction) in
                    [("Previous", previous, false), ("Next", next, true)]
                {
                    if ui
                        .add_enabled(
                            enabled && self.pending.is_none(),
                            egui::Button::new(format!("{label} {noun}s")),
                        )
                        .clicked()
                    {
                        forward = Some(direction);
                    }
                }
            }
            let caption =
                if !previous && !next && !page.truncated && page.items.len() as u64 == page.total.0
                {
                    crate::count_label(page.total.0, noun)
                } else {
                    format!(
                        "{} shown · {} total{}",
                        page.items.len(),
                        page.total,
                        if page.truncated { " · bounded" } else { "" }
                    )
                };
            ui.label(caption)
                .on_hover_text(format!("Snapshot: {}", page.as_of));
            forward
        })
        .inner
    }
}

impl<T> Default for PageState<T> {
    fn default() -> Self {
        Self {
            page: None,
            pending: None,
            error: None,
        }
    }
}

#[derive(Debug, Default)]
struct CatalogState {
    page: Option<CatalogPage<RegistryHiveReference>>,
    pending: Option<Request>,
    error: Option<String>,
    seen_cursors: HashSet<String>,
}

#[derive(Debug, Default)]
struct Branch {
    expanded: bool,
    page: PageState<RegistryKeySummary>,
    append: bool,
}

#[derive(Debug, Clone)]
enum TreeRow {
    Key(RegistryKeySummary, usize),
    More(String, usize),
    State(String, usize),
}

#[derive(Debug)]
pub struct RegistryView {
    scope: Option<(String, Option<String>)>,
    generation: u128,
    cancellation: CancellationToken,
    inspection: Option<Request>,
    catalog: CatalogState,
    selected_locator: Option<HiveLocator>,
    initial_file_id: Option<String>,
    opened: Option<Arc<HiveOpenResponse>>,
    open_pending: Option<Request>,
    open_error: Option<String>,
    selected_key: Option<RegistryKeySummary>,
    selected_value: Option<(String, u64)>,
    branches: HashMap<String, Branch>,
    flattened_tree: Vec<TreeRow>,
    tree_dirty: bool,
    values: PageState<RegistryValue>,
    values_version: u128,
    grid_cache: registry_grid::GridCache,
    search: PageState<RegistrySearchHit>,
    search_query: Option<(String, SearchScope)>,
    search_draft: String,
    search_scope: SearchScope,
    input_error: Option<String>,
    nav: Navigation,
    show_catalog: bool,
    compact_catalog: bool,
    hive_filter: String,
    hive_sidebar_width: f32,
    table_height: Option<f32>,
    tree_fraction: f32,
    limit: u16,
}

#[allow(dead_code)]
const HIVE_GRIP_HEIGHT: f32 = 12.;

#[allow(dead_code)]
fn hive_table_height(space: f32, requested: Option<f32>) -> f32 {
    // Leave one hive row and enough explorer space for the open/retry controls.
    requested
        .unwrap_or(space * 0.35)
        .clamp(26., (space - 150.).max(26.))
}

#[allow(dead_code)]
fn hive_grip(ui: &mut egui::Ui, space: f32, height: f32, requested: &mut Option<f32>) {
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), HIVE_GRIP_HEIGHT),
        egui::Sense::click_and_drag(),
    );
    let response = response
        .on_hover_and_drag_cursor(egui::CursorIcon::ResizeVertical)
        .on_hover_text("Drag to resize the hive explorer · Double-click to reset");
    let center = rect.center();
    ui.painter().hline(
        rect.x_range(),
        center.y,
        ui.visuals().widgets.noninteractive.bg_stroke,
    );
    ui.painter().rect_filled(
        egui::Rect::from_center_size(center, egui::vec2(44., 4.)),
        2.,
        ui.style().interact(&response).fg_stroke.color,
    );
    if response.double_clicked() {
        *requested = None;
        ui.ctx().request_repaint();
    } else if response.dragged()
        && let Some(pos) = response.interact_pointer_pos()
    {
        *requested = Some(hive_table_height(space, Some(height + (pos.y - center.y))));
        ui.ctx().request_repaint();
    }
}

impl RegistryView {
    pub fn new() -> Self {
        Self {
            limit: PAGE_LIMIT,
            search_scope: SearchScope::All,
            ..Self::default_internal()
        }
    }

    fn default_internal() -> Self {
        Self {
            scope: None,
            generation: 0,
            cancellation: CancellationToken::new(),
            inspection: None,
            catalog: CatalogState::default(),
            selected_locator: None,
            initial_file_id: None,
            opened: None,
            open_pending: None,
            open_error: None,
            selected_key: None,
            selected_value: None,
            branches: HashMap::new(),
            flattened_tree: Vec::new(),
            tree_dirty: true,
            values: PageState::default(),
            values_version: 0,
            grid_cache: registry_grid::GridCache::default(),
            search: PageState::default(),
            search_query: None,
            search_draft: String::new(),
            search_scope: SearchScope::All,
            input_error: None,
            nav: Navigation::default(),
            show_catalog: true,
            compact_catalog: false,
            hive_filter: String::new(),
            hive_sidebar_width: 240.0,
            table_height: None,
            tree_fraction: 0.34,
            limit: PAGE_LIMIT,
        }
    }

    pub fn scope(&self) -> Option<(&str, Option<&str>)> {
        self.scope
            .as_ref()
            .map(|(case, source)| (case.as_str(), source.as_deref()))
    }

    pub fn selected_key(&self) -> Option<&RegistryKeySummary> {
        self.selected_key.as_ref()
    }

    pub fn selected_hive(&self) -> Option<&HiveLocator> {
        self.selected_locator.as_ref()
    }

    pub fn cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    fn mark_tree_dirty(&mut self) {
        self.tree_dirty = true;
    }

    fn mark_values_changed(&mut self) {
        self.values_version = self.values_version.wrapping_add(1);
        self.grid_cache.clear();
    }

    fn expanded_branch_count(&self) -> usize {
        self.branches.values().filter(|b| b.expanded).count()
    }

    pub fn clear(&mut self) {
        self.cancellation.cancel();
        // Never reset the generation, including when the view is closed and
        // reopened on the same case/source or a worker replies out of order.
        self.generation = self
            .generation
            .checked_add(1)
            .expect("registry request ID exhausted");
        let generation = self.generation;
        let values_version = self.values_version.wrapping_add(1);
        *self = Self::new();
        self.generation = generation;
        self.values_version = values_version;
    }

    pub fn select_scope(
        &mut self,
        case_id: &str,
        source_id: Option<&str>,
        initial_file_id: Option<&str>,
    ) -> Vec<Request> {
        let next = (case_id.to_owned(), source_id.map(str::to_owned));
        if self.scope.as_ref() == Some(&next) && self.initial_file_id.as_deref() == initial_file_id
        {
            return vec![];
        }
        self.clear();
        if case_id.trim().is_empty() || source_id.is_some_and(|id| id.trim().is_empty()) {
            self.input_error = Some("Select a valid case and source.".into());
            return vec![];
        }
        self.scope = Some(next);
        self.initial_file_id = initial_file_id.map(str::to_owned);
        self.load_catalog(None).into_iter().collect()
    }

    fn request(&mut self, operation: Operation) -> Option<Request> {
        let (case_id, source_id) = self.scope.as_ref()?.clone();
        self.generation = self
            .generation
            .checked_add(1)
            .expect("registry request ID exhausted");
        Some(Request {
            generation: self.generation,
            case_id,
            source_id,
            operation,
        })
    }

    pub fn refresh_catalog(&mut self) -> Option<Request> {
        self.load_catalog(None)
    }

    fn load_catalog(&mut self, cursor: Option<String>) -> Option<Request> {
        let request = self.request(Operation::Catalog {
            cursor,
            limit: self.limit,
        })?;
        self.catalog.pending = Some(request.clone());
        self.catalog.error = None;
        Some(request)
    }

    pub fn select_hive(&mut self, locator: &HiveLocator) -> Option<Request> {
        let hive = self
            .catalog
            .page
            .as_ref()?
            .items
            .iter()
            .find(|item| &item.locator == locator)?
            .clone();
        if self.selected_locator.as_ref() == Some(&hive.locator) && self.opened.is_some() {
            return None;
        }
        self.begin_open(hive.locator)
    }

    /// Direct file selection must not depend on being in the first page of name hints.
    pub fn open_indexed(&mut self, locator: HiveLocator) -> Option<Request> {
        if !self.matches_locator(&locator) {
            return None;
        }
        self.begin_open(locator)
    }

    pub fn inspect(&mut self, locator: HiveLocator) -> Option<Request> {
        if self.selected_hive() != Some(&locator) {
            return None;
        }
        let request = self.request(Operation::Inspect(locator))?;
        self.inspection = Some(request.clone());
        Some(request)
    }

    pub fn finish_inspection(
        &mut self,
        request: &Request,
        reply: Result<Reply, String>,
    ) -> Option<Result<FileRecord, String>> {
        if self.inspection.as_ref() != Some(request) || self.selected_hive() != request.locator() {
            return None;
        }
        self.inspection = None;
        let locator = request.locator()?;
        Some(match reply {
            Ok(Reply::Inspect(file))
                if file.id == locator.file_id
                    && file.case_id == locator.case_id
                    && file.data_source_id == locator.data_source_id
                    && file.kind == "file"
                    && matches!(file.allocation.as_str(), "allocated" | "derived") =>
            {
                Ok(file)
            }
            Ok(_) => Err("Registry file did not match the selected evidence.".into()),
            Err(error) => Err(error),
        })
    }

    fn begin_open(&mut self, locator: HiveLocator) -> Option<Request> {
        self.cancellation.cancel();
        self.cancellation = CancellationToken::new();
        self.inspection = None;
        self.selected_locator = Some(locator);
        self.initial_file_id = None;
        self.opened = None;
        self.open_error = None;
        self.open_pending = None;
        self.selected_key = None;
        self.selected_value = None;
        self.branches.clear();
        self.flattened_tree.clear();
        self.mark_tree_dirty();
        self.values = PageState::default();
        self.mark_values_changed();
        self.search = PageState::default();
        self.search_query = None;
        self.open_hive()
    }

    pub fn refresh_hive(&mut self) -> Option<Request> {
        self.open_hive()
    }

    fn open_hive(&mut self) -> Option<Request> {
        let locator = self.selected_locator.clone()?;
        let request = self.request(Operation::Open(locator))?;
        self.navigation_reset();
        self.open_pending = Some(request.clone());
        self.open_error = None;
        Some(request)
    }

    pub fn select_key(&mut self, path: &str) -> Option<Request> {
        let root = &self.opened.as_ref()?.root;
        let key = if root.path == path {
            Some(root.clone())
        } else {
            self.branches
                .values()
                .filter_map(|branch| branch.page.page.as_ref())
                .flat_map(|page| page.items.iter())
                .find(|key| key.path == path)
                .cloned()
                .or_else(|| {
                    self.search
                        .page
                        .as_ref()?
                        .items
                        .iter()
                        .find(|hit| hit.key.path == path)
                        .map(|hit| hit.key.clone())
                })
        }?;
        self.select_key_summary(key)
    }

    fn select_key_summary(&mut self, key: RegistryKeySummary) -> Option<Request> {
        if self
            .selected_key
            .as_ref()
            .is_some_and(|selected| selected.path == key.path)
        {
            return None;
        }
        if self.selected_locator.as_ref() != Some(&key.provenance.evidence.locator) {
            return None;
        }
        self.selected_key = Some(key);
        self.navigation_selected();
        self.selected_value = None;
        self.values = PageState::default();
        self.mark_values_changed();
        self.load_values(None)
    }

    pub fn toggle_key(&mut self, path: &str) -> Option<Request> {
        let has_key = self
            .opened
            .as_ref()
            .is_some_and(|opened| opened.root.path == path)
            || self
                .branches
                .values()
                .filter_map(|branch| branch.page.page.as_ref())
                .flat_map(|page| page.items.iter())
                .any(|key| key.path == path);
        if !has_key {
            return None;
        }
        let branch = self.branches.entry(path.to_owned()).or_default();
        branch.expanded = !branch.expanded;
        let should_load =
            branch.expanded && branch.page.page.is_none() && branch.page.pending.is_none();
        self.mark_tree_dirty();
        if should_load {
            return self.load_keys(path, None, false);
        }
        None
    }

    pub fn more_keys(&mut self, path: &str) -> Option<Request> {
        let branch = self.branches.get(path)?;
        if !branch.expanded
            || branch.page.pending.is_some()
            || self.total_tree_items() >= MAX_TREE_ROWS
        {
            return None;
        }
        let cursor = branch
            .page
            .page
            .as_ref()?
            .next_cursor
            .as_ref()?
            .expose()
            .to_owned();
        self.load_keys(path, Some(cursor), true)
    }

    pub fn retry_keys(&mut self, path: &str) -> Option<Request> {
        if !self.branches.get(path)?.expanded {
            return None;
        }
        self.load_keys(path, None, false)
    }

    fn load_keys(&mut self, path: &str, cursor: Option<String>, append: bool) -> Option<Request> {
        let locator = self.selected_locator.clone()?;
        let page = PageQuery {
            cursor: cursor.map(cursor_from_string),
            limit: self.limit,
        };
        let request = self.request(Operation::Keys(KeyPageRequest {
            locator,
            parent_path: path.to_owned(),
            page,
        }))?;
        let branch = self.branches.get_mut(path)?;
        branch.page.pending = Some(request.clone());
        branch.page.error = None;
        branch.append = append;
        self.mark_tree_dirty();
        Some(request)
    }

    pub fn more_values(&mut self, forward: bool) -> Option<Request> {
        if self.values.pending.is_some() {
            return None;
        }
        let page = self.values.page.as_ref()?;
        let cursor = if forward {
            &page.next_cursor
        } else {
            &page.previous_cursor
        };
        self.load_values(Some(cursor.as_ref()?.expose().to_owned()))
    }

    pub fn retry_values(&mut self) -> Option<Request> {
        self.load_values(None)
    }

    fn load_values(&mut self, cursor: Option<String>) -> Option<Request> {
        let locator = self.selected_locator.clone()?;
        let key_path = self.selected_key.as_ref()?.path.clone();
        let request = self.request(Operation::Values(ValuePageRequest {
            locator,
            key_path,
            page: PageQuery {
                cursor: cursor.map(cursor_from_string),
                limit: self.limit,
            },
        }))?;
        self.values.pending = Some(request.clone());
        self.values.error = None;
        Some(request)
    }

    pub fn set_page_size(&mut self, limit: u16) -> Vec<Request> {
        let limit = limit.clamp(25, MAX_PAGE_LIMIT);
        if self.limit == limit {
            return vec![];
        }
        self.limit = limit;
        self.navigation_reset();
        self.catalog = CatalogState::default();
        self.branches.clear();
        self.flattened_tree.clear();
        self.mark_tree_dirty();
        self.values = PageState::default();
        self.mark_values_changed();
        self.search = PageState::default();
        let mut requests = Vec::new();
        if let Some(request) = self.load_catalog(None) {
            requests.push(request);
        }
        if let Some(request) = self.load_values(None) {
            requests.push(request);
        }
        if let Some(request) = self.load_search(None) {
            requests.push(request);
        }
        requests
    }

    pub fn set_search(
        &mut self,
        draft: &str,
        scope: SearchScope,
    ) -> Result<Option<Request>, &'static str> {
        let query = draft
            .trim()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if query.len() > MAX_SEARCH_BYTES {
            return Err("Registry search exceeds the 512-byte limit.");
        }
        self.search_draft = query.clone();
        self.input_error = None;
        self.search_scope = scope;
        self.search = PageState::default();
        self.search_query = if query.is_empty() {
            None
        } else {
            Some((query, scope))
        };
        Ok(self.load_search(None))
    }

    pub fn more_search(&mut self, forward: bool) -> Option<Request> {
        if self.search.pending.is_some() {
            return None;
        }
        let page = self.search.page.as_ref()?;
        let cursor = if forward {
            &page.next_cursor
        } else {
            &page.previous_cursor
        };
        self.load_search(Some(cursor.as_ref()?.expose().to_owned()))
    }

    pub fn retry_search(&mut self) -> Option<Request> {
        self.load_search(None)
    }

    fn load_search(&mut self, cursor: Option<String>) -> Option<Request> {
        let locator = self.selected_locator.clone()?;
        let (query, scope) = self.search_query.as_ref()?.clone();
        let request = self.request(Operation::Search(SearchRequest {
            locator,
            query,
            scope,
            page: PageQuery {
                cursor: cursor.map(cursor_from_string),
                limit: self.limit,
            },
        }))?;
        self.search.pending = Some(request.clone());
        self.search.error = None;
        Some(request)
    }

    pub fn select_search_hit(&mut self, index: usize) -> Option<Request> {
        let hit = self.search.page.as_ref()?.items.get(index)?.clone();
        let request = self.select_key_summary(hit.key);
        // The value selected from a search hit belongs to the key, but may be
        // on a different value page. Do not present it as a loaded page value.
        request
    }

    pub fn select_value(&mut self, index: usize) -> bool {
        let Some(value) = self
            .values
            .page
            .as_ref()
            .and_then(|page| page.items.get(index))
        else {
            return false;
        };
        self.selected_value = Some((value.name.clone(), value.cell.offset.0));
        true
    }

    /// Rejects wrong type, wrong operation, wrong scope, stale generation,
    /// invalid over-limit page and cross-evidence provenance before caching.
    /// Returns follow-up worker requests (e.g. open the first valid hive).
    pub fn apply_reply(
        &mut self,
        request: &Request,
        response: Result<Reply, String>,
    ) -> Vec<Request> {
        if self
            .scope
            .as_ref()
            .is_none_or(|(case, source)| case != &request.case_id || source != &request.source_id)
        {
            return vec![];
        }
        let mut followups = Vec::new();
        match &request.operation {
            Operation::Catalog { cursor, limit }
                if self.catalog.pending.as_ref() == Some(request) =>
            {
                self.catalog.pending = None;
                match response {
                    Ok(Reply::Catalog(page)) if page.items.len() <= (*limit as usize).min(MAX_CATALOG_ROWS)
                        && page.next_cursor.as_ref().is_none_or(|next| {
                            !page.items.is_empty() && !next.trim().is_empty()
                                && next.len() <= MAX_CURSOR_BYTES
                                && (cursor.is_none() || !self.catalog.seen_cursors.contains(next))
                        })
                        && page.items.iter().all(|hive| self.matches_locator(&hive.locator)) => {
                        let next = page.next_cursor.clone();
                        if cursor.is_none() {
                            self.catalog.seen_cursors.clear();
                            self.catalog.page = Some(page);
                        } else if let Some(list) = &mut self.catalog.page {
                            list.items.extend(page.items);
                            list.next_cursor = page.next_cursor;
                        }
                        // A file ID may be ambiguous across sources on different pages.
                        if self.selected_locator.is_none() && let Some(list) = &self.catalog.page {
                            let candidate = match &self.initial_file_id {
                                Some(_) if next.is_some() => None,
                                Some(id) => {
                                    let mut matches = list.items.iter().filter(|h| &h.locator.file_id == id);
                                    let first = matches.next();
                                    first.filter(|_| matches.next().is_none())
                                }
                                None => list.items.first(),
                            };
                            if let Some(locator) = candidate.map(|h| h.locator.clone())
                                && let Some(open) = self.select_hive(&locator)
                            {
                                followups.push(open);
                            }
                        }
                        if let Some(next) = next {
                            self.catalog.seen_cursors.insert(next.clone());
                            followups.extend(self.load_catalog(Some(next)));
                        }
                    }
                    Ok(_) => self.catalog.error = Some("Hive catalog returned the wrong response, an unbounded page, or evidence outside this scope.".into()),
                    Err(error) => self.catalog.error = Some(error),
                }
            }
            Operation::Open(locator) if self.open_pending.as_ref() == Some(request) => {
                self.open_pending = None;
                match response {
                    Ok(Reply::Open(opened))
                        if &opened.metadata.identity.locator == locator
                            && &opened.root.provenance.evidence.locator == locator
                            && opened.root.provenance.key_path == opened.root.path
                            && opened.root.provenance.hive_kind == opened.metadata.hive_kind =>
                    {
                        self.selected_key = Some(opened.root.clone());
                        self.opened = Some(Arc::new(opened));
                        self.navigation_selected();
                        self.open_error = None;
                        self.selected_value = None;
                        self.branches.clear();
                        self.flattened_tree.clear();
                        self.mark_tree_dirty();
                        self.values = PageState::default();
                        self.mark_values_changed();
                        self.search = PageState::default();
                        if let Some(request) = self.load_values(None) {
                            followups.push(request);
                        }
                    }
                    Ok(_) => {
                        self.open_error = Some(
                            "Hive response did not match the selected case, source, and file."
                                .into(),
                        )
                    }
                    Err(error) => self.open_error = Some(error),
                }
            }
            Operation::Keys(query)
                if self
                    .branches
                    .get(&query.parent_path)
                    .is_some_and(|branch| branch.page.pending.as_ref() == Some(request)) =>
            {
                let append = self
                    .branches
                    .get(&query.parent_path)
                    .is_some_and(|branch| branch.append);
                let valid = match response {
                    Ok(Reply::Keys(page)) if self.matches_page(&query.locator, &page, query.page.limit)
                        && page.items.iter().all(|key| key.provenance.key_path == key.path
                            && is_direct_child(&query.parent_path, &key.path)) => Ok(page),
                    Ok(_) => Err("Child-key response exceeded its limit or had mismatched evidence provenance.".into()),
                    Err(error) => Err(error),
                };
                let branch = self
                    .branches
                    .get_mut(&query.parent_path)
                    .expect("pending branch still exists");
                branch.page.pending = None;
                match valid {
                    Ok(page) => {
                        if append {
                            if let Some(existing) = &mut branch.page.page {
                                if existing.as_of != page.as_of
                                    || existing.items.len() + page.items.len() > MAX_TREE_ROWS
                                {
                                    branch.page.error = Some("Registry key snapshot changed or the bounded tree limit was reached; refresh this branch.".into());
                                    self.mark_tree_dirty();
                                    followups.extend(self.navigation_reply(request));
                                    return followups;
                                }
                                for key in &page.items {
                                    if !existing.items.iter().any(|prior| prior.path == key.path) {
                                        existing.items.push(key.clone());
                                    }
                                }
                                existing.next_cursor = page.next_cursor;
                                existing.total = page.total;
                                existing.truncated = page.truncated;
                            } else {
                                branch.page.page = Some(page);
                            }
                        } else {
                            branch.page.page = Some(page);
                        }
                        branch.page.error = None;
                    }
                    Err(error) => branch.page.error = Some(error),
                }
                self.mark_tree_dirty();
                followups.extend(self.navigation_reply(request));
            }
            Operation::Values(query) if self.values.pending.as_ref() == Some(request) => {
                self.values.pending = None;
                match response {
                    Ok(Reply::Values(page))
                        if self
                            .selected_key
                            .as_ref()
                            .is_some_and(|key| key.path == query.key_path)
                            && self.matches_page(&query.locator, &page, query.page.limit)
                            && page
                                .items
                                .iter()
                                .all(|value| value.provenance.key_path == query.key_path) =>
                    {
                        self.selected_value = page
                            .items
                            .first()
                            .map(|value| (value.name.clone(), value.cell.offset.0));
                        self.values.page = Some(page);
                        self.values.error = None;
                        self.mark_values_changed();
                    }
                    Ok(_) => self.values.error = Some(
                        "Value response exceeded its limit or had mismatched evidence provenance."
                            .into(),
                    ),
                    Err(error) => self.values.error = Some(error),
                }
            }
            Operation::Search(query) if self.search.pending.as_ref() == Some(request) => {
                self.search.pending = None;
                match response {
                    Ok(Reply::Search(page))
                        if self.matches_page(&query.locator, &page, query.page.limit)
                            && page.items.iter().all(|hit| {
                                hit.key.provenance.key_path == hit.key.path
                                    && hit.value.as_ref().is_none_or(|value| {
                                        value.provenance.key_path == hit.key.path
                                            && value.provenance.evidence.locator == query.locator
                                    })
                            }) =>
                    {
                        self.search.page = Some(page);
                        self.search.error = None;
                    }
                    Ok(_) => self.search.error = Some(
                        "Search response exceeded its limit or had mismatched evidence provenance."
                            .into(),
                    ),
                    Err(error) => self.search.error = Some(error),
                }
            }
            _ => {}
        }
        followups
    }

    fn matches_locator(&self, locator: &HiveLocator) -> bool {
        self.scope.as_ref().is_some_and(|(case, source)| {
            locator.case_id == *case
                && source
                    .as_ref()
                    .is_none_or(|source| locator.data_source_id == *source)
        })
    }

    fn matches_page<T: HasProvenance>(
        &self,
        locator: &HiveLocator,
        page: &CursorPage<T>,
        limit: u16,
    ) -> bool {
        self.selected_locator.as_ref() == Some(locator)
            && self
                .opened
                .as_ref()
                .is_some_and(|opened| opened.metadata.snapshot_token == page.as_of)
            && page.items.len() <= limit as usize
            && valid_cursors(page)
            && page
                .items
                .iter()
                .all(|item| item.provenance().evidence.locator == *locator)
    }

    fn total_tree_items(&self) -> usize {
        self.branches
            .values()
            .filter_map(|branch| branch.page.page.as_ref())
            .map(|page| page.items.len())
            .sum()
    }

    fn tree_rows(&self) -> Vec<TreeRow> {
        let mut rows = Vec::new();
        let Some(root) = self.opened.as_ref().map(|opened| &opened.root) else {
            return rows;
        };
        let mut stack = vec![TreeRow::Key(root.clone(), 0_usize)];
        while let Some(row) = stack.pop() {
            if let TreeRow::Key(key, depth) = &row {
                if let Some(branch) = self
                    .branches
                    .get(&key.path)
                    .filter(|branch| branch.expanded)
                {
                    if let Some(page) = &branch.page.page {
                        if page.next_cursor.is_some() {
                            stack.push(TreeRow::More(key.path.clone(), depth + 1));
                        }
                        if *depth < MAX_TREE_DEPTH {
                            for child in page.items.iter().rev() {
                                stack.push(TreeRow::Key(child.clone(), depth + 1));
                            }
                        }
                    }
                    if branch.page.error.is_some()
                        || (branch.page.pending.is_some() && branch.page.page.is_none())
                    {
                        stack.push(TreeRow::State(key.path.clone(), depth + 1));
                    }
                }
            }
            rows.push(row);
            if rows.len() >= MAX_TREE_ROWS {
                break;
            }
        }
        rows
    }

    /// Create a redacted, bounded export of just the loaded value page. The
    /// caller decides where to save it; it is never written by this view.
    pub fn export_page(&self) -> Result<Action, String> {
        let locator = self
            .selected_locator
            .clone()
            .ok_or("No hive is selected.")?;
        let opened = self.opened.as_ref().ok_or("No hive has been opened.")?;
        let key = self.selected_key.as_ref().ok_or("No key is selected.")?;
        if self.open_pending.is_some()
            || self.open_error.is_some()
            || self.values.pending.is_some()
            || self.values.error.is_some()
        {
            return Err("Refresh the selected hive and its value page before exporting.".into());
        }
        let page = self
            .values
            .page
            .as_ref()
            .ok_or("No value page has been loaded.")?;
        let mut redacted_values = 0;
        let values: Vec<_> = page
            .items
            .iter()
            .map(|value| {
                let mut safe = value.clone();
                if let Some(reason) = restriction_reason(Some(opened.metadata.hive_kind), value) {
                    redacted_values += 1;
                    safe.data = RegistryValueData::Restricted {
                        byte_length: value_byte_length(&value.data),
                        reason,
                    };
                }
                safe
            })
            .collect();
        let filename = format!(
            "{}-{}.registry.json",
            hive_kind_label(opened.metadata.hive_kind),
            key.name
                .chars()
                .map(
                    |ch| if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                        ch
                    } else {
                        '-'
                    }
                )
                .take(80)
                .collect::<String>()
        );
        let contents = serde_json::to_string_pretty(&serde_json::json!({
            "schemaVersion": "martyrdom.registry-key-export/v1",
            "hive": {
                "identity": &opened.metadata.identity,
                "hiveKind": opened.metadata.hive_kind,
                "dirty": opened.metadata.dirty,
                "checksumValid": opened.metadata.checksum_valid,
                "recoveryState": opened.metadata.recovery_state,
                "snapshotToken": &opened.metadata.snapshot_token,
            },
            "key": key,
            "values": values,
            "pageScope": "current bounded value page",
            "redactedValueCount": redacted_values,
        }))
        .map_err(|_| "Registry value page could not be encoded safely.")?;
        if contents.len() > 4 * 1024 * 1024 {
            return Err("Registry export exceeds the 4 MiB output limit.".into());
        }
        Ok(Action::ExportCurrentKeyPage {
            locator,
            key_path: key.path.clone(),
            filename,
            contents,
            redacted_values,
        })
    }

    /// Displays a bounded, virtualized 3-pane Registry workspace (Hives sidebar,
    /// Key tree / Search, Values grid & Inspector) with exact evidence provenance.
    /// All returned requests must be executed asynchronously by the host worker.
    pub fn show(&mut self, ui: &mut egui::Ui) -> Vec<Action> {
        let compact = ui.available_width() < 720.0 || ui.available_height() < 340.0;
        if compact {
            egui::ScrollArea::vertical()
                .id_salt(("registry-page", self.scope()))
                .auto_shrink([false, false])
                .show(ui, |ui| self.show_compact_page(ui))
                .inner
        } else {
            self.show_three_pane_page(ui)
        }
    }

    fn filtered_hive_indices(&self) -> Vec<usize> {
        let Some(page) = self.catalog.page.as_ref() else {
            return Vec::new();
        };
        let needle = self.hive_filter.trim().to_ascii_lowercase();
        page.items
            .iter()
            .enumerate()
            .filter(|(_, hive)| {
                needle.is_empty()
                    || hive.display_name.to_ascii_lowercase().contains(&needle)
                    || hive.source_path.to_ascii_lowercase().contains(&needle)
                    || hive_kind_label(hive.hive_kind)
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn show_top_toolbar(&mut self, ui: &mut egui::Ui, compact: bool, actions: &mut Vec<Action>) {
        let total_hives = self
            .catalog
            .page
            .as_ref()
            .map(|p| p.items.len())
            .unwrap_or(0);
        let mut page_size = self.limit;
        ui.horizontal_wrapped(|ui| {
            let toggle_label = if total_hives > 0 {
                format!("Hives ({total_hives})")
            } else {
                "Hives".into()
            };
            let visible = if compact {
                &mut self.compact_catalog
            } else {
                &mut self.show_catalog
            };
            ui.toggle_value(visible, toggle_label)
                .on_hover_text("Toggle the registry hives sidebar");

            if let Some(locator) = self.selected_locator.clone() {
                ui.separator();
                if let Some(opened) = self.opened.clone() {
                    let meta = &opened.metadata;
                    let badge_color = if !meta.checksum_valid {
                        ERROR
                    } else if meta.dirty {
                        WARNING
                    } else {
                        Color32::from_rgb(94, 198, 132)
                    };
                    ui.colored_label(badge_color, "●")
                        .on_hover_text(if !meta.checksum_valid {
                            "Checksum invalid"
                        } else if meta.dirty {
                            "Dirty hive (transaction logs may apply)"
                        } else {
                            "Clean hive · Checksum valid"
                        });
                    ui.strong(hive_kind_label(meta.hive_kind));
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(hive_path(&meta.identity.source_path)).weak(),
                        )
                        .truncate(),
                    )
                    .on_hover_text(format!(
                        "{}\n{} bytes\nSource: {}\nFile: {}",
                        meta.identity.source_path,
                        meta.identity.byte_length,
                        locator.data_source_id,
                        locator.file_id
                    ));
                    ui.menu_button("Hive info", |ui| {
                        ui.set_max_width(420.0);
                        ui.strong(format!(
                            "{} · {} bytes",
                            hive_kind_label(meta.hive_kind),
                            meta.identity.byte_length
                        ));
                        ui.weak(&meta.identity.source_path);
                        ui.separator();
                        ui.label(format!(
                            "Status: {} · {} · {:?}",
                            if meta.dirty { "Dirty" } else { "Clean" },
                            if meta.checksum_valid {
                                "Checksum valid"
                            } else {
                                "Checksum invalid"
                            },
                            meta.recovery_state
                        ));
                        ui.label(format!(
                            "Sequence: {} / {} · Root cell: {} · Bins: {} bytes",
                            meta.primary_sequence_number,
                            meta.secondary_sequence_number,
                            meta.root_cell_offset,
                            meta.hive_bins_data_size
                        ));
                        last_written(ui, &meta.last_written);
                        ui.label(format!(
                            "Deleted recovery: {}",
                            if meta.deleted_recovery_enabled {
                                "enabled"
                            } else {
                                "disabled"
                            }
                        ));
                        ui.weak(format!("Source ID: {}", locator.data_source_id));
                        ui.weak(format!("File ID: {}", locator.file_id));
                        ui.weak(format!("Snapshot: {}", meta.snapshot_token));
                        if !meta.transaction_logs.is_empty() {
                            ui.separator();
                            ui.strong("Transaction logs");
                            for log in &meta.transaction_logs {
                                ui.label(format!(
                                    "{} · {} bytes ({})",
                                    log.display_name,
                                    log.byte_length,
                                    if log.supplied_to_parser {
                                        "replayed"
                                    } else {
                                        "not supplied"
                                    }
                                ))
                                .on_hover_text(&log.source_path);
                            }
                        }
                    });
                } else if let Some(path) = self.catalog.page.as_ref().and_then(|page| {
                    page.items
                        .iter()
                        .find(|h| h.locator == locator)
                        .map(|h| h.source_path.as_str())
                }) {
                    ui.add(egui::Label::new(hive_path(path)).truncate());
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                egui::ComboBox::from_id_salt("registry-page-size")
                    .width(56.0)
                    .selected_text(format!("{page_size}/pg"))
                    .show_ui(ui, |ui| {
                        for limit in [25, 50, 100, 250] {
                            ui.selectable_value(&mut page_size, limit, format!("{limit} / page"));
                        }
                    });
                if ui
                    .button("Refresh")
                    .on_hover_text("Re-scan registry hive candidates")
                    .clicked()
                    && let Some(request) = self.refresh_catalog()
                {
                    actions.push(Action::Request(request));
                }
                if let Some(locator) = self.selected_locator.clone() {
                    if ui
                        .button("Reload")
                        .on_hover_text("Reload the currently open registry hive")
                        .clicked()
                        && let Some(request) = self.refresh_hive()
                    {
                        actions.push(Action::Request(request));
                    }
                    if ui
                        .add_enabled(self.inspection.is_none(), egui::Button::new("Open file"))
                        .on_hover_text("Inspect this hive file in the file viewer")
                        .clicked()
                    {
                        actions.push(Action::OpenIndexedFile(locator));
                    }
                }
            });
        });
        if let Some(error) = &self.input_error {
            ui.colored_label(ERROR, error);
        }
        for request in self.set_page_size(page_size) {
            actions.push(Action::Request(request));
        }
    }

    fn show_hive_sidebar(
        &mut self,
        ui: &mut egui::Ui,
        height: f32,
        actions: &mut Vec<Action>,
    ) -> bool {
        let mut clicked = None;
        let mut opened_new = false;
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                let clear_w = if self.hive_filter.is_empty() {
                    0.0
                } else {
                    24.0
                };
                ui.add(
                    egui::TextEdit::singleline(&mut self.hive_filter)
                        .desired_width((ui.available_width() - clear_w - 6.0).max(80.0))
                        .hint_text("Filter hives..."),
                );
                if !self.hive_filter.is_empty() && ui.small_button("×").clicked() {
                    self.hive_filter.clear();
                }
            });
            ui.add_space(4.0);
            if self.catalog.pending.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.weak("Discovering hives...");
                });
            }
            if let Some(error) = self.catalog.error.clone() {
                ui.colored_label(
                    if self.catalog.page.is_some() {
                        WARNING
                    } else {
                        ERROR
                    },
                    format!("Catalog error: {error}"),
                );
                if ui.small_button("Retry discovery").clicked()
                    && let Some(request) = self.refresh_catalog()
                {
                    actions.push(Action::Request(request));
                }
            }
            let filtered = self.filtered_hive_indices();
            let hives = self
                .catalog
                .page
                .as_ref()
                .map(|p| p.items.as_slice())
                .unwrap_or_default();
            if self.catalog.pending.is_none() && self.catalog.error.is_none() && hives.is_empty() {
                ui.weak("No indexed registry hives found in this scope.");
            } else if filtered.is_empty() && !hives.is_empty() {
                ui.weak("No hives match your filter.");
            } else if !filtered.is_empty() {
                let list_h = (height - 38.0).max(48.0);
                egui::ScrollArea::vertical()
                    .id_salt("registry-hive-sidebar-list")
                    .auto_shrink([false, false])
                    .max_height(list_h)
                    .show_rows(ui, 42.0, filtered.len(), |ui, range| {
                        for &idx in &filtered[range] {
                            let hive = &hives[idx];
                            let selected = self.selected_locator.as_ref() == Some(&hive.locator);
                            if hive_card(ui, hive, selected).clicked() {
                                clicked = Some(hive.locator.clone());
                            }
                        }
                    });
            }
        });
        if let Some(locator) = clicked {
            self.compact_catalog = false;
            if let Some(request) = self.select_hive(&locator) {
                actions.push(Action::Request(request));
                opened_new = true;
            }
        }
        opened_new
    }

    fn show_three_pane_page(&mut self, ui: &mut egui::Ui) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.scope.is_none() {
            ui.label("Select a case to discover registry evidence.");
            return actions;
        }
        self.show_top_toolbar(ui, false, &mut actions);
        ui.separator();

        let total_w = ui.available_width().max(400.0);
        let pane_h = ui.available_height().max(220.0);
        let sidebar_visible = self.show_catalog || self.selected_locator.is_none();

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;

            let mut remaining_w = total_w;
            if sidebar_visible {
                let sidebar_w = self
                    .hive_sidebar_width
                    .clamp(175.0, (total_w * 0.34).max(190.0));
                ui.allocate_ui_with_layout(
                    egui::vec2(sidebar_w, pane_h),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(sidebar_w);
                        ui.set_max_height(pane_h);
                        self.show_hive_sidebar(ui, pane_h, &mut actions);
                    },
                );
                let (grip_rect, grip) =
                    ui.allocate_exact_size(egui::vec2(7.0, pane_h), egui::Sense::click_and_drag());
                let grip = grip
                    .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
                    .on_hover_text("Drag to resize hives list · Double-click to reset");
                if grip.double_clicked() {
                    self.hive_sidebar_width = 240.0;
                } else if grip.dragged() {
                    self.hive_sidebar_width =
                        (sidebar_w + grip.drag_delta().x).clamp(175.0, (total_w * 0.38).max(220.0));
                }
                let color = if grip.hovered() || grip.dragged() {
                    crate::theme::ACCENT
                } else {
                    ui.visuals().widgets.noninteractive.bg_stroke.color
                };
                ui.painter()
                    .vline(grip_rect.center().x, grip_rect.y_range(), (1.0, color));
                remaining_w = (total_w - sidebar_w - 15.0).max(320.0);
            }

            // Right workspace (Key tree + Values)
            ui.allocate_ui_with_layout(
                egui::vec2(remaining_w, pane_h),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(remaining_w);
                    ui.set_max_height(pane_h);
                    self.show_workspace_panes(ui, remaining_w, pane_h, &mut actions);
                },
            );
        });
        actions
    }

    fn show_workspace_panes(
        &mut self,
        ui: &mut egui::Ui,
        width: f32,
        height: f32,
        actions: &mut Vec<Action>,
    ) {
        let Some(_locator) = self.selected_locator.clone() else {
            if self.catalog.pending.is_none()
                && self.catalog.error.is_none()
                && self.initial_file_id.is_some()
            {
                ui.colored_label(
                    WARNING,
                    "Requested hive was not found or was ambiguous. Select a hive from the sidebar.",
                );
            } else {
                ui.centered_and_justified(|ui| {
                    ui.weak("Select a registry hive from the left sidebar to browse keys and values.");
                });
            }
            return;
        };
        if self.open_pending.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if self.opened.is_some() {
                    "Refreshing hive..."
                } else {
                    "Opening and validating registry hive..."
                });
            });
        }
        if let Some(error) = self.open_error.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    if self.opened.is_some() {
                        WARNING
                    } else {
                        ERROR
                    },
                    format!("Hive unavailable: {error}"),
                );
                if ui.small_button("Retry").clicked()
                    && let Some(request) = self.refresh_hive()
                {
                    actions.push(Action::Request(request));
                }
            });
        }
        let Some(_opened) = self.opened.clone() else {
            return;
        };

        let inner_h = ui.available_height().max(180.0);
        let key_pane_w = (width * self.tree_fraction).clamp(210.0, (width - 340.0).max(210.0));
        let val_pane_w = (width - key_pane_w - 15.0).max(260.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;

            // Middle pane: Search bar + Key Tree / Search Results
            ui.allocate_ui_with_layout(
                egui::vec2(key_pane_w, inner_h),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(key_pane_w);
                    ui.set_max_height(inner_h);
                    self.show_search_bar(ui, actions);
                    ui.add_space(4.0);
                    self.show_keys(ui, actions);
                },
            );

            let (rect, grip) =
                ui.allocate_exact_size(egui::vec2(7.0, inner_h), egui::Sense::click_and_drag());
            let grip = grip
                .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
                .on_hover_text("Drag to resize key tree · Double-click to reset");
            if grip.double_clicked() {
                self.tree_fraction = 0.34;
            } else if grip.dragged() {
                self.tree_fraction = ((key_pane_w + grip.drag_delta().x) / width).clamp(0.20, 0.58);
            }
            let color = if grip.hovered() || grip.dragged() {
                crate::theme::ACCENT
            } else {
                ui.visuals().widgets.noninteractive.bg_stroke.color
            };
            ui.painter().vline(rect.center().x, rect.y_range(), (1.0, color));

            // Right pane: Navigation bar + Key metadata + Values grid + Value inspector
            ui.allocate_ui_with_layout(
                egui::vec2(val_pane_w, inner_h),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(val_pane_w);
                    ui.set_max_height(inner_h);
                    let expanded_before = self.expanded_branch_count();
                    self.navigation_ui(ui, actions);
                    if self.expanded_branch_count() != expanded_before {
                        self.mark_tree_dirty();
                    }
                    ui.separator();
                    let values_h = ui.available_height().max(120.0);
                    egui::ScrollArea::vertical()
                        .id_salt("registry-values-pane")
                        .auto_shrink([false, false])
                        .max_height(values_h)
                        .show(ui, |ui| {
                            self.show_values(ui, actions);
                        });
                },
            );
        });
        let _ = height;
    }

    fn show_search_bar(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            let find = ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F));
            let btn_space = if self.search_query.is_some() {
                84.0
            } else {
                56.0
            };
            let edit_w = (ui.available_width() - btn_space).max(90.0);
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.search_draft)
                    .desired_width(edit_w)
                    .hint_text("Search hive..."),
            );
            if find {
                response.request_focus();
            }
            let submitted =
                response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            if submitted || ui.small_button("Find").clicked() {
                let draft = self.search_draft.clone();
                match self.set_search(&draft, self.search_scope) {
                    Ok(Some(request)) => actions.push(Action::Request(request)),
                    Ok(None) => {}
                    Err(error) => self.input_error = Some(error.into()),
                }
            }
            if self.search_query.is_some()
                && ui
                    .small_button("×")
                    .on_hover_text("Clear search and return to key tree")
                    .clicked()
            {
                let _ = self.set_search("", SearchScope::All);
            }
        });
        ui.horizontal(|ui| {
            ui.weak("Scope:");
            egui::ComboBox::from_id_salt("registry-search-scope")
                .width((ui.available_width() - 46.0).clamp(110.0, 220.0))
                .selected_text(scope_label(self.search_scope))
                .show_ui(ui, |ui| {
                    for (scope, label) in [
                        (SearchScope::All, "Keys, values & safe text"),
                        (SearchScope::Keys, "Keys"),
                        (SearchScope::ValueNames, "Value names"),
                        (SearchScope::SafeText, "Safe text"),
                    ] {
                        ui.selectable_value(&mut self.search_scope, scope, label);
                    }
                });
        });
    }

    fn show_compact_page(&mut self, ui: &mut egui::Ui) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.scope.is_none() {
            ui.label("Select a case to discover registry evidence.");
            return actions;
        }
        self.show_top_toolbar(ui, true, &mut actions);
        ui.separator();
        let selected = self.selected_locator.is_some();
        if !selected || self.compact_catalog {
            let h = ui.available_height().max(120.0);
            if self.show_hive_sidebar(ui, h, &mut actions) {
                ui.ctx().request_repaint();
                return actions;
            }
            if selected {
                return actions;
            }
            return actions;
        }
        if self.open_pending.is_some() {
            ui.spinner();
            ui.label("Opening hive...");
        }
        if let Some(error) = self.open_error.clone() {
            ui.colored_label(ERROR, format!("Hive unavailable: {error}"));
            if ui.button("Retry").clicked()
                && let Some(request) = self.refresh_hive()
            {
                actions.push(Action::Request(request));
            }
        }
        if self.opened.is_none() {
            return actions;
        }
        let expanded_before = self.expanded_branch_count();
        self.navigation_ui(ui, &mut actions);
        if self.expanded_branch_count() != expanded_before {
            self.mark_tree_dirty();
        }
        self.show_search_bar(ui, &mut actions);
        ui.separator();
        self.show_keys(ui, &mut actions);
        ui.separator();
        self.show_values(ui, &mut actions);
        actions
    }

    fn show_keys(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if self.search_query.is_some() {
            ui.horizontal(|ui| {
                ui.strong("Search results");
                if let Some(page) = &self.search.page
                    && page.previous_cursor.is_none()
                    && page.next_cursor.is_none()
                    && !page.truncated
                    && page.items.len() as u64 == page.total.0
                {
                    ui.weak(crate::count_label(page.total.0, "hit"));
                }
            });
            self.show_search(ui, actions);
        } else {
            ui.horizontal(|ui| {
                ui.strong("Keys");
                if let Some(root) = self.opened.as_ref().map(|o| &o.root) {
                    ui.weak(format!("({})", crate::count_label(root.subkey_count.0, "top-level")));
                }
            });
            self.show_tree(ui, actions);
        }
    }

    fn show_tree(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        enum TreeAction {
            Toggle(String),
            Select(String),
            More(String),
            Retry(String),
        }

        if self.tree_dirty {
            self.flattened_tree = self.tree_rows();
            self.tree_dirty = false;
        }
        let mut pending_actions: Vec<TreeAction> = Vec::new();
        egui::ScrollArea::vertical()
            .id_salt("registry-key-tree")
            .auto_shrink([false, false])
            .min_scrolled_height(120.0)
            .max_height(ui.available_height().max(120.0))
            .show_rows(ui, 26.0, self.flattened_tree.len(), |ui, range| {
                ui.spacing_mut().interact_size.y = 26.0;
                let indent_limit = ui.available_width() * 0.3;
                for row in &self.flattened_tree[range] {
                    match row {
                        TreeRow::Key(key, depth) => {
                            ui.horizontal(|ui| {
                                ui.add_space((*depth as f32 * 11.0).min(indent_limit));
                                let expanded = self
                                    .branches
                                    .get(&key.path)
                                    .is_some_and(|branch| branch.expanded);
                                if key.subkey_count.0 > 0 {
                                    let (_, toggle) = ui.allocate_exact_size(
                                        egui::Vec2::splat(16.0),
                                        egui::Sense::click(),
                                    );
                                    egui::collapsing_header::paint_default_icon(
                                        ui,
                                        if expanded { 1.0 } else { 0.0 },
                                        &toggle,
                                    );
                                    if toggle
                                        .on_hover_text(if expanded {
                                            "Collapse key"
                                        } else {
                                            "Expand key"
                                        })
                                        .clicked()
                                    {
                                        pending_actions.push(TreeAction::Toggle(key.path.clone()));
                                    }
                                } else {
                                    ui.allocate_space(egui::Vec2::splat(16.0));
                                }
                                let selected = self
                                    .selected_key
                                    .as_ref()
                                    .is_some_and(|selected| selected.path == key.path);
                                let keys = crate::count_label(key.subkey_count.0, "key");
                                let values = crate::count_label(key.value_count.0, "value");
                                let (icon, _) = ui.allocate_exact_size(
                                    egui::vec2(15., 15.),
                                    egui::Sense::hover(),
                                );
                                let tint = if expanded {
                                    crate::theme::ACCENT
                                } else {
                                    ui.visuals().weak_text_color()
                                };
                                let top = icon.min + egui::vec2(0., 2.);
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_size(top, egui::vec2(7., 4.)),
                                    1.,
                                    tint,
                                );
                                ui.painter().rect_stroke(
                                    egui::Rect::from_min_size(
                                        top + egui::vec2(0., 2.),
                                        egui::vec2(15., 10.),
                                    ),
                                    2.,
                                    (1., tint),
                                    egui::StrokeKind::Inside,
                                );
                                let label_text = if key.subkey_count.0 > 0 {
                                    format!("{} ({})", key.name, key.subkey_count.0)
                                } else {
                                    key.name.clone()
                                };
                                let response = ui
                                    .add(
                                        egui::Button::selectable(selected, label_text)
                                            .min_size(egui::vec2(ui.available_width(), 24.))
                                            .truncate(),
                                    )
                                    .on_hover_text(format!("{}\n{keys} · {values}", key.path));
                                if response.clicked() {
                                    pending_actions.push(TreeAction::Select(key.path.clone()));
                                    if !expanded && key.subkey_count.0 > 0 && *depth == 0 {
                                        pending_actions.push(TreeAction::Toggle(key.path.clone()));
                                    }
                                }
                                if response.double_clicked() && key.subkey_count.0 > 0 {
                                    pending_actions.push(TreeAction::Toggle(key.path.clone()));
                                }
                                response.context_menu(|ui| {
                                    if ui.button("Copy key path").clicked() {
                                        ui.ctx().copy_text(key.path.clone());
                                        ui.close();
                                    }
                                    if ui.button("Copy key name").clicked() {
                                        ui.ctx().copy_text(key.name.clone());
                                        ui.close();
                                    }
                                    if key.subkey_count.0 > 0
                                        && ui
                                            .button(if expanded { "Collapse" } else { "Expand" })
                                            .clicked()
                                    {
                                        pending_actions.push(TreeAction::Toggle(key.path.clone()));
                                        ui.close();
                                    }
                                });
                            });
                        }
                        TreeRow::More(path, depth) => {
                            ui.horizontal(|ui| {
                                ui.add_space((*depth as f32 * 11.0).min(indent_limit));
                                if ui.button("Load more child keys").clicked() {
                                    pending_actions.push(TreeAction::More(path.clone()));
                                }
                            });
                        }
                        TreeRow::State(path, depth) => {
                            ui.horizontal(|ui| {
                                ui.add_space((*depth as f32 * 11.0).min(indent_limit));
                                let branch = self.branches.get(path);
                                if let Some(error) =
                                    branch.and_then(|branch| branch.page.error.as_ref())
                                {
                                    let retry = ui.button("Retry keys").clicked();
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(error).color(ERROR))
                                            .truncate(),
                                    )
                                    .on_hover_text(error);
                                    if retry {
                                        pending_actions.push(TreeAction::Retry(path.clone()));
                                    }
                                } else {
                                    ui.spinner();
                                    ui.label("Loading child keys…");
                                }
                            });
                        }
                    }
                }
            });
        for action in pending_actions {
            let request = match action {
                TreeAction::Toggle(path) => self.toggle_key(&path),
                TreeAction::Select(path) => self.select_key(&path),
                TreeAction::More(path) => self.more_keys(&path),
                TreeAction::Retry(path) => self.retry_keys(&path),
            };
            if let Some(request) = request {
                actions.push(Action::Request(request));
            }
        }
        if self.total_tree_items() >= MAX_TREE_ROWS {
            ui.colored_label(
                WARNING,
                "Tree row limit reached; collapse branches or search the hive.",
            );
        }
    }

    fn show_search(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        if self.search.pending.is_some() {
            ui.spinner();
            ui.label("Searching bounded index…");
        }
        if let Some(error) = self.search.error.clone() {
            ui.colored_label(ERROR, error);
            if ui.button("Retry search").clicked() {
                if let Some(request) = self.retry_search() {
                    actions.push(Action::Request(request));
                }
            }
        }
        let hits = self
            .search
            .page
            .as_ref()
            .map(|page| page.items.as_slice())
            .unwrap_or_default();
        if hits.is_empty()
            && self.search.pending.is_none()
            && self.search.error.is_none()
            && self
                .search
                .page
                .as_ref()
                .is_some_and(|page| page.total.0 == 0 && !page.truncated)
        {
            ui.weak("No matches. Try another term or search scope.");
            return;
        }
        let hive_kind = self.opened.as_ref().map(|opened| opened.metadata.hive_kind);
        let mut clicked_hit: Option<usize> = None;
        egui::ScrollArea::vertical()
            .id_salt("registry-search-results")
            .min_scrolled_height(165.0)
            .max_height(390.0)
            .show_rows(ui, 30.0, hits.len(), |ui, range| {
                for (index, hit) in hits.iter().enumerate().take(range.end).skip(range.start) {
                    let matched = if hit.value.as_ref().is_some_and(|value| {
                        restriction_reason(hive_kind, value).is_some()
                    }) {
                        "Content restricted by policy"
                    } else {
                        &hit.matched_text.text
                    };
                    let text = if matched.is_empty() || matched == hit.key.path.as_str() {
                        format!("{:?} · {}", hit.kind, hit.key.path)
                    } else {
                        format!("{:?} · {} · {}", hit.kind, hit.key.path, matched)
                    };
                    if ui
                        .add(
                            egui::Button::new(&text)
                                .min_size(egui::vec2(ui.available_width(), 30.0))
                                .truncate(),
                        )
                        .on_hover_text(&text)
                        .clicked()
                    {
                        clicked_hit = Some(index);
                    }
                }
            });
        if let Some(index) = clicked_hit
            && let Some(request) = self.select_search_hit(index)
        {
            actions.push(Action::Request(request));
        }
        if self.search.page.as_ref().is_some_and(|page| {
            page.previous_cursor.is_some()
                || page.next_cursor.is_some()
                || page.truncated
                || page.items.len() as u64 != page.total.0
        }) && let Some(forward) = self.search.pager(ui, "hit")
            && let Some(request) = self.more_search(forward)
        {
            actions.push(Action::Request(request));
        }
    }

    fn show_values(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        registry_grid::show(self, ui, actions);
    }
}

impl Default for RegistryView {
    fn default() -> Self {
        Self::new()
    }
}

trait HasProvenance {
    fn provenance(&self) -> &RegistryProvenance;
}
impl HasProvenance for RegistryKeySummary {
    fn provenance(&self) -> &RegistryProvenance {
        &self.provenance
    }
}
impl HasProvenance for RegistryValue {
    fn provenance(&self) -> &RegistryProvenance {
        &self.provenance
    }
}
impl HasProvenance for RegistrySearchHit {
    fn provenance(&self) -> &RegistryProvenance {
        &self.key.provenance
    }
}

fn is_direct_child(parent: &str, path: &str) -> bool {
    path.strip_prefix(parent)
        .and_then(|tail| tail.strip_prefix('\\'))
        .is_some_and(|name| !name.is_empty() && !name.contains('\\'))
}

fn valid_cursors<T>(page: &CursorPage<T>) -> bool {
    page.next_cursor
        .as_ref()
        .is_none_or(|cursor| cursor.expose().len() <= MAX_CURSOR_BYTES)
        && page
            .previous_cursor
            .as_ref()
            .is_none_or(|cursor| cursor.expose().len() <= MAX_CURSOR_BYTES)
}

fn cursor_from_string(value: String) -> OpaqueCursor {
    // `OpaqueCursor` deliberately has no public constructor; the worker must
    // validate cursors through the registry crate's serde representation.
    serde_json::from_value(serde_json::Value::String(value)).expect("backend-issued cursor")
}

// Presentation only: identity, navigation and provenance retain the indexed path.
fn hive_path(raw: &str) -> String {
    let path = raw.replace('\\', "/").replace(['\n', '\r'], " ");
    let path = path.strip_prefix("[root]/").unwrap_or(&path);
    format!("/{}", path.trim_matches('/'))
}

fn hive_card(ui: &mut egui::Ui, hive: &RegistryHiveReference, selected: bool) -> egui::Response {
    let size = egui::vec2(ui.available_width(), 40.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let path = hive_path(&hive.source_path);
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, &path)
    });
    if ui.is_rect_visible(rect) {
        let visuals = ui.style().interact_selectable(&response, selected);
        if selected || response.hovered() || response.has_focus() {
            ui.painter().rect(
                rect.shrink2(egui::vec2(1.0, 1.5)),
                4.0,
                visuals.weak_bg_fill,
                visuals.bg_stroke,
                egui::StrokeKind::Inside,
            );
        }
        if selected {
            let accent_bar = egui::Rect::from_min_max(
                rect.min + egui::vec2(1.0, 4.0),
                egui::pos2(rect.min.x + 3.5, rect.max.y - 4.0),
            );
            ui.painter()
                .rect_filled(accent_bar, 1.5, crate::theme::ACCENT);
        }
        let icon_center = egui::pos2(rect.left() + 16.0, rect.top() + 14.0);
        let icon = egui::Rect::from_center_size(icon_center, egui::Vec2::splat(14.0));
        crate::theme::paint_hive(ui, icon, if selected { crate::theme::ACCENT } else { visuals.text_color() });

        let name = hive.display_name.replace(['\n', '\r'], " ");
        let folder = path.rsplit_once('/').map_or("/", |(dir, _)| if dir.is_empty() { "/" } else { dir });
        let kind_label = hive_kind_label(hive.hive_kind);

        let text_left = rect.left() + 28.0;
        let text_right = rect.right() - 8.0;
        let max_w = (text_right - text_left).max(16.0);

        let mut name_job = egui::text::LayoutJob::simple_singleline(
            name,
            egui::TextStyle::Body.resolve(ui.style()),
            visuals.text_color(),
        );
        name_job.wrap = egui::text::TextWrapping::truncate_at_width(max_w);
        let name_galley = ui.painter().layout_job(name_job);
        ui.painter()
            .galley(egui::pos2(text_left, rect.top() + 5.0), name_galley, visuals.text_color());

        let subtitle = format!("{kind_label} · {folder}");
        let weak = ui.visuals().weak_text_color();
        let mut sub_job = egui::text::LayoutJob::simple_singleline(
            subtitle,
            egui::TextStyle::Small.resolve(ui.style()),
            weak,
        );
        sub_job.wrap = egui::text::TextWrapping::truncate_at_width(max_w);
        let sub_galley = ui.painter().layout_job(sub_job);
        ui.painter()
            .galley(egui::pos2(text_left, rect.top() + 22.0), sub_galley, weak);
    }
    response.on_hover_text(format!(
        "{} · {}\n{}\nSource: {}\nFile: {}",
        hive.display_name,
        hive_kind_label(hive.hive_kind),
        hive.source_path,
        hive.locator.data_source_id,
        hive.locator.file_id
    ))
}

#[allow(dead_code)]
fn hive_columns(ui: &egui::Ui, rect: egui::Rect, name: &str, folder: &str, color: egui::Color32) {
    let split = rect.left() + (rect.width() * 0.38).min(300.);
    for (text, left, right) in [
        (name, rect.left() + 32., split - 10.),
        (folder, split, rect.right() - 12.),
    ] {
        let font = egui::TextStyle::Body.resolve(ui.style());
        let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
        job.wrap = egui::text::TextWrapping::truncate_at_width((right - left).max(1.));
        let galley = ui.painter().layout_job(job);
        let pos = egui::pos2(left, rect.center().y - galley.size().y / 2.);
        ui.painter().galley(pos, galley, color);
    }
}

#[allow(dead_code)]
fn hive_row(ui: &mut egui::Ui, hive: &RegistryHiveReference, selected: bool) -> egui::Response {
    let size = egui::vec2(ui.available_width(), 26.);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let path = hive_path(&hive.source_path);
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, &path)
    });
    if ui.is_rect_visible(rect) {
        let visuals = ui.style().interact_selectable(&response, selected);
        if selected || response.hovered() || response.has_focus() {
            ui.painter().rect(
                rect,
                3.,
                visuals.weak_bg_fill,
                visuals.bg_stroke,
                egui::StrokeKind::Inside,
            );
        }
        let center = rect.left_center() + egui::vec2(16., 0.);
        let icon = egui::Rect::from_center_size(center, egui::Vec2::splat(16.));
        crate::theme::paint_hive(ui, icon, visuals.text_color());
        let folder = path.rsplit_once('/').map_or("", |(dir, _)| dir);
        let name = hive.display_name.replace(['\n', '\r'], " ");
        let folder = if folder.is_empty() { "/" } else { folder };
        hive_columns(ui, rect, &name, folder, visuals.text_color());
    }
    response.on_hover_text(format!(
        "{} · {}\n{}\nSource: {}\nFile: {}",
        hive.display_name,
        hive_kind_label(hive.hive_kind),
        hive.source_path,
        hive.locator.data_source_id,
        hive.locator.file_id
    ))
}

fn last_written(ui: &mut egui::Ui, timestamp: &martyrdom_registry_view::RegistryTimestamp) {
    let utc = timestamp.utc.as_deref().unwrap_or("outside UTC range");
    ui.label(format!("Last written (UTC): {utc}"));
    ui.label(format!("Raw FILETIME: {}", timestamp.raw_filetime));
}

fn hive_kind_label(kind: HiveKind) -> &'static str {
    match kind {
        HiveKind::System => "SYSTEM",
        HiveKind::Software => "SOFTWARE",
        HiveKind::Sam => "SAM",
        HiveKind::Security => "SECURITY",
        HiveKind::NtUser => "NTUSER.DAT",
        HiveKind::UsrClass => "UsrClass.dat",
        HiveKind::Components => "COMPONENTS",
        HiveKind::Bcd => "BCD",
        HiveKind::Other => "Registry hive",
    }
}

fn scope_label(scope: SearchScope) -> &'static str {
    match scope {
        SearchScope::All => "Keys, values & safe text",
        SearchScope::Keys => "Keys",
        SearchScope::ValueNames => "Value names",
        SearchScope::SafeText => "Safe text",
    }
}

fn value_byte_length(data: &RegistryValueData) -> martyrdom_registry_view::DecimalU64 {
    use martyrdom_registry_view::DecimalU64;
    match data {
        RegistryValueData::Unset => DecimalU64(0),
        RegistryValueData::String { value } | RegistryValueData::ExpandString { value, .. } => {
            value.byte_length
        }
        RegistryValueData::MultiString { values, .. } => {
            DecimalU64(values.iter().fold(0_u64, |total, value| {
                total.saturating_add(value.byte_length.0)
            }))
        }
        RegistryValueData::Integer { bits, .. } => DecimalU64(u64::from(*bits) / 8),
        RegistryValueData::Binary { byte_length, .. }
        | RegistryValueData::Restricted { byte_length, .. }
        | RegistryValueData::DecodeError { byte_length } => *byte_length,
    }
}

fn value_copy_text(data: &RegistryValueData) -> Option<String> {
    match data {
        RegistryValueData::Unset => Some(String::new()),
        RegistryValueData::String { value } | RegistryValueData::ExpandString { value, .. } => {
            Some(value.text.clone())
        }
        RegistryValueData::MultiString { values, .. } => Some(
            values
                .iter()
                .map(|value| value.text.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        RegistryValueData::Integer {
            unsigned_decimal, ..
        } => Some(unsigned_decimal.clone()),
        RegistryValueData::Binary { preview_hex, .. } => preview_hex.clone(),
        RegistryValueData::Restricted { .. } | RegistryValueData::DecodeError { .. } => None,
    }
}

fn value_summary(data: &RegistryValueData) -> String {
    match data {
        RegistryValueData::Unset => "(value not set)".into(),
        RegistryValueData::String { value } | RegistryValueData::ExpandString { value, .. } => {
            format!(
                "{}{}",
                value.text,
                if value.truncated {
                    "… (truncated)"
                } else {
                    ""
                }
            )
        }
        RegistryValueData::MultiString {
            values, truncated, ..
        } => format!(
            "{}{}",
            values
                .iter()
                .map(|value| value.text.as_str())
                .collect::<Vec<_>>()
                .join(" · "),
            if *truncated { "… (truncated)" } else { "" }
        ),
        RegistryValueData::Integer {
            unsigned_decimal,
            signed_decimal,
            hexadecimal,
            bits,
            big_endian,
        } => format!(
            "{unsigned_decimal} / {} / {hexadecimal} · {bits}-bit {}",
            signed_decimal.as_deref().unwrap_or("n/a"),
            if *big_endian {
                "big-endian"
            } else {
                "little-endian"
            }
        ),
        RegistryValueData::Binary {
            byte_length,
            preview_hex,
            truncated,
            ..
        } => format!(
            "{} bytes · {}{}",
            byte_length,
            preview_hex.as_deref().unwrap_or("no preview"),
            if *truncated { "… (bounded)" } else { "" }
        ),
        RegistryValueData::Restricted { .. } => "Content restricted by policy".into(),
        RegistryValueData::DecodeError { .. } => "Value could not be decoded safely".into(),
    }
}

fn restriction_reason(kind: Option<HiveKind>, value: &RegistryValue) -> Option<String> {
    if let RegistryValueData::Restricted { reason, .. } = &value.data {
        return Some(reason.clone());
    }
    match DefaultExposurePolicy.decide(kind?, &value.provenance.key_path, &value.name) {
        ExposureDecision::Restrict(reason) => Some(reason.into()),
        ExposureDecision::Allow => None,
    }
}

fn provenance(ui: &mut egui::Ui, provenance: &RegistryProvenance) {
    ui.collapsing("Exact evidence provenance", |ui| {
        let evidence = &provenance.evidence;
        ui.monospace(format!(
            "Case ID: {}\nSource ID: {}\nFile ID: {}",
            evidence.locator.case_id, evidence.locator.data_source_id, evidence.locator.file_id
        ));
        ui.monospace(format!(
            "Hive: {} · {} bytes\nIndexed path: {}",
            evidence.display_name, evidence.byte_length, evidence.source_path
        ));
        ui.monospace(format!(
            "Key {} · cell {} + {}",
            provenance.key_path, provenance.key_cell.offset, provenance.key_cell.length
        ));
        if let Some(value) = &provenance.value_name {
            ui.monospace(format!("Value: {value}"));
        }
        if let Some(cell) = &provenance.value_cell {
            ui.monospace(format!("Value cell {} + {}", cell.offset, cell.length));
        }
        for range in &provenance.data_ranges {
            ui.monospace(format!("Data range {} + {}", range.offset, range.length));
        }
        if let Some(hash) = &evidence.sha256 {
            ui.monospace(format!("Evidence SHA-256: {hash}"));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use martyrdom_registry_view::{
        BoundedText, ByteRange, DecimalU64, EvidenceIdentity, HiveMetadata, RecoveryState,
        RegistryTimestamp, RegistryValueKind,
    };

    pub(super) fn locator(case: &str, source: &str, file: &str) -> HiveLocator {
        HiveLocator::new(case, source, file)
    }

    fn identity(locator: HiveLocator) -> EvidenceIdentity {
        EvidenceIdentity {
            locator,
            object_id: None,
            allocation: EvidenceAllocation::Allocated,
            display_name: "SOFTWARE".into(),
            source_path: "Windows/System32/config/SOFTWARE".into(),
            byte_length: DecimalU64(4096),
            sha256: None,
        }
    }

    fn candidate(locator: HiveLocator) -> RegistryHiveReference {
        RegistryHiveReference {
            locator,
            display_name: "SOFTWARE".into(),
            source_path: "Windows/System32/config/SOFTWARE".into(),
            hive_kind: HiveKind::Software,
            byte_length: Some(4096),
            allocation: EvidenceAllocation::Allocated,
            profile_name: None,
        }
    }

    fn catalog_page(items: Vec<RegistryHiveReference>) -> CatalogPage<RegistryHiveReference> {
        CatalogPage {
            items,
            next_cursor: None,
        }
    }

    pub(super) fn page<T>(items: Vec<T>) -> CursorPage<T> {
        CursorPage {
            total: DecimalU64(items.len() as u64),
            items,
            next_cursor: None,
            previous_cursor: None,
            as_of: "fixture-snapshot".into(),
            truncated: false,
        }
    }

    pub(super) fn key(locator: HiveLocator, kind: HiveKind) -> RegistryKeySummary {
        let cell = ByteRange {
            offset: DecimalU64(4096),
            length: DecimalU64(64),
        };
        RegistryKeySummary {
            name: "ROOT".into(),
            path: "ROOT".into(),
            depth: 0,
            subkey_count: DecimalU64(1),
            value_count: DecimalU64(1),
            last_written: RegistryTimestamp {
                raw_filetime: DecimalU64(0),
                utc: None,
            },
            cell: cell.clone(),
            values_restricted: kind == HiveKind::Sam,
            provenance: RegistryProvenance {
                evidence: identity(locator),
                hive_kind: kind,
                key_path: "ROOT".into(),
                value_name: None,
                key_cell: cell,
                value_cell: None,
                data_ranges: vec![],
            },
        }
    }

    fn opened(locator: HiveLocator, kind: HiveKind) -> HiveOpenResponse {
        let root = key(locator.clone(), kind);
        HiveOpenResponse {
            metadata: HiveMetadata {
                schema_version: "1".into(),
                identity: identity(locator),
                hive_kind: kind,
                internal_filename: None,
                primary_sequence_number: DecimalU64(1),
                secondary_sequence_number: DecimalU64(1),
                dirty: false,
                checksum_valid: true,
                root_cell_offset: DecimalU64(4096),
                hive_bins_data_size: DecimalU64(2048),
                last_written: RegistryTimestamp {
                    raw_filetime: DecimalU64(0),
                    utc: None,
                },
                recovery_state: RecoveryState::NotRequired,
                transaction_logs: vec![],
                deleted_recovery_enabled: false,
                snapshot_token: "fixture-snapshot".into(),
            },
            root,
        }
    }

    pub(super) fn select_and_open(
        view: &mut RegistryView,
        case: &str,
        source: &str,
        kind: HiveKind,
    ) -> Request {
        let request = view.select_scope(case, Some(source), None).remove(0);
        let hive = candidate(locator(case, source, "file"));
        let following = view.apply_reply(&request, Ok(Reply::Catalog(catalog_page(vec![hive]))));
        assert_eq!(following.len(), 1);
        let open_request = following.into_iter().next().unwrap();
        let values = view.apply_reply(
            &open_request,
            Ok(Reply::Open(opened(locator(case, source, "file"), kind))),
        );
        assert_eq!(values.len(), 1);
        values.into_iter().next().unwrap()
    }

    #[test]
    fn hive_paths_are_rooted_once_for_display() {
        assert_eq!(
            hive_path("[root]/Users/Default/NTUSER.DAT"),
            "/Users/Default/NTUSER.DAT"
        );
        assert_eq!(
            hive_path(r"Windows\config\DEFAULT"),
            "/Windows/config/DEFAULT"
        );
        assert_eq!(hive_path("/SYSTEM"), "/SYSTEM");
        assert_eq!(hive_path("SYSTEM"), "/SYSTEM");
    }

    #[test]
    fn hive_table_reserves_explorer_space_and_resets_proportionally() {
        assert_eq!(hive_table_height(600., None), 210.);
        assert_eq!(hive_table_height(600., Some(-50.)), 26.);
        assert_eq!(hive_table_height(600., Some(310.)), 310.);
        assert_eq!(hive_table_height(600., Some(900.)), 450.);
        assert_eq!(hive_table_height(100., Some(310.)), 26.);
    }

    #[test]
    fn registry_layout_fits_stacked_and_side_by_side_panes() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut view = RegistryView::new();
        let request = select_and_open(&mut view, "case", "source", HiveKind::Software);
        view.apply_reply(&request, Ok(Reply::Values(page(Vec::new()))));
        for (width, height, visible, requested) in [
            (370., 230., false, None),
            (508., 345., true, None),
            (1060., 690., true, None),
            (1060., 690., true, Some(900.)),
            (1060., 690., false, Some(900.)),
        ] {
            view.show_catalog = visible;
            view.compact_catalog = visible;
            view.table_height = requested;
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, height));
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ui| {
                    let bounds = ui.available_rect_before_wrap();
                    assert!(view.show(ui).is_empty());
                    assert!(
                        bounds.expand(1.).contains_rect(ui.min_rect()),
                        "Registry overflow at {width}×{height}"
                    );
                },
            );
            output.textures_delta.clear();
            assert!(!output.shapes.is_empty());
            assert_eq!(view.table_height, requested);
        }
    }

    #[test]
    fn indexed_open_is_scope_checked_and_independent_of_candidate_page() {
        let mut view = RegistryView::new();
        let catalog = view.select_scope("case", Some("source"), None).remove(0);
        assert!(view.open_indexed(locator("case", "other", "id")).is_none());
        assert!(
            view.open_indexed(locator("other", "source", "id"))
                .is_none()
        );
        let file = locator("case", "source", "non-candidate");
        let open = view.open_indexed(file.clone()).unwrap();
        assert_eq!(open.locator(), Some(&file));
        assert!(
            view.apply_reply(&catalog, Ok(Reply::Catalog(catalog_page(vec![]))))
                .is_empty()
        );
        assert_eq!(view.selected_hive(), Some(&file));
        let values = view.apply_reply(
            &open,
            Ok(Reply::Open(opened(file.clone(), HiveKind::Other))),
        );
        assert_eq!(values[0].locator(), Some(&file));
    }

    #[test]
    fn changing_hives_cancels_old_reads_and_discards_stale_inspection_even_after_aba() {
        let mut view = RegistryView::new();
        view.select_scope("case", None, None);
        let first = locator("case", "a", "same");
        let second = locator("case", "b", "same");
        view.open_indexed(first.clone()).unwrap();
        let token = view.cancellation();
        assert!(view.inspect(second.clone()).is_none());
        let old = view.inspect(first.clone()).unwrap();
        view.open_indexed(second).unwrap();
        assert!(token.is_cancelled());
        view.open_indexed(first.clone()).unwrap();
        let current = view.inspect(first).unwrap();
        assert!(view.finish_inspection(&old, Err("stale".into())).is_none());
        assert!(
            view.finish_inspection(&current, Ok(Reply::Catalog(catalog_page(vec![]))))
                .unwrap()
                .is_err()
        );
        let token = view.cancellation();
        view.clear();
        assert!(token.is_cancelled());
    }

    #[test]
    fn stale_catalog_from_a_b_a_cannot_revive_old_scope() {
        let mut view = RegistryView::new();
        let first = view.select_scope("case", Some("alice"), None).remove(0);
        let second = view.select_scope("case", Some("bob"), None).remove(0);
        let third = view.select_scope("case", Some("alice"), None).remove(0);
        assert_ne!(first.generation, third.generation);
        assert_eq!(
            view.apply_reply(
                &first,
                Ok(Reply::Catalog(catalog_page(vec![candidate(locator(
                    "case", "alice", "old"
                ))])))
            )
            .len(),
            0
        );
        assert_eq!(
            view.apply_reply(&second, Err("old failure".into())).len(),
            0
        );
        assert!(view.catalog.pending.as_ref() == Some(&third));
        let next = view.apply_reply(
            &third,
            Ok(Reply::Catalog(catalog_page(vec![candidate(locator(
                "case", "alice", "fresh",
            ))]))),
        );
        assert_eq!(next.len(), 1);
        assert_eq!(view.selected_hive().unwrap().file_id, "fresh");
    }

    #[test]
    fn catalog_appends_automatically_without_reopening_the_selected_hive() {
        let mut view = RegistryView::new();
        let first = view.select_scope("case", Some("source"), None).remove(0);
        let first_page = CatalogPage {
            items: vec![candidate(locator("case", "source", "first"))],
            next_cursor: Some("cursor-a".into()),
        };
        let mut requests = view.apply_reply(&first, Ok(Reply::Catalog(first_page)));
        assert_eq!(requests.len(), 2);
        let second = requests.pop().unwrap();
        assert_eq!(view.open_pending.as_ref(), requests.first());
        assert!(
            matches!(&second.operation, Operation::Catalog { cursor: Some(cursor), .. } if cursor == "cursor-a")
        );
        assert!(view.apply_reply(&first, Err("late".into())).is_empty());
        let second_page = CatalogPage {
            items: vec![candidate(locator("case", "source", "second"))],
            next_cursor: Some("cursor-b".into()),
        };
        let next = view.apply_reply(&second, Ok(Reply::Catalog(second_page)));
        assert_eq!(next.len(), 1);
        let last = catalog_page(vec![candidate(locator("case", "source", "third"))]);
        assert!(
            view.apply_reply(&next[0], Ok(Reply::Catalog(last)))
                .is_empty()
        );
        assert!(view.catalog.pending.is_none());
        assert!(view.catalog.error.is_none());
        assert_eq!(view.open_pending.as_ref(), requests.first());
        let items = &view.catalog.page.as_ref().unwrap().items;
        let ids: Vec<_> = items.iter().map(|h| h.locator.file_id.as_str()).collect();
        assert_eq!(ids, ["first", "second", "third"]);
    }

    #[test]
    fn refresh_supersedes_append_and_worker_failure_stops_discovery() {
        let mut view = RegistryView::new();
        let first = view.select_scope("case", None, Some("wanted")).remove(0);
        let page = || {
            Reply::Catalog(CatalogPage {
                items: vec![candidate(locator("case", "source", "wanted"))],
                next_cursor: Some("a".into()),
            })
        };
        let stale = view.apply_reply(&first, Ok(page())).remove(0);
        assert!(view.selected_hive().is_none());
        let refresh = view.refresh_catalog().unwrap();
        let current = view.apply_reply(&refresh, Ok(page())).remove(0);
        assert!(view.apply_reply(&stale, Ok(page())).is_empty());
        assert_eq!(view.catalog.pending.as_ref(), Some(&current));
        assert!(view.apply_reply(&current, Err("busy".into())).is_empty());
        assert_eq!(view.catalog.error.as_deref(), Some("busy"));
        assert!(view.catalog.pending.is_none());
        assert_eq!(view.catalog.page.unwrap().items.len(), 1);
    }

    #[test]
    fn malformed_forward_cursors_do_not_replace_a_valid_catalog_page() {
        let mut view = RegistryView::new();
        let first = view.select_scope("case", Some("source"), None).remove(0);
        view.apply_reply(
            &first,
            Ok(Reply::Catalog(CatalogPage {
                items: vec![candidate(locator("case", "source", "safe"))],
                next_cursor: Some("cursor-a".into()),
            })),
        );
        let request = view.catalog.pending.clone().unwrap();
        view.apply_reply(
            &request,
            Ok(Reply::Catalog(CatalogPage {
                items: vec![candidate(locator("case", "source", "wrong"))],
                next_cursor: Some("cursor-a".into()),
            })),
        );
        assert!(view.catalog.error.is_some());
        assert_eq!(
            view.catalog.page.as_ref().unwrap().items[0].locator.file_id,
            "safe"
        );
        assert!(view.catalog.pending.is_none());
        let refresh = view.refresh_catalog().unwrap();
        let retry = view
            .apply_reply(
                &refresh,
                Ok(Reply::Catalog(CatalogPage {
                    items: vec![candidate(locator("case", "source", "safe"))],
                    next_cursor: Some("cursor-a".into()),
                })),
            )
            .remove(0);
        view.apply_reply(
            &retry,
            Ok(Reply::Catalog(CatalogPage {
                items: vec![],
                next_cursor: Some("cursor-b".into()),
            })),
        );
        assert!(view.catalog.error.is_some());
        assert_eq!(
            view.catalog.page.as_ref().unwrap().items[0].locator.file_id,
            "safe"
        );
    }

    #[test]
    fn unknown_indexed_size_does_not_hide_legacy_hive_candidate() {
        let mut view = RegistryView::new();
        let request = view.select_scope("case", Some("source"), None).remove(0);
        let mut hive = candidate(locator("case", "source", "legacy"));
        hive.byte_length = None;
        let followups = view.apply_reply(&request, Ok(Reply::Catalog(catalog_page(vec![hive]))));
        assert_eq!(followups.len(), 1);
        assert_eq!(view.selected_hive().unwrap().file_id, "legacy");
        assert_eq!(
            view.catalog.page.as_ref().unwrap().items[0].byte_length,
            None
        );
    }

    #[test]
    fn cross_source_and_unbounded_catalog_pages_fail_closed() {
        let mut view = RegistryView::new();
        let first = view.select_scope("case", Some("source"), None).remove(0);
        view.apply_reply(
            &first,
            Ok(Reply::Catalog(catalog_page(vec![candidate(locator(
                "case", "other", "file",
            ))]))),
        );
        assert!(view.catalog.page.is_none());
        assert!(view.catalog.error.is_some());
        let request = view.refresh_catalog().unwrap();
        view.apply_reply(
            &request,
            Ok(Reply::Catalog(catalog_page(
                (0..=PAGE_LIMIT)
                    .map(|index| candidate(locator("case", "source", &index.to_string())))
                    .collect(),
            ))),
        );
        assert!(view.catalog.page.is_none());
        assert!(view.catalog.error.is_some());
    }

    #[test]
    fn open_rejects_mismatched_provenance_and_does_not_load_values() {
        let mut view = RegistryView::new();
        let request = view.select_scope("case", Some("source"), None).remove(0);
        let followups = view.apply_reply(
            &request,
            Ok(Reply::Catalog(catalog_page(vec![candidate(locator(
                "case", "source", "file",
            ))]))),
        );
        let mut response = opened(locator("case", "source", "file"), HiveKind::Software);
        response.root.provenance.evidence.locator = locator("case", "other", "file");
        assert!(
            view.apply_reply(&followups[0], Ok(Reply::Open(response)))
                .is_empty()
        );
        assert!(view.opened.is_none());
        assert!(view.open_error.is_some());
    }

    #[test]
    fn search_length_is_bounded_in_utf8_bytes() {
        let mut view = RegistryView::new();
        assert!(
            view.set_search(&"界".repeat(172), SearchScope::All)
                .is_err()
        );
        assert!(view.search_query.is_none());
        assert!(
            view.set_search("  key   name ", SearchScope::Keys)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            view.search_query,
            Some(("key name".into(), SearchScope::Keys))
        );
    }

    #[test]
    fn sam_value_export_redacts_even_if_worker_returns_unrestricted_text() {
        let mut view = RegistryView::new();
        let request = select_and_open(&mut view, "case", "source", HiveKind::Sam);
        let mut provenance = key(locator("case", "source", "file"), HiveKind::Sam).provenance;
        provenance.value_name = Some("F".into());
        provenance.value_cell = Some(ByteRange {
            offset: DecimalU64(5000),
            length: DecimalU64(16),
        });
        let value = RegistryValue {
            name: "F".into(),
            display_name: "F".into(),
            registry_type: "REG_SZ".into(),
            value_kind: RegistryValueKind::String,
            data: RegistryValueData::String {
                value: BoundedText {
                    text: "must-not-export".into(),
                    byte_length: DecimalU64(30),
                    truncated: false,
                },
            },
            cell: ByteRange {
                offset: DecimalU64(5000),
                length: DecimalU64(16),
            },
            provenance,
        };
        view.apply_reply(&request, Ok(Reply::Values(page(vec![value]))));
        let Action::ExportCurrentKeyPage {
            contents,
            redacted_values,
            ..
        } = view.export_page().unwrap()
        else {
            panic!("expected export");
        };
        assert_eq!(redacted_values, 1);
        assert!(!contents.contains("must-not-export"));
        assert!(contents.contains("protected-hive-value"));
    }

    #[test]
    fn initial_file_id_is_not_ambiguous_across_sources() {
        let mut view = RegistryView::new();
        let request = view
            .select_scope("case", None, Some("same-file-id"))
            .remove(0);
        let results = view.apply_reply(
            &request,
            Ok(Reply::Catalog(catalog_page(vec![
                candidate(locator("case", "source-a", "same-file-id")),
                candidate(locator("case", "source-b", "same-file-id")),
            ]))),
        );
        assert!(results.is_empty());
        assert!(view.selected_hive().is_none());
        let selected = locator("case", "source-b", "same-file-id");
        let request = view.select_hive(&selected).unwrap();
        assert_eq!(request.operation, Operation::Open(selected));
    }

    #[test]
    fn child_keys_require_correct_parent_and_evidence_provenance() {
        let mut view = RegistryView::new();
        let _values_request = select_and_open(&mut view, "case", "source", HiveKind::Software);
        let keys_request = view.toggle_key("ROOT").unwrap();
        let mut unrelated = key(locator("case", "source", "file"), HiveKind::Software);
        unrelated.path = "ROOT\\Wrong\\Grandchild".into();
        unrelated.provenance.key_path = unrelated.path.clone();
        view.apply_reply(&keys_request, Ok(Reply::Keys(page(vec![unrelated]))));
        assert!(view.branches["ROOT"].page.error.is_some());
        assert!(view.branches["ROOT"].page.page.is_none());

        let retry = view.retry_keys("ROOT").unwrap();
        let mut foreign = key(locator("case", "other", "file"), HiveKind::Software);
        foreign.path = "ROOT\\Child".into();
        foreign.provenance.key_path = foreign.path.clone();
        view.apply_reply(&retry, Ok(Reply::Keys(page(vec![foreign]))));
        assert!(view.branches["ROOT"].page.error.is_some());
        assert!(view.branches["ROOT"].page.page.is_none());
    }

    #[test]
    fn values_from_another_hive_snapshot_do_not_replace_current_page() {
        let mut view = RegistryView::new();
        let request = select_and_open(&mut view, "case", "source", HiveKind::Software);
        let mut stale: CursorPage<RegistryValue> = page(vec![]);
        stale.as_of = "another-snapshot".into();
        view.apply_reply(&request, Ok(Reply::Values(stale)));
        assert!(view.values.page.is_none());
        assert!(view.values.error.is_some());
    }

    #[test]
    fn paging_retains_exact_signed_cursor_and_rejects_over_limit_values() {
        let mut view = RegistryView::new();
        let request = select_and_open(&mut view, "case", "source", HiveKind::Software);
        let mut empty: CursorPage<RegistryValue> = page(vec![]);
        empty.next_cursor = Some(cursor_from_string("signed-cursor".into()));
        view.apply_reply(&request, Ok(Reply::Values(empty)));
        let next = view.more_values(true).unwrap();
        let Operation::Values(query) = &next.operation else {
            panic!("expected values");
        };
        assert_eq!(
            query.page.cursor.as_ref().unwrap().expose(),
            "signed-cursor"
        );
        let oversized = page(
            (0..=PAGE_LIMIT)
                .map(|i| {
                    let mut provenance =
                        key(locator("case", "source", "file"), HiveKind::Software).provenance;
                    provenance.value_name = Some(i.to_string());
                    RegistryValue {
                        name: i.to_string(),
                        display_name: i.to_string(),
                        registry_type: "REG_NONE".into(),
                        value_kind: RegistryValueKind::None,
                        data: RegistryValueData::Unset,
                        cell: ByteRange {
                            offset: DecimalU64(i as u64),
                            length: DecimalU64(0),
                        },
                        provenance,
                    }
                })
                .collect(),
        );
        view.apply_reply(&next, Ok(Reply::Values(oversized)));
        assert!(view.values.error.is_some());
        assert_eq!(view.values.page.as_ref().unwrap().items.len(), 0);
    }
}
