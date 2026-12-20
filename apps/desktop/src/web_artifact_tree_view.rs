//! Native, transport-free browser profile and category tree.
//!
//! `select_scope` and `ui` emit requests; the caller sends each request to a
//! worker which calls a leased, case-validated `NativeCore::web_artifact_tree`.
//! Return the *same request*, not just its case ID, with the typed tree or an
//! error. All database access and page queries must stay off the render thread.
//! Categories route through the existing bounded file/artifact page queries;
//! parsed artifacts and their original evidence files are separate actions.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use eframe::egui::{self, Color32, RichText};
use martyrdom_api::models::{ArtifactQuery, FileQuery, WebArtifactProfile, WebArtifactTree};

const MAX_SOURCES: usize = 1_024;
const MAX_PROFILES: usize = 1_024;
const MAX_CATEGORIES: usize = 16_384;
const MAX_CATEGORIES_PER_PROFILE: usize = 128;
const MAX_ID_BYTES: usize = 512;
const MAX_LABEL_BYTES: usize = 1_024;
const MAX_PATH_BYTES: usize = 4_096;
const MAX_ERROR_BYTES: usize = 512;
const ERROR: Color32 = Color32::from_rgb(223, 98, 98);
const CAUTION: Color32 = Color32::from_rgb(225, 170, 75);

/// Echo all fields in the reply. Even if A -> B -> A reuses the same IDs, an
/// earlier result cannot match the current generation. `source_ids` is the
/// case's freshly validated source catalog, never an unscoped global list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebArtifactTreeRequest {
    pub generation: u128,
    pub case_id: String,
    pub source_id: Option<String>,
    pub source_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum BrowserRoute {
    Artifacts(ArtifactQuery),
    Evidence(FileQuery),
}

#[derive(Debug, Clone)]
pub struct BrowserSelection {
    pub case_id: String,
    pub source_id: String,
    pub profile_id: String,
    pub category_id: String,
    pub route: BrowserRoute,
}

#[derive(Debug, Default)]
pub struct WebTreeUiOutcome {
    pub request: Option<WebArtifactTreeRequest>,
    pub selected: Option<BrowserSelection>,
}

#[derive(Debug, Clone, Copy)]
enum BrowserMark {
    Firefox,
    Edge,
    Opera,
    Brave,
    Chromium,
    Chrome,
    Safari,
    Other,
}

impl BrowserMark {
    fn from_name(name: &str) -> Self {
        let lower = name.to_ascii_lowercase();
        if lower.contains("firefox") {
            Self::Firefox
        } else if lower.contains("edge") {
            Self::Edge
        } else if lower.contains("opera") {
            Self::Opera
        } else if lower.contains("brave") {
            Self::Brave
        } else if lower.contains("chromium") {
            Self::Chromium
        } else if lower.contains("chrome") {
            Self::Chrome
        } else if lower.contains("safari") {
            Self::Safari
        } else {
            Self::Other
        }
    }
}

#[derive(Debug)]
struct BrowserGroup {
    family: String,
    name: String,
    mark: BrowserMark,
    profile_indices: Vec<usize>,
    artifact_count: u64,
    evidence_count: u64,
}

type GroupKey = (String, String);
type TreeScope = (String, Option<String>, Vec<String>);

#[derive(Debug)]
struct CheckedTree {
    response: WebArtifactTree,
    groups: Vec<BrowserGroup>,
}

fn bounded(text: &str, limit: usize) -> bool {
    !text.trim().is_empty() && text.len() <= limit && !text.chars().any(char::is_control)
}

fn supported_web_category(key: &str) -> bool {
    matches!(
        key,
        "history"
            | "searches"
            | "downloads"
            | "bookmarks"
            | "cookies"
            | "logins"
            | "favicons"
            | "cache"
            | "sessions"
            | "tabs"
            | "storage"
            | "autofill"
            | "preferences"
            | "extensions"
            | "addons"
            | "permissions"
            | "site_settings"
            | "top_sites"
            | "shortcuts"
            | "media_history"
            | "service_workers"
            | "notifications"
            | "network_state"
            | "transport_security"
    )
}

impl CheckedTree {
    fn new(mut response: WebArtifactTree, scope: &TreeScope) -> Result<Self, &'static str> {
        // NativeCore returns the whole case, like the original HTTP endpoint.
        // Validate *every* returned source against the current case catalog,
        // then project an optional exact source scope before retaining rows.
        if response.profiles.len() > MAX_PROFILES {
            return Err("browser profile response exceeds the bounded snapshot limit");
        }
        let mut all_categories = 0_usize;
        for profile in &response.profiles {
            if !scope.2.iter().any(|id| id == &profile.data_source_id) {
                return Err("browser profile belongs to an unexpected data source");
            }
            all_categories = all_categories
                .checked_add(profile.categories.len())
                .ok_or("browser category count overflow")?;
            if profile.categories.len() > MAX_CATEGORIES_PER_PROFILE
                || all_categories > MAX_CATEGORIES
            {
                return Err("browser categories exceed the bounded snapshot limit");
            }
        }
        if let Some(selected) = scope.1.as_deref() {
            response
                .profiles
                .retain(|profile| profile.data_source_id == selected);
        }
        let mut seen_profiles = HashSet::new();
        let mut categories_total = 0_usize;
        let mut by_browser = BTreeMap::<GroupKey, BrowserGroup>::new();
        for (index, profile) in response.profiles.iter().enumerate() {
            if !bounded(&profile.id, MAX_ID_BYTES)
                || !seen_profiles.insert(profile.id.as_str())
                || !bounded(&profile.browser_family, MAX_LABEL_BYTES)
                || !bounded(&profile.browser_name, MAX_LABEL_BYTES)
                || !bounded(&profile.profile_name, MAX_LABEL_BYTES)
                || !bounded(&profile.profile_path, MAX_PATH_BYTES)
                || profile.profile_paths.len() > MAX_CATEGORIES_PER_PROFILE
                || profile
                    .profile_paths
                    .iter()
                    .any(|path| !bounded(path, MAX_PATH_BYTES))
            {
                return Err("invalid or duplicate browser profile metadata");
            }
            categories_total = categories_total
                .checked_add(profile.categories.len())
                .ok_or("browser category count overflow")?;
            if profile.categories.len() > MAX_CATEGORIES_PER_PROFILE
                || categories_total > MAX_CATEGORIES
            {
                return Err("browser categories exceed the bounded snapshot limit");
            }
            let mut seen_categories = HashSet::new();
            let mut artifact_sum = 0_u64;
            for category in &profile.categories {
                if !bounded(&category.id, MAX_ID_BYTES)
                    || !seen_categories.insert(category.id.as_str())
                    || !bounded(&category.label, MAX_LABEL_BYTES)
                    || !bounded(&category.web_category, MAX_ID_BYTES)
                    || category.artifact_count == 0 && category.evidence_count == 0
                    || category.evidence_count > profile.evidence_count
                    || match category.view.as_str() {
                        "artifacts" => !category.artifact_type.as_deref().is_some_and(|kind| {
                            bounded(kind, MAX_ID_BYTES) && kind.starts_with("web.")
                        }),
                        "files" => category.artifact_type.is_some() || category.artifact_count != 0,
                        _ => true,
                    }
                {
                    return Err("invalid browser category metadata");
                }
                artifact_sum = artifact_sum
                    .checked_add(category.artifact_count)
                    .ok_or("browser artifact count overflow")?;
            }
            if artifact_sum != profile.artifact_count {
                return Err("browser artifact totals differ from category totals");
            }
            let key = (profile.browser_family.clone(), profile.browser_name.clone());
            let group = by_browser.entry(key).or_insert_with(|| BrowserGroup {
                family: profile.browser_family.clone(),
                name: profile.browser_name.clone(),
                mark: BrowserMark::from_name(&profile.browser_name),
                profile_indices: Vec::new(),
                artifact_count: 0,
                evidence_count: 0,
            });
            group.profile_indices.push(index);
            group.artifact_count = group
                .artifact_count
                .checked_add(profile.artifact_count)
                .ok_or("browser group artifact count overflow")?;
            group.evidence_count = group
                .evidence_count
                .checked_add(profile.evidence_count)
                .ok_or("browser group evidence count overflow")?;
        }
        Ok(Self {
            response,
            groups: by_browser.into_values().collect(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum Row {
    Group(usize),
    Profile(usize),
    Category(usize, usize),
}

#[derive(Debug, Default)]
pub struct WebArtifactTreeView {
    scope: Option<TreeScope>,
    generation: u128,
    pending: Option<WebArtifactTreeRequest>,
    snapshot: Option<CheckedTree>,
    expanded_groups: HashMap<String, HashSet<String>>,
    expanded_profiles: HashSet<String>,
    flat_rows: Vec<Row>,
    flat_rows_dirty: bool,
    cached_expanded_groups_len: usize,
    cached_expanded_profiles_len: usize,
    selected: Option<(String, String, bool)>,
    error: Option<String>,
}

impl WebArtifactTreeView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn scope(&self) -> Option<(&str, Option<&str>)> {
        self.scope
            .as_ref()
            .map(|(case, source, _)| (case.as_str(), source.as_deref()))
    }

    pub fn is_loading(&self) -> bool {
        self.pending.is_some()
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn response(&self) -> Option<&WebArtifactTree> {
        self.snapshot.as_ref().map(|snapshot| &snapshot.response)
    }

    /// Used when a result filter is changed outside the browser tree.
    pub fn clear_selection(&mut self) {
        self.selected = None;
    }

    pub fn clear(&mut self) {
        self.bump_generation();
        self.scope = None;
        self.pending = None;
        self.snapshot = None;
        self.expanded_groups.clear();
        self.expanded_profiles.clear();
        self.flat_rows.clear();
        self.flat_rows_dirty = true;
        self.cached_expanded_groups_len = 0;
        self.cached_expanded_profiles_len = 0;
        self.selected = None;
        self.error = None;
    }

    /// The source catalog must have been validated against the selected case
    /// before calling this method. An empty catalog is valid for an empty case;
    /// an exact source scope must appear in it. Catalog changes invalidate old
    /// snapshots even when the case ID has not changed.
    pub fn select_scope(
        &mut self,
        case_id: &str,
        source_id: Option<&str>,
        source_ids: &[String],
    ) -> Option<WebArtifactTreeRequest> {
        if source_ids.len() > MAX_SOURCES {
            self.clear();
            self.error = Some("Case source catalog exceeds the bounded snapshot limit.".into());
            return None;
        }
        let mut ids = source_ids.to_vec();
        ids.sort_unstable();
        let next = (case_id.to_owned(), source_id.map(str::to_owned), ids);
        if self.scope.as_ref() == Some(&next) {
            return None;
        }
        self.clear();
        if !bounded(case_id, MAX_ID_BYTES)
            || next.2.iter().any(|id| !bounded(id, MAX_ID_BYTES))
            || next.2.windows(2).any(|pair| pair[0] == pair[1])
            || source_id.is_some_and(|id| !next.2.iter().any(|known| known == id))
        {
            self.error = Some("Select a valid case and a verified source catalog.".into());
            return None;
        }
        self.scope = Some(next);
        self.refresh()
    }

    /// Keep the checked snapshot navigable during a same-scope refresh.
    /// A tree has no ingest watermark: old counts are never
    /// represented as a confirmed current, complete ingestion result.
    pub fn refresh(&mut self) -> Option<WebArtifactTreeRequest> {
        let (case_id, source_id, source_ids) = self.scope.as_ref()?.clone();
        self.bump_generation();
        let request = WebArtifactTreeRequest {
            generation: self.generation,
            case_id,
            source_id,
            source_ids,
        };
        self.pending = Some(request.clone());
        self.error = None;
        Some(request)
    }

    pub fn apply_response(
        &mut self,
        request: &WebArtifactTreeRequest,
        response: WebArtifactTree,
    ) -> bool {
        if !self.matches_pending(request) {
            return false;
        }
        self.pending = None;
        match CheckedTree::new(response, self.scope.as_ref().expect("pending has scope")) {
            Ok(snapshot) => {
                self.expanded_profiles
                    .retain(|id| snapshot.response.profiles.iter().any(|p| &p.id == id));
                self.expanded_groups.retain(|family, names| {
                    names.retain(|name| {
                        snapshot
                            .groups
                            .iter()
                            .any(|group| family == &group.family && name == &group.name)
                    });
                    !names.is_empty()
                });
                if self.snapshot.is_none() {
                    for group in &snapshot.groups {
                        self.expanded_groups
                            .entry(group.family.clone())
                            .or_default()
                            .insert(group.name.clone());
                    }
                }
                self.snapshot = Some(snapshot);
                self.flat_rows_dirty = true;
                // Revalidate the latest click, including clicks during refresh.
                if let Some((profile, category, evidence)) = self.selected.take() {
                    let _ = self.select_category(&profile, &category, evidence);
                }
                self.error = None;
                true
            }
            Err(error) => {
                self.error = Some(error.to_owned());
                false
            }
        }
    }

    pub fn apply_error(&mut self, request: &WebArtifactTreeRequest, error: impl ToString) -> bool {
        if !self.matches_pending(request) {
            return false;
        }
        self.pending = None;
        self.error = Some(error.to_string().chars().take(MAX_ERROR_BYTES).collect());
        true
    }

    /// A selection is allowed only from the checked current tree. Unknown
    /// future evidence categories are displayed but disabled, never guessed.
    pub fn select_category(
        &mut self,
        profile_id: &str,
        category_id: &str,
        evidence: bool,
    ) -> Option<BrowserSelection> {
        let scope = self.scope.as_ref()?;
        let snapshot = self.snapshot.as_ref()?;
        let profile = snapshot
            .response
            .profiles
            .iter()
            .find(|p| p.id == profile_id)?;
        let category = profile.categories.iter().find(|c| c.id == category_id)?;
        let route = if evidence || category.view == "files" {
            if !supported_web_category(&category.web_category) || category.evidence_count == 0 {
                return None;
            }
            BrowserRoute::Evidence(FileQuery {
                data_source_id: Some(profile.data_source_id.clone()),
                path_prefix: Some(profile.profile_path.clone()),
                web_category: Some(category.web_category.clone()),
                ..FileQuery::default()
            })
        } else {
            BrowserRoute::Artifacts(ArtifactQuery {
                data_source_id: Some(profile.data_source_id.clone()),
                artifact_type: Some(category.artifact_type.clone()?),
                profile_path: Some(profile.profile_path.clone()),
                ..ArtifactQuery::default()
            })
        };
        self.selected = Some((profile_id.to_owned(), category_id.to_owned(), evidence));
        Some(BrowserSelection {
            case_id: scope.0.clone(),
            source_id: profile.data_source_id.clone(),
            profile_id: profile_id.to_owned(),
            category_id: category_id.to_owned(),
            route,
        })
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> WebTreeUiOutcome {
        self.render(ui, false, &[])
    }

    pub fn sidebar(
        &mut self,
        ui: &mut egui::Ui,
        sources: &[super::DataSourceRecord],
    ) -> WebTreeUiOutcome {
        self.render(ui, true, sources)
    }

    fn render(
        &mut self,
        ui: &mut egui::Ui,
        sidebar: bool,
        sources: &[super::DataSourceRecord],
    ) -> WebTreeUiOutcome {
        let mut result = WebTreeUiOutcome::default();
        if !sidebar {
            crate::theme::strip(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.strong("Web Artifacts");
                    if let Some(snapshot) = &self.snapshot {
                        ui.weak(format!(
                            "{} · {}",
                            super::count_label(snapshot.response.profiles.len() as u64, "profile"),
                            super::count_label(snapshot.groups.len() as u64, "browser group")
                        ))
                        .on_hover_text(
                            "Ingestion may change these counts. Refresh to update the snapshot.",
                        );
                    }
                    ui.separator();
                    if ui
                        .add_enabled(
                            self.scope.is_some() && !self.is_loading(),
                            egui::Button::new("Refresh"),
                        )
                        .clicked()
                    {
                        result.request = self.refresh();
                    }
                });
            });
        }
        if self.scope.is_none() {
            ui.label("Select a case or verified data source to inspect browser profiles.");
        }
        if self.snapshot.is_none() && self.is_loading() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading browser profiles…");
            });
        }
        if let Some(error) = &self.error {
            ui.colored_label(ERROR, format!("Browser profiles unavailable: {error}"));
            if self.scope.is_some() && ui.button("Retry browser profiles").clicked() {
                result.request = self.refresh();
            }
        }
        let Some(snapshot) = &self.snapshot else {
            if self.scope.is_some() && !self.is_loading() && self.error.is_none() {
                ui.label("No browser profile snapshot loaded.");
            }
            return result;
        };
        if self.error.is_some() {
            ui.colored_label(CAUTION, "Showing the last verified browser profiles.");
        }
        if snapshot.response.profiles.is_empty() {
            ui.label("No browser profiles found in this scope yet.");
            return result;
        }

        let scroll_id = egui::Id::new(("native-browser-profile-tree", self.scope()));
        let expanded_groups_count: usize = self.expanded_groups.values().map(HashSet::len).sum();
        if self.flat_rows_dirty
            || expanded_groups_count != self.cached_expanded_groups_len
            || self.expanded_profiles.len() != self.cached_expanded_profiles_len
        {
            self.flat_rows.clear();
            let snapshot = self.snapshot.as_ref().expect("snapshot checked above");
            for (group_index, group) in snapshot.groups.iter().enumerate() {
                self.flat_rows.push(Row::Group(group_index));
                let is_expanded = self
                    .expanded_groups
                    .get(group.family.as_str())
                    .is_some_and(|names| names.contains(group.name.as_str()));
                if !is_expanded {
                    continue;
                }
                for &profile_index in &group.profile_indices {
                    self.flat_rows.push(Row::Profile(profile_index));
                    let profile = &snapshot.response.profiles[profile_index];
                    if self.expanded_profiles.contains(&profile.id) {
                        self.flat_rows.extend(
                            (0..profile.categories.len())
                                .map(|category| Row::Category(profile_index, category)),
                        );
                    }
                }
            }
            self.flat_rows_dirty = false;
            self.cached_expanded_groups_len = expanded_groups_count;
            self.cached_expanded_profiles_len = self.expanded_profiles.len();
        }

        let source_names: Option<HashMap<&str, &str>> =
            (sidebar && sources.len() > 8).then(|| {
                let mut map = HashMap::with_capacity(sources.len());
                for s in sources {
                    let trimmed = s.name.trim();
                    let label = if trimmed.is_empty() {
                        s.id.as_str()
                    } else {
                        trimmed
                    };
                    map.entry(s.id.as_str()).or_insert(label);
                }
                map
            });

        let mut clicked: Option<(String, String, bool)> = None;
        let Self {
            snapshot,
            expanded_groups,
            expanded_profiles,
            flat_rows,
            flat_rows_dirty,
            selected,
            ..
        } = self;
        let snapshot = snapshot.as_ref().expect("snapshot checked above");
        let rows = flat_rows.as_slice();
        let mut draw = |ui: &mut egui::Ui, range: std::ops::Range<usize>| {
            ui.spacing_mut().interact_size.y = 28.0;
            let compact = ui.available_width() < 440.0;
            for row in &rows[range] {
                match row {
                    Row::Group(index) => {
                        let group = &snapshot.groups[*index];
                        let expanded = expanded_groups
                            .get(group.family.as_str())
                            .is_some_and(|names| names.contains(group.name.as_str()));
                        let label = format!(
                            "{} · {}",
                            group.name,
                            super::count_label(group.profile_indices.len() as u64, "profile")
                        );
                        let counts = format!(
                            "{} parsed · {}",
                            super::grouped_count(group.artifact_count),
                            super::count_label(group.evidence_count, "evidence file")
                        );
                        if tree_header(ui, expanded, &label, &counts, compact, Some(group.mark))
                            .on_hover_ui(|ui| {
                                ui.label(format!("{label}\n{counts}"));
                            })
                            .clicked()
                        {
                            if expanded {
                                let remove_family = if let Some(names) =
                                    expanded_groups.get_mut(group.family.as_str())
                                {
                                    names.remove(group.name.as_str());
                                    names.is_empty()
                                } else {
                                    false
                                };
                                if remove_family {
                                    expanded_groups.remove(group.family.as_str());
                                }
                            } else {
                                expanded_groups
                                    .entry(group.family.clone())
                                    .or_default()
                                    .insert(group.name.clone());
                            }
                            *flat_rows_dirty = true;
                        }
                    }
                    Row::Profile(index) => {
                        let profile = &snapshot.response.profiles[*index];
                        let expanded = expanded_profiles.contains(&profile.id);
                        ui.horizontal(|ui| {
                            ui.add_space(12.0);
                            let label: Cow<'_, str> = if sidebar && sources.len() > 1 {
                                let source = if let Some(map) = &source_names {
                                    map.get(profile.data_source_id.as_str())
                                        .copied()
                                        .unwrap_or(profile.data_source_id.as_str())
                                } else {
                                    sources
                                        .iter()
                                        .find(|s| s.id == profile.data_source_id)
                                        .map(|s| s.name.trim())
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or(&profile.data_source_id)
                                };
                                Cow::Owned(format!("{} · {}", profile.profile_name, source))
                            } else if sidebar {
                                Cow::Borrowed(profile.profile_name.as_str())
                            } else {
                                Cow::Owned(format!(
                                    "{} · {}",
                                    profile.profile_name, profile.data_source_id
                                ))
                            };
                            let counts = if compact {
                                None
                            } else {
                                Some(format!(
                                    "{} parsed · {}",
                                    super::grouped_count(profile.artifact_count),
                                    super::count_label(profile.evidence_count, "evidence file")
                                ))
                            };
                            if tree_header(
                                ui,
                                expanded,
                                label.as_ref(),
                                counts.as_deref().unwrap_or(""),
                                compact,
                                None,
                            )
                            .on_hover_ui(|ui| {
                                let hover_counts = counts.as_deref().map_or_else(
                                    || {
                                        Cow::Owned(format!(
                                            "{} parsed · {}",
                                            super::grouped_count(profile.artifact_count),
                                            super::count_label(
                                                profile.evidence_count,
                                                "evidence file"
                                            )
                                        ))
                                    },
                                    Cow::Borrowed,
                                );
                                ui.label(format!(
                                    "{label}\n{}\n{}\n{hover_counts}",
                                    profile.profile_path, profile.data_source_id
                                ));
                            })
                            .clicked()
                            {
                                if expanded {
                                    expanded_profiles.remove(&profile.id);
                                } else {
                                    expanded_profiles.insert(profile.id.clone());
                                }
                                *flat_rows_dirty = true;
                            }
                        });
                    }
                    Row::Category(profile_index, category_index) => {
                        let profile: &WebArtifactProfile =
                            &snapshot.response.profiles[*profile_index];
                        let category = &profile.categories[*category_index];
                        let parsed = category.view == "artifacts";
                        let available = if parsed {
                            category.artifact_type.is_some()
                        } else {
                            supported_web_category(&category.web_category)
                                && category.evidence_count > 0
                        };
                        let active = selected.as_ref().is_some_and(|selection| {
                            selection.0 == profile.id
                                && selection.1 == category.id
                                && selection.2 == !parsed
                        });
                        ui.horizontal(|ui| {
                            ui.add_space(if sidebar { 16. } else { 30. });
                            let has_files = parsed && category.evidence_count > 0;
                            let action = if sidebar { 44. } else { 108. };
                            let width = (ui.available_width()
                                - if has_files {
                                    action + ui.spacing().item_spacing.x + 2.
                                } else {
                                    0.
                                })
                            .max(20.);
                            let suffix: Cow<'_, str> = if !available && !parsed {
                                Cow::Borrowed("Unsupported")
                            } else if compact {
                                Cow::Owned(if parsed {
                                    category.artifact_count.to_string()
                                } else {
                                    category.evidence_count.to_string()
                                })
                            } else {
                                Cow::Owned(format!(
                                    "{} parsed · {} evidence",
                                    super::grouped_count(category.artifact_count),
                                    super::grouped_count(category.evidence_count)
                                ))
                            };
                            let button = egui::Button::selectable(active, &category.label)
                                .right_text(RichText::new(suffix.as_ref()).size(12.))
                                .truncate();
                            let response = ui
                                .add_enabled_ui(available, |ui| ui.add_sized([width, 28.0], button))
                                .inner;
                            if response
                                .on_hover_ui(|ui| {
                                    ui.label(format!(
                                        "{} · {} · {}\n{}\n{} parsed · {} evidence",
                                        profile.browser_name,
                                        profile.profile_name,
                                        category.label,
                                        profile.profile_path,
                                        super::grouped_count(category.artifact_count),
                                        super::grouped_count(category.evidence_count)
                                    ));
                                })
                                .clicked()
                            {
                                clicked = Some((profile.id.clone(), category.id.clone(), !parsed));
                            }
                            if has_files {
                                let evidence_available =
                                    supported_web_category(&category.web_category);
                                if ui
                                    .add_enabled_ui(evidence_available, |ui| {
                                        ui.add_sized(
                                            [action, 28.],
                                            egui::Button::new(if sidebar {
                                                "Files"
                                            } else {
                                                "Source files"
                                            })
                                            .truncate(),
                                        )
                                    })
                                    .inner
                                    .on_hover_text(
                                        "View the original indexed evidence files for this category",
                                    )
                                    .clicked()
                                {
                                    clicked = Some((profile.id.clone(), category.id.clone(), true));
                                }
                            }
                        });
                    }
                }
            }
        };
        if sidebar {
            // Share Case Explorer's scroll axis, including when a profile expands.
            let stride = 28. + ui.spacing().item_spacing.y;
            let top = ui.next_widget_position().y;
            let first = (((ui.clip_rect().top() - top) / stride).floor() as usize).min(rows.len());
            let end = (((ui.clip_rect().bottom() - top) / stride).ceil() as usize)
                .clamp(first, rows.len());
            ui.add_space(first as f32 * stride);
            ui.skip_ahead_auto_ids(first);
            draw(ui, first..end);
            ui.add_space((rows.len() - end) as f32 * stride);
        } else {
            egui::ScrollArea::vertical()
                .id_salt(scroll_id)
                .auto_shrink([false, false])
                .show_rows(ui, 28., rows.len(), draw);
        }
        if let Some((profile, category, evidence)) = clicked {
            result.selected = self.select_category(&profile, &category, evidence);
        }
        result
    }

    fn matches_pending(&self, request: &WebArtifactTreeRequest) -> bool {
        self.pending.as_ref() == Some(request)
            && self.scope.as_ref().is_some_and(|(case, source, ids)| {
                &request.case_id == case
                    && &request.source_id == source
                    && &request.source_ids == ids
            })
    }

    fn bump_generation(&mut self) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("browser request generation exhausted");
    }
}

// Native vector marks: browser menus never resolve remote assets.
fn browser_icon(p: &egui::Painter, c: egui::Pos2, mark: BrowserMark) {
    use egui::{Color32 as C, vec2};
    let rgb = C::from_rgb;
    let blue = rgb(48, 142, 245);
    let red = rgb(239, 64, 59);
    let triangle = |a, b, d, color| {
        p.add(egui::Shape::convex_polygon(
            vec![c + a, c + b, c + d],
            color,
            egui::Stroke::NONE,
        ));
    };
    match mark {
        BrowserMark::Firefox => {
            p.circle_filled(c, 7.5, rgb(255, 98, 20));
            p.circle_filled(c + vec2(-1., 0.), 4.8, rgb(109, 63, 225));
            triangle(
                vec2(-7., -6.),
                vec2(-1., -2.),
                vec2(-6., 1.),
                rgb(255, 175, 35),
            );
            triangle(
                vec2(1., -8.),
                vec2(7., -3.),
                vec2(5., 3.),
                rgb(255, 206, 47),
            );
        }
        BrowserMark::Edge => {
            p.circle_filled(c, 7.5, blue);
            p.circle_filled(c + vec2(2., -1.), 5.5, rgb(24, 213, 173));
            p.circle_filled(c + vec2(2., 1.), 3.5, rgb(17, 73, 153));
        }
        BrowserMark::Opera => {
            p.circle_stroke(c, 5.8, (3.2, red));
        }
        BrowserMark::Brave => {
            p.circle_filled(c, 7., rgb(255, 88, 16));
            triangle(vec2(-4., -3.), vec2(4., -3.), vec2(0., 5.), C::WHITE);
        }
        BrowserMark::Chrome | BrowserMark::Chromium => {
            let colors = if matches!(mark, BrowserMark::Chromium) {
                [blue, rgb(131, 200, 255), rgb(33, 88, 182)]
            } else {
                [red, rgb(255, 199, 25), rgb(41, 181, 92)]
            };
            for (i, color) in colors.into_iter().enumerate() {
                let mut points = vec![c];
                points.extend((0..=8).map(|j| {
                    c + egui::Vec2::angled(((i * 8 + j) as f32 * 15. - 150.).to_radians()) * 7.6
                }));
                p.add(egui::Shape::convex_polygon(
                    points,
                    color,
                    egui::Stroke::NONE,
                ));
            }
            p.circle_filled(c, 3.9, C::WHITE);
            p.circle_filled(c, 3., blue);
        }
        BrowserMark::Safari => {
            p.circle_filled(c, 7.5, blue);
            triangle(vec2(-1., -1.), vec2(5., -5.), vec2(1., 1.), red);
            triangle(vec2(-1., -1.), vec2(-5., 5.), vec2(1., 1.), C::WHITE);
        }
        BrowserMark::Other => {
            p.circle_filled(c, 7.5, blue);
            for v in [vec2(6., 0.), vec2(0., 6.)] {
                p.line_segment([c - v, c + v], (1., C::WHITE));
            }
        }
    }
}

// Keep virtual rows one line high, even for long source IDs and profile names.
fn tree_header(
    ui: &mut egui::Ui,
    expanded: bool,
    label: &str,
    counts: &str,
    compact: bool,
    browser: Option<BrowserMark>,
) -> egui::Response {
    let profile = browser.is_none();
    let arrow = egui::Atom::paint(
        [if browser.is_some() { 32. } else { 10. }, 16.0],
        move |ui, args| {
            if let Some(mark) = browser {
                browser_icon(
                    ui.painter(),
                    args.rect.right_center() - egui::vec2(8., 0.),
                    mark,
                );
            }
            let rotation = if expanded {
                0.0
            } else {
                -std::f32::consts::FRAC_PI_2
            };
            ui.painter().add(egui::epaint::Shape::rotated_triangle(
                egui::Rect::from_center_size(
                    args.rect.left_center() + egui::vec2(5., 0.),
                    egui::vec2(10., 10.),
                ),
                rotation,
                ui.visuals().text_color(),
            ));
        },
    );
    let mut button = if profile {
        egui::Button::selectable(
            false,
            (arrow, crate::group_icons::icon("Profile", false), label),
        )
    } else {
        egui::Button::selectable(false, (arrow, label))
    }
    .min_size(egui::vec2(ui.available_width(), 28.0))
    .truncate();
    if compact {
        button = button.right_text(""); // trailing spacer keeps disclosure arrows aligned
    } else {
        button = button.right_text(RichText::new(counts).size(12.));
    }
    ui.add(button)
}

#[cfg(test)]
mod tests {
    use super::*;
    use martyrdom_api::models::WebArtifactCategory;

    fn profile(source: &str, id: &str, path: &str) -> WebArtifactProfile {
        WebArtifactProfile {
            id: id.into(),
            data_source_id: source.into(),
            browser_family: "chromium".into(),
            browser_name: "Chromium".into(),
            profile_name: "Default".into(),
            profile_path: path.into(),
            profile_paths: vec![path.into()],
            artifact_count: 3,
            evidence_count: 2,
            categories: vec![
                WebArtifactCategory {
                    id: format!("{id}-history"),
                    label: "History".into(),
                    web_category: "history".into(),
                    artifact_type: Some("web.history".into()),
                    artifact_count: 3,
                    evidence_count: 2,
                    view: "artifacts".into(),
                },
                WebArtifactCategory {
                    id: format!("{id}-service-workers"),
                    label: "Service Workers".into(),
                    web_category: "service_workers".into(),
                    artifact_type: None,
                    artifact_count: 0,
                    evidence_count: 1,
                    view: "files".into(),
                },
            ],
        }
    }

    fn tree(profiles: Vec<WebArtifactProfile>) -> WebArtifactTree {
        WebArtifactTree { profiles }
    }

    fn sources() -> Vec<String> {
        vec!["source-a".into(), "source-b".into()]
    }

    #[test]
    fn sidebar_keeps_height_and_profile_when_choosing_a_category() {
        let mut view = WebArtifactTreeView::new();
        let request = view.select_scope("case", None, &sources()).unwrap();
        assert!(view.apply_response(
            &request,
            tree(vec![profile("source-a", "p-a", "User Data/Default")])
        ));
        view.expanded_profiles.insert("p-a".into());
        let height = |view: &mut WebArtifactTreeView| {
            let mut h = 0.;
            egui::__run_test_ui(|ui| {
                ui.set_width(220.);
                h = ui.scope(|ui| view.sidebar(ui, &[])).response.rect.height();
            });
            h
        };
        let before = height(&mut view);
        assert!(before >= 84.);
        assert!(view.select_category("p-a", "p-a-history", false).is_some());
        assert_eq!(height(&mut view), before);
        let refresh = view.refresh().unwrap();
        assert!(view.selected.is_some());
        assert_eq!(height(&mut view), before);
        assert!(view.select_category("p-a", "p-a-history", true).is_some());
        assert!(view.apply_response(
            &refresh,
            tree(vec![profile("source-a", "p-a", "User Data/Default")])
        ));
        assert!(view.selected.as_ref().is_some_and(|s| s.2));
        assert_eq!(height(&mut view), before);
    }

    #[test]
    fn routes_exact_source_profile_category_and_separate_original_evidence() {
        let mut view = WebArtifactTreeView::new();
        let request = view
            .select_scope("case", Some("source-a"), &sources())
            .unwrap();
        assert!(view.apply_response(
            &request,
            tree(vec![profile("source-a", "p-a", "User Data/Default")])
        ));
        let parsed = view.select_category("p-a", "p-a-history", false).unwrap();
        assert_eq!(parsed.case_id, "case");
        assert_eq!(parsed.source_id, "source-a");
        match parsed.route {
            BrowserRoute::Artifacts(query) => {
                assert_eq!(query.data_source_id.as_deref(), Some("source-a"));
                assert_eq!(query.profile_path.as_deref(), Some("User Data/Default"));
                assert_eq!(query.artifact_type.as_deref(), Some("web.history"));
                assert!(query.search.is_none() && query.cursor.is_none());
            }
            BrowserRoute::Evidence(_) => panic!("parsed category routed to evidence"),
        }
        let evidence = view.select_category("p-a", "p-a-history", true).unwrap();
        match evidence.route {
            BrowserRoute::Evidence(query) => {
                assert_eq!(query.data_source_id.as_deref(), Some("source-a"));
                assert_eq!(query.path_prefix.as_deref(), Some("User Data/Default"));
                assert_eq!(query.web_category.as_deref(), Some("history"));
                assert!(query.search.is_none() && query.cursor.is_none());
            }
            BrowserRoute::Artifacts(_) => panic!("original file routed to artifacts"),
        }
        let worker = view
            .select_category("p-a", "p-a-service-workers", false)
            .unwrap();
        assert!(matches!(worker.route, BrowserRoute::Evidence(_)));
        assert!(view.select_category("p-b", "p-a-history", false).is_none());
    }

    #[test]
    fn case_projection_is_filtered_to_exact_selected_source_after_catalog_validation() {
        let mut view = WebArtifactTreeView::new();
        let request = view
            .select_scope("case", Some("source-a"), &sources())
            .unwrap();
        assert!(view.apply_response(
            &request,
            tree(vec![
                profile("source-a", "p-a", "User Data/Default"),
                profile("source-b", "p-b", "User Data/Profile 1"),
            ]),
        ));
        assert_eq!(view.response().unwrap().profiles.len(), 1);
        assert_eq!(
            view.response().unwrap().profiles[0].data_source_id,
            "source-a"
        );
        assert!(view.select_category("p-b", "p-b-history", false).is_none());
        let request = view.select_scope("case", None, &sources()).unwrap();
        assert!(view.response().is_none());
        assert!(view.apply_response(
            &request,
            tree(vec![
                profile("source-a", "p-a", "User Data/Default"),
                profile("source-b", "p-b", "User Data/Profile 1"),
            ]),
        ));
        assert_eq!(view.response().unwrap().profiles.len(), 2);
    }

    #[test]
    fn aba_scope_and_refresh_replies_cannot_revive_an_old_snapshot() {
        let mut view = WebArtifactTreeView::new();
        let first_a = view
            .select_scope("case", Some("source-a"), &sources())
            .unwrap();
        let b = view
            .select_scope("case", Some("source-b"), &sources())
            .unwrap();
        let second_a = view
            .select_scope("case", Some("source-a"), &sources())
            .unwrap();
        assert!(first_a.generation < b.generation && b.generation < second_a.generation);
        assert!(!view.apply_response(
            &first_a,
            tree(vec![profile("source-a", "old", "User Data/Default")])
        ));
        assert!(view.apply_response(
            &second_a,
            tree(vec![profile("source-a", "fresh", "User Data/Default")])
        ));
        assert!(view.select_category("old", "old-history", false).is_none());
        let retry = view.refresh().unwrap();
        assert!(
            view.select_category("fresh", "fresh-history", false)
                .is_some()
        );
        assert!(!view.apply_error(&second_a, "stale error"));
        assert!(!view.apply_response(&second_a, tree(vec![])));
        assert!(view.apply_response(
            &retry,
            tree(vec![profile("source-a", "new", "User Data/Default")])
        ));
        assert!(
            view.select_category("fresh", "fresh-history", false)
                .is_none()
        );
    }

    #[test]
    fn unknown_or_cross_case_source_and_tampered_reply_fail_closed() {
        let mut view = WebArtifactTreeView::new();
        assert!(
            view.select_scope("case", Some("absent"), &sources())
                .is_none()
        );
        let request = view.select_scope("case", None, &sources()).unwrap();
        let mut tampered = request.clone();
        tampered.source_ids.reverse();
        assert!(!view.apply_response(&tampered, tree(vec![])));
        assert!(view.apply_response(
            &request,
            tree(vec![profile("source-a", "p-a", "User Data/Default")])
        ));
        let new_request = view.refresh().unwrap();
        assert!(!view.apply_response(
            &new_request,
            tree(vec![profile("foreign", "x", "User Data/Default")])
        ));
        assert!(view.error().unwrap().contains("unexpected data source"));
        assert!(view.select_category("x", "x-history", false).is_none());
        assert!(view.select_category("p-a", "p-a-history", false).is_some());
        let changed_catalog = vec!["source-b".into()];
        let after_deletion = view.select_scope("case", None, &changed_catalog).unwrap();
        assert!(view.response().is_none());
        assert!(!view.apply_response(&new_request, tree(vec![])));
        assert!(view.apply_response(
            &after_deletion,
            tree(vec![profile("source-b", "p-b", "User Data/Default")])
        ));
    }

    #[test]
    fn malformed_and_oversized_tree_rejected_without_fabricating_empty_results() {
        let mut view = WebArtifactTreeView::new();
        let request = view.select_scope("case", None, &sources()).unwrap();
        let mut malformed = profile("source-a", "p-a", "User Data/Default");
        malformed.categories[0].artifact_count = u64::MAX;
        assert!(!view.apply_response(&request, tree(vec![malformed])));
        assert!(view.error().is_some() && view.response().is_none());
        let request = view.refresh().unwrap();
        let oversized = vec![profile("source-a", "p-a", "User Data/Default"); MAX_PROFILES + 1];
        assert!(!view.apply_response(&request, tree(oversized)));
        assert!(view.error().unwrap().contains("bounded snapshot"));
        let request = view.refresh().unwrap();
        let mut unsupported = profile("source-a", "p-a", "User Data/Default");
        unsupported.categories[1].web_category = "future_secret_category".into();
        assert!(view.apply_response(&request, tree(vec![unsupported])));
        assert!(
            view.select_category("p-a", "p-a-service-workers", false)
                .is_none()
        );
        assert!(view.select_category("p-a", "p-a-history", false).is_some());
    }

    #[test]
    fn empty_case_and_changed_case_do_not_leak_selection() {
        let mut view = WebArtifactTreeView::new();
        let request = view.select_scope("case", None, &[]).unwrap();
        assert!(!view.apply_response(
            &request,
            tree(vec![profile("source-a", "p-a", "User Data/Default")])
        ));
        let request = view.refresh().unwrap();
        assert!(view.apply_response(&request, tree(vec![])));
        assert!(view.response().unwrap().profiles.is_empty());
        let next = view.select_scope("other-case", None, &sources()).unwrap();
        assert!(view.response().is_none());
        assert!(view.apply_response(
            &next,
            tree(vec![profile("source-a", "p-a", "User Data/Default")])
        ));
        assert!(view.select_category("p-a", "p-a-history", false).is_some());
        view.clear();
        assert!(view.select_category("p-a", "p-a-history", false).is_none());
    }
}
