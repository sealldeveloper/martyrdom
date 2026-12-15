//! Transport-free, case/source-scoped presentation of artifact type facets.
//!
//! The caller sends `ArtifactFacetsRequest` to its dedicated worker, runs
//! `NativeCore::artifact_facets(case_id, source_id)` there once available, and
//! returns the *same request* with the typed `ArtifactFacetsResponse` (or an
//! error). Neither `ui` nor any other method here queries storage or HTTP.
//! Declared technique outputs are a catalog, not evidence of findings.

mod groups;
mod tree;

use std::collections::{HashMap, hash_map::Entry};

use eframe::egui::{self, Color32, RichText};
use martyrdom_api::models::{ArtifactFacetsResponse, ArtifactQuery};

/// Refuse unexpectedly huge replies before retaining them in the UI state.
const MAX_FACET_ROWS: usize = 10_000;
const ERROR_COLOR: Color32 = Color32::from_rgb(223, 98, 98);
const CAUTION_COLOR: Color32 = Color32::from_rgb(225, 170, 75);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactFacetsRequest {
    /// Monotonic across clear, case/source switches and retries. Echo exactly.
    pub generation: u64,
    pub case_id: String,
    /// `None` means all sources in this case; `Some` is an exact source ID.
    pub source_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactTypeSelection {
    pub case_id: String,
    pub source_id: Option<String>,
    /// An exact, observed artifact type; never a display label or prefix.
    pub artifact_type: String,
    /// Informational snapshot marker, NOT a completeness guarantee.
    pub watermark: u64,
}

impl ArtifactTypeSelection {
    /// Pass this filter to a separate, bounded artifact-page worker query.
    pub fn query(&self) -> ArtifactQuery {
        ArtifactQuery {
            data_source_id: self.source_id.clone(),
            artifact_type: Some(self.artifact_type.clone()),
            ..ArtifactQuery::default()
        }
    }
}

#[derive(Debug, Default)]
pub struct FacetsUiOutcome {
    /// Queue on the caller's worker, outside the render callback.
    pub request: Option<ArtifactFacetsRequest>,
    /// Open a bounded artifact page using the exact type and scope.
    pub selected: Option<ArtifactTypeSelection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedType {
    pub artifact_type: String,
    pub count: u64,
}

#[derive(Debug)]
struct FacetSnapshot {
    response: ArtifactFacetsResponse,
    observed: Vec<ObservedType>,
    groups: groups::Groups,
    tree: tree::Tree,
    /// Indices into `response.declared` with *no* positive observed count.
    declared_only: Vec<usize>,
    total: u64,
    watermark: u64,
}

impl FacetSnapshot {
    fn checked(response: ArtifactFacetsResponse) -> Result<Self, &'static str> {
        if response.schema_version != "1" {
            return Err("unsupported artifact facet schema");
        }
        if response.declared.len() > MAX_FACET_ROWS || response.observed.len() > MAX_FACET_ROWS {
            return Err("artifact facet response exceeds the bounded snapshot limit");
        }
        let watermark = decimal(&response.watermark).ok_or("invalid facet watermark")?;
        let total = decimal(&response.total).ok_or("invalid artifact total")?;
        // Zero counts still participate in duplicate checks but aren't findings.
        let mut positive = HashMap::with_capacity(response.observed.len());
        let mut observed = Vec::with_capacity(response.observed.len());
        let mut sum = 0_u64;
        for row in &response.observed {
            let entry = match positive.entry(row.artifact_type.as_str()) {
                Entry::Vacant(entry) if !entry.key().is_empty() => entry,
                _ => return Err("empty or duplicate observed artifact type"),
            };
            let count = decimal(&row.count).ok_or("invalid observed artifact count")?;
            sum = sum.checked_add(count).ok_or("artifact count overflow")?;
            entry.insert(count > 0);
            if count > 0 {
                observed.push(ObservedType {
                    artifact_type: row.artifact_type.clone(),
                    count,
                });
            }
        }
        if sum != total {
            return Err("artifact total differs from observed counts");
        }
        let mut declared_types = HashMap::with_capacity(response.declared.len());
        let mut declared_only = Vec::new();
        for (index, row) in response.declared.iter().enumerate() {
            if row.artifact_type.is_empty()
                || declared_types
                    .insert(row.artifact_type.as_str(), index)
                    .is_some()
            {
                return Err("empty or duplicate declared artifact type");
            }
            if positive.get(row.artifact_type.as_str()) != Some(&true) {
                declared_only.push(index);
            }
        }
        let groups = groups::Groups::from_catalog(&observed, &response.declared, &declared_types);
        Ok(Self {
            tree: tree::Tree::new(&observed, &response.declared, &groups),
            groups,
            response,
            observed,
            declared_only,
            total,
            watermark,
        })
    }
}

/// Only accept ASCII unsigned decimal digits and a checked 64-bit value.
fn decimal(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

#[derive(Debug, Default)]
pub struct ArtifactFacetsView {
    scope: Option<(String, Option<String>)>,
    generation: u64,
    pending: Option<ArtifactFacetsRequest>,
    snapshot: Option<FacetSnapshot>,
    selected_type: Option<String>,
    group: Option<&'static str>,
    error: Option<String>,
}

impl ArtifactFacetsView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn scope(&self) -> Option<(&str, Option<&str>)> {
        self.scope
            .as_ref()
            .map(|(case, source)| (case.as_str(), source.as_deref()))
    }

    pub fn pending_request(&self) -> Option<&ArtifactFacetsRequest> {
        self.pending.as_ref()
    }

    pub fn is_loading(&self) -> bool {
        self.pending.is_some()
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn response(&self) -> Option<&ArtifactFacetsResponse> {
        self.snapshot.as_ref().map(|snapshot| &snapshot.response)
    }

    pub(crate) fn tree(&self) -> Option<&tree::Tree> {
        self.snapshot.as_ref().map(|s| &s.tree)
    }

    pub fn observed_types(&self) -> &[ObservedType] {
        self.snapshot
            .as_ref()
            .map_or(&[], |snapshot| snapshot.observed.as_slice())
    }

    pub fn declared_only_count(&self) -> usize {
        self.snapshot
            .as_ref()
            .map_or(0, |snapshot| snapshot.declared_only.len())
    }

    /// The caller changed or cleared its independent exact type filter.
    pub fn clear_selection(&mut self) {
        self.selected_type = None;
    }

    /// Explicitly invalidate pending replies even when reselecting the same ID
    /// after deletion/recreation. Never reset the generation counter itself.
    pub fn clear(&mut self) {
        self.bump_generation();
        self.scope = None;
        self.pending = None;
        self.snapshot = None;
        self.group = None;
        self.selected_type = None;
        self.error = None;
    }

    /// Select an exact case and optional source. Switching A -> B -> A cannot
    /// accept the original A reply, even if the IDs happen to be identical.
    pub fn select_scope(
        &mut self,
        case_id: impl Into<String>,
        source_id: Option<String>,
    ) -> Option<ArtifactFacetsRequest> {
        let case_id = case_id.into();
        if self.scope() == Some((case_id.as_str(), source_id.as_deref())) {
            return None;
        }
        self.clear();
        if case_id.is_empty() || source_id.as_ref().is_some_and(String::is_empty) {
            return None;
        }
        self.scope = Some((case_id, source_id));
        self.refresh()
    }

    /// Replace the pending request, not the checked snapshot or its selection.
    pub fn refresh(&mut self) -> Option<ArtifactFacetsRequest> {
        let (case_id, source_id) = self.scope.as_ref()?.clone();
        self.bump_generation();
        let request = ArtifactFacetsRequest {
            generation: self.generation,
            case_id,
            source_id,
        };
        self.error = None;
        self.pending = Some(request.clone());
        Some(request)
    }

    /// A stale reply cannot replace a newer scope, request or snapshot. An
    /// invalid current reply becomes a visible error, not a fabricated zero.
    pub fn apply_response(
        &mut self,
        request: &ArtifactFacetsRequest,
        response: ArtifactFacetsResponse,
    ) -> bool {
        if !self.matches_pending(request) {
            return false;
        }
        self.pending = None;
        match FacetSnapshot::checked(response) {
            Ok(snapshot) => {
                if self
                    .snapshot
                    .as_ref()
                    .is_some_and(|previous| snapshot.watermark < previous.watermark)
                {
                    self.error =
                        Some("Older artifact watermark; previous snapshot retained".into());
                    return false;
                }
                if snapshot.groups.rows(self.group).is_empty() {
                    self.group = None;
                }
                if self.selected_type.as_ref().is_some_and(|kind| {
                    !snapshot
                        .observed
                        .iter()
                        .any(|row| &row.artifact_type == kind)
                }) {
                    self.selected_type = None;
                }
                self.snapshot = Some(snapshot);
                self.error = None;
                true
            }
            Err(error) => {
                self.error = Some(error.into());
                false
            }
        }
    }

    pub fn apply_error(&mut self, request: &ArtifactFacetsRequest, error: impl ToString) -> bool {
        if !self.matches_pending(request) {
            return false;
        }
        self.pending = None;
        self.error = Some(error.to_string());
        true
    }

    /// Only a positively observed type is navigable; declarations with no
    /// findings (and zero-valued observed rows) cannot create a selection.
    pub fn select_type(&mut self, artifact_type: &str) -> Option<ArtifactTypeSelection> {
        let snapshot = self.snapshot.as_ref()?;
        if !snapshot
            .observed
            .iter()
            .any(|row| row.artifact_type == artifact_type)
        {
            return None;
        }
        let (case_id, source_id) = self.scope.as_ref()?;
        self.selected_type = Some(artifact_type.to_owned());
        Some(ArtifactTypeSelection {
            case_id: case_id.clone(),
            source_id: source_id.clone(),
            artifact_type: artifact_type.to_owned(),
            watermark: snapshot.watermark,
        })
    }

    /// This UI produces intents only; the caller queues requests to its worker.
    pub fn ui(&mut self, ui: &mut egui::Ui) -> FacetsUiOutcome {
        let mut outcome = FacetsUiOutcome::default();
        if self.scope.is_none() {
            ui.label("Select a case or data source to inspect artifact groups.");
            return outcome;
        }
        let short_window = ui.ctx().content_rect().height() < 370.;
        ui.horizontal(|ui| {
            ui.heading("Artifact groups");
            if ui
                .add_enabled(!self.is_loading(), egui::Button::new("Refresh counts"))
                .clicked()
            {
                outcome.request = self.refresh();
            }
        });
        if self.snapshot.is_none() && self.is_loading() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading artifact facets…");
            });
        }
        if let Some(error) = &self.error {
            ui.colored_label(ERROR_COLOR, format!("Artifact facets unavailable: {error}"));
            if self.snapshot.is_some() {
                ui.colored_label(CAUTION_COLOR, "Previous snapshot only; not current counts.");
            }
            if ui.button("Retry artifact facets").clicked() {
                outcome.request = self.refresh();
            }
        }
        let Some(snapshot) = &self.snapshot else {
            if !self.is_loading() && self.error.is_none() {
                ui.label("No artifact facet snapshot loaded.");
            }
            return outcome;
        };
        let counts = format!(
            "{} · as of watermark {}",
            super::count_label(snapshot.total, "observed artifact"),
            snapshot.watermark
        );
        let help = "Counts cover the current scope, before list filters. Results may change during ingest.";
        if short_window {
            ui.small(format!(
                "{} before list filters",
                super::count_label(snapshot.total, "observed artifact")
            ))
            .on_hover_text(format!("{counts}\n{help}"));
        } else {
            ui.label(counts);
            ui.weak(help);
            ui.separator();
        }
        let mut clicked = None;
        let height = ui.spacing().interact_size.y.max(
            ui.text_style_height(&egui::TextStyle::Button) + ui.spacing().button_padding.y * 2.0,
        );
        ui.horizontal_wrapped(|ui| {
            if !short_window {
                ui.strong("Observed types");
            }
            if snapshot.observed.is_empty() {
                ui.label("No observed artifact types in this scope at this watermark.");
                return;
            }
            let selected = snapshot
                .groups
                .choices
                .iter()
                .find(|g| Some(g.name) == self.group);
            let catalog_layer = ui.layer_id();
            egui::ComboBox::from_id_salt("artifact-group")
                .width(if short_window {
                    ui.available_width() - 14.
                } else {
                    ui.spacing().combo_width
                })
                .wrap_mode(if short_window {
                    egui::TextWrapMode::Truncate
                } else {
                    egui::TextWrapMode::Extend
                })
                .selected_text(selected.map_or_else(
                    || "All groups".to_owned(),
                    |g| format!("{} · {}", g.name, super::grouped_count(g.count)),
                ))
                .show_ui(ui, |ui| {
                    // Keep the menu above the modal even on its second opening.
                    super::theme::popup_above_modal(catalog_layer, ui);
                    ui.selectable_value(&mut self.group, None, "All groups");
                    for group in &snapshot.groups.choices {
                        if group.name == groups::WINDOWS {
                            ui.separator();
                            ui.weak("Alternate grouping, not a platform filter");
                        }
                        ui.selectable_value(
                            &mut self.group,
                            Some(group.name),
                            format!("{} · {}", group.name, super::grouped_count(group.count)),
                        );
                    }
                });
            if self.group == Some(groups::WINDOWS) {
                ui.weak("Includes shared types from any platform.");
            }
        });
        let rows = snapshot.groups.rows(self.group);
        egui::ScrollArea::vertical()
            .id_salt(("artifact-facet-rows", self.group))
            .max_height((ui.ctx().content_rect().height() - 340.).clamp(120., 340.))
            .show_rows(ui, height, rows.len(), |ui, range| {
                for &item in &rows[range] {
                    let index = match item {
                        groups::Row::Heading(root, section, count) => {
                            let title =
                                format!("{root} / {section} · {}", super::grouped_count(count));
                            ui.add_sized(
                                [ui.available_width(), height],
                                egui::Label::new(RichText::new(title).strong()).truncate(),
                            );
                            continue;
                        }
                        groups::Row::Type(index) => index,
                    };
                    let row = &snapshot.observed[index];
                    let kind = row.artifact_type.as_str();
                    let label = snapshot.groups.declarations[index]
                        .and_then(|i| snapshot.response.declared[i].label.as_deref())
                        .map(str::trim)
                        .filter(|label| !label.is_empty() && *label != kind);
                    let caption = type_caption(label, kind, row.count);
                    let button = egui::Button::new(caption)
                        .selected(self.selected_type.as_deref() == Some(kind))
                        .min_size(egui::vec2(0.0, height))
                        .truncate();
                    if ui.add(button).on_hover_text(kind).clicked() {
                        clicked = Some(row.artifact_type.clone());
                    }
                }
            });
        if !snapshot.declared_only.is_empty() {
            ui.separator();
            ui.collapsing("Declared by techniques (not observed here)", |ui| {
                ui.small(
                    "Catalog capabilities only; these are not findings or searchable type results.",
                );
                egui::ScrollArea::vertical()
                    .id_salt("declared-only-artifact-rows")
                    .max_height(90.0)
                    .show_rows(ui, height, snapshot.declared_only.len(), |ui, range| {
                        for &index in &snapshot.declared_only[range] {
                            let row = &snapshot.response.declared[index];
                            let (root, section) =
                                groups::classify(&row.artifact_type, &row.platforms);
                            let text = format!(
                                "{} ({}) · {root} / {section} · no observed findings",
                                short(row.label.as_deref().unwrap_or(&row.artifact_type)),
                                short(&row.artifact_type)
                            );
                            ui.add_sized(
                                [ui.available_width(), height],
                                egui::Label::new(RichText::new(text).weak()).truncate(),
                            );
                        }
                    });
            });
        }
        if let Some(artifact_type) = clicked {
            outcome.selected = self.select_type(&artifact_type);
        }
        outcome
    }

    fn matches_pending(&self, request: &ArtifactFacetsRequest) -> bool {
        self.pending.as_ref() == Some(request)
            && self.scope.as_ref().is_some_and(|(case, source)| {
                case == &request.case_id && source == &request.source_id
            })
    }

    fn bump_generation(&mut self) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("artifact facet request generation exhausted");
    }
}

fn type_caption(label: Option<&str>, kind: &str, count: u64) -> String {
    const SEP: &str = " · ";
    let mut buf = [0; 26];
    let digits = super::grouped_digits(count, &mut buf);
    let name = short(label.unwrap_or(kind));
    let extra = label.map(|_| short(kind));
    let mut caption = String::with_capacity(
        name.len() + SEP.len() + digits.len() + extra.as_ref().map_or(0, |s| s.len() + 3),
    );
    caption.push_str(&name);
    caption.push_str(SEP);
    caption.push_str(digits);
    if let Some(kind) = extra {
        caption.push_str(" (");
        caption.push_str(&kind);
        caption.push(')');
    }
    caption
}

fn short(text: &str) -> std::borrow::Cow<'_, str> {
    const LIMIT: usize = 96;
    if text.len() > LIMIT
        && let Some((end, _)) = text.char_indices().nth(LIMIT)
    {
        let mut shortened = String::with_capacity(end + '…'.len_utf8());
        shortened.push_str(&text[..end]);
        shortened.push('…');
        return shortened.into();
    }
    text.into()
}

#[test]
fn facet_captions_keep_the_unicode_character_limit() {
    assert_eq!(type_caption(None, "file.type", 1), "file.type · 1");
    for ch in ['a', 'λ', '月', '🦀'] {
        let exact = ch.to_string().repeat(96);
        assert!(matches!(short(&exact), std::borrow::Cow::Borrowed(s) if s == exact));
        let long = format!("{exact}x");
        assert_eq!(short(&long), format!("{exact}…"));
        assert_eq!(
            type_caption(Some(&long), &long, 12001),
            format!("{exact}… · 12,001 ({exact}…)")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use martyrdom_api::models::{ArtifactDeclarationFacet, ArtifactObservedFacet};

    fn facets(declared: &[&str], observed: &[(&str, &str)], total: &str) -> ArtifactFacetsResponse {
        ArtifactFacetsResponse {
            schema_version: "1".into(),
            watermark: "7".into(),
            declared: declared
                .iter()
                .map(|kind| ArtifactDeclarationFacet {
                    artifact_type: (*kind).into(),
                    label: Some(format!("Label for {kind}")),
                    description: None,
                    technique_ids: vec![],
                    platforms: vec![],
                })
                .collect(),
            observed: observed
                .iter()
                .map(|(kind, count)| ArtifactObservedFacet {
                    artifact_type: (*kind).into(),
                    count: (*count).into(),
                })
                .collect(),
            total: total.into(),
        }
    }

    #[test]
    fn grouping_counts_each_positive_type_once_and_separates_windows_shortcuts() {
        use groups::Row::{Heading, Type};
        let snapshot = FacetSnapshot::checked(facets(
            &["email.folder", "os.usb_device", "os.account"],
            &[
                ("os.account", "2"),
                ("os.usb_device", "0"),
                ("network.wifi", "4"),
                ("media.thumbnail_cache_entry", "8"),
                ("os.thumbnail_cache", "16"),
                ("analysis.security_finding", "32"),
                ("custom.unknown", "64"),
            ],
            "126",
        ))
        .unwrap();
        let index = &snapshot.groups;
        let mut owners: Vec<_> = index
            .rows(None)
            .iter()
            .filter_map(|row| match row {
                Type(i) => Some(*i),
                Heading(..) => None,
            })
            .collect();
        owners.sort_unstable();
        assert_eq!(owners, [0, 1, 2, 3, 4, 5]);
        assert!(index.rows(Some("Email & communications")).is_empty());
        assert!(matches!(
            index.rows(Some("Other")),
            [Heading(_, "Unclassified types", 64), Type(5)]
        ));
        assert!(matches!(
            index.rows(Some(groups::WINDOWS)),
            [
                Heading(_, "System & identities", 2),
                Type(0),
                Heading(_, "Networking & devices", 4),
                Type(1),
                Heading(_, "Recovery & caches", 8),
                Type(2),
            ]
        ));
        assert_eq!(
            index
                .choices
                .iter()
                .find(|g| g.name == groups::WINDOWS)
                .unwrap()
                .count,
            14
        );
        assert_eq!(
            index
                .choices
                .iter()
                .filter(|g| g.name != groups::WINDOWS)
                .map(|g| g.count)
                .sum::<u64>(),
            snapshot.total
        );
    }

    #[test]
    fn mail_sections_never_turn_headers_or_catalog_entries_into_messages() {
        use groups::Row::{Heading, Type};
        let mut view = ArtifactFacetsView::new();
        let request = view.select_scope("case", Some("source".into())).unwrap();
        assert!(view.apply_response(
            &request,
            facets(
                &["email.message"],
                &[
                    ("email.message_headers", "3"),
                    ("email.account", "1"),
                    ("chat.contact", "4"),
                    ("email.attachment", "2")
                ],
                "10",
            )
        ));
        view.group = Some("Email & communications");
        assert!(matches!(
            view.snapshot.as_ref().unwrap().groups.rows(view.group),
            [
                Heading(_, "Calls, messages & contacts", 4),
                Type(2),
                Heading(_, "Clients & identities", 1),
                Type(1),
                Heading(_, "Headers-only metadata", 3),
                Type(0),
                Heading(_, "Messages & attachments", 2),
                Type(3),
            ]
        ));
        assert!(view.select_type("email.message").is_none());
        assert!(view.select_type("Headers-only metadata").is_none());
        let query = view.select_type("email.message_headers").unwrap().query();
        assert_eq!(query.data_source_id.as_deref(), Some("source"));
        assert_eq!(
            query.artifact_type.as_deref(),
            Some("email.message_headers")
        );
        let refresh = view.refresh().unwrap();
        assert!(view.apply_response(&refresh, facets(&[], &[("web.history", "2")], "2")));
        assert_eq!(view.group, None);
        view.group = Some("Browser");
        view.select_scope("case", None).unwrap();
        assert_eq!(view.group, None);
    }

    #[test]
    fn semantic_sections_respect_concrete_platforms_and_special_cases() {
        use groups::classify;
        assert_eq!(classify("os.jump_list", &[]).1, "Windows");
        assert_eq!(
            classify("os.jump_list", &["linux".into(), "any".into()]).1,
            "Linux"
        );
        assert_eq!(
            classify("os.jump_list", &["linux".into(), "windows".into()]).1,
            "Cross-platform"
        );
        assert_eq!(
            classify("web.server_request", &[]),
            ("Network", "Server requests")
        );
        assert_eq!(
            classify("communication.email_message", &[]).1,
            "Messages & attachments"
        );
        assert_eq!(classify("file.type", &[]).1, "File types");
        assert_eq!(classify("chat.unknown", &[]).0, "Other");
    }

    #[test]
    fn grouped_rows_reach_types_beyond_the_old_hundred_row_cutoff() {
        let kinds: Vec<_> = (0..200).map(|i| format!("unknown.{i:03}")).collect();
        let rows: Vec<_> = kinds.iter().map(|kind| (kind.as_str(), "1")).collect();
        let mut view = ArtifactFacetsView::new();
        let request = view.select_scope("case", None).unwrap();
        assert!(view.apply_response(&request, facets(&[], &rows, "200")));
        let index = &view.snapshot.as_ref().unwrap().groups;
        assert!(matches!(
            index.rows(Some("Other")).last(),
            Some(groups::Row::Type(199))
        ));
        assert_eq!(
            view.select_type("unknown.199").unwrap().artifact_type,
            "unknown.199"
        );
    }

    #[test]
    fn case_and_source_aba_replies_are_rejected() {
        let mut view = ArtifactFacetsView::new();
        let original = view
            .select_scope("case-a", Some("source-a".into()))
            .unwrap();
        let source_b = view
            .select_scope("case-a", Some("source-b".into()))
            .unwrap();
        let source_a_again = view
            .select_scope("case-a", Some("source-a".into()))
            .unwrap();
        assert_ne!(original.generation, source_a_again.generation);
        assert!(!view.apply_response(&original, facets(&[], &[("old", "1")], "1")));
        assert!(!view.apply_error(&source_b, "late error"));
        let case_b = view
            .select_scope("case-b", Some("source-a".into()))
            .unwrap();
        let case_a_again = view
            .select_scope("case-a", Some("source-a".into()))
            .unwrap();
        assert!(!view.apply_response(&source_a_again, facets(&[], &[("old", "1")], "1")));
        assert!(!view.apply_error(&case_b, "late error"));
        assert!(view.apply_response(&case_a_again, facets(&[], &[("new", "2")], "2")));
        assert_eq!(view.observed_types()[0].artifact_type, "new");
        assert!(view.error().is_none());
        view.clear();
        let reset = view
            .select_scope("case-a", Some("source-a".into()))
            .unwrap();
        assert!(!view.apply_response(&case_a_again, facets(&[], &[("old", "1")], "1")));
        assert!(reset.generation > case_a_again.generation);
    }

    #[test]
    fn retry_and_invalid_counts_do_not_replace_snapshot() {
        let mut view = ArtifactFacetsView::new();
        let first = view.select_scope("case", None).unwrap();
        assert!(view.apply_response(&first, facets(&[], &[("one", "2")], "2")));
        let retry = view.refresh().unwrap();
        assert!(!view.apply_response(&first, facets(&[], &[("stale", "8")], "8")));
        assert!(!view.apply_response(&retry, facets(&[], &[("one", "2"), ("one", "3")], "5")));
        assert_eq!(
            view.error(),
            Some("empty or duplicate observed artifact type")
        );
        let retry = view.refresh().unwrap();
        assert!(!view.apply_response(&retry, facets(&[], &[("zero", "0"), ("zero", "bad")], "0")));
        assert_eq!(
            view.error(),
            Some("empty or duplicate observed artifact type")
        );
        assert_eq!(view.observed_types()[0].count, 2);
        for bad in ["-1", "+1", " 1", "1.0", "18446744073709551616", ""] {
            let retry = view.refresh().unwrap();
            assert!(!view.apply_response(&retry, facets(&[], &[("bad", bad)], bad)));
            assert_eq!(view.observed_types()[0].artifact_type, "one");
            assert!(view.error().is_some());
        }
        let retry = view.refresh().unwrap();
        assert!(!view.apply_response(&retry, facets(&[], &[("one", "3")], "2")));
        assert_eq!(
            view.error(),
            Some("artifact total differs from observed counts")
        );
        let retry = view.refresh().unwrap();
        assert!(!view.apply_response(
            &retry,
            facets(
                &[],
                &[("one", "18446744073709551615"), ("two", "1")],
                "18446744073709551615"
            )
        ));
        assert_eq!(view.error(), Some("artifact count overflow"));
        let retry = view.refresh().unwrap();
        assert!(!view.apply_response(&retry, facets(&["dupe", "dupe"], &[], "0")));
        assert_eq!(
            view.error(),
            Some("empty or duplicate declared artifact type")
        );
    }

    #[test]
    fn declared_only_and_zero_observed_never_select_findings() {
        let mut view = ArtifactFacetsView::new();
        let request = view.select_scope("case", Some("source".into())).unwrap();
        assert!(view.apply_response(
            &request,
            facets(
                &["catalog.only", "real", "zero"],
                &[("real", "4"), ("zero", "0")],
                "4"
            )
        ));
        assert_eq!(view.declared_only_count(), 2);
        assert_eq!(view.observed_types().len(), 1);
        assert!(view.select_type("catalog.only").is_none());
        assert!(view.select_type("zero").is_none());
        assert!(view.select_type("Label for real").is_none());
        let selected = view.select_type("real").unwrap();
        assert_eq!(selected.query().artifact_type.as_deref(), Some("real"));
        assert_eq!(selected.query().data_source_id.as_deref(), Some("source"));
        assert_eq!(selected.case_id, "case");
        assert_eq!(selected.watermark, 7);
        let request = view.refresh().unwrap();
        assert_eq!(view.selected_type.as_deref(), Some("real"));
        assert_eq!(view.select_type("real").unwrap().watermark, 7);
        assert!(view.select_type("zero").is_none());
        assert!(view.apply_response(&request, facets(&["real"], &[], "0")));
        assert!(view.selected_type.is_none());
        assert!(view.observed_types().is_empty());
        assert!(view.select_type("real").is_none());
    }

    #[test]
    fn refresh_preserves_latest_click_only_within_scope() {
        let mut view = ArtifactFacetsView::new();
        let initial = view.select_scope("case", Some("source".into())).unwrap();
        let counts = || facets(&[], &[("a", "1"), ("b", "1")], "2");
        assert!(view.apply_response(&initial, counts()));
        view.select_type("a").unwrap();
        let refresh = view.refresh().unwrap();
        assert!(view.is_loading() && view.tree().is_some());
        view.select_type("b").unwrap();
        assert!(view.apply_response(&refresh, counts()));
        assert_eq!(view.selected_type.as_deref(), Some("b"));
        let retry = view.refresh().unwrap();
        assert!(view.apply_error(&retry, "busy"));
        assert!(view.select_type("a").is_some());
        view.select_scope("case", Some("other".into())).unwrap();
        assert!(view.tree().is_none() && view.select_type("a").is_none());
    }

    #[test]
    fn clear_selection_preserves_current_snapshot_and_scope() {
        let mut view = ArtifactFacetsView::new();
        let request = view.select_scope("case", None).unwrap();
        assert!(view.apply_response(&request, facets(&[], &[("real", "1")], "1")));
        assert!(view.select_type("real").is_some());
        view.clear_selection();
        assert!(view.selected_type.is_none());
        assert_eq!(view.scope(), Some(("case", None)));
        assert_eq!(view.observed_types()[0].count, 1);
        assert!(view.select_type("real").is_some());
    }

    #[test]
    fn older_watermark_and_stale_errors_do_not_overwrite_current_snapshot() {
        let mut view = ArtifactFacetsView::new();
        let first = view.select_scope("case", None).unwrap();
        assert!(view.apply_response(&first, facets(&[], &[("one", "1")], "1")));
        let second = view.refresh().unwrap();
        let third = view.refresh().unwrap();
        assert!(!view.apply_error(&second, "obsolete"));
        let mut older = facets(&[], &[("older", "1")], "1");
        older.watermark = "6".into();
        assert!(!view.apply_response(&third, older));
        assert_eq!(view.observed_types()[0].artifact_type, "one");
        assert!(view.error().is_some());
    }
}
