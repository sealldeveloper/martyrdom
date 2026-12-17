//! Native, read-only Data Source Summary presentation.
//!
//! This module does not load a source, query a database, poll a worker or
//! retain snapshots. The desktop command queue owns the materialized snapshot
//! and passes it to [`SourceSummaryView::show`] on the UI thread. A response for
//! a previously selected source is rejected rather than displayed under the
//! new source's heading.

use eframe::egui::{self, Color32, RichText};
use martyrdom_source_summary::{
    AllocationState, BoundedFacet, Confidence, DataSourceSummarySnapshot, DecimalCount,
    HashAlgorithm, HashScope, HashState, IngestModuleSummary, ModuleState, NavigationTarget,
    NotableSeverity, OsFamily, SourceKind, SourceState, TimelinePrecision,
};

const MUTED: Color32 = Color32::from_gray(146);
const GOOD: Color32 = Color32::from_rgb(82, 171, 116);
const WARNING: Color32 = Color32::from_rgb(225, 170, 75);
const DANGER: Color32 = Color32::from_rgb(223, 98, 98);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SummaryTab {
    #[default]
    Overview,
    Storage,
    Activity,
    Ingest,
}

#[derive(Debug)]
struct CachedSnapshotMeta {
    ptr: usize,
    case_id: String,
    source_id: String,
    sequence: u64,
    generated_at: String,
    source_updated_at: String,
    hashes_len: usize,
    notable_len: usize,
    validation: Result<(), String>,
    sorted_hash_indices: Vec<usize>,
    sorted_notable_indices: Vec<usize>,
}

impl CachedSnapshotMeta {
    fn matches(&self, snapshot: &DataSourceSummarySnapshot) -> bool {
        self.ptr == (snapshot as *const DataSourceSummarySnapshot as usize)
            && self.case_id == snapshot.identity.case_id
            && self.source_id == snapshot.identity.id
            && self.sequence == snapshot.watermark.sequence.0
            && self.generated_at == snapshot.watermark.generated_at
            && self.source_updated_at == snapshot.watermark.source_updated_at
            && self.hashes_len == snapshot.hashes.len()
            && self.notable_len == snapshot.notable_results.items.len()
    }

    fn compute(snapshot: &DataSourceSummarySnapshot) -> Self {
        let validation = snapshot.validate().map_err(|e| e.to_string());
        let mut sorted_hash_indices: Vec<usize> = (0..snapshot.hashes.len()).collect();
        sorted_hash_indices.sort_by_key(|&i| hash_state(snapshot.hashes[i].state).2);
        let mut sorted_notable_indices: Vec<usize> =
            (0..snapshot.notable_results.items.len()).collect();
        sorted_notable_indices
            .sort_by_key(|&i| severity(snapshot.notable_results.items[i].severity).2);
        Self {
            ptr: snapshot as *const DataSourceSummarySnapshot as usize,
            case_id: snapshot.identity.case_id.clone(),
            source_id: snapshot.identity.id.clone(),
            sequence: snapshot.watermark.sequence.0,
            generated_at: snapshot.watermark.generated_at.clone(),
            source_updated_at: snapshot.watermark.source_updated_at.clone(),
            hashes_len: snapshot.hashes.len(),
            notable_len: snapshot.notable_results.items.len(),
            validation,
            sorted_hash_indices,
            sorted_notable_indices,
        }
    }
}

/// The producer must call `select_source` for each source selection. Unlike a
/// cached snapshot, these two identifiers cannot outlive a case switch.
#[derive(Debug, Default)]
pub struct SourceSummaryView {
    selected: Option<(String, String)>,
    tab: SummaryTab,
    cached_meta: Option<CachedSnapshotMeta>,
}

/// Load state supplied by an asynchronous caller. Retaining a previous
/// snapshot while refreshing is deliberate; a failed refresh must still be
/// visibly marked as stale rather than silently looking current.
pub enum SummaryStatus<'a> {
    Loading,
    Missing,
    Error(&'a str),
    Ready(&'a DataSourceSummarySnapshot),
    Refreshing(&'a DataSourceSummarySnapshot),
    RefreshError {
        snapshot: &'a DataSourceSummarySnapshot,
        error: &'a str,
    },
}

impl SourceSummaryView {
    /// Returns true only on a case/source switch; the caller should invalidate
    /// any pending request and cached snapshot when this returns true.
    pub fn select_source(&mut self, case_id: &str, source_id: &str) -> bool {
        let changed = self
            .selected
            .as_ref()
            .is_none_or(|(case, source)| case != case_id || source != source_id);
        if changed {
            self.selected = Some((case_id.to_owned(), source_id.to_owned()));
            self.tab = SummaryTab::Overview;
            self.cached_meta = None;
        }
        changed
    }

    pub fn clear(&mut self) {
        self.selected = None;
        self.tab = SummaryTab::Overview;
        self.cached_meta = None;
    }

    pub fn tab(&self) -> SummaryTab {
        self.tab
    }

    /// Draw an already-fetched materialized snapshot. Returns `true` if the
    /// analyst requested a refresh; the caller queues it outside the UI thread.
    /// A navigation button is interactive only if both its target and the
    /// supplied in-process navigator exist. A missing route is visibly marked.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        case_id: &str,
        source_id: &str,
        status: SummaryStatus<'_>,
        on_navigate: Option<&mut dyn FnMut(&NavigationTarget)>,
    ) -> bool {
        if self
            .selected
            .as_ref()
            .is_none_or(|(case, source)| case != case_id || source != source_id)
        {
            self.select_source(case_id, source_id);
        }
        // Long paths and expanded provenance must scroll with the report, not
        // push the tabs and the report body below the window.
        egui::ScrollArea::vertical()
            .id_salt(("source-summary-page", case_id, source_id, self.tab as u8))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.heading("Data source summary");
                let (snapshot, loading, error) = match status {
                    SummaryStatus::Loading => (None, true, None),
                    SummaryStatus::Missing => (None, false, None),
                    SummaryStatus::Error(error) => (None, false, Some(error)),
                    SummaryStatus::Ready(snapshot) => (Some(snapshot), false, None),
                    SummaryStatus::Refreshing(snapshot) => (Some(snapshot), true, None),
                    SummaryStatus::RefreshError { snapshot, error } => {
                        (Some(snapshot), false, Some(error))
                    }
                };
                if let Some(snapshot) = snapshot {
                    if snapshot.identity.case_id != case_id || snapshot.identity.id != source_id {
                        ui.colored_label(
                            DANGER,
                            "Summary response belongs to a different source; it was not displayed.",
                        );
                        return ui.button("Retry this source").clicked();
                    }
                    // Snapshots must come from the validated, watermark-pinned core
                    // query. Refuse an invalid or internally inconsistent snapshot.
                    if !self.cached_meta.as_ref().is_some_and(|m| m.matches(snapshot)) {
                        self.cached_meta = Some(CachedSnapshotMeta::compute(snapshot));
                    }
                    if let Some(Err(error)) =
                        self.cached_meta.as_ref().map(|m| &m.validation)
                    {
                        ui.colored_label(DANGER, format!("Invalid source summary: {error}"));
                        return ui.button("Retry this source").clicked();
                    }
                }
                let Some(snapshot) = snapshot else {
                    if loading {
                        ui.horizontal_wrapped(|ui| {
                            ui.spinner();
                            ui.label("Loading the materialized source summary…");
                        });
                    } else if let Some(error) = error {
                        ui.colored_label(
                            DANGER,
                            format!("Data Source Summary unavailable: {error}"),
                        );
                        return ui.button("Retry").clicked();
                    } else {
                        ui.label("No materialized summary was returned for this source.");
                        return ui.button("Retry").clicked();
                    }
                    return false;
                };

                let mut refresh = false;
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&snapshot.identity.name).strong())
                            .truncate(),
                    )
                    .on_hover_text(&snapshot.identity.name);
                    ui.colored_label(
                        status_color(snapshot.identity.state),
                        source_state(snapshot.identity.state),
                    );
                    ui.label(format!(
                        "{} · {} · {}",
                        super::count_label(snapshot.counts.files.0, "file"),
                        super::count_label(snapshot.counts.artifacts.0, "artifact"),
                        bytes(snapshot.geometry.size_bytes)
                    ));
                    if ui
                        .add_enabled(
                            !loading,
                            egui::Button::new(if loading { "Refreshing…" } else { "Refresh" }),
                        )
                        .clicked()
                    {
                        refresh = true;
                    }
                });
                ui.add(
                    egui::Label::new(RichText::new(&snapshot.identity.display_path).color(MUTED))
                        .truncate(),
                )
                .on_hover_text(&snapshot.identity.display_path);
                if loading {
                    ui.colored_label(
                        WARNING,
                        "Refreshing; showing the last materialized snapshot.",
                    );
                }
                if let Some(error) = error {
                    ui.colored_label(
                        DANGER,
                        format!("Refresh failed; displaying the previous snapshot: {error}"),
                    );
                    if ui.button("Try again").clicked() {
                        refresh = true;
                    }
                }
                if !snapshot.watermark.complete {
                    ui.colored_label(
                        WARNING,
                        format!(
                            "Partial live summary: {}",
                            if snapshot.watermark.incomplete_reasons.is_empty() {
                                "ingest is still committing data".to_owned()
                            } else {
                                snapshot.watermark.incomplete_reasons.join(" · ")
                            }
                        ),
                    );
                }
                // Nested wrapped layouts can receive just the few remaining pixels
                // on a line, turning the last field into a column of single letters.
                let fields = [
                    ("Source type", source_kind(snapshot.identity.kind)),
                    (
                        "Host",
                        optional(&snapshot.identity.host_name, "Not identified"),
                    ),
                    ("Added", snapshot.identity.added_at.as_str()),
                    (
                        "Time zone",
                        optional(&snapshot.identity.time_zone, "Not recorded"),
                    ),
                ];
                let cols = if ui.available_width() < 890. { 2 } else { 4 };
                for pair in fields.chunks(cols) {
                    ui.columns(cols, |columns| {
                        for (col, (key, value)) in columns.iter_mut().zip(pair) {
                            let field = format!("{key}: {value}");
                            col.add(
                                egui::Label::new(RichText::new(&field).color(MUTED)).truncate(),
                            )
                            .on_hover_text(&field);
                        }
                    });
                }
                ui.collapsing("Acquisition and snapshot provenance", |ui| {
                    key_value(
                        ui,
                        "Acquisition tool",
                        optional(&snapshot.identity.acquisition_tool, "Not recorded"),
                    );
                    key_value(
                        ui,
                        "Acquired",
                        optional(&snapshot.identity.acquired_at, "Not recorded"),
                    );
                    key_value(
                        ui,
                        "Examiner",
                        optional(&snapshot.identity.examiner, "Not recorded"),
                    );
                    key_value(ui, "Snapshot sequence", count(snapshot.watermark.sequence));
                    key_value(ui, "Snapshot generated", &snapshot.watermark.generated_at);
                    key_value(ui, "Source updated", &snapshot.watermark.source_updated_at);
                    key_value(
                        ui,
                        "Completeness",
                        if snapshot.watermark.complete {
                            "Complete"
                        } else {
                            "Partial"
                        },
                    );
                });
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut self.tab, SummaryTab::Overview, "Overview");
                    ui.selectable_value(&mut self.tab, SummaryTab::Storage, "Storage & files");
                    ui.selectable_value(&mut self.tab, SummaryTab::Activity, "Activity & results");
                    let failures = snapshot
                        .ingest_modules
                        .items
                        .iter()
                        .any(|m| m.state == ModuleState::Failed);
                    ui.selectable_value(
                        &mut self.tab,
                        SummaryTab::Ingest,
                        if failures {
                            "Ingest status (failed)"
                        } else {
                            "Ingest status"
                        },
                    );
                });
                ui.separator();
                let mut navigator = Navigator {
                    source_id,
                    on_navigate,
                };
                let meta = self
                    .cached_meta
                    .as_ref()
                    .expect("cached snapshot metadata populated above");
                ui.push_id((case_id, source_id, self.tab as u8), |ui| match self.tab {
                    SummaryTab::Overview => {
                        overview(ui, snapshot, &meta.sorted_hash_indices, &mut navigator)
                    }
                    SummaryTab::Storage => storage(ui, snapshot, &mut navigator),
                    SummaryTab::Activity => {
                        activity(ui, snapshot, &meta.sorted_notable_indices, &mut navigator)
                    }
                    SummaryTab::Ingest => ingest(ui, snapshot),
                });
                refresh
            })
            .inner
    }
}

fn section(
    ui: &mut egui::Ui,
    id: &'static str,
    title: &str,
    caption: String,
    body: impl FnOnce(&mut egui::Ui),
) {
    ui.push_id(id, |ui| {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.strong(title);
                ui.label(RichText::new(caption).color(MUTED));
            });
            ui.separator();
            body(ui);
        });
        ui.add_space(8.0);
    });
}

fn key_value(ui: &mut egui::Ui, key: &str, value: impl AsRef<str>) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(format!("{key}:")).color(MUTED));
        ui.label(value.as_ref());
    });
}

fn optional<'a>(value: &'a Option<String>, fallback: &'a str) -> &'a str {
    value.as_deref().unwrap_or(fallback)
}

fn count(value: DecimalCount) -> String {
    let mut n = value.0;
    if n < 1000 {
        let mut buf = [0u8; 3];
        let mut i = 3;
        loop {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        return std::str::from_utf8(&buf[i..]).unwrap().to_owned();
    }
    let mut buf = [0u8; 26];
    let mut i = buf.len();
    let mut digits = 0;
    while n > 0 {
        if digits > 0 && digits % 3 == 0 {
            i -= 1;
            buf[i] = b',';
        }
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        digits += 1;
    }
    std::str::from_utf8(&buf[i..]).unwrap().to_owned()
}

fn bytes(value: Option<DecimalCount>) -> String {
    let Some(DecimalCount(value)) = value else {
        return "Not recorded".into();
    };
    let mut divisor: u128 = 1;
    let mut unit = 0;
    while unit < 5 && u128::from(value) >= divisor * 1024 {
        divisor *= 1024;
        unit += 1;
    }
    if unit == 0 {
        return format!("{} B", count(DecimalCount(value)));
    }
    let tenths = (u128::from(value) * 10 + divisor / 2) / divisor;
    let suffix = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"][unit];
    let whole = count(DecimalCount((tenths / 10) as u64));
    if tenths % 10 == 0 {
        format!("{whole} {suffix}")
    } else {
        format!("{whole}.{} {suffix}", tenths % 10)
    }
}

fn facet_caption<T>(facet: &BoundedFacet<T>, plural: &str) -> String {
    let noun = if facet.total_items.0 == 1 {
        match plural {
            "categories" => "category",
            "browser families" => "browser family",
            _ => plural.strip_suffix('s').unwrap_or(plural),
        }
    } else {
        plural
    };
    if facet.truncated {
        format!(
            "Top {} of {} {noun}",
            facet.items.len(),
            count(facet.total_items)
        )
    } else {
        format!("{} {noun}", count(facet.total_items))
    }
}

fn facet_note<T>(ui: &mut egui::Ui, facet: &BoundedFacet<T>) {
    if facet.truncated {
        ui.colored_label(
            MUTED,
            format!(
                "Showing a bounded top {}; {} observations are grouped as Other.",
                facet.limit,
                count(facet.other_count)
            ),
        );
    }
}

struct Navigator<'a, 'b> {
    source_id: &'a str,
    on_navigate: Option<&'b mut dyn FnMut(&NavigationTarget)>,
}

fn nav(
    ui: &mut egui::Ui,
    label: &str,
    target: Option<&NavigationTarget>,
    navigator: &mut Navigator<'_, '_>,
) {
    // Only style destinations the workbench can actually open as links.
    // The host also validates the target when handling a click.
    if let Some(target) = target
        && !crate::summary_navigation::is_routable(
            navigator.source_id,
            &target.data_source_id,
            &target.kind,
            target.object_id.as_deref(),
            &target.filter,
        )
    {
        ui.label(label);
        return;
    }
    match (target, navigator.on_navigate.as_deref_mut()) {
        (Some(target), Some(navigate)) => {
            if ui.link(label).clicked() {
                navigate(target);
            }
        }
        (Some(_), None) => {
            ui.label(label)
                .on_hover_text("Navigation is not available in this native workbench.");
        }
        (None, _) => {
            ui.label(label)
                .on_hover_text("No navigation target was recorded for this summary result.");
        }
    }
}

fn target(source: &str, kind: &str, filter: &[(&str, &str)]) -> NavigationTarget {
    NavigationTarget {
        kind: kind.to_owned(),
        data_source_id: source.to_owned(),
        object_id: None,
        filter: filter
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

fn status_color(state: SourceState) -> Color32 {
    match state {
        SourceState::Ready => GOOD,
        SourceState::Failed => DANGER,
        SourceState::Ingesting | SourceState::Queued => WARNING,
        SourceState::Cancelled => MUTED,
    }
}

fn source_state(state: SourceState) -> &'static str {
    match state {
        SourceState::Queued => "Queued",
        SourceState::Ingesting => "Ingesting",
        SourceState::Ready => "Ready",
        SourceState::Failed => "Failed",
        SourceState::Cancelled => "Cancelled",
    }
}

fn source_kind(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Directory => "Directory",
        SourceKind::DiskImage => "Disk image",
        SourceKind::PhysicalDrive => "Physical drive",
        SourceKind::MemoryImage => "Memory image",
        SourceKind::LogicalFiles => "Logical files",
        SourceKind::Other => "Other",
    }
}

fn hash_state(state: HashState) -> (&'static str, Color32, u8) {
    match state {
        HashState::Mismatch => ("Hash mismatch", DANGER, 0),
        HashState::MissingExpected => ("Expected hash missing", WARNING, 1),
        HashState::Pending => ("Pending", MUTED, 2),
        HashState::Computed => ("Computed only", MUTED, 3),
        HashState::Match => ("Verified match", GOOD, 4),
        HashState::Unavailable => ("Unavailable", MUTED, 5),
    }
}

fn algorithm(value: HashAlgorithm) -> &'static str {
    match value {
        HashAlgorithm::Md5 => "MD5",
        HashAlgorithm::Sha1 => "SHA-1",
        HashAlgorithm::Sha256 => "SHA-256",
        HashAlgorithm::Other => "Other",
    }
}

fn scope(value: HashScope) -> &'static str {
    match value {
        HashScope::LogicalStream => "Logical stream",
        HashScope::ContainerBytes => "Container bytes",
        HashScope::SourceTree => "Source tree",
        HashScope::Unknown => "Unknown scope",
    }
}

fn allocation(value: AllocationState) -> &'static str {
    match value {
        AllocationState::Allocated => "Allocated",
        AllocationState::Deleted => "Deleted",
        AllocationState::Unallocated => "Unallocated",
    }
}

fn os_family(value: OsFamily) -> &'static str {
    match value {
        OsFamily::Windows => "Windows",
        OsFamily::Macos => "macOS",
        OsFamily::Linux => "Linux",
        OsFamily::Android => "Android",
        OsFamily::Ios => "iOS",
        OsFamily::Other => "Other",
        OsFamily::Unknown => "Unknown",
    }
}

fn confidence(value: Confidence) -> &'static str {
    match value {
        Confidence::Certain => "Certain",
        Confidence::Likely => "Likely",
        Confidence::Inferred => "Inferred",
        Confidence::Unknown => "Unknown",
    }
}

fn severity(value: NotableSeverity) -> (&'static str, Color32, u8) {
    match value {
        NotableSeverity::Critical => ("Critical", DANGER, 0),
        NotableSeverity::High => ("High", DANGER, 1),
        NotableSeverity::Medium => ("Medium", WARNING, 2),
        NotableSeverity::Low => ("Low", MUTED, 3),
        NotableSeverity::Informational => ("Informational", MUTED, 4),
    }
}

fn precision(value: TimelinePrecision) -> &'static str {
    match value {
        TimelinePrecision::Exact => "Exact",
        TimelinePrecision::Mixed => "Mixed",
        TimelinePrecision::DateOnly => "Date only",
        TimelinePrecision::Unknown => "Unknown",
    }
}

fn module_state(value: ModuleState) -> (&'static str, Color32) {
    match value {
        ModuleState::Queued => ("Queued", MUTED),
        ModuleState::Running => ("Running", WARNING),
        ModuleState::Complete => ("Complete", GOOD),
        ModuleState::Skipped => ("Skipped", MUTED),
        ModuleState::Failed => ("Failed", DANGER),
        ModuleState::Cancelled => ("Cancelled", WARNING),
    }
}

// A rounded egui progress bar paints at least its corner diameter even for
// an empty category. A square-ended meter preserves the measured proportion.
fn meter(fraction: f32) -> egui::ProgressBar {
    egui::ProgressBar::new(fraction)
        .corner_radius(0)
        .desired_width(220.)
        .desired_height(8.)
}

fn ratio(part: DecimalCount, total: DecimalCount) -> f32 {
    if total.0 == 0 {
        0.0
    } else {
        ((part.0 as f64 / total.0 as f64).clamp(0.0, 1.0)) as f32
    }
}

fn overview(
    ui: &mut egui::Ui,
    snapshot: &DataSourceSummarySnapshot,
    sorted_hashes: &[usize],
    navigator: &mut Navigator<'_, '_>,
) {
    let id = &snapshot.identity.id;
    section(
        ui,
        "totals",
        "Source totals",
        "Indexed evidence".into(),
        |ui| {
            for (name, value, target) in [
                ("Files", snapshot.counts.files, target(id, "files", &[])),
                (
                    "Artifacts",
                    snapshot.counts.artifacts,
                    target(id, "artifacts", &[]),
                ),
                (
                    "Deleted",
                    snapshot.counts.deleted,
                    target(id, "files", &[("allocation", "deleted")]),
                ),
                (
                    "Derived files",
                    snapshot.counts.derived_files,
                    target(id, "files", &[("derived", "true")]),
                ),
            ] {
                if value.0 == 0 && name != "Files" {
                    continue;
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("{name}:"));
                    if value.0 == 0 {
                        ui.label("0");
                    } else {
                        nav(ui, &count(value), Some(&target), navigator);
                    }
                });
            }
        },
    );
    let mismatches: Vec<_> = snapshot
        .hashes
        .iter()
        .filter(|h| h.state == HashState::Mismatch)
        .collect();
    let failures: Vec<_> = snapshot
        .ingest_modules
        .items
        .iter()
        .filter(|m| m.state == ModuleState::Failed)
        .collect();
    let modules = &snapshot.ingest_modules;
    let cancelled = modules
        .items
        .iter()
        .filter(|m| m.state == ModuleState::Cancelled)
        .count();
    let warnings: u128 = snapshot
        .ingest_modules
        .items
        .iter()
        .map(|m| u128::from(m.warning_count.0))
        .sum();
    let serious: Vec<_> = snapshot
        .notable_results
        .items
        .iter()
        .filter(|n| {
            matches!(
                n.severity,
                NotableSeverity::Critical | NotableSeverity::High
            )
        })
        .collect();
    section(
        ui,
        "attention",
        "Integrity and ingest",
        module_caption(modules),
        |ui| {
            if mismatches.is_empty()
                && failures.is_empty()
                && cancelled == 0
                && warnings == 0
                && serious.is_empty()
                && snapshot.watermark.complete
            {
                ui.label("No warnings in the displayed summary. This does not prove the evidence is complete or harmless.");
            }
            if cancelled > 0 {
                ui.colored_label(
                    WARNING,
                    format!(
                        "{} cancelled. See Ingest status for details.",
                        crate::count_label(cancelled as u64, "module run")
                    ),
                );
            }
            if !mismatches.is_empty() {
                ui.colored_label(
                    DANGER,
                    format!(
                        "{} integrity mismatches: {}",
                        mismatches.len(),
                        mismatches
                            .iter()
                            .map(|h| algorithm(h.algorithm))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
            }
            if !failures.is_empty() {
                ui.colored_label(
                    DANGER,
                    format!(
                        "{} failed: {}",
                        crate::count_label(failures.len() as u64, "module run"),
                        failures
                            .iter()
                            .map(|m| m.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
            }
            if warnings > 0 {
                ui.colored_label(WARNING, format!("{warnings} ingest warnings. Review module output before relying on this summary."));
            }
            if !serious.is_empty() {
                ui.colored_label(
                    WARNING,
                    format!(
                        "{} high-priority result groups: {}",
                        serious.len(),
                        serious
                            .iter()
                            .map(|n| n.title.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
            }
            if !snapshot.watermark.complete {
                ui.colored_label(
                    WARNING,
                    "Summary is still materializing; counts may change.",
                );
            }
        },
    );
    let allocation_total = u128::from(snapshot.counts.allocated.0)
        + u128::from(snapshot.counts.deleted.0)
        + u128::from(snapshot.counts.unallocated.0);
    section(
        ui,
        "allocation",
        "File allocation",
        format!(
            "{} catalogued {}",
            u64::try_from(allocation_total)
                .map(crate::grouped_count)
                .unwrap_or_else(|_| allocation_total.to_string()),
            if allocation_total == 1 {
                "entry"
            } else {
                "entries"
            }
        ),
        |ui| {
            for (name, value) in [
                ("Allocated", snapshot.counts.allocated),
                ("Deleted", snapshot.counts.deleted),
                ("Unallocated", snapshot.counts.unallocated),
            ] {
                if value.0 == 0 {
                    continue;
                }
                key_value(ui, name, count(value));
                let proportion = (value.0 as f64 / allocation_total as f64) as f32;
                ui.add(meter(proportion));
            }
            for (name, value) in [
                ("Directories", snapshot.counts.directories),
                ("Slack entries", snapshot.counts.slack),
            ] {
                if value.0 > 0 {
                    key_value(ui, name, count(value));
                }
            }
        },
    );
    section(
        ui,
        "hashes",
        "Source integrity",
        crate::count_label(snapshot.hashes.len() as u64, "hash record"),
        |ui| {
            if snapshot.hashes.is_empty() {
                ui.label("No acquisition or computed hashes were recorded.");
            }
            for &idx in sorted_hashes {
                let hash = &snapshot.hashes[idx];
                let (label, color, _) = hash_state(hash.state);
                ui.horizontal_wrapped(|ui| {
                    ui.strong(algorithm(hash.algorithm));
                    ui.colored_label(color, label);
                    ui.label(scope(hash.scope));
                    if let Some(time) = &hash.verified_at {
                        ui.label(time);
                    }
                });
                key_value(
                    ui,
                    "Computed",
                    optional(&hash.computed, "No digest recorded"),
                );
                key_value(ui, "Expected", optional(&hash.expected, "Not provided"));
                if let Some(warning) = &hash.warning {
                    ui.colored_label(WARNING, warning);
                }
                ui.separator();
            }
        },
    );
    if snapshot.operating_systems.total_items.0 > 0 {
        section(
            ui,
            "os",
            "Detected operating systems",
            facet_caption(&snapshot.operating_systems, "systems"),
            |ui| {
                if snapshot.operating_systems.items.is_empty() {
                    ui.label("No operating-system evidence has been summarized.");
                }
                for os in &snapshot.operating_systems.items {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(os_family(os.family));
                        nav(ui, &os.product_name, os.navigation.as_ref(), navigator);
                        ui.label(format!(
                            "{} · {} evidence · {}",
                            optional(&os.version, "Version unavailable"),
                            count(os.evidence_count),
                            confidence(os.confidence)
                        ));
                    });
                    if os.architecture.is_some() || os.host_name.is_some() {
                        ui.label(format!(
                            "{} · {}",
                            optional(&os.architecture, "Architecture unknown"),
                            optional(&os.host_name, "Host unknown")
                        ));
                    }
                }
                facet_note(ui, &snapshot.operating_systems);
            },
        );
    }
    if snapshot.accounts.total.0 == 0 && snapshot.accounts.top_accounts.total_items.0 == 0 {
        return;
    }
    section(
        ui,
        "accounts",
        "Accounts",
        format!(
            "{} {}",
            count(snapshot.accounts.total),
            if snapshot.accounts.total.0 == 1 {
                "identity"
            } else {
                "identities"
            }
        ),
        |ui| {
            for (name, value) in [
                ("Users", snapshot.accounts.users),
                ("Groups", snapshot.accounts.groups),
                ("Service accounts", snapshot.accounts.service_accounts),
                ("Disabled", snapshot.accounts.disabled),
            ] {
                key_value(ui, name, count(value));
            }
            if snapshot.accounts.top_accounts.items.is_empty() {
                ui.label("No top accounts were summarized.");
            }
            for account in &snapshot.accounts.top_accounts.items {
                ui.horizontal_wrapped(|ui| {
                    nav(
                        ui,
                        &account.display_name,
                        account.navigation.as_ref(),
                        navigator,
                    );
                    ui.label(format!(
                        "{} occurrences · {}",
                        count(account.occurrence_count),
                        optional(&account.identifier, "No primary identifier")
                    ));
                });
            }
            if let Some(target) = &snapshot.accounts.navigation {
                nav(ui, "Browse accounts", Some(target), navigator);
            }
            facet_note(ui, &snapshot.accounts.top_accounts);
        },
    );
}

fn storage(
    ui: &mut egui::Ui,
    snapshot: &DataSourceSummarySnapshot,
    navigator: &mut Navigator<'_, '_>,
) {
    section(
        ui,
        "geometry",
        "Source geometry",
        snapshot
            .geometry
            .image_type
            .clone()
            .unwrap_or_else(|| source_kind(snapshot.identity.kind).into()),
        |ui| {
            let geometry = &snapshot.geometry;
            let mut recorded = false;
            for (label, value) in [
                ("Source size", geometry.size_bytes.map(|n| bytes(Some(n)))),
                (
                    "Sector size",
                    geometry.sector_size_bytes.map(|n| bytes(Some(n))),
                ),
                ("Sector count", geometry.sector_count.map(count)),
                ("Partition table", geometry.partition_table.clone()),
                ("Device model", geometry.device_model.clone()),
                ("Device serial", geometry.device_serial.clone()),
            ] {
                if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
                    key_value(ui, label, value);
                    recorded = true;
                }
            }
            if !recorded {
                ui.weak("No device geometry was recorded for this source.");
            }
        },
    );
    if snapshot.volumes.total_items.0 > 0 {
        section(
            ui,
            "volumes",
            "Volumes",
            facet_caption(&snapshot.volumes, "volumes"),
            |ui| {
                if snapshot.volumes.items.is_empty() {
                    ui.label("No volume-system records were returned.");
                }
                for volume in &snapshot.volumes.items {
                    ui.horizontal_wrapped(|ui| {
                        nav(ui, &volume.label, volume.navigation.as_ref(), navigator);
                        ui.label(optional(&volume.partition_type, "Unknown type"));
                        ui.label(allocation(volume.allocation));
                    });
                    if let Some(description) = &volume.description {
                        ui.label(description);
                    }
                    key_value(
                        ui,
                        "Offset / length",
                        format!(
                            "{} / {}",
                            bytes(Some(volume.offset_bytes)),
                            bytes(Some(volume.length_bytes))
                        ),
                    );
                    ui.separator();
                }
                facet_note(ui, &snapshot.volumes);
            },
        );
    }
    if snapshot.file_systems.total_items.0 > 0 {
        section(
            ui,
            "file-systems",
            "File systems",
            facet_caption(&snapshot.file_systems, "file systems"),
            |ui| {
                if snapshot.file_systems.items.is_empty() {
                    ui.label("No supported file systems were detected.");
                }
                for fs in &snapshot.file_systems.items {
                    ui.horizontal_wrapped(|ui| {
                        nav(
                            ui,
                            fs.label.as_deref().unwrap_or(&fs.fs_type),
                            fs.navigation.as_ref(),
                            navigator,
                        );
                        ui.label(format!(
                            "{} · {} files · {} deleted",
                            fs.fs_type,
                            count(fs.file_count),
                            count(fs.deleted_file_count)
                        ));
                    });
                    if let Some(mount) = &fs.mount_point {
                        key_value(ui, "Mount", mount);
                    }
                    if let Some(block) = fs.block_size_bytes {
                        key_value(ui, "Block size", bytes(Some(block)));
                    }
                    if let Some(size) = fs.size_bytes {
                        key_value(ui, "Size", bytes(Some(size)));
                    }
                    if let Some(volume) = &fs.volume_id {
                        key_value(ui, "Volume ID", volume);
                    }
                    ui.separator();
                }
                facet_note(ui, &snapshot.file_systems);
            },
        );
    }
    section(
        ui,
        "file-types",
        "File type distribution",
        facet_caption(&snapshot.file_types, "MIME types"),
        |ui| {
            if snapshot.file_types.items.is_empty() {
                ui.label("No file-type facets are available yet.");
            }
            let maximum = snapshot
                .file_types
                .items
                .iter()
                .map(|item| item.count.0)
                .max()
                .unwrap_or(0);
            for item in &snapshot.file_types.items {
                ui.horizontal_wrapped(|ui| {
                    nav(ui, &item.label, item.navigation.as_ref(), navigator);
                    if item.label != item.mime_type {
                        ui.label(&item.mime_type);
                    }
                    ui.label(crate::count_label(item.count.0, "file"));
                    if item.size_bytes.is_some() {
                        ui.label(bytes(item.size_bytes));
                    }
                });
                ui.add(meter(ratio(item.count, DecimalCount(maximum))));
            }
            facet_note(ui, &snapshot.file_types);
        },
    );
}

fn activity(
    ui: &mut egui::Ui,
    snapshot: &DataSourceSummarySnapshot,
    sorted_notable: &[usize],
    navigator: &mut Navigator<'_, '_>,
) {
    let timeline = &snapshot.timeline;
    section(
        ui,
        "timeline",
        "Timeline coverage",
        crate::count_label(timeline.event_count.0, "dated event"),
        |ui| {
            if timeline.event_count.0 == 0 && timeline.undated_count.0 == 0 {
                ui.weak("No events have been indexed for this source yet.");
                return;
            }
            if let Some(earliest) = &timeline.earliest {
                key_value(ui, "Earliest", earliest);
            }
            if let Some(latest) = &timeline.latest {
                key_value(ui, "Latest", latest);
            }
            if timeline.undated_count.0 > 0 {
                key_value(ui, "Undated", count(timeline.undated_count));
            }
            if timeline.event_count.0 > 0 {
                key_value(ui, "Precision", precision(timeline.precision));
            }
        },
    );
    if snapshot.recent_activity.total_items.0 > 0 {
        section(
            ui,
            "recent",
            "Recent activity",
            facet_caption(&snapshot.recent_activity, "categories"),
            |ui| {
                if snapshot.recent_activity.items.is_empty() {
                    ui.label("No recent-activity categories were materialized.");
                }
                for item in &snapshot.recent_activity.items {
                    ui.horizontal_wrapped(|ui| {
                        nav(ui, &item.label, item.navigation.as_ref(), navigator);
                        ui.label(crate::count_label(item.count.0, "artifact"))
                            .on_hover_text(&item.artifact_type);
                        if let Some(latest) = &item.latest_at {
                            ui.weak(format!("Latest: {latest}"));
                        }
                    });
                }
                facet_note(ui, &snapshot.recent_activity);
            },
        );
    }
    if snapshot.notable_results.total_items.0 > 0 {
        section(
            ui,
            "notable",
            "Notable results",
            facet_caption(&snapshot.notable_results, "result groups"),
            |ui| {
                if snapshot.notable_results.items.is_empty() {
                    ui.label("No notable analysis-result groups were returned.");
                }
                for &idx in sorted_notable {
                    let item = &snapshot.notable_results.items[idx];
                    let (label, color, _) = severity(item.severity);
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(color, label);
                        nav(ui, &item.title, item.navigation.as_ref(), navigator);
                        ui.label(format!("{} · {}", item.result_type, count(item.count)));
                    });
                    ui.label(&item.reason);
                    if let Some(at) = &item.observed_at {
                        key_value(ui, "Observed", at);
                    }
                    ui.separator();
                }
                facet_note(ui, &snapshot.notable_results);
            },
        );
    }
    if snapshot.browsers.total_items.0 == 0 {
        return;
    }
    section(
        ui,
        "browsers",
        "Browser evidence",
        facet_caption(&snapshot.browsers, "browser families"),
        |ui| {
            if snapshot.browsers.items.is_empty() {
                ui.label("No supported browser profiles were detected.");
            }
            for browser in &snapshot.browsers.items {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&browser.display_name);
                    for (value, noun) in [
                        (browser.profile_count, "profile"),
                        (browser.artifact_count, "artifact"),
                        (browser.evidence_count, "evidence file"),
                    ] {
                        if value.0 > 0 {
                            ui.label(crate::count_label(value.0, noun));
                        }
                    }
                });
                if browser.categories.items.is_empty() {
                    ui.label("No browser categories.");
                }
                for category in &browser.categories.items {
                    ui.horizontal_wrapped(|ui| {
                        nav(ui, &category.label, category.navigation.as_ref(), navigator);
                        ui.label(crate::count_label(category.artifact_count.0, "artifact"));
                        if category.evidence_count.0 > 0 {
                            ui.label(crate::count_label(
                                category.evidence_count.0,
                                "evidence file",
                            ));
                        }
                    });
                }
                facet_note(ui, &browser.categories);
                ui.separator();
            }
            facet_note(ui, &snapshot.browsers);
        },
    );
}

fn module_caption(modules: &BoundedFacet<IngestModuleSummary>) -> String {
    if modules.truncated {
        format!(
            "Showing {} of {} module runs",
            modules.items.len(),
            count(modules.total_items)
        )
    } else {
        crate::count_label(modules.total_items.0, "module run")
    }
}

fn ingest(ui: &mut egui::Ui, snapshot: &DataSourceSummarySnapshot) {
    let modules = &snapshot.ingest_modules;
    section(
        ui,
        "modules",
        "Ingest modules",
        module_caption(modules),
        |ui| {
            if snapshot.ingest_modules.items.is_empty() {
                ui.label("No ingest module runs have been recorded.");
            }
            for module in &modules.items {
                ui.push_id(&module.id, |ui| render_module(ui, module));
                ui.separator();
            }
        },
    );
}

fn render_module(ui: &mut egui::Ui, module: &IngestModuleSummary) {
    let (label, color) = module_state(module.state);
    let id = ui.make_persistent_id("ingest-run");
    let mut clicked = false;
    let mut header =
        egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, false)
            .show_header(ui, |ui| {
                ui.colored_label(color, label);
                if module.warning_count.0 > 0 {
                    ui.colored_label(
                        WARNING,
                        crate::count_label(module.warning_count.0, "warning"),
                    );
                }
                clicked = ui
                    .add(egui::Button::new(&module.name).frame(false).truncate())
                    .on_hover_text(&module.name)
                    .clicked();
            });
    if clicked {
        header.toggle();
    }
    header.body(|ui| {
        key_value(ui, "Version", optional(&module.version, "Not recorded"));
        if let Some(phase) = &module.phase {
            key_value(ui, "Phase", phase);
        }
        let progress = match module.total {
            Some(total) => format!("{} / {}", count(module.processed), count(total)),
            None => count(module.processed),
        };
        key_value(ui, "Progress", progress);
        if let Some(total) = module.total.filter(|value| value.0 != 0) {
            ui.add(meter(ratio(module.processed, total)));
        }
        if let Some(start) = &module.started_at {
            key_value(ui, "Started", start);
        }
        if let Some(finish) = &module.finished_at {
            key_value(ui, "Finished", finish);
        }
        if module.started_at.is_none() && module.finished_at.is_none() {
            ui.weak("No timestamps recorded");
        }
    });
    if let Some(error) = &module.error {
        ui.colored_label(DANGER, error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching_source_or_case_resets_the_selected_tab() {
        let mut view = SourceSummaryView::default();
        assert!(view.select_source("case-a", "source-a"));
        view.tab = SummaryTab::Storage;
        assert!(!view.select_source("case-a", "source-a"));
        assert_eq!(view.tab(), SummaryTab::Storage);
        assert!(view.select_source("case-a", "source-b"));
        assert_eq!(view.tab(), SummaryTab::Overview);
        view.tab = SummaryTab::Activity;
        assert!(view.select_source("case-b", "source-b"));
        assert_eq!(view.tab(), SummaryTab::Overview);
        view.clear();
        assert!(view.select_source("case-b", "source-b"));
    }

    #[test]
    fn large_counts_and_bytes_do_not_overflow_or_lose_integer_precision() {
        assert_eq!(count(DecimalCount(u64::MAX)), "18,446,744,073,709,551,615");
        assert_eq!(bytes(Some(DecimalCount(0))), "0 B");
        assert_eq!(bytes(Some(DecimalCount(1024))), "1 KiB");
        assert_eq!(bytes(Some(DecimalCount(u64::MAX))), "16,384 PiB");
        assert_eq!(ratio(DecimalCount(u64::MAX), DecimalCount(1)), 1.0);
        assert_eq!(ratio(DecimalCount(1), DecimalCount(0)), 0.0);
    }

    #[test]
    fn single_item_captions_use_the_observed_total() {
        let facet = BoundedFacet {
            items: vec![()],
            total_items: DecimalCount(1),
            other_count: DecimalCount(0),
            limit: 4,
            truncated: false,
        };
        assert_eq!(facet_caption(&facet, "MIME types"), "1 MIME type");
        assert_eq!(facet_caption(&facet, "categories"), "1 category");
        assert_eq!(
            facet_caption(&facet, "browser families"),
            "1 browser family"
        );
    }

    #[test]
    fn truncated_facets_disclose_distinct_limit_and_grouped_observations() {
        let facet = BoundedFacet::<()> {
            items: vec![(), ()],
            total_items: DecimalCount(9),
            other_count: DecimalCount(1234),
            limit: 4,
            truncated: true,
        };
        assert_eq!(facet_caption(&facet, "volumes"), "Top 2 of 9 volumes");
    }
}
