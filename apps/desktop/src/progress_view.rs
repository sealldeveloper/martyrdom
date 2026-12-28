//! Read-only, bounded job/run drilldown. Queries and joins run on the case worker.
use super::artifact_display::single_line;
use eframe::egui;
use martyrdom_api::{
    NativeCore,
    models::{DataSourceRecord, JobRecord, ModuleRunRecord, TechniqueSummary},
    native::NativeProgress,
};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    hash::{Hash, Hasher},
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_secs(2);
const PAGE: usize = 25;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Request {
    case: String,
    source: Option<String>,
    serial: u64,
}

pub(super) struct Snapshot {
    records: NativeProgress,
    by_job: HashMap<String, usize>,
    first_run: Vec<Option<usize>>,
}

impl Request {
    pub(super) fn load(&self, core: &NativeCore) -> super::Result<Snapshot> {
        let records = core
            .analysis_progress(&self.case, self.source.as_deref())
            .map_err(|e| e.to_string())?;
        self.project(records)
    }

    fn project(&self, mut records: NativeProgress) -> super::Result<Snapshot> {
        let matches = |case: &str, source: &str| {
            case == self.case && self.source.as_deref().is_none_or(|id| id == source)
        };
        if records
            .jobs
            .iter()
            .any(|job| !matches(&job.case_id, &job.data_source_id))
            || records
                .runs
                .iter()
                .any(|run| !matches(&run.case_id, &run.data_source_id))
        {
            return Err("Progress records did not match the requested scope.".into());
        }
        records.jobs.reverse();
        records.runs.reverse();
        let by_job = records
            .jobs
            .iter()
            .enumerate()
            .map(|(i, job)| (job.id.clone(), i))
            .collect();
        let mut snapshot = Snapshot {
            first_run: vec![None; records.jobs.len()],
            records,
            by_job,
        };
        // Match the drawer's first valid run in reversed display order once,
        // rather than searching the full snapshot for each row on each frame.
        for (i, run) in snapshot.records.runs.iter().enumerate() {
            if let Some(job) = snapshot.job_index_for(run) {
                snapshot.first_run[job].get_or_insert(i);
            }
        }
        Ok(snapshot)
    }
}

impl Snapshot {
    fn run_for(&self, job_id: &str) -> Option<&ModuleRunRecord> {
        let job = *self.by_job.get(job_id)?;
        self.records.runs.get(self.first_run[job]?)
    }

    fn job_for(&self, run: &ModuleRunRecord) -> Option<&JobRecord> {
        self.records.jobs.get(self.job_index_for(run)?)
    }

    // A legacy run can lack a job, or its job can be outside the bounded page.
    // Never infer a total, phase, or parent from a different attempt.
    fn job_index_for(&self, run: &ModuleRunRecord) -> Option<usize> {
        let index = *self.by_job.get(&run.job_id)?;
        self.records
            .jobs
            .get(index)
            .filter(|job| {
                !run.job_id.is_empty()
                    && job.case_id == run.case_id
                    && job.data_source_id == run.data_source_id
                    && job.technique_id.as_deref() == Some(run.technique_id.as_str())
                    && job.technique_version.as_deref() == Some(run.technique_version.as_str())
            })
            .map(|_| index)
    }
}

struct CachedCoverage {
    case: String,
    source_id: String,
    sources_ptr: usize,
    sources_len: usize,
    techniques_ptr: usize,
    techniques_len: usize,
    latest_ptr: usize,
    latest_len: usize,
    latest_fp: u64,
    caption: Option<String>,
}

const STAGE_WAITING: egui::Color32 = egui::Color32::from_rgb(228, 174, 68);
const STAGE_FAILED: egui::Color32 = egui::Color32::from_rgb(218, 86, 86);
const STAGE_SKIPPED: egui::Color32 = egui::Color32::from_rgb(132, 140, 152);
const STAGE_FINISHED: egui::Color32 = egui::Color32::from_rgb(114, 189, 145);
const STAGE_TRACK_BG: egui::Color32 = egui::Color32::from_rgb(30, 34, 42);
const STAGE_TRACK_BORDER: egui::Color32 = egui::Color32::from_rgb(56, 62, 74);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct StageBreakdown {
    waiting: u64,
    failed: u64,
    skipped: u64,
    cancelled: u64,
    running: u64,
    finished: u64,
    queued: u64,
}

impl StageBreakdown {
    fn record(&mut self, job: &JobRecord) {
        if is_waiting_job(job) {
            self.waiting += 1;
        } else {
            match job.status.as_str() {
                "failed" => self.failed += 1,
                "skipped" => self.skipped += 1,
                "cancelled" => self.cancelled += 1,
                "running" => self.running += 1,
                "complete" => self.finished += 1,
                "queued" => self.queued += 1,
                _ => self.skipped += 1,
            }
        }
    }

    fn done(self) -> u64 {
        self.finished + self.skipped + self.failed + self.cancelled
    }

    fn total(self) -> u64 {
        self.waiting
            + self.failed
            + self.skipped
            + self.cancelled
            + self.running
            + self.finished
            + self.queued
    }

    /// Ordered distinct bar sections: waiting, failed, skipped, running, finished.
    fn segments(self) -> [(&'static str, u64, egui::Color32); 5] {
        [
            ("Waiting", self.waiting, STAGE_WAITING),
            ("Failed", self.failed, STAGE_FAILED),
            ("Skipped", self.skipped + self.cancelled, STAGE_SKIPPED),
            ("Running", self.running, super::theme::ACCENT),
            ("Finished", self.finished, STAGE_FINISHED),
        ]
    }
}

fn compute_stage_segment_rects(
    breakdown: StageBreakdown,
    bar_rect: egui::Rect,
) -> Vec<(&'static str, u64, egui::Color32, egui::Rect)> {
    let total = breakdown.total();
    if total == 0 || bar_rect.width() <= 0.0 || bar_rect.height() <= 0.0 {
        return Vec::new();
    }
    let segments = breakdown.segments();
    let active: Vec<(usize, &str, u64, egui::Color32)> = segments
        .into_iter()
        .enumerate()
        .filter_map(|(idx, (label, count, color))| (count > 0).then_some((idx, label, count, color)))
        .collect();
    if active.is_empty() {
        return Vec::new();
    }
    let colored_count: u64 = active.iter().map(|(_, _, c, _)| *c).sum();
    let total_width = bar_rect.width();
    let gap = if total_width >= 40.0 { 1.5 } else { 1.0 };
    let total_gaps = gap * (active.len().saturating_sub(1) as f32);
    let desired_fill = if breakdown.queued == 0 {
        total_width
    } else {
        ((colored_count as f64 / total as f64) * total_width as f64) as f32
    };
    let min_each = 3.0_f32;
    let fill_width = desired_fill
        .max((min_each * active.len() as f32) + total_gaps)
        .min(total_width);
    let usable = (fill_width - total_gaps).max(0.0);
    let clamped_min = min_each.min(usable / active.len() as f32);
    let extra = (usable - clamped_min * active.len() as f32).max(0.0);

    let mut out = Vec::with_capacity(active.len());
    let mut x = bar_rect.min.x;
    for (pos, (_, label, count, color)) in active.iter().enumerate() {
        let share = clamped_min + extra * (*count as f32 / colored_count as f32);
        let right = if pos + 1 == active.len() && breakdown.queued == 0 {
            bar_rect.max.x
        } else {
            (x + share).min(bar_rect.max.x)
        };
        if right > x {
            out.push((
                *label,
                *count,
                *color,
                egui::Rect::from_min_max(
                    egui::pos2(x, bar_rect.min.y),
                    egui::pos2(right, bar_rect.max.y),
                ),
            ));
        }
        x = right + gap;
    }
    out
}

fn segmented_progress_bar(
    ui: &mut egui::Ui,
    breakdown: StageBreakdown,
    width: f32,
    height: f32,
    message: &str,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(width.max(12.0), height), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, 2.0, STAGE_TRACK_BG);
        let inner = rect.shrink(1.0);
        for (_, _, color, seg_rect) in compute_stage_segment_rects(breakdown, inner) {
            painter.rect_filled(seg_rect, 0.0, color);
        }
        painter.rect_stroke(
            rect,
            2.0,
            egui::Stroke::new(1.0, STAGE_TRACK_BORDER),
            egui::StrokeKind::Inside,
        );
    }
    response.on_hover_ui(|ui| {
        if !message.is_empty() {
            ui.label(message);
            ui.separator();
        }
        for (label, count, color) in breakdown.segments() {
            if count == 0 {
                continue;
            }
            ui.horizontal(|ui| {
                let (dot_rect, _) =
                    ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().rect_filled(dot_rect, 1.5, color);
                if label == "Skipped" && breakdown.cancelled > 0 {
                    if breakdown.skipped == 0 {
                        ui.label(format!("Cancelled: {}", breakdown.cancelled));
                    } else {
                        ui.label(format!(
                            "Skipped: {} ({} cancelled)",
                            count, breakdown.cancelled
                        ));
                    }
                } else {
                    ui.label(format!("{label}: {count}"));
                }
            });
        }
        if breakdown.queued > 0 {
            ui.horizontal(|ui| {
                let (dot_rect, _) =
                    ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().rect_filled(dot_rect, 1.5, STAGE_TRACK_BORDER);
                ui.label(format!("Queued: {}", breakdown.queued));
            });
        }
    })
}

struct CachedDock {
    case: String,
    source: Option<String>,
    jobs_ptr: usize,
    jobs_len: usize,
    jobs_fp: u64,
    sources_ptr: usize,
    sources_len: usize,
    sources_fp: u64,
    with_details: bool,
    current_idx: Option<usize>,
    current_stages: StageBreakdown,
    active: usize,
    parent_count: usize,
    sorted_parents: Vec<usize>,
    parent_has_children: Vec<bool>,
    parent_stages: Vec<StageBreakdown>,
    visible_children: Vec<Vec<usize>>,
}

#[derive(Clone, Copy, Debug)]
struct LiveClock {
    backend_ms: u64,
    anchor_ms: u64,
    observed_at: Instant,
    is_parent: bool,
}

impl LiveClock {
    fn live_ms(self, now: Instant) -> u64 {
        let delta = now.saturating_duration_since(self.observed_at).as_millis() as u64;
        // Parent analysis job ticks continuously; child technique clocks cap drift
        // ahead of backend_ms at 3s so techniques waiting between scheduler batches
        // do not artificially inflate their elapsed time or ETA while idle.
        let capped_delta = if self.is_parent {
            delta
        } else {
            delta.min(3_000)
        };
        self.anchor_ms.saturating_add(capped_delta)
    }
}

#[derive(Clone, Copy, Debug)]
struct EtaSample {
    processed: u64,
    elapsed_ms: u64,
}

#[derive(Clone, Debug, Default)]
struct JobEtaTracker {
    samples: std::collections::VecDeque<EtaSample>,
    last_total: u64,
    regime_reset: bool,
    smoothed_eta_secs: Option<f64>,
    last_eta_at: Option<Instant>,
    last_rate_ms_per_item: Option<f64>,
}

impl JobEtaTracker {
    const MAX_SAMPLES: usize = 24;
    const WINDOW_MS: u64 = 30_000;

    fn observe(&mut self, processed: u64, total: u64, elapsed_ms: u64, now: Instant) {
        if total == 0 {
            return;
        }
        // If total expanded (e.g. derived-file Pass 2 added 49,881 new inputs on
        // top of Pass 1) or processed reset, start a fresh throughput window so
        // Pass 1's rate does not bias Pass 2's ETA.
        let total_expanded = self.last_total > 0 && total > self.last_total;
        let reset = self
            .samples
            .back()
            .is_some_and(|last| processed < last.processed || elapsed_ms < last.elapsed_ms);
        if total_expanded || reset {
            self.samples.clear();
            self.smoothed_eta_secs = None;
            self.last_eta_at = None;
            self.last_rate_ms_per_item = None;
            if total_expanded {
                self.regime_reset = true;
            }
        }
        self.last_total = total;

        let should_push = match self.samples.back() {
            None => processed > 0 || elapsed_ms > 0,
            Some(last) => processed > last.processed && elapsed_ms > last.elapsed_ms,
        };
        if !should_push {
            return;
        }
        self.samples.push_back(EtaSample {
            processed,
            elapsed_ms,
        });
        while self.samples.len() > Self::MAX_SAMPLES {
            self.samples.pop_front();
        }
        while self.samples.len() > 2
            && self
                .samples
                .front()
                .is_some_and(|first| elapsed_ms.saturating_sub(first.elapsed_ms) > Self::WINDOW_MS)
        {
            self.samples.pop_front();
        }

        if processed >= total {
            self.smoothed_eta_secs = None;
            self.last_eta_at = None;
            return;
        }
        let remaining = total - processed;
        let min_window_items = if total <= 100 { 2 } else { 8 };
        let window_rate = self.samples.front().and_then(|first| {
            let dp = processed.saturating_sub(first.processed);
            let dt = elapsed_ms.saturating_sub(first.elapsed_ms);
            if dp >= min_window_items && dt >= 2_000 {
                Some(dt as f64 / dp as f64)
            } else {
                None
            }
        });
        let cum_rate = if !self.regime_reset && processed >= 4 && elapsed_ms >= 2_000 {
            Some(elapsed_ms as f64 / processed as f64)
        } else {
            None
        };
        let blended_ms_per_item = match (window_rate, cum_rate) {
            (Some(w), Some(c)) => Some(0.75 * w + 0.25 * c),
            (Some(w), None) => Some(w),
            (None, Some(c)) => Some(c),
            (None, None) => None,
        };
        if let Some(rate) = blended_ms_per_item {
            self.last_rate_ms_per_item = Some(rate);
            let raw_eta_secs = (rate * remaining as f64 / 1_000.0).max(1.0);
            let next_eta = match self.smoothed_eta_secs {
                Some(prev) => 0.35 * raw_eta_secs + 0.65 * prev,
                None => raw_eta_secs,
            };
            self.smoothed_eta_secs = Some(next_eta);
            self.last_eta_at = Some(now);
        }
    }

    fn eta_seconds(&self, processed: u64, total: u64, now: Instant) -> Option<u64> {
        if processed == 0 || processed >= total {
            return None;
        }
        let base = self.smoothed_eta_secs?;
        let since = self
            .last_eta_at
            .map_or(0.0, |t| now.saturating_duration_since(t).as_secs_f64());
        // Count down smoothly while in flight, clamping at 1s so it never shows 0s
        // before completion; if an item takes much longer than expected (>3x the
        // per-item rate), gently expand instead of sticking at 1s forever.
        let expected_item_secs = self
            .last_rate_ms_per_item
            .map_or(5.0, |ms| (ms / 1_000.0).max(1.0));
        let adjusted = if since <= expected_item_secs * 3.0 {
            (base - since).max(1.0)
        } else {
            (base + (since - expected_item_secs * 3.0) * 0.5).max(1.0)
        };
        Some(adjusted.round().max(1.0) as u64)
    }
}

#[derive(Default)]
pub(super) struct ProgressView {
    pub(super) open: bool,
    serial: u64,
    request: Option<Request>,
    loading: bool,
    refreshed: Option<Instant>,
    data: Option<Snapshot>,
    error: Option<String>,
    history: bool,
    jobs_tab: bool,
    page: usize,
    dock_cache: Option<CachedDock>,
    coverage_cache: Option<CachedCoverage>,
    live_clocks: HashMap<String, LiveClock>,
    eta_trackers: HashMap<String, JobEtaTracker>,
}

pub(super) enum DockAction {
    Command(super::Command),
    DeleteSource {
        case_id: String,
        source_id: String,
        name: String,
    },
}

fn jobs_dock_fingerprint(case: &str, jobs: &[JobRecord]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    jobs.len().hash(&mut h);
    for (idx, j) in jobs.iter().enumerate() {
        if j.case_id == case {
            idx.hash(&mut h);
            j.id.hash(&mut h);
            j.data_source_id.hash(&mut h);
            j.parent_job_id.hash(&mut h);
            j.status.hash(&mut h);
            j.phase.hash(&mut h);
            j.processed.hash(&mut h);
            j.total.hash(&mut h);
            j.message.hash(&mut h);
        }
    }
    h.finish()
}

fn sources_dock_fingerprint(case: &str, sources: &[DataSourceRecord]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    sources.len().hash(&mut h);
    for (idx, s) in sources.iter().enumerate() {
        if s.case_id == case {
            idx.hash(&mut h);
            s.id.hash(&mut h);
            s.kind.hash(&mut h);
            s.status.hash(&mut h);
        }
    }
    h.finish()
}

fn latest_coverage_fingerprint(case: &str, source_id: &str, latest: &[JobRecord]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    latest.len().hash(&mut h);
    for j in latest {
        if j.case_id == case && j.data_source_id == source_id && j.parent_job_id.is_some() {
            j.technique_id.hash(&mut h);
            j.technique_version.hash(&mut h);
            j.status.hash(&mut h);
        }
    }
    h.finish()
}

fn job_priority(j: &JobRecord) -> u8 {
    match j.status.as_str() {
        "running" => 0,
        "queued" => 1,
        _ => 2,
    }
}

fn child_priority(j: &JobRecord) -> u8 {
    match j.status.as_str() {
        "running" => 0,
        "queued" => 1,
        "failed" => 2,
        "complete" => 3,
        _ => 4,
    }
}

fn skipped_group_label(jobs: &[JobRecord], indices: &[usize]) -> String {
    let total = indices.len();
    let cancelled = indices
        .iter()
        .filter(|&&idx| jobs[idx].status == "cancelled")
        .count();
    if cancelled == 0 {
        format!("Skipped ({total})")
    } else if cancelled == total {
        format!("Cancelled ({total})")
    } else {
        format!("Skipped ({total}, {cancelled} cancelled)")
    }
}

fn format_elapsed_seconds(total_secs: u64) -> String {
    let hours = total_secs / 3600;
    let minutes = (total_secs % 3600) / 60;
    let seconds = total_secs % 60;
    if hours > 0 {
        format!("{hours}h {minutes:02}m {seconds:02}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds:02}s")
    } else {
        format!("{seconds}s")
    }
}

fn job_elapsed_seconds(job: &JobRecord, now_utc: chrono::DateTime<chrono::Utc>) -> Option<u64> {
    if job.elapsed_ms > 0 {
        return Some(job.elapsed_ms / 1_000);
    }
    let start_str = job
        .started_at
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&job.created_at);
    let start = chrono::DateTime::parse_from_rfc3339(start_str)
        .ok()?
        .with_timezone(&chrono::Utc);
    let end = if matches!(job.status.as_str(), "running" | "queued") {
        now_utc
    } else {
        job.completed_at
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .unwrap_or(now_utc)
    };
    let delta = end.signed_duration_since(start).num_seconds();
    Some(delta.max(0) as u64)
}

fn build_dock_cache(
    case: &str,
    source: Option<&str>,
    sources: &[DataSourceRecord],
    jobs: &[JobRecord],
    jobs_fp: u64,
    sources_fp: u64,
    with_details: bool,
) -> CachedDock {
    let source_ids = (source.is_none() && sources.len() >= 64 && jobs.len() >= 64).then(|| {
        sources
            .iter()
            .filter(|s| s.case_id == case)
            .map(|s| s.id.as_str())
            .collect::<HashSet<_>>()
    });
    let selected_present = std::cell::OnceCell::new();
    let in_case = |id: &str| sources.iter().any(|s| s.case_id == case && s.id == id);

    let mut active = 0usize;
    let mut parent_count = 0usize;
    let mut current_idx = None;
    let mut current_prio = u8::MAX;
    let mut sorted_parents = Vec::new();

    for (idx, j) in jobs.iter().enumerate() {
        if j.case_id != case || j.parent_job_id.is_some() {
            continue;
        }
        let allowed = match source {
            Some(id) => id == j.data_source_id && *selected_present.get_or_init(|| in_case(id)),
            None => source_ids.as_ref().map_or_else(
                || in_case(&j.data_source_id),
                |ids| ids.contains(j.data_source_id.as_str()),
            ),
        };
        if !allowed {
            continue;
        }
        parent_count += 1;
        let prio = job_priority(j);
        if prio < 2 {
            active += 1;
        }
        if prio < current_prio {
            current_prio = prio;
            current_idx = Some(idx);
        }
        if with_details {
            sorted_parents.push(idx);
        }
    }

    let mut current_stages = StageBreakdown::default();
    if let Some(c_idx) = current_idx {
        let cur = &jobs[c_idx];
        for j in jobs {
            if j.case_id == case
                && j.data_source_id == cur.data_source_id
                && j.parent_job_id.as_deref() == Some(cur.id.as_str())
            {
                current_stages.record(j);
            }
        }
    }

    let mut parent_has_children = Vec::new();
    let mut parent_stages = Vec::new();
    let mut visible_children = Vec::new();
    if with_details && !sorted_parents.is_empty() {
        sorted_parents.sort_by_key(|&idx| job_priority(&jobs[idx]));
        let visible = active.max(1).min(sorted_parents.len());
        let mut by_parent: HashMap<(&str, &str), Vec<usize>> =
            HashMap::with_capacity(sorted_parents.len());
        for &p_idx in &sorted_parents[..visible] {
            let p = &jobs[p_idx];
            by_parent
                .entry((p.data_source_id.as_str(), p.id.as_str()))
                .or_default();
        }
        let mut has_child_keys: HashSet<(&str, &str)> = HashSet::new();
        let mut stages_by_parent: HashMap<(&str, &str), StageBreakdown> = HashMap::new();
        for (idx, j) in jobs.iter().enumerate() {
            if j.case_id == case
                && let Some(parent_id) = j.parent_job_id.as_deref()
            {
                let key = (j.data_source_id.as_str(), parent_id);
                has_child_keys.insert(key);
                stages_by_parent.entry(key).or_default().record(j);
                if let Some(list) = by_parent.get_mut(&key) {
                    list.push(idx);
                }
            }
        }
        for list in by_parent.values_mut() {
            list.sort_by_key(|&idx| child_priority(&jobs[idx]));
        }
        parent_has_children = sorted_parents
            .iter()
            .map(|&p_idx| {
                let p = &jobs[p_idx];
                has_child_keys.contains(&(p.data_source_id.as_str(), p.id.as_str()))
            })
            .collect();
        parent_stages = sorted_parents
            .iter()
            .map(|&p_idx| {
                let p = &jobs[p_idx];
                stages_by_parent
                    .get(&(p.data_source_id.as_str(), p.id.as_str()))
                    .copied()
                    .unwrap_or_default()
            })
            .collect();
        visible_children = sorted_parents[..visible]
            .iter()
            .map(|&p_idx| {
                let p = &jobs[p_idx];
                by_parent
                    .get(&(p.data_source_id.as_str(), p.id.as_str()))
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
    }

    CachedDock {
        case: case.to_owned(),
        source: source.map(str::to_owned),
        jobs_ptr: jobs.as_ptr() as usize,
        jobs_len: jobs.len(),
        jobs_fp,
        sources_ptr: sources.as_ptr() as usize,
        sources_len: sources.len(),
        sources_fp,
        with_details,
        current_idx,
        current_stages,
        active,
        parent_count,
        sorted_parents,
        parent_has_children,
        parent_stages,
        visible_children,
    }
}

fn build_technique_map<'a>(techniques: &'a [TechniqueSummary]) -> HashMap<&'a str, &'a str> {
    let mut map = HashMap::with_capacity(techniques.len());
    for t in techniques {
        map.entry(t.id.as_str()).or_insert(t.name.as_str());
    }
    map
}

fn build_source_map<'a>(sources: &'a [DataSourceRecord]) -> HashMap<&'a str, &'a str> {
    let mut map = HashMap::with_capacity(sources.len());
    for s in sources {
        map.entry(s.id.as_str()).or_insert(s.name.as_str());
    }
    map
}

fn progress_counts(processed: u64, total: Option<u64>) -> (f32, String) {
    use std::fmt::Write;
    let Some(n) = total.filter(|&n| n > 0) else {
        let mut text = String::with_capacity(30);
        write!(text, "{processed} processed").unwrap();
        return (0., text);
    };
    // Rounding 999/1000 to 100% would imply the last unit was processed.
    let percent = u128::from(processed.min(n)) * 100 / u128::from(n);
    let fraction = (processed.min(n) as f64 / n as f64) as f32;
    // Two 20-digit counts, separators and at most four bytes for 100%.
    let mut text = String::with_capacity(55);
    write!(text, "{processed} / {n}   ·   {percent}%").unwrap();
    (fraction, text)
}

fn format_byte_count(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let value = bytes as f64;
    if value >= TIB {
        format!("{:.2} TiB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn is_waiting_job(job: &JobRecord) -> bool {
    job.status == "running"
        && (matches!(job.phase.as_str(), "waiting-upstream" | "waiting-heavy-io")
            || job
                .message
                .to_ascii_lowercase()
                .contains("waiting for selected"))
}

fn display_job_status(job: &JobRecord) -> &str {
    if is_waiting_job(job) {
        "waiting"
    } else {
        display_status(&job.status, &job.phase)
    }
}

fn job_eta_seconds(job: &JobRecord, now: chrono::DateTime<chrono::Utc>) -> Option<u64> {
    job_eta_seconds_with_elapsed(job, None, now)
}

fn job_eta_seconds_with_elapsed(
    job: &JobRecord,
    live_elapsed_ms: Option<u64>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<u64> {
    job_eta_seconds_with_stages(job, StageBreakdown::default(), live_elapsed_ms, now)
}

fn job_eta_seconds_with_stages(
    job: &JobRecord,
    stages: StageBreakdown,
    live_elapsed_ms: Option<u64>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<u64> {
    if job.status != "running" || is_waiting_job(job) {
        return None;
    }
    let (processed, total) = effective_job_counts(job, stages);
    let total = total.filter(|&t| t > 0)?;
    if processed == 0 || processed >= total {
        return None;
    }
    // Avoid wild ETA extrapolations from the first 1-3 items when hundreds/thousands
    // remain (especially right after a priority bucket starts feeding a technique).
    if total > 16 && processed < 4 {
        return None;
    }
    let remaining = total - processed;
    let active_ms = live_elapsed_ms.unwrap_or(job.elapsed_ms);
    if active_ms >= 1_000 {
        let eta_ms = (u128::from(active_ms) * u128::from(remaining)
            + u128::from(processed) / 2)
            / u128::from(processed);
        let eta_secs = (eta_ms + 500) / 1_000;
        return Some(u64::try_from(eta_secs.max(1)).unwrap_or(u64::MAX));
    }
    let elapsed = job_elapsed_seconds(job, now)?;
    if elapsed < 2 {
        return None;
    }
    let eta = (u128::from(elapsed) * u128::from(remaining) + u128::from(processed) / 2)
        / u128::from(processed);
    Some(u64::try_from(eta.max(1)).unwrap_or(u64::MAX))
}

fn effective_job_counts(job: &JobRecord, stages: StageBreakdown) -> (u64, Option<u64>) {
    let stage_total = stages.total();
    if stage_total > 0 && job.phase != "extracting-image" {
        let total = job
            .total
            .filter(|&n| n > 0)
            .map(|n| n.max(stage_total))
            .or(Some(stage_total));
        let processed = job.processed.max(stages.done());
        return (processed, total);
    }
    (job.processed, job.total)
}

fn waiting_display_message(job: &JobRecord) -> Cow<'_, str> {
    if job.phase == "waiting-heavy-io" {
        return Cow::Borrowed("Waiting for heavy I/O slot");
    }
    let lower = job.message.to_ascii_lowercase();
    if lower.contains("waiting for selected producer/classification closure")
        || lower.contains("waiting for selected derived producers")
    {
        if job.processed == 0 {
            return Cow::Borrowed(
                "No initial matches; waiting for extractors/carvers to finish",
            );
        }
        return Cow::Owned(format!(
            "Initial {} done; waiting for extractors/carvers to finish",
            crate::count_label(job.processed, "file")
        ));
    }
    Cow::Borrowed(job.message.as_str())
}

fn job_progress_display(job: &JobRecord) -> (f32, String) {
    job_progress_display_with_stages(job, StageBreakdown::default())
}

fn job_progress_display_with_stages(job: &JobRecord, stages: StageBreakdown) -> (f32, String) {
    if job.phase == "extracting-image"
        && let Some(total) = job.total.filter(|&n| n > 0)
    {
        let clamped = job.processed.min(total);
        let percent = u128::from(clamped) * 100 / u128::from(total);
        let fraction = (clamped as f64 / total as f64) as f32;
        return (
            fraction,
            format!(
                "{} / {}   ·   {percent}%",
                format_byte_count(clamped),
                format_byte_count(total)
            ),
        );
    }
    let (processed, total) = effective_job_counts(job, stages);
    if total.is_none() && processed == 0 && matches!(job.status.as_str(), "queued" | "running") {
        let label = match job.phase.as_str() {
            "preparing-image" => "preparing",
            "extracting-image" => "extracting",
            "cataloging" => "cataloging",
            "importing" => "importing",
            other if !other.is_empty() => other,
            _ => "working",
        };
        return (0., label.to_owned());
    }
    progress_counts(processed, total)
}

fn format_duration_ms(ms: u64) -> String {
    if ms < 100 {
        return format!("{ms}ms");
    }
    if ms < 10_000 {
        return format!("{:.1}s", ms as f64 / 1_000.0);
    }
    let total_secs = ms / 1_000;
    if total_secs < 60 {
        return format!("{total_secs}s");
    }
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    if mins < 60 {
        return format!("{mins}m {secs:02}s");
    }
    let hours = mins / 60;
    let rem_mins = mins % 60;
    format!("{hours}h {rem_mins:02}m {secs:02}s")
}

fn effective_elapsed_ms(
    elapsed_ms: u64,
    started_at: Option<&str>,
    completed_at: Option<&str>,
) -> Option<u64> {
    if elapsed_ms > 0 {
        return Some(elapsed_ms);
    }
    let (Some(start), Some(end)) = (started_at, completed_at) else {
        return None;
    };
    let s = chrono::DateTime::parse_from_rfc3339(start).ok()?;
    let e = chrono::DateTime::parse_from_rfc3339(end).ok()?;
    let diff = (e - s).num_milliseconds();
    (diff > 0).then_some(diff as u64)
}

fn display_status<'a>(status: &'a str, phase: &str) -> &'a str {
    if status == "running" {
        match phase {
            "resuming" => "resuming",
            "paused" => "paused",
            _ => status,
        }
    } else {
        status
    }
}

fn live_elapsed_ms_for(
    live_clocks: &HashMap<String, LiveClock>,
    job: &JobRecord,
    run: Option<&ModuleRunRecord>,
    now_inst: Instant,
) -> Option<u64> {
    if let Some(clock) = live_clocks.get(&job.id) {
        return Some(clock.live_ms(now_inst));
    }
    effective_elapsed_ms(
        run.map_or(0, |r| r.elapsed_ms).max(job.elapsed_ms),
        job.started_at
            .as_deref()
            .or_else(|| run.and_then(|r| r.started_at.as_deref())),
        job.completed_at
            .as_deref()
            .or_else(|| run.and_then(|r| r.completed_at.as_deref())),
    )
}

impl ProgressView {
    pub(super) fn clear(&mut self) {
        let live_clocks = std::mem::take(&mut self.live_clocks);
        let eta_trackers = std::mem::take(&mut self.eta_trackers);
        *self = Self {
            serial: self.serial,
            live_clocks,
            eta_trackers,
            ..Self::default()
        };
    }

    fn eta_for_job(
        &self,
        job: &JobRecord,
        stages: StageBreakdown,
        live_elapsed_ms: Option<u64>,
        now_inst: Instant,
        now_utc: chrono::DateTime<chrono::Utc>,
    ) -> Option<u64> {
        if job.status != "running" || is_waiting_job(job) {
            return None;
        }
        let (processed, total) = effective_job_counts(job, stages);
        let total = total.filter(|&t| t > 0)?;
        if let Some(tracker) = self.eta_trackers.get(&job.id)
            && let Some(secs) = tracker.eta_seconds(processed, total, now_inst)
        {
            return Some(secs);
        }
        job_eta_seconds_with_stages(job, stages, live_elapsed_ms, now_utc)
    }

    fn sync_live_clocks(
        &mut self,
        case: &str,
        jobs: &[JobRecord],
        now_inst: Instant,
        now_utc: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        let mut active_ids: HashSet<&str> = HashSet::new();
        let mut any_ticking = false;
        for job in jobs {
            if job.case_id != case {
                continue;
            }
            let run_ms = self
                .data
                .as_ref()
                .and_then(|s| s.run_for(&job.id))
                .map_or(0, |r| r.elapsed_ms);
            let raw_ms = run_ms.max(job.elapsed_ms);
            let is_parent = job.parent_job_id.is_none();
            let actively_ticking = job.status == "running"
                && job.phase != "paused"
                && !is_waiting_job(job)
                && (is_parent || raw_ms > 0 || job.processed > 0);
            if actively_ticking {
                active_ids.insert(job.id.as_str());
                any_ticking = true;
                if let Some(entry) = self.live_clocks.get_mut(&job.id) {
                    if entry.backend_ms != raw_ms {
                        let prev_live = entry.live_ms(now_inst);
                        if raw_ms < entry.backend_ms {
                            // Job restarted/reset.
                            entry.anchor_ms = raw_ms;
                        } else {
                            // Stay smoothly monotonic across 2s SQLite polls without backward flicker.
                            entry.anchor_ms =
                                raw_ms.max(prev_live.min(raw_ms.saturating_add(1_500)));
                        }
                        entry.backend_ms = raw_ms;
                        entry.observed_at = now_inst;
                    }
                } else {
                    let seed_ms = if raw_ms > 0 {
                        raw_ms
                    } else if is_parent {
                        job_elapsed_seconds(job, now_utc)
                            .unwrap_or(0)
                            .saturating_mul(1_000)
                    } else {
                        0
                    };
                    self.live_clocks.insert(
                        job.id.clone(),
                        LiveClock {
                            backend_ms: raw_ms,
                            anchor_ms: seed_ms,
                            observed_at: now_inst,
                            is_parent,
                        },
                    );
                }
                if !is_parent
                    && let Some(total) = job.total.filter(|&t| t > 0)
                    && raw_ms > 0
                {
                    self.eta_trackers
                        .entry(job.id.clone())
                        .or_default()
                        .observe(job.processed, total, raw_ms, now_inst);
                }
            }
        }
        self.live_clocks
            .retain(|id, _| active_ids.contains(id.as_str()));
        self.eta_trackers
            .retain(|id, _| active_ids.contains(id.as_str()));
        any_ticking
    }

    fn begin(&mut self, case: &str, source: Option<&str>) -> Request {
        self.serial = self
            .serial
            .checked_add(1)
            .expect("progress request counter exhausted");
        let request = Request {
            case: case.to_owned(),
            source: source.map(str::to_owned),
            serial: self.serial,
        };
        self.request = Some(request.clone());
        self.loading = true;
        self.error = None;
        request
    }

    pub(super) fn apply(&mut self, request: Request, result: super::Result<Snapshot>) {
        if !self.loading || self.request.as_ref() != Some(&request) {
            return;
        }
        self.loading = false;
        self.refreshed = Some(Instant::now());
        match result {
            Ok(snapshot) => {
                // An ingest-only case has jobs but no technique runs. Open the
                // populated tab once; subsequent refreshes respect the user's tab.
                if self.data.is_none()
                    && snapshot.records.runs.is_empty()
                    && !snapshot.records.jobs.is_empty()
                {
                    self.jobs_tab = true;
                    self.page = 0;
                }
                self.data = Some(snapshot);
            }
            Err(message) => {
                self.data = None;
                self.error = Some(message);
            }
        }
    }

    fn cached_coverage_caption(
        &mut self,
        case: &str,
        source_id: &str,
        sources: &[DataSourceRecord],
        techniques: &[TechniqueSummary],
        latest: &[JobRecord],
    ) -> Option<&str> {
        let latest_fp = latest_coverage_fingerprint(case, source_id, latest);
        let hit = self.coverage_cache.as_ref().is_some_and(|c| {
            c.case == case
                && c.source_id == source_id
                && c.sources_ptr == sources.as_ptr() as usize
                && c.sources_len == sources.len()
                && c.techniques_ptr == techniques.as_ptr() as usize
                && c.techniques_len == techniques.len()
                && c.latest_ptr == latest.as_ptr() as usize
                && c.latest_len == latest.len()
                && c.latest_fp == latest_fp
        });
        if !hit {
            let caption = sources
                .iter()
                .find(|s| s.case_id == case && s.id == source_id)
                .and_then(|s| {
                    let coverage = super::coverage::SourceCoverage::new(s, techniques, latest);
                    (coverage.total > 0).then(|| coverage.caption())
                });
            self.coverage_cache = Some(CachedCoverage {
                case: case.to_owned(),
                source_id: source_id.to_owned(),
                sources_ptr: sources.as_ptr() as usize,
                sources_len: sources.len(),
                techniques_ptr: techniques.as_ptr() as usize,
                techniques_len: techniques.len(),
                latest_ptr: latest.as_ptr() as usize,
                latest_len: latest.len(),
                latest_fp,
                caption,
            });
        }
        self.coverage_cache
            .as_ref()
            .and_then(|c| c.caption.as_deref())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn dock(
        &mut self,
        ui: &mut egui::Ui,
        case: &str,
        source: Option<&str>,
        sources: &[DataSourceRecord],
        techniques: &[TechniqueSummary],
        jobs: &[JobRecord],
        latest: Option<&[JobRecord]>,
        enabled: bool,
        can_retry: bool,
        can_delete_source: bool,
    ) -> (Option<Request>, Option<DockAction>) {
        let jobs_fp = jobs_dock_fingerprint(case, jobs);
        let sources_fp = sources_dock_fingerprint(case, sources);
        let need_rebuild = self.dock_cache.as_ref().is_none_or(|c| {
            c.case != case
                || c.source.as_deref() != source
                || c.jobs_ptr != jobs.as_ptr() as usize
                || c.jobs_len != jobs.len()
                || c.jobs_fp != jobs_fp
                || c.sources_ptr != sources.as_ptr() as usize
                || c.sources_len != sources.len()
                || c.sources_fp != sources_fp
                || (self.open && !c.with_details)
        });
        if need_rebuild {
            self.dock_cache = Some(build_dock_cache(
                case, source, sources, jobs, jobs_fp, sources_fp, self.open,
            ));
        }
        let (current_idx, current_stages, active, parent_count) = {
            let cache = self.dock_cache.as_ref().expect("dock cache populated");
            (
                cache.current_idx,
                cache.current_stages,
                cache.active,
                cache.parent_count,
            )
        };
        let now_inst = Instant::now();
        let now_utc = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
        if self.sync_live_clocks(case, jobs, now_inst, now_utc) {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        let Some(current_idx) = current_idx else {
            self.clear();
            return (None, None);
        };
        let current = &jobs[current_idx];
        let mut action = None;
        let mut request = None;
        egui::Panel::bottom("analysis-summary")
            .exact_size(32.)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(super::theme::SUBTLE)
                    .inner_margin(egui::Margin::symmetric(10, 0)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    if ui
                        .button(if self.open { "Hide details" } else { "Details" })
                        .clicked()
                    {
                        if self.open {
                            self.clear();
                        } else {
                            self.open = true;
                        }
                    }
                    ui.strong("Current run")
                        .on_hover_text("Progress for this plan only, not the entire source.");
                    let color = match current.status.as_str() {
                        "failed" => ui.visuals().error_fg_color,
                        "cancelled" | "skipped" => super::theme::MUTED,
                        "complete" => egui::Color32::from_rgb(114, 189, 145),
                        _ => super::theme::ACCENT,
                    };
                    ui.colored_label(color, display_status(&current.status, &current.phase));
                    if active > 1 {
                        ui.small(format!("{active} active"));
                    }
                    let current_live_ms =
                        live_elapsed_ms_for(&self.live_clocks, current, None, now_inst);
                    let current_secs = current_live_ms
                        .map(|ms| ms / 1_000)
                        .or_else(|| job_elapsed_seconds(current, now_utc));
                    if let Some(secs) = current_secs {
                        let elapsed = if let Some(ms) = current_live_ms.filter(|&m| m < 10_000) {
                            format_duration_ms(ms)
                        } else {
                            format_elapsed_seconds(secs)
                        };
                        let is_live = matches!(current.status.as_str(), "running" | "queued");
                        if is_live {
                            ui.ctx().request_repaint_after(Duration::from_secs(1));
                        }
                        let timer_text = if is_live {
                            if let Some(eta) = self.eta_for_job(
                                current,
                                current_stages,
                                current_live_ms,
                                now_inst,
                                now_utc,
                            ) {
                                format!(
                                    "Elapsed {elapsed} · ETA {}",
                                    format_elapsed_seconds(eta)
                                )
                            } else {
                                format!("Elapsed {elapsed}")
                            }
                        } else {
                            elapsed
                        };
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(timer_text)
                                    .size(12.)
                                    .color(super::theme::SECONDARY),
                            )
                            .truncate(),
                        )
                        .on_hover_text("Active elapsed runtime (preserved across app restarts)");
                    }
                    if ui.available_width() > 570. {
                        let name = source_label(sources, &current.data_source_id);
                        ui.add_sized([190., 20.], egui::Label::new(single_line(name)).truncate())
                            .on_hover_ui(|ui| {
                                ui.label(name);
                            });
                    }
                    let (_, eff_total) = effective_job_counts(current, current_stages);
                    let total = eff_total.filter(|&n| n > 0);
                    let (fraction, text) =
                        job_progress_display_with_stages(current, current_stages);
                    if total.is_none() && active > 0 {
                        ui.spinner();
                    }
                    let counts = ui.painter().layout_no_wrap(
                        text.clone(),
                        egui::FontId::proportional(12.),
                        ui.visuals().text_color(),
                    );
                    let width =
                        ui.available_width() - counts.size().x - ui.spacing().item_spacing.x - 2.;
                    let message = current.error.as_ref().unwrap_or(&current.message);
                    // Missing totals have no meaningful percentage. Avoid a misleading
                    // empty bar on a completed job; use the space for its status instead.
                    let has_stage_bar = current_stages.total() > 0;
                    let toggled = if width >= 48. {
                        if has_stage_bar || total.is_some() {
                            let show_msg = active > 0 && !message.is_empty() && width >= 300.;
                            let mut clicked = false;
                            let bar_width = if show_msg {
                                let msg_w = (width * 0.36).min(260.);
                                let msg_resp = ui
                                    .add_sized(
                                        [msg_w, 20.],
                                        egui::Label::new(
                                            egui::RichText::new(single_line(message)).small(),
                                        )
                                        .truncate(),
                                    )
                                    .interact(egui::Sense::click())
                                    .on_hover_ui(|ui| {
                                        ui.label(message);
                                    });
                                clicked |= msg_resp.clicked();
                                (width - msg_w - ui.spacing().item_spacing.x).max(48.)
                            } else {
                                width
                            };
                            let bar_resp = if has_stage_bar {
                                segmented_progress_bar(ui, current_stages, bar_width, 11., message)
                            } else {
                                ui.add(
                                    egui::ProgressBar::new(fraction)
                                        .corner_radius(0)
                                        .desired_width(bar_width)
                                        .desired_height(9.)
                                        .fill(color),
                                )
                                .interact(egui::Sense::click())
                                .on_hover_ui(|ui| {
                                    ui.label(message);
                                })
                            };
                            clicked || bar_resp.clicked()
                        } else {
                            ui.add_sized(
                                [width, 20.],
                                egui::Label::new(egui::RichText::new(single_line(message)).small())
                                    .truncate(),
                            )
                            .interact(egui::Sense::click())
                            .on_hover_ui(|ui| {
                                ui.label(message);
                            })
                            .clicked()
                        }
                    } else {
                        false
                    };
                    ui.add(egui::Label::new(egui::RichText::new(&text).size(12.)).truncate())
                        .on_hover_ui(|ui| {
                            ui.label(&text);
                        });
                    if toggled {
                        if self.open {
                            self.clear();
                        } else {
                            self.open = true;
                        }
                    }
                });
            });
        if self.open {
            if self.dock_cache.as_ref().is_none_or(|c| !c.with_details) {
                self.dock_cache = Some(build_dock_cache(
                    case, source, sources, jobs, jobs_fp, sources_fp, true,
                ));
            }
            let dock_cache = self
                .dock_cache
                .take()
                .expect("dock cache populated for details");
            let mut details = |ui: &mut egui::Ui| {
                let visible = active.max(1).min(dock_cache.sorted_parents.len());
                let previous = parent_count.saturating_sub(visible);
                ui.spacing_mut().item_spacing.y = 3.;
                let header = ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.history, false, "Current");
                    let label: Cow<'_, str> = if previous == 0 {
                        Cow::Borrowed("History")
                    } else {
                        Cow::Owned(format!("History ({previous})"))
                    };
                    ui.selectable_value(&mut self.history, true, label.as_ref())
                        .on_hover_text(
                            "Previous attempts and all recorded jobs and technique runs",
                        );
                    if !self.history
                        && visible == 1
                        && let Some(latest) = latest
                        && let Some(caption) = self.cached_coverage_caption(
                            case,
                            &current.data_source_id,
                            sources,
                            techniques,
                            latest,
                        )
                    {
                        ui.separator();
                        ui.add(egui::Label::new(caption).truncate())
                            .on_hover_ui(|ui| {
                                ui.label(caption);
                            });
                    }
                    // Only Current needs the child scan, including on a tab change.
                    let single = !self.history && visible == 1;
                    let standalone = single && !dock_cache.parent_has_children[0];
                    if single && !standalone {
                        ui.separator();
                        ui.add(egui::Label::new(single_line(&current.message)).truncate())
                            .on_hover_ui(|ui| {
                                ui.label(&current.message);
                            });
                    }
                    standalone
                });
                let standalone = header.inner;
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt((
                        "analysis-dock-scroll",
                        case,
                        source,
                        self.history,
                        &current.id,
                    ))
                    .min_scrolled_height(36.)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let visible_children_count: usize = if self.history {
                            0
                        } else {
                            dock_cache.visible_children.iter().map(Vec::len).sum()
                        };
                        let total_rows = if self.history {
                            dock_cache.sorted_parents.len().saturating_sub(visible)
                        } else {
                            visible + visible_children_count
                        };
                        let src_map = (total_rows > 8).then(|| build_source_map(sources));
                        let tech_map =
                            (visible_children_count > 8).then(|| build_technique_map(techniques));
                        let mut attempt = |ui: &mut egui::Ui,
                                           job: &JobRecord,
                                           analysis: bool,
                                           stages: StageBreakdown| {
                            let show_details = standalone;
                            let error_id = ui.scope_id().with(("attempt-error", &job.id));
                            let mut expanded =
                                ui.data(|d| d.get_temp::<bool>(error_id).unwrap_or(false));
                            ui.horizontal_wrapped(|ui| {
                                let name = source_label_indexed(
                                    sources,
                                    src_map.as_ref(),
                                    &job.data_source_id,
                                );
                                let width = (ui.available_width() * 0.36).min(320.);
                                let label = egui::Label::new(
                                    egui::RichText::new(single_line(name)).strong(),
                                )
                                .truncate();
                                if show_details {
                                    ui.add(label).on_hover_ui(|ui| {
                                        ui.label(name);
                                    });
                                } else {
                                    ui.add_sized([width, 20.], label).on_hover_ui(|ui| {
                                        ui.label(name);
                                    });
                                }
                                if self.history || visible > 1 || show_details {
                                    ui.label(display_status(&job.status, &job.phase));
                                    let (frac, text) =
                                        job_progress_display_with_stages(job, stages);
                                    if stages.total() > 0 {
                                        segmented_progress_bar(
                                            ui,
                                            stages,
                                            130.,
                                            9.,
                                            job.error.as_deref().unwrap_or(&job.message),
                                        );
                                    } else if matches!(job.status.as_str(), "running")
                                        && job.total.is_some_and(|n| n > 0)
                                    {
                                        ui.add(
                                            egui::ProgressBar::new(frac)
                                                .corner_radius(0)
                                                .desired_width(110.)
                                                .desired_height(7.)
                                                .fill(super::theme::ACCENT),
                                        );
                                    }
                                    ui.label(text);
                                }
                                {
                                    let is_live =
                                        matches!(job.status.as_str(), "running" | "queued");
                                    let job_live_ms = live_elapsed_ms_for(
                                        &self.live_clocks,
                                        job,
                                        None,
                                        now_inst,
                                    );
                                    if let Some(ms) = job_live_ms {
                                        ui.label(
                                            egui::RichText::new(format_duration_ms(ms))
                                                .small()
                                                .color(super::theme::SECONDARY),
                                        );
                                        if is_live
                                            && let Some(eta) = job_eta_seconds_with_stages(
                                                job,
                                                stages,
                                                Some(ms),
                                                now_utc,
                                            )
                                        {
                                            ui.weak(format!(
                                                "ETA {}",
                                                format_elapsed_seconds(eta)
                                            ));
                                        }
                                    } else if let Some(secs) = job_elapsed_seconds(job, now_utc) {
                                        let elapsed = format_elapsed_seconds(secs);
                                        let label = if is_live {
                                            if let Some(eta) = job_eta_seconds_with_stages(
                                                job,
                                                stages,
                                                None,
                                                now_utc,
                                            ) {
                                                format!(
                                                    "Elapsed {elapsed} · ETA {}",
                                                    format_elapsed_seconds(eta)
                                                )
                                            } else {
                                                format!("Elapsed {elapsed}")
                                            }
                                        } else {
                                            format!("Duration {elapsed}")
                                        };
                                        ui.weak(label);
                                    }
                                }
                                if analysis
                                    && matches!(job.status.as_str(), "queued" | "running")
                                    && ui
                                        .add_enabled(enabled, egui::Button::new("Cancel"))
                                        .clicked()
                                {
                                    action = Some(DockAction::Command(
                                        super::Command::CancelAnalysis {
                                            case_id: case.into(),
                                            source_id: job.data_source_id.clone(),
                                            job_id: job.id.clone(),
                                        },
                                    ));
                                }
                                if analysis
                                    && matches!(
                                        job.status.as_str(),
                                        "failed" | "skipped" | "cancelled" | "complete"
                                    )
                                {
                                    let is_complete = job.status == "complete";
                                    let btn_label = if is_complete { "Re-run" } else { "Retry" };
                                    let mut failed_ids = Vec::new();
                                    let mut failed_or_skipped_ids = Vec::new();
                                    let mut same_scan_ids = Vec::new();
                                    let mut seen_same = HashSet::new();
                                    for child in jobs.iter().filter(|c| {
                                        c.parent_job_id.as_deref() == Some(job.id.as_str())
                                            && c.data_source_id == job.data_source_id
                                    }) {
                                        if let Some(tid) = child.technique_id.as_ref()
                                            && seen_same.insert(tid.as_str())
                                        {
                                            same_scan_ids.push(tid.clone());
                                            if child.status == "failed" {
                                                failed_ids.push(tid.clone());
                                                failed_or_skipped_ids.push(tid.clone());
                                            } else if matches!(
                                                child.status.as_str(),
                                                "skipped" | "cancelled"
                                            ) {
                                                failed_or_skipped_ids.push(tid.clone());
                                            }
                                        }
                                    }
                                    let source_kind = sources
                                        .iter()
                                        .find(|s| {
                                            s.case_id == case && s.id == job.data_source_id
                                        })
                                        .map(|s| s.kind.as_str());
                                    let compatible_ids: Vec<String> = source_kind
                                        .map(|kind| {
                                            techniques
                                                .iter()
                                                .filter(|t| {
                                                    t.supported_source_kinds
                                                        .iter()
                                                        .any(|k| k == kind)
                                                })
                                                .map(|t| t.id.clone())
                                                .collect()
                                        })
                                        .unwrap_or_default();
                                    let start_subset = |ids: Vec<String>| {
                                        DockAction::Command(super::Command::StartAnalysis {
                                            case_id: case.into(),
                                            source_id: job.data_source_id.clone(),
                                            input: create_analysis_run_for_ids(ids),
                                            memory_config: None,
                                        })
                                    };
                                    ui.add_enabled_ui(enabled && can_retry, |ui| {
                                        ui.menu_button(btn_label, |ui| {
                                            if !failed_ids.is_empty()
                                                && ui
                                                    .button(format!(
                                                        "Retry failed ({})",
                                                        failed_ids.len()
                                                    ))
                                                    .clicked()
                                            {
                                                action = Some(start_subset(failed_ids.clone()));
                                                ui.close();
                                            }
                                            if !failed_or_skipped_ids.is_empty()
                                                && failed_or_skipped_ids.len() != failed_ids.len()
                                                && ui
                                                    .button(format!(
                                                        "Retry failed & skipped ({})",
                                                        failed_or_skipped_ids.len()
                                                    ))
                                                    .clicked()
                                            {
                                                action = Some(start_subset(
                                                    failed_or_skipped_ids.clone(),
                                                ));
                                                ui.close();
                                            }
                                            if !same_scan_ids.is_empty() {
                                                if ui
                                                    .button(format!(
                                                        "Restart same scan ({})",
                                                        same_scan_ids.len()
                                                    ))
                                                    .clicked()
                                                {
                                                    action =
                                                        Some(start_subset(same_scan_ids.clone()));
                                                    ui.close();
                                                }
                                            } else if !is_complete
                                                && ui.button("Restart same scan").clicked()
                                            {
                                                action = Some(DockAction::Command(
                                                    super::Command::RetryAnalysis {
                                                        case_id: case.into(),
                                                        source_id: job.data_source_id.clone(),
                                                        job_id: job.id.clone(),
                                                    },
                                                ));
                                                ui.close();
                                            }
                                            if !compatible_ids.is_empty()
                                                && ui
                                                    .button(format!(
                                                        "Run all compatible ({})",
                                                        compatible_ids.len()
                                                    ))
                                                    .clicked()
                                            {
                                                action =
                                                    Some(start_subset(compatible_ids.clone()));
                                                ui.close();
                                            }
                                            if !is_complete {
                                                ui.separator();
                                                if ui
                                                    .button("Replay original plan")
                                                    .on_hover_text(
                                                        "Replay using the saved original analysis plan and options",
                                                    )
                                                    .clicked()
                                                {
                                                    action = Some(DockAction::Command(
                                                        super::Command::RetryAnalysis {
                                                            case_id: case.into(),
                                                            source_id: job.data_source_id.clone(),
                                                            job_id: job.id.clone(),
                                                        },
                                                    ));
                                                    ui.close();
                                                }
                                            }
                                        });
                                    });
                                }
                                let source_failed = sources.iter().any(|s| {
                                    s.case_id == case
                                        && s.id == job.data_source_id
                                        && s.status == "failed"
                                });
                                if can_delete_source
                                    && source_failed
                                    && ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new("Delete source")
                                                    .color(egui::Color32::WHITE),
                                            )
                                            .fill(egui::Color32::from_rgb(147, 56, 61)),
                                        )
                                        .on_hover_text(
                                            "Delete this failed source's workspace records and working files; original evidence is untouched",
                                        )
                                        .clicked()
                                {
                                    action = Some(DockAction::DeleteSource {
                                        case_id: case.into(),
                                        source_id: job.data_source_id.clone(),
                                        name: name.to_owned(),
                                    });
                                }
                                // Keep the summary beside Retry so it doesn't cost a progress row.
                                if let Some(err) = &job.error {
                                    if ui
                                        .button(if expanded { "Hide error" } else { "Show error" })
                                        .clicked()
                                    {
                                        expanded = !expanded;
                                        ui.data_mut(|d| d.insert_temp(error_id, expanded));
                                    }
                                    if !expanded {
                                        let first = err
                                            .lines()
                                            .find(|s| !s.trim().is_empty())
                                            .unwrap_or("Error");
                                        let text = egui::RichText::new(first)
                                            .color(ui.visuals().error_fg_color);
                                        ui.add(egui::Label::new(text).truncate())
                                            .on_hover_ui(|ui| {
                                                ui.label(err);
                                            });
                                    }
                                } else if self.history || visible > 1 {
                                    let short = single_line(&job.message);
                                    ui.add(
                                        egui::Label::new(egui::RichText::new(short).small())
                                            .truncate(),
                                    )
                                    .on_hover_ui(|ui| {
                                        ui.label(&job.message);
                                    });
                                }
                            });
                            if show_details {
                                // Without child rows the summary used to be just a
                                // source name, with the job message clipped in the tabs.
                                diagnostics(ui, job.warning_count, &job.message, None);
                                times(
                                    ui,
                                    &job.created_at,
                                    job.started_at.as_deref(),
                                    job.completed_at.as_deref(),
                                    live_elapsed_ms_for(
                                        &self.live_clocks,
                                        job,
                                        None,
                                        now_inst,
                                    ),
                                );
                            }
                            if let Some(err) = job.error.as_ref().filter(|_| expanded) {
                                ui.colored_label(ui.visuals().error_fg_color, err);
                            }
                        };
                        if self.history {
                            if visible < dock_cache.sorted_parents.len() {
                                ui.strong("Previous attempts");
                                for (offset, &p_idx) in
                                    dock_cache.sorted_parents[visible..].iter().enumerate()
                                {
                                    let job = &jobs[p_idx];
                                    let analysis = dock_cache.parent_has_children[visible + offset];
                                    let stages = dock_cache.parent_stages[visible + offset];
                                    attempt(ui, job, analysis, stages);
                                }
                                ui.separator();
                            }
                        } else {
                            for (p_pos, &p_idx) in
                                dock_cache.sorted_parents[..visible].iter().enumerate()
                            {
                                let parent = &jobs[p_idx];
                                let stages = dock_cache.parent_stages[p_pos];
                                if standalone {
                                    // The header already established this job has no children.
                                    attempt(ui, parent, false, stages);
                                    continue;
                                }
                                let children = &dock_cache.visible_children[p_pos];
                                attempt(ui, parent, !children.is_empty(), stages);
                                if !children.is_empty() {
                                    let running: Vec<usize> = children
                                        .iter()
                                        .copied()
                                        .filter(|&c_idx| {
                                            jobs[c_idx].status == "running"
                                                && !is_waiting_job(&jobs[c_idx])
                                        })
                                        .collect();
                                    let waiting: Vec<usize> = children
                                        .iter()
                                        .copied()
                                        .filter(|&c_idx| is_waiting_job(&jobs[c_idx]))
                                        .collect();
                                    let mut queued: Vec<usize> = children
                                        .iter()
                                        .copied()
                                        .filter(|&c_idx| jobs[c_idx].status == "queued")
                                        .collect();
                                    queued.sort_by_key(|&idx| jobs[idx].phase == "deferred");
                                    let failed: Vec<usize> = children
                                        .iter()
                                        .copied()
                                        .filter(|&c_idx| jobs[c_idx].status == "failed")
                                        .collect();
                                    let completed: Vec<usize> = children
                                        .iter()
                                        .copied()
                                        .filter(|&c_idx| jobs[c_idx].status == "complete")
                                        .collect();
                                    let skipped: Vec<usize> = children
                                        .iter()
                                        .copied()
                                        .filter(|&c_idx| {
                                            !matches!(
                                                jobs[c_idx].status.as_str(),
                                                "running" | "queued" | "failed" | "complete"
                                            )
                                        })
                                        .collect();
                                    let has_active = !running.is_empty()
                                        || !waiting.is_empty()
                                        || !queued.is_empty();
                                    let now_utc = chrono::DateTime::<chrono::Utc>::from(
                                        std::time::SystemTime::now(),
                                    );
                                    let mut group_action = None;
                                    let mut render_group =
                                        |ui: &mut egui::Ui,
                                         key: &str,
                                         title: String,
                                         subtitle: Option<&str>,
                                         color: egui::Color32,
                                         default_open: bool,
                                         group: &[usize]| {
                                            if group.is_empty() {
                                                return;
                                            }
                                            egui::CollapsingHeader::new(
                                                egui::RichText::new(title).strong().color(color),
                                            )
                                            .id_salt(("progress-group", &parent.id, key))
                                            .default_open(default_open)
                                            .show(ui, |ui| {
                                                if let Some(note) = subtitle {
                                                    ui.small(
                                                        egui::RichText::new(note)
                                                            .color(super::theme::SECONDARY),
                                                    );
                                                }
                                                for (i, &c_idx) in group.iter().enumerate() {
                                                    let child = &jobs[c_idx];
                                                    let run = self
                                                        .data
                                                        .as_ref()
                                                        .and_then(|s| s.run_for(&child.id));
                                                    let child_live_ms = live_elapsed_ms_for(
                                                        &self.live_clocks,
                                                        child,
                                                        run,
                                                        now_inst,
                                                    );
                                                    let child_tracked_eta = self
                                                        .eta_trackers
                                                        .get(&child.id)
                                                        .and_then(|t| {
                                                            child
                                                                .total
                                                                .filter(|&tot| tot > 0)
                                                                .and_then(|tot| {
                                                                    t.eta_seconds(
                                                                        child.processed,
                                                                        tot,
                                                                        now_inst,
                                                                    )
                                                                })
                                                        });
                                                    if let Some(row_action) = current_row_indexed(
                                                        ui,
                                                        case,
                                                        child,
                                                        run,
                                                        techniques,
                                                        sources,
                                                        tech_map.as_ref(),
                                                        src_map.as_ref(),
                                                        now_utc,
                                                        child_live_ms,
                                                        child_tracked_eta,
                                                        i,
                                                        enabled,
                                                        can_retry,
                                                    ) {
                                                        group_action = Some(row_action);
                                                    }
                                                }
                                            });
                                        };
                                    render_group(
                                        ui,
                                        "running",
                                        format!("Running ({})", running.len()),
                                        None,
                                        super::theme::ACCENT,
                                        true,
                                        &running,
                                    );
                                    render_group(
                                        ui,
                                        "waiting",
                                        format!("Waiting ({})", waiting.len()),
                                        Some("Initial indexed files are done; holding open until selected extractors/carvers finish in case new matching files are uncovered."),
                                        ui.visuals().warn_fg_color,
                                        true,
                                        &waiting,
                                    );
                                    render_group(
                                        ui,
                                        "queued",
                                        format!("Queued ({})", queued.len()),
                                        None,
                                        super::theme::TEXT,
                                        true,
                                        &queued,
                                    );
                                    render_group(
                                        ui,
                                        "failed",
                                        format!("Failed ({})", failed.len()),
                                        None,
                                        ui.visuals().error_fg_color,
                                        true,
                                        &failed,
                                    );
                                    render_group(
                                        ui,
                                        "completed",
                                        format!("Completed ({})", completed.len()),
                                        None,
                                        egui::Color32::from_rgb(114, 189, 145),
                                        !has_active,
                                        &completed,
                                    );
                                    render_group(
                                        ui,
                                        "skipped",
                                        skipped_group_label(jobs, &skipped),
                                        None,
                                        super::theme::SECONDARY,
                                        false,
                                        &skipped,
                                    );
                                    drop(render_group);
                                    if let Some(row_action) = group_action {
                                        drop(attempt);
                                        action = Some(row_action);
                                        break;
                                    }
                                }
                            }
                        }
                        request = self.show(ui, case, source, sources, techniques);
                    });
            };
            // On a short viewport the minimum dock leaves no room for a
            // result table. Show the same controls as a dismissible overlay
            // instead of clipping both lists or resetting the normal splitter.
            if ui.available_height() < 360. {
                let ctx = ui.ctx().clone();
                let mut close = false;
                let modal =
                    egui::Modal::new(egui::Id::unique("compact-progress")).show(&ctx, |ui| {
                        let size = ctx.content_rect().size() - egui::vec2(52., 52.);
                        ui.set_width(size.x.min(980.));
                        ui.horizontal(|ui| {
                            ui.strong("Analysis & ingest");
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    close = ui.button("Close").clicked();
                                },
                            );
                        });
                        ui.allocate_ui(
                            egui::vec2(ui.available_width(), (size.y - 36.).max(90.)),
                            &mut details,
                        );
                    });
                if close || modal.should_close() {
                    self.clear();
                    request = None;
                }
            } else {
                let height = (ui.available_height() * 0.4).clamp(125., 390.);
                egui::Panel::bottom("analysis-details")
                    .resizable(true)
                    .default_size(height.min(295.))
                    .min_size(110.)
                    .max_size(height)
                    .show(ui, details);
            }
            if self.open {
                self.dock_cache = Some(dock_cache);
            }
        }
        (request, action)
    }

    fn show(
        &mut self,
        ui: &mut egui::Ui,
        case: &str,
        source: Option<&str>,
        sources: &[DataSourceRecord],
        techniques: &[TechniqueSummary],
    ) -> Option<Request> {
        if !self.open {
            return None;
        }
        if self
            .request
            .as_ref()
            .is_some_and(|r| r.case != case || r.source.as_deref() != source)
        {
            self.clear();
            self.open = true;
        }
        let mut refresh = false;
        if self.history || self.error.is_some() {
            ui.vertical(|ui| {
            ui.horizontal_wrapped(|ui| {
                let scope = match source {
                    Some(id) => format!("Source: {}", source_label(sources, id)),
                    None => "All sources in this case".to_string(),
                };
                refresh = ui.add_enabled(!self.loading, egui::Button::new("Refresh")).clicked();
                if self.loading { ui.spinner(); }
                ui.add(egui::Label::new(single_line(&scope)).truncate()).on_hover_text(scope);
            });
            if let Some(error) = &self.error { ui.colored_label(ui.visuals().error_fg_color, error); }
            let Some(snapshot) = &self.data else { return; };
            let records = &snapshot.records;
            if records.at_limit {
                ui.colored_label(ui.visuals().warn_fg_color, "Only the first 5,000 jobs and 5,000 runs are queried. Newer activity may be missing.");
            }
            ui.small("All attempts · updates every 2 seconds");
            ui.horizontal_wrapped(|ui| {
                if ui.selectable_value(&mut self.jobs_tab, false, format!("Technique runs ({})", records.runs.len())).changed() {
                    self.page = 0;
                }
                if ui.selectable_value(&mut self.jobs_tab, true, format!("Jobs ({})", records.jobs.len())).changed() {
                    self.page = 0;
                }
            });
            let count = if self.jobs_tab { records.jobs.len() } else { records.runs.len() };
            if count == 0 { ui.label("No records in this scope."); return; }
            let pages = count.div_ceil(PAGE);
            self.page = self.page.min(pages - 1);
            ui.horizontal(|ui| {
                if ui.add_enabled(self.page > 0, egui::Button::new("Previous")).clicked() { self.page -= 1; }
                ui.label(format!("Page {} of {pages}", self.page + 1));
                if ui.add_enabled(self.page + 1 < pages, egui::Button::new("Next")).clicked() { self.page += 1; }
            });
            let start = self.page * PAGE;
            let end = count.min(start + PAGE);
            let tech_map = (end - start > 8).then(|| build_technique_map(techniques));
            let src_map = (end - start > 8).then(|| build_source_map(sources));
            let history_now = Instant::now();
            ui.vertical(|ui| {
                for index in start..end {
                    if self.jobs_tab {
                        let job = &records.jobs[index];
                        let elapsed =
                            live_elapsed_ms_for(&self.live_clocks, job, None, history_now);
                        egui::CollapsingHeader::new(summary_indexed(job.technique_id.as_deref(), techniques, tech_map.as_ref(), display_job_status(job), job.processed, job.total, job.warning_count, job.error.is_some(), elapsed))
                            .wrap_mode(egui::TextWrapMode::Wrap)
                            .id_salt((case, "job", &job.id)).show(ui, |ui| {
                                job_details_indexed(ui, job, sources, src_map.as_ref(), elapsed);
                            });
                    } else {
                        let run = &records.runs[index];
                        let job = snapshot.job_for(run);
                        let status = job.map_or(run.status.as_str(), display_job_status);
                        let elapsed = job
                            .and_then(|j| live_elapsed_ms_for(&self.live_clocks, j, Some(run), history_now))
                            .or_else(|| {
                                effective_elapsed_ms(
                                    run.elapsed_ms,
                                    run.started_at.as_deref(),
                                    run.completed_at.as_deref(),
                                )
                            });
                        egui::CollapsingHeader::new(summary_indexed(Some(&run.technique_id), techniques, tech_map.as_ref(), status, run.processed, job.and_then(|j| j.total), run.warning_count, run.error.is_some(), elapsed))
                            .wrap_mode(egui::TextWrapMode::Wrap)
                            .id_salt((case, "run", &run.id)).show(ui, |ui| {
                                ui.label(format!("{} · {} · {}", run.technique_id, run.technique_version, crate::count_label(run.artifact_count, "artifact")));
                                ui.small(format!("Source: {} ({}) · Run: {}", source_label_indexed(sources, src_map.as_ref(), &run.data_source_id), run.data_source_id, run.id));
                                times(ui, &run.created_at, run.started_at.as_deref(), run.completed_at.as_deref(), elapsed);
                                diagnostics(ui, run.warning_count, &run.message, run.error.as_deref());
                                ui.separator();
                                if let Some(job) = job { job_details_indexed(ui, job, sources, src_map.as_ref(), elapsed); }
                                else { ui.label(format!("Matching job unavailable in this snapshot: {}", run.job_id)); }
                            });
                    }
                }
            });
        });
        }
        if self.loading {
            return None;
        }
        let remaining = POLL.saturating_sub(self.refreshed.map_or(POLL, |last| last.elapsed()));
        if refresh || (self.error.is_none() && remaining.is_zero()) {
            return Some(self.begin(case, source));
        }
        if self.error.is_none() {
            ui.ctx().request_repaint_after(remaining);
        }
        None
    }
}

#[cfg(test)]
fn group_children<'a>(
    jobs: &'a [JobRecord],
    case: &str,
    parents: &[&'a JobRecord],
) -> std::collections::HashMap<(&'a str, &'a str), Vec<&'a JobRecord>> {
    let mut groups: std::collections::HashMap<_, Vec<_>> = parents
        .iter()
        .map(|p| ((p.data_source_id.as_str(), p.id.as_str()), Vec::new()))
        .collect();
    for job in jobs {
        if let Some(parent) = job.parent_job_id.as_deref()
            && job.case_id == case
            && let Some(group) = groups.get_mut(&(job.data_source_id.as_str(), parent))
        {
            group.push(job);
        }
    }
    groups
}

#[cfg(test)]
fn has_children(jobs: &[JobRecord], case: &str, job: &JobRecord) -> bool {
    jobs.iter().any(|child| {
        child.case_id == case
            && child.data_source_id == job.data_source_id
            && child.parent_job_id.as_ref() == Some(&job.id)
    })
}

#[cfg(test)]
fn child_keys<'a>(
    jobs: &'a [JobRecord],
    case: &str,
) -> std::collections::HashSet<(&'a str, &'a str)> {
    jobs.iter()
        .filter(|child| child.case_id == case)
        .filter_map(|child| {
            Some((
                child.data_source_id.as_str(),
                child.parent_job_id.as_deref()?,
            ))
        })
        .collect()
}

fn source_label<'a>(sources: &'a [DataSourceRecord], id: &'a str) -> &'a str {
    sources
        .iter()
        .find(|s| s.id == id)
        .map_or(id, |s| s.name.as_str())
}

fn source_label_indexed<'a>(
    sources: &'a [DataSourceRecord],
    map: Option<&HashMap<&str, &'a str>>,
    id: &'a str,
) -> &'a str {
    if let Some(map) = map {
        map.get(id).copied().unwrap_or(id)
    } else {
        source_label(sources, id)
    }
}

fn technique_label_indexed<'a>(
    techniques: &'a [TechniqueSummary],
    map: Option<&HashMap<&str, &'a str>>,
    id: &'a str,
) -> &'a str {
    if let Some(map) = map {
        map.get(id).copied().unwrap_or(id)
    } else {
        techniques
            .iter()
            .find(|t| t.id == id)
            .map_or(id, |t| t.name.as_str())
    }
}

#[cfg(test)]
fn current_row(
    ui: &mut egui::Ui,
    job: &JobRecord,
    run: Option<&ModuleRunRecord>,
    techniques: &[TechniqueSummary],
    sources: &[DataSourceRecord],
    index: usize,
) -> Option<DockAction> {
    let now_utc = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    current_row_indexed(
        ui,
        &job.case_id,
        job,
        run,
        techniques,
        sources,
        None,
        None,
        now_utc,
        None,
        None,
        index,
        true,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn current_row_indexed(
    ui: &mut egui::Ui,
    case: &str,
    job: &JobRecord,
    run: Option<&ModuleRunRecord>,
    techniques: &[TechniqueSummary],
    sources: &[DataSourceRecord],
    tech_map: Option<&HashMap<&str, &str>>,
    src_map: Option<&HashMap<&str, &str>>,
    now_utc: chrono::DateTime<chrono::Utc>,
    live_elapsed_ms: Option<u64>,
    tracked_eta: Option<u64>,
    index: usize,
    enabled: bool,
    can_retry: bool,
) -> Option<DockAction> {
    use super::theme;
    let name = job
        .technique_id
        .as_deref()
        .map_or("Worker", |id| technique_label_indexed(techniques, tech_map, id));
    let status = display_job_status(job);
    let color = match status {
        "failed" => ui.visuals().error_fg_color,
        "running" => theme::ACCENT,
        "waiting" => ui.visuals().warn_fg_color,
        "complete" => egui::Color32::from_rgb(114, 189, 145),
        _ => theme::SECONDARY,
    };
    let id = ui.make_persistent_id(("current-worker", &job.id));
    let fill = if index % 2 == 0 {
        theme::SURFACE
    } else {
        theme::BG
    };
    let mut row_action = None;
    let frame_resp = ui
        .push_id(("current-worker-row", &job.id), |ui| {
            egui::Frame::new()
                .fill(fill)
                .inner_margin(egui::Margin::symmetric(5, 1))
                .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().interact_size.y = 21.;
            ui.spacing_mut().item_spacing.x = 6.;
            let (toggle, _, _) = egui::collapsing_header::CollapsingState::load_with_default_open(
                ui.ctx(),
                id,
                false,
            )
            .show_header(ui, |ui| {
                let width = ui.available_width();
                let cell = |ui: &mut egui::Ui, w: f32, text: &str, c| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(w, 19.),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(w);
                            let resp = ui.add(
                                egui::Label::new(egui::RichText::new(single_line(text)).color(c))
                                    .truncate(),
                            );
                            if !text.is_empty() {
                                resp.on_hover_ui(|ui| {
                                    ui.label(text);
                                });
                            }
                        },
                    );
                };
                cell(ui, (width * 0.24).min(320.), name, theme::TEXT);
                cell(ui, 80., status, color);
                let (fraction, counts) = if width > 580. {
                    progress_counts(job.processed, job.total)
                } else {
                    (0., String::new())
                };
                if width > 860. {
                    let meter = width * 0.14;
                    if job.total.is_some_and(|n| n > 0) {
                        ui.add(
                            egui::ProgressBar::new(fraction)
                                .corner_radius(0)
                                .desired_width(meter)
                                .desired_height(6.)
                                .fill(color),
                        );
                    } else {
                        ui.add_space(meter + ui.spacing().item_spacing.x);
                    }
                }
                if width > 580. {
                    let count_text: Cow<'_, str> = if job.status == "queued" {
                        Cow::Borrowed("")
                    } else if status == "waiting" {
                        match job.total {
                            Some(t) if t > 0 && job.processed >= t => {
                                Cow::Owned(format!("{} / {} · initial done", job.processed, t))
                            }
                            Some(0) | None if job.processed == 0 => {
                                Cow::Borrowed("initial pass")
                            }
                            _ => Cow::Borrowed(&counts),
                        }
                    } else {
                        Cow::Borrowed(&counts)
                    };
                    cell(ui, 136., &count_text, theme::SECONDARY);
                }
                let row_elapsed = live_elapsed_ms.or_else(|| {
                    effective_elapsed_ms(
                        run.map_or(0, |r| r.elapsed_ms).max(job.elapsed_ms),
                        job.started_at
                            .as_deref()
                            .or_else(|| run.and_then(|r| r.started_at.as_deref())),
                        job.completed_at
                            .as_deref()
                            .or_else(|| run.and_then(|r| r.completed_at.as_deref())),
                    )
                });
                if width > 680. && status == "running" {
                    let eta_text = match tracked_eta
                        .or_else(|| job_eta_seconds_with_elapsed(job, row_elapsed, now_utc))
                    {
                        Some(secs) => format!("ETA {}", format_elapsed_seconds(secs)),
                        None => "ETA ...".to_owned(),
                    };
                    cell(ui, 92., &eta_text, theme::SECONDARY);
                }
                let findings: Cow<'_, str> = match run.map(|r| r.artifact_count) {
                    Some(1) => Cow::Borrowed("1 finding"),
                    Some(n) => Cow::Owned(format!("{n} findings")),
                    None => Cow::Borrowed(""),
                };
                cell(ui, 100., &findings, theme::SECONDARY);
                if width > 680. {
                    let elapsed_text = row_elapsed.map(format_duration_ms);
                    cell(
                        ui,
                        64.,
                        elapsed_text.as_deref().unwrap_or(""),
                        theme::SECONDARY,
                    );
                }
                if job.warning_count > 0 {
                    let warn = ui.visuals().warn_fg_color;
                    cell(
                        ui,
                        88.,
                        &crate::count_label(job.warning_count, "warning"),
                        warn,
                    );
                }
                let message: Cow<'_, str> = if let Some(err) = job.error.as_deref() {
                    Cow::Borrowed(err)
                } else if status == "waiting" {
                    waiting_display_message(job)
                } else {
                    Cow::Borrowed(job.message.as_str())
                };
                let ink = if job.status == "failed" {
                    color
                } else {
                    theme::SECONDARY
                };
                let msg_resp = ui.add(
                    egui::Label::new(egui::RichText::new(single_line(&message)).color(ink))
                        .truncate(),
                );
                if !message.is_empty() {
                    msg_resp.on_hover_ui(|ui| {
                        ui.label(message.as_ref());
                    });
                }
            })
            .body(|ui| {
                job_details_indexed(ui, job, sources, src_map, live_elapsed_ms);
                if let Some(r) = run {
                    diagnostics(ui, r.warning_count, &r.message, r.error.as_deref());
                }
            });
            if toggle.gained_focus() {
                toggle.scroll_to_me(None);
            }
        })
        })
        .inner;
    let can_defer = matches!(job.status.as_str(), "queued" | "running")
        && status != "waiting"
        && job.parent_job_id.is_some();
    let can_cancel = matches!(job.status.as_str(), "queued" | "running")
        && job.parent_job_id.is_some();
    let can_retry_child = matches!(
        job.status.as_str(),
        "failed" | "skipped" | "cancelled" | "complete"
    ) && job.parent_job_id.is_some();
    if can_defer || can_cancel || can_retry_child {
        frame_resp.response.container_context_menu(|ui| {
            ui.small(egui::RichText::new(single_line(name)).color(theme::SECONDARY));
            ui.separator();
            if can_defer
                && ui
                    .add_enabled(enabled, egui::Button::new("Move later in queue"))
                    .clicked()
            {
                row_action = Some(DockAction::Command(super::Command::DeferTechnique {
                    case_id: case.into(),
                    source_id: job.data_source_id.clone(),
                    job_id: job.id.clone(),
                }));
                ui.close();
            }
            if can_cancel
                && ui
                    .add_enabled(enabled, egui::Button::new("Cancel technique"))
                    .clicked()
            {
                row_action = Some(DockAction::Command(super::Command::CancelTechnique {
                    case_id: case.into(),
                    source_id: job.data_source_id.clone(),
                    job_id: job.id.clone(),
                }));
                ui.close();
            }
            if can_retry_child {
                let retry_label = if job.status == "complete" {
                    "Re-run technique"
                } else {
                    "Retry technique"
                };
                if ui
                    .add_enabled(enabled && can_retry, egui::Button::new(retry_label))
                    .clicked()
                {
                    if let Some(tid) = job.technique_id.clone() {
                        row_action = Some(DockAction::Command(super::Command::StartAnalysis {
                            case_id: case.into(),
                            source_id: job.data_source_id.clone(),
                            input: create_analysis_run_for_ids(vec![tid]),
                            memory_config: None,
                        }));
                    } else {
                        row_action = Some(DockAction::Command(super::Command::RetryAnalysis {
                            case_id: case.into(),
                            source_id: job.data_source_id.clone(),
                            job_id: job.id.clone(),
                        }));
                    }
                    ui.close();
                }
            }
        });
    }
    row_action
}

fn create_analysis_run_for_ids(
    technique_ids: Vec<String>,
) -> martyrdom_api::models::CreateAnalysisRun {
    martyrdom_api::models::CreateAnalysisRun {
        technique_ids: Some(technique_ids),
        analysis_secrets: Vec::new(),
        analysis_secret_references: Vec::new(),
        firefox_primary_password: None,
        firefox_decrypt_logins: None,
        chromium_safe_storage_password: None,
        chromium_master_key_hex: None,
        chromium_decrypt_secrets: None,
        chromium_platform: None,
        chromium_use_recovered_keychain_secret: false,
        electron_safe_storage_password: None,
        electron_master_key_hex: None,
        electron_decrypt_secrets: None,
        electron_platform: None,
        electron_use_recovered_keychain_secret: false,
        zoom_decrypt: None,
    }
}

#[cfg(test)]
fn summary(
    id: Option<&str>,
    techniques: &[TechniqueSummary],
    status: &str,
    processed: u64,
    total: Option<u64>,
    warnings: u64,
    error: bool,
) -> String {
    summary_indexed(id, techniques, None, status, processed, total, warnings, error, None)
}

#[allow(clippy::too_many_arguments)]
fn summary_indexed(
    id: Option<&str>,
    techniques: &[TechniqueSummary],
    tech_map: Option<&HashMap<&str, &str>>,
    status: &str,
    processed: u64,
    total: Option<u64>,
    warnings: u64,
    error: bool,
    elapsed_ms: Option<u64>,
) -> String {
    use std::fmt::Write;
    let name = id.map_or("Job", |id| technique_label_indexed(techniques, tech_map, id));
    let mut label = String::with_capacity(name.len() + status.len() + 64);
    let _ = write!(label, "{name} · {status} · {processed} / ");
    match total {
        Some(t) => {
            let _ = write!(label, "{t}");
        }
        None => label.push('?'),
    }
    if let Some(ms) = elapsed_ms {
        let _ = write!(label, " · {}", format_duration_ms(ms));
    }
    if warnings > 0 {
        let _ = write!(label, " · warnings: {warnings}");
    }
    if error {
        label.push_str(" · error");
    }
    label
}

fn job_details_indexed(
    ui: &mut egui::Ui,
    job: &JobRecord,
    sources: &[DataSourceRecord],
    src_map: Option<&HashMap<&str, &str>>,
    live_elapsed_ms: Option<u64>,
) {
    ui.label(format!("Job: {} · {} · {}", job.id, job.status, job.phase));
    ui.small(format!(
        "Source: {} ({})",
        source_label_indexed(sources, src_map, &job.data_source_id),
        job.data_source_id
    ));
    if let Some(parent) = &job.parent_job_id {
        ui.small(format!("Parent job: {parent}"));
    }
    if let Some(id) = &job.technique_id {
        ui.small(format!(
            "Technique: {id} · {}",
            job.technique_version
                .as_deref()
                .unwrap_or("unknown version")
        ));
    }
    times(
        ui,
        &job.created_at,
        job.started_at.as_deref(),
        job.completed_at.as_deref(),
        live_elapsed_ms.or_else(|| {
            effective_elapsed_ms(
                job.elapsed_ms,
                job.started_at.as_deref(),
                job.completed_at.as_deref(),
            )
        }),
    );
    diagnostics(ui, job.warning_count, &job.message, job.error.as_deref());
}

fn times(
    ui: &mut egui::Ui,
    created: &str,
    start: Option<&str>,
    finish: Option<&str>,
    elapsed_ms: Option<u64>,
) {
    // Wrap between timestamps, never between a label and its value.
    ui.horizontal_wrapped(|ui| {
        if let Some(ms) = elapsed_ms {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!("Elapsed: {}", format_duration_ms(ms))).small(),
                )
                .extend(),
            );
        }
        for (label, value) in [
            ("Created", created),
            ("Started", start.unwrap_or("Not recorded")),
            ("Finished", finish.unwrap_or("Not recorded")),
        ] {
            ui.add(
                egui::Label::new(egui::RichText::new(format!("{label}: {value}")).small()).extend(),
            );
        }
    });
}

fn diagnostics(ui: &mut egui::Ui, warnings: u64, message: &str, error: Option<&str>) {
    if warnings > 0 {
        ui.colored_label(ui.visuals().warn_fg_color, format!("Warnings: {warnings}"));
    }
    if !message.is_empty() {
        ui.label(message);
    }
    if let Some(error) = error {
        ui.colored_label(ui.visuals().error_fg_color, format!("Error: {error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> NativeProgress {
        let job = JobRecord {
            id: "job1".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            technique_id: Some("tech".into()),
            technique_version: Some("1".into()),
            parent_job_id: Some("root".into()),
            status: "failed".into(),
            phase: "finalizing".into(),
            processed: 10,
            total: Some(20),
            warning_count: 2,
            message: "partial".into(),
            error: Some("job failed".into()),
            created_at: "time".into(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        let run = ModuleRunRecord {
            id: "run1".into(),
            case_id: job.case_id.clone(),
            data_source_id: job.data_source_id.clone(),
            job_id: job.id.clone(),
            technique_id: "tech".into(),
            technique_version: "1".into(),
            status: "failed".into(),
            processed: 9,
            artifact_count: 3,
            warning_count: 1,
            message: "partial run".into(),
            error: Some("run failed".into()),
            created_at: "time".into(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        };
        NativeProgress {
            jobs: vec![job],
            runs: vec![run],
            at_limit: false,
        }
    }

    #[test]
    fn dock_preserves_current_order_and_history_after_live_updates() {
        let template = fixture().jobs.pop().unwrap();
        let mut sources = Vec::new();
        let mut jobs = Vec::new();
        for (id, status) in [
            ("older", "complete"),
            ("waiting", "queued"),
            ("busy", "running"),
            ("last", "failed"),
        ] {
            sources.push(DataSourceRecord {
                id: id.into(),
                case_id: "case".into(),
                name: id.into(),
                path: String::new(),
                canonical_path: String::new(),
                kind: "directory".into(),
                status: "ready".into(),
                file_count: 0,
                artifact_count: 0,
                technique_ids: vec![],
                error: None,
                created_at: "time".into(),
                updated_at: "time".into(),
            });
            jobs.push(JobRecord {
                id: id.into(),
                data_source_id: id.into(),
                status: status.into(),
                parent_job_id: None,
                ..template.clone()
            });
        }
        let ctx = egui::Context::default();
        let mut view = ProgressView {
            open: true,
            ..Default::default()
        };
        let mut render = |history, rows: &[JobRecord], expected: &[&str], count| {
            view.history = history;
            let mut output = ctx.run_ui(Default::default(), |ui| {
                let _ = view.dock(ui, "case", None, &sources, &[], rows, None, true, false, false);
            });
            // Headless test: inspect the text shapes without a GPU texture upload.
            output.textures_delta.clear();
            let labels: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) => Some(text.galley.text()),
                    _ => None,
                })
                .collect();
            assert!(
                labels.contains(&format!("History ({count})").as_str()),
                "{labels:?}"
            );
            let names: Vec<_> = labels
                .iter()
                .copied()
                .filter(|s| sources.iter().any(|src| src.name == *s))
                .collect();
            assert_eq!(names, expected);
            (labels.contains(&"Cancel"), labels.contains(&"Retry"))
        };
        render(false, &jobs, &["busy", "busy", "waiting"], 2);
        render(true, &jobs, &["busy", "older", "last"], 2);
        jobs[2].status = "complete".into();
        render(false, &jobs, &["waiting", "waiting"], 3);
        render(true, &jobs, &["waiting", "older", "busy", "last"], 3);

        // A matching parent ID on another source must not expose controls.
        jobs.push(JobRecord {
            parent_job_id: Some("waiting".into()),
            ..template
        });
        assert_eq!(
            render(false, &jobs, &["waiting", "waiting"], 3),
            (false, false)
        );
        jobs[4].data_source_id = "waiting".into();
        assert_eq!(
            render(false, &jobs, &["waiting", "waiting"], 3),
            (true, false)
        );
        jobs[1].status = "failed".into();
        assert_eq!(
            render(true, &jobs, &["older", "waiting", "busy", "last"], 3),
            (false, true)
        );
    }

    #[test]
    fn dock_grouping_threshold_preserves_rendered_text_and_positions() {
        let source = DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Example".into(),
            path: String::new(),
            canonical_path: String::new(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: "time".into(),
            updated_at: "time".into(),
        };
        let template = fixture().jobs.pop().unwrap();
        let mut jobs: Vec<_> = (0..16)
            .map(|i| JobRecord {
                id: i.to_string(),
                parent_job_id: None,
                status: "queued".into(),
                ..template.clone()
            })
            .collect();
        for (name, status) in [
            ("second", "failed"),
            ("first", "running"),
            ("third", "failed"),
        ] {
            jobs.push(JobRecord {
                id: name.into(),
                technique_id: Some(name.into()),
                status: status.into(),
                parent_job_id: Some("0".into()),
                ..template.clone()
            });
        }
        jobs.resize(
            512,
            JobRecord {
                case_id: "elsewhere".into(),
                ..template
            },
        );
        let render = |rows: &[JobRecord]| {
            let mut view = ProgressView {
                open: true,
                ..Default::default()
            };
            let mut output = egui::Context::default().run_ui(Default::default(), |ui| {
                let _ = view.dock(
                    ui,
                    "case",
                    None,
                    std::slice::from_ref(&source),
                    &[],
                    rows,
                    None,
                    true,
                    false,
                    false,
                );
            });
            output.textures_delta.clear();
            output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(t) => Some((t.galley.text().to_owned(), t.pos)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let indexed = render(&jobs);
        assert_eq!(indexed, render(&jobs[..511]));
        let names: Vec<_> = indexed
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| matches!(*name, "first" | "second" | "third"))
            .collect();
        assert_eq!(names, ["first", "second", "third"]);
    }

    #[test]
    fn current_row_preserves_counts_and_line_breaks_at_different_widths() {
        let mut job = fixture().jobs.pop().unwrap();
        job.processed = 999;
        job.total = Some(1000);
        job.error = None;
        job.message = "a\r\nb\nc".into();
        for (width, status, show_counts) in [
            (540., "running", false),
            (740., "running", true),
            (1100., "running", true),
            (1100., "queued", false),
        ] {
            job.status = status.into();
            let mut output = egui::Context::default().run_ui(Default::default(), |ui| {
                ui.set_width(width);
                current_row(ui, &job, None, &[], &[], 0);
            });
            output.textures_delta.clear();
            let has = |text: &str| {
                output.shapes.iter().any(
                    |shape| matches!(&shape.shape, egui::Shape::Text(t) if t.galley.text() == text),
                )
            };
            assert!(has("a  b c"), "{width} {status}");
            assert_eq!(has("999 / 1000   ·   99%"), show_counts, "{width} {status}");
        }
    }

    #[test]
    fn grouped_children_preserve_order_and_scope() {
        let mut parent = fixture().jobs[0].clone();
        parent.id = "root".into();
        parent.data_source_id = "source".into();
        parent.parent_job_id = None;
        let mut jobs = vec![parent.clone(); 5];
        for (i, job) in jobs.iter_mut().enumerate() {
            job.id = i.to_string();
            job.case_id = "case".into();
            job.parent_job_id = Some(parent.id.clone());
        }
        jobs[1].case_id = "other".into();
        jobs[2].data_source_id = "other".into();
        jobs[3].parent_job_id = Some("hidden".into());
        let groups = group_children(&jobs, "case", &[&parent, &parent]);
        assert_eq!(groups.len(), 1);
        let ids: Vec<_> = groups[&("source", "root")]
            .iter()
            .map(|j| j.id.as_str())
            .collect();
        assert_eq!(ids, ["0", "4"]);
    }

    #[test]
    fn history_child_keys_match_scoped_scan() {
        let mut jobs = fixture().jobs;
        let mut other = jobs[0].clone();
        other.case_id = "other".into();
        other.parent_job_id = Some("elsewhere".into());
        jobs.push(other);
        let keys = child_keys(&jobs, "case");
        assert_eq!(keys.len(), 1);
        for source in ["source", "different"] {
            for id in ["root", "elsewhere", "job1"] {
                let mut parent = jobs[0].clone();
                parent.id = id.into();
                parent.data_source_id = source.into();
                parent.parent_job_id = None;
                assert_eq!(
                    keys.contains(&(source, id)),
                    has_children(&jobs, "case", &parent)
                );
            }
        }
    }

    #[test]
    fn bottom_bar_never_rounds_unfinished_counts_to_complete() {
        assert!(progress_counts(999, Some(1000)).1.ends_with("99%"));
        assert!(
            progress_counts(u64::MAX - 1, Some(u64::MAX))
                .1
                .ends_with("99%")
        );
        assert!(progress_counts(10, Some(10)).1.ends_with("100%"));
        assert_eq!(progress_counts(4, Some(10)).0, 0.4);
        for total in [None, Some(0)] {
            assert_eq!(progress_counts(42, total), (0., "42 processed".into()));
        }
    }
    #[test]
    fn progress_rejects_wrong_case_source_and_late_same_scope_replies() {
        let mut view = ProgressView::default();
        assert!(view.begin("wrong", None).project(fixture()).is_err());
        assert!(
            view.begin("case", Some("wrong"))
                .project(fixture())
                .is_err()
        );
        let old = view.begin("case", None);
        view.clear();
        let current = view.begin("case", None);
        view.apply(old.clone(), old.project(fixture()));
        assert!(view.loading && view.data.is_none());
        view.apply(current.clone(), current.project(fixture()));
        assert!(!view.loading && view.data.is_some());
        let refresh = view.begin("case", None);
        view.apply(refresh, Err("unavailable".into()));
        assert!(view.data.is_none());
        assert_eq!(view.error.as_deref(), Some("unavailable"));
    }

    #[test]
    fn ingest_history_opens_jobs_once_and_respects_manual_tab_changes() {
        let mut view = ProgressView::default();
        let ingest = || {
            let mut records = fixture();
            records.runs.clear();
            records.jobs[0].parent_job_id = None;
            records
        };
        let request = view.begin("case", None);
        view.apply(request.clone(), request.project(ingest()));
        assert!(view.jobs_tab);
        view.jobs_tab = false;
        let refresh = view.begin("case", None);
        view.apply(refresh.clone(), refresh.project(ingest()));
        assert!(!view.jobs_tab);
    }

    #[test]
    fn indexed_run_skips_mismatched_attempts_and_keeps_display_order() {
        let request = ProgressView::default().begin("case", None);
        let mut records = fixture();
        let mut run = records.runs[0].clone();
        run.id = "second".into();
        records.runs.push(run.clone());
        run.id = "wrong-version".into();
        run.technique_version = "2".into();
        records.runs.push(run);
        let snapshot = request.project(records).unwrap();
        assert_eq!(snapshot.run_for("job1").unwrap().id, "second");
        assert!(snapshot.run_for("missing").is_none());
    }

    #[test]
    fn run_link_preserves_independent_errors_and_requires_matching_attempt() {
        let request = ProgressView::default().begin("case", None);
        let snapshot = request.project(fixture()).unwrap();
        let mut run = snapshot.records.runs[0].clone();
        let job = snapshot.job_for(&run).unwrap();
        assert_eq!(job.total, Some(20));
        assert_eq!(job.error.as_deref(), Some("job failed"));
        assert_eq!(run.error.as_deref(), Some("run failed"));
        assert_eq!(run.message, "partial run");
        run.data_source_id = "other".into();
        assert!(snapshot.job_for(&run).is_none());
        run.data_source_id = "source".into();
        run.technique_version = "2".into();
        assert!(snapshot.job_for(&run).is_none());
        run.technique_version = "1".into();
        run.job_id.clear();
        assert!(snapshot.job_for(&run).is_none());
    }

    #[test]
    fn status_discloses_unknown_total_and_diagnostics_without_guessing_completion() {
        assert_eq!(
            summary(Some("tech"), &[], "failed", 3, None, 1, true),
            "tech · failed · 3 / ? · warnings: 1 · error"
        );
        assert_eq!(
            summary(None, &[], "queued", 0, Some(0), 0, false),
            "Job · queued · 0 / 0"
        );
    }

    #[test]
    fn failed_source_exposes_delete_button_and_multipart_progress_formats_bytes() {
        let mut job = fixture().jobs.pop().unwrap();
        job.parent_job_id = None;
        job.technique_id = None;
        job.status = "running".into();
        job.phase = "extracting-image".into();
        job.processed = 512 * 1024 * 1024;
        job.total = Some(2 * 1024 * 1024 * 1024);
        let (frac, text) = job_progress_display(&job);
        assert!((frac - 0.25).abs() < 0.01);
        assert!(text.contains("512.0 MiB"), "{text}");
        assert!(text.contains("2.00 GiB"), "{text}");
        assert!(text.contains("25%"), "{text}");

        job.phase = "cataloging".into();
        job.processed = 0;
        job.total = None;
        let (_, phase_text) = job_progress_display(&job);
        assert_eq!(phase_text, "cataloging");

        let failed_source = DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Laptop1Final.E01".into(),
            path: "/evidence/Laptop1Final.E01".into(),
            canonical_path: "/evidence/Laptop1Final.E01".into(),
            kind: "disk-image".into(),
            status: "failed".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: vec![],
            error: Some("tsk_loaddb failed".into()),
            created_at: "time".into(),
            updated_at: "time".into(),
        };
        job.status = "failed".into();
        job.error = Some("tsk_loaddb failed".into());
        let mut view = ProgressView {
            open: true,
            ..Default::default()
        };
        let mut output = egui::Context::default().run_ui(Default::default(), |ui| {
            let _ = view.dock(
                ui,
                "case",
                None,
                std::slice::from_ref(&failed_source),
                &[],
                std::slice::from_ref(&job),
                None,
                true,
                true,
                true,
            );
        });
        output.textures_delta.clear();
        let labels: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect();
        assert!(labels.contains(&"Delete source"), "{labels:?}");
    }

    #[test]
    fn details_groups_running_queued_failed_and_completed_sections() {
        let source = DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Laptop1Final.E01".into(),
            path: String::new(),
            canonical_path: String::new(),
            kind: "disk-image".into(),
            status: "ready".into(),
            file_count: 100,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: "time".into(),
            updated_at: "time".into(),
        };
        let template = fixture().jobs.pop().unwrap();
        let mut jobs = vec![JobRecord {
            id: "root".into(),
            parent_job_id: None,
            technique_id: None,
            status: "running".into(),
            processed: 2,
            total: Some(6),
            error: None,
            message: "Running 6 techniques".into(),
            ..template.clone()
        }];
        for (id, status, phase, msg) in [
            ("done_a", "complete", "complete", "done"),
            ("queue_a", "queued", "queued", "queued"),
            ("run_a", "running", "analyzing", "analyzing"),
            (
                "wait_a",
                "running",
                "waiting-upstream",
                "Current indexed inputs processed; waiting for selected producer/classification closure",
            ),
            ("skip_a", "skipped", "skipped", "skipped"),
            ("fail_a", "failed", "failed", "failed"),
        ] {
            jobs.push(JobRecord {
                id: id.into(),
                technique_id: Some(id.into()),
                parent_job_id: Some("root".into()),
                status: status.into(),
                phase: phase.into(),
                message: msg.into(),
                error: (status == "failed").then(|| "boom".into()),
                ..template.clone()
            });
        }
        let ctx = egui::Context::default();
        let mut view = ProgressView {
            open: true,
            ..Default::default()
        };
        let mut output = ctx.run_ui(Default::default(), |ui| {
            let _ = view.dock(
                ui,
                "case",
                None,
                std::slice::from_ref(&source),
                &[],
                &jobs,
                None,
                true,
                true,
                false,
            );
        });
        output.textures_delta.clear();
        let labels: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect();
        let pos = |needle: &str| {
            labels
                .iter()
                .position(|&s| s == needle)
                .unwrap_or_else(|| panic!("missing {needle} in {labels:?}"))
        };
        assert!(pos("Running (1)") < pos("Waiting (1)"));
        assert!(pos("Waiting (1)") < pos("Queued (1)"));
        assert!(pos("Queued (1)") < pos("Failed (1)"));
        assert!(pos("Failed (1)") < pos("Completed (1)"));
        assert!(pos("Completed (1)") < pos("Skipped (1)"));
        // Active run keeps Running, Waiting, Queued, Failed visible and Completed/Skipped collapsed by default.
        assert!(labels.contains(&"run_a"));
        assert!(labels.contains(&"wait_a"));
        assert!(labels.contains(&"waiting"));
        assert!(labels.contains(&"queue_a"));
        assert!(labels.contains(&"fail_a"));
        assert!(!labels.contains(&"done_a"));
        assert!(!labels.contains(&"skip_a"));

        // Elapsed timer formatting checks.
        assert_eq!(format_elapsed_seconds(45), "45s");
        assert_eq!(format_elapsed_seconds(198), "3m 18s");
        assert_eq!(format_elapsed_seconds(3852), "1h 04m 12s");
        let mut timed = template.clone();
        timed.status = "complete".into();
        timed.started_at = Some("2026-12-19T08:00:00Z".into());
        timed.completed_at = Some("2026-12-19T08:03:18Z".into());
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-19T08:10:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(job_elapsed_seconds(&timed, now), Some(198));
        timed.status = "running".into();
        timed.completed_at = None;
        assert_eq!(job_elapsed_seconds(&timed, now), Some(600));
        // Per-technique ETA calculation checks (10/20 after 600s -> 600s remaining; waiting has no ETA).
        timed.processed = 10;
        timed.total = Some(20);
        timed.phase = "analyzing".into();
        assert_eq!(job_eta_seconds(&timed, now), Some(600));
        timed.processed = 20;
        assert_eq!(job_eta_seconds(&timed, now), None);
        timed.processed = 10;
        timed.phase = "waiting-upstream".into();
        assert_eq!(job_eta_seconds(&timed, now), None);
        assert!(
            waiting_display_message(&JobRecord {
                phase: "waiting-heavy-io".into(),
                ..timed.clone()
            })
            .contains("heavy I/O")
        );
    }

    #[test]
    fn technique_row_context_menu_offers_defer_and_cancel() {
        let ctx = egui::Context::default();
        let source = DataSourceRecord {
            id: "s".into(),
            case_id: "c".into(),
            name: "image.e01".into(),
            path: "/evidence/image.e01".into(),
            canonical_path: "/evidence/image.e01".into(),
            kind: "disk-image".into(),
            status: "complete".into(),
            created_at: "2026-12-19T00:00:00Z".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
            file_count: 100,
            artifact_count: 5,
            technique_ids: Vec::new(),
            error: None,
        };
        let child = JobRecord {
            id: "child-run".into(),
            case_id: "c".into(),
            data_source_id: "s".into(),
            parent_job_id: Some("parent".into()),
            technique_id: Some("org.martyrdom.file.type".into()),
            technique_version: Some("1.0".into()),
            status: "running".into(),
            phase: "analyzing".into(),
            processed: 50,
            total: Some(100),
            warning_count: 0,
            message: "Scanning files".into(),
            error: None,
            created_at: "2026-12-19T00:00:00Z".into(),
            started_at: Some("2026-12-19T00:00:00Z".into()),
            completed_at: None,
            elapsed_ms: 0,
        };
        let mut row_pos = egui::pos2(0.0, 0.0);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 300.0),
            )),
            ..Default::default()
        };
        let mut out1 = ctx.run_ui(input.clone(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let start = ui.cursor().min;
                let _ = current_row(ui, &child, None, &[], &[source.clone()], 0);
                row_pos = egui::pos2(start.x + 80.0, start.y + 10.0);
            });
        });
        out1.textures_delta.clear();
        // Right-click on the technique row to open the context menu.
        let mut click = input.clone();
        click.time = Some(0.1);
        click.events.push(egui::Event::PointerMoved(row_pos));
        click.events.push(egui::Event::PointerButton {
            pos: row_pos,
            button: egui::PointerButton::Secondary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        });
        let mut out2 = ctx.run_ui(click, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let _ = current_row(ui, &child, None, &[], &[source.clone()], 0);
            });
        });
        out2.textures_delta.clear();
        let mut release = input.clone();
        release.time = Some(0.2);
        release.events.push(egui::Event::PointerMoved(row_pos));
        release.events.push(egui::Event::PointerButton {
            pos: row_pos,
            button: egui::PointerButton::Secondary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        });
        let mut out3 = ctx.run_ui(release, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let _ = current_row(ui, &child, None, &[], &[source.clone()], 0);
            });
        });
        out3.textures_delta.clear();
        let mut settled = input.clone();
        settled.time = Some(0.3);
        let mut output = ctx.run_ui(settled, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let _ = current_row(ui, &child, None, &[], &[source.clone()], 0);
            });
        });
        output.textures_delta.clear();
        let mut cancel_pos = None;
        let texts: Vec<&str> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(t) => {
                    let text = t.galley.text();
                    if text == "Cancel technique" {
                        let rect = egui::Rect::from_min_size(t.pos, t.galley.size());
                        cancel_pos = Some(rect.center());
                    }
                    Some(text)
                }
                _ => None,
            })
            .collect();
        assert!(
            texts.contains(&"Move later in queue"),
            "missing Move later in queue in {texts:?}"
        );
        assert!(
            texts.contains(&"Cancel technique"),
            "missing Cancel technique in {texts:?}"
        );
        let cancel_pos = cancel_pos.expect("Cancel technique label position");
        let mut press_cancel = input.clone();
        press_cancel.time = Some(0.4);
        press_cancel.events.push(egui::Event::PointerMoved(cancel_pos));
        press_cancel.events.push(egui::Event::PointerButton {
            pos: cancel_pos,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        });
        let mut out_press = ctx.run_ui(press_cancel, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let _ = current_row(ui, &child, None, &[], &[source.clone()], 0);
            });
        });
        out_press.textures_delta.clear();
        let mut release_cancel = input.clone();
        release_cancel.time = Some(0.5);
        release_cancel.events.push(egui::Event::PointerMoved(cancel_pos));
        release_cancel.events.push(egui::Event::PointerButton {
            pos: cancel_pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        });
        let mut clicked_action = None;
        let mut out_release = ctx.run_ui(release_cancel, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                clicked_action = current_row(ui, &child, None, &[], &[source.clone()], 0);
            });
        });
        out_release.textures_delta.clear();
        assert!(
            matches!(
                clicked_action,
                Some(DockAction::Command(crate::Command::CancelTechnique {
                    ref case_id,
                    ref source_id,
                    ref job_id,
                })) if case_id == "c" && source_id == "s" && job_id == "child-run"
            ),
            "expected CancelTechnique action on click (got_action={})",
            clicked_action.is_some()
        );
    }

    #[test]
    fn segmented_progress_bar_orders_waiting_failed_skipped_running_finished() {
        let breakdown = StageBreakdown {
            waiting: 4,
            failed: 1,
            skipped: 3,
            cancelled: 1,
            running: 2,
            finished: 9,
            queued: 5,
        };
        let bar = egui::Rect::from_min_size(egui::pos2(10.0, 2.0), egui::vec2(250.0, 10.0));
        let rects = compute_stage_segment_rects(breakdown, bar);
        let labels: Vec<&str> = rects.iter().map(|(label, _, _, _)| *label).collect();
        assert_eq!(
            labels,
            vec!["Waiting", "Failed", "Skipped", "Running", "Finished"]
        );
        // Each segment is distinct, non-overlapping, left-to-right, and visibly wide.
        for pair in rects.windows(2) {
            assert!(pair[0].3.width() >= 3.0);
            assert!(pair[0].3.max.x < pair[1].3.min.x);
        }
        assert!(rects.last().unwrap().3.max.x < bar.max.x);
        // When no queued techniques remain, segments span cleanly to bar.max.x.
        let complete = StageBreakdown {
            queued: 0,
            ..breakdown
        };
        let full = compute_stage_segment_rects(complete, bar);
        assert_eq!(full.len(), 5);
        assert!((full.last().unwrap().3.max.x - bar.max.x).abs() < 0.01);
    }

    #[test]
    fn parent_progress_counts_advance_from_child_stage_breakdown() {
        let mut parent = fixture().jobs[0].clone();
        parent.id = "p1".into();
        parent.data_source_id = "s1".into();
        parent.status = "running".into();
        parent.phase = "techniques".into();
        parent.processed = 0;
        parent.total = Some(200);
        let stages = StageBreakdown {
            waiting: 2,
            failed: 1,
            skipped: 30,
            cancelled: 1,
            running: 4,
            finished: 20,
            queued: 142,
        };
        let (frac, text) = job_progress_display_with_stages(&parent, stages);
        assert_eq!(text, "52 / 200   ·   26%");
        assert!((frac - 0.26).abs() < 0.001);
    }

    #[test]
    fn formats_preserved_elapsed_timing_and_resume_states() {
        assert_eq!(format_duration_ms(45), "45ms");
        assert_eq!(format_duration_ms(450), "0.5s");
        assert_eq!(format_duration_ms(3_200), "3.2s");
        assert_eq!(format_duration_ms(45_000), "45s");
        assert_eq!(format_duration_ms(125_000), "2m 05s");
        assert_eq!(format_duration_ms(3_852_000), "1h 04m 12s");

        assert_eq!(display_status("running", "resuming"), "resuming");
        assert_eq!(display_status("running", "paused"), "paused");
        assert_eq!(display_status("running", "parsing"), "running");
        assert_eq!(display_status("complete", "complete"), "complete");

        let source = DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Disk".into(),
            path: String::new(),
            canonical_path: String::new(),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 10,
            artifact_count: 5,
            technique_ids: vec![],
            error: None,
            created_at: "2026-01-15T10:00:00Z".into(),
            updated_at: "2026-01-15T10:00:00Z".into(),
        };
        let mut parent = fixture().jobs.pop().unwrap();
        parent.id = "parent".into();
        parent.parent_job_id = None;
        parent.technique_id = None;
        parent.status = "running".into();
        parent.phase = "resuming".into();
        parent.elapsed_ms = 84_000;
        parent.error = None;
        parent.message = "Resuming 1 remaining technique".into();

        let ctx = egui::Context::default();
        let mut view = ProgressView {
            open: true,
            ..Default::default()
        };
        let mut output = ctx.run_ui(Default::default(), |ui| {
            let _ = view.dock(
                ui,
                "case",
                None,
                std::slice::from_ref(&source),
                &[],
                std::slice::from_ref(&parent),
                None,
                true,
                false,
                false,
            );
        });
        output.textures_delta.clear();
        let labels: Vec<&str> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            })
            .collect();
        assert!(labels.contains(&"resuming"), "expected resuming badge: {labels:?}");
        assert!(labels.contains(&"1m 24s"), "expected 1m 24s elapsed badge: {labels:?}");
        assert!(
            labels.iter().any(|l| l.contains("Elapsed: 1m 24s")),
            "expected Elapsed timestamp entry: {labels:?}"
        );
    }

    #[test]
    fn job_eta_suppresses_early_spikes_and_prefers_active_elapsed_ms() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-01-15T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut job = fixture().jobs.pop().unwrap();
        job.status = "running".into();
        job.phase = "processing".into();
        // Started 2 hours ago (e.g., idle during Bucket 0 or across a restart),
        // but only 1 of 25,000 items has completed.
        job.started_at = Some("2026-01-15T10:00:00Z".into());
        job.completed_at = None;
        job.processed = 1;
        job.total = Some(25_000);
        job.elapsed_ms = 500;
        assert_eq!(
            job_eta_seconds(&job, now),
            None,
            "1/25,000 must not extrapolate a multi-thousand-hour ETA"
        );

        // Once enough items have completed, ETA uses active elapsed_ms (10s for 1,000 items
        // => 240s remaining for 24,000 items), not the stale 2-hour started_at wall clock.
        job.processed = 1_000;
        job.elapsed_ms = 10_000;
        assert_eq!(job_elapsed_seconds(&job, now), Some(10));
        assert_eq!(job_eta_seconds(&job, now), Some(240));
    }

    #[test]
    fn live_clocks_tick_running_parent_and_active_children_in_real_time() {
        let now_utc = chrono::DateTime::parse_from_rfc3339("2026-01-15T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let t0 = Instant::now();
        let mut parent = fixture().jobs.pop().unwrap();
        parent.id = "parent-live".into();
        parent.case_id = "case".into();
        parent.parent_job_id = None;
        parent.status = "running".into();
        parent.phase = "techniques".into();
        parent.elapsed_ms = 12_000;

        let mut active_child = parent.clone();
        active_child.id = "child-active".into();
        active_child.parent_job_id = Some("parent-live".into());
        active_child.processed = 25;
        active_child.elapsed_ms = 5_000;

        let mut idle_bucket_child = parent.clone();
        idle_bucket_child.id = "child-idle".into();
        idle_bucket_child.parent_job_id = Some("parent-live".into());
        idle_bucket_child.processed = 0;
        idle_bucket_child.elapsed_ms = 0;

        let mut waiting_child = parent.clone();
        waiting_child.id = "child-wait".into();
        waiting_child.parent_job_id = Some("parent-live".into());
        waiting_child.phase = "waiting-upstream".into();
        waiting_child.processed = 2;
        waiting_child.elapsed_ms = 3_000;

        let jobs = vec![
            parent.clone(),
            active_child.clone(),
            idle_bucket_child.clone(),
            waiting_child.clone(),
        ];

        let mut view = ProgressView::default();
        assert!(view.sync_live_clocks("case", &jobs, t0, now_utc));
        let t3 = t0 + Duration::from_secs(3);
        // Even before the next SQLite poll, running parent and active child tick +3s.
        assert_eq!(
            live_elapsed_ms_for(&view.live_clocks, &parent, None, t3),
            Some(15_000)
        );
        assert_eq!(
            live_elapsed_ms_for(&view.live_clocks, &active_child, None, t3),
            Some(8_000)
        );
        // Idle-bucket child (0 processed, 0 elapsed) and waiting child do NOT tick.
        assert_eq!(
            live_elapsed_ms_for(&view.live_clocks, &idle_bucket_child, None, t3),
            None
        );
        assert_eq!(
            live_elapsed_ms_for(&view.live_clocks, &waiting_child, None, t3),
            Some(3_000)
        );

        // When backend reports 14_500ms at t3 (500ms behind the UI's 15_000ms),
        // clock stays smoothly monotonic at 15_000ms instead of jumping backwards.
        let mut updated_jobs = jobs;
        updated_jobs[0].elapsed_ms = 14_500;
        assert!(view.sync_live_clocks("case", &updated_jobs, t3, now_utc));
        assert_eq!(
            live_elapsed_ms_for(&view.live_clocks, &updated_jobs[0], None, t3),
            Some(15_000)
        );
    }

    #[test]
    fn eta_tracker_resets_window_when_derived_pass_expands_total() {
        let mut tracker = JobEtaTracker::default();
        let t0 = Instant::now();
        // Pass 1: fast 500 files/sec up to 161,279 files in ~322s.
        tracker.observe(50_000, 161_279, 100_000, t0);
        tracker.observe(161_279, 161_279, 322_558, t0 + Duration::from_secs(2));
        // Pass 2: 49,881 derived files added -> total expands to 211,160.
        // Derived files process at 150 files/sec (6.67ms/file, ~3x slower).
        tracker.observe(161_279, 211_160, 322_558, t0 + Duration::from_secs(10));
        tracker.observe(162_779, 211_160, 332_558, t0 + Duration::from_secs(20));
        tracker.observe(164_279, 211_160, 342_558, t0 + Duration::from_secs(30));
        // Remaining = 46,881 files at 150/s => ~313s (NOT ~94s from Pass 1's cumulative rate!).
        let eta = tracker
            .eta_seconds(164_279, 211_160, t0 + Duration::from_secs(30))
            .expect("Pass 2 ETA available");
        assert!(
            (280..=350).contains(&eta),
            "expected Pass 2 ETA near 313s, got {eta}s"
        );
    }

    #[test]
    fn eta_tracker_adapts_quickly_to_slower_disk_region_and_embedded_archives() {
        let mut tracker = JobEtaTracker::default();
        let t0 = Instant::now();
        // Embedded extraction: 54 archives, ~10s per archive on average.
        tracker.observe(2, 54, 20_000, t0);
        tracker.observe(5, 54, 50_000, t0 + Duration::from_secs(30));
        // Remaining 49 archives * 10s = ~490s.
        let eta = tracker
            .eta_seconds(5, 54, t0 + Duration::from_secs(30))
            .expect("embedded extraction ETA available");
        assert!(
            (440..=540).contains(&eta),
            "expected embedded ETA near 490s, got {eta}s"
        );
        // 5 seconds later while next archive is still mid-parse, ETA counts down smoothly.
        let eta_mid = tracker
            .eta_seconds(5, 54, t0 + Duration::from_secs(35))
            .expect("mid-parse countdown ETA");
        assert!(eta_mid < eta && eta_mid >= eta.saturating_sub(6));
    }
}
