//! Case-level coverage is derived from reported jobs, not inferred from file counts.
use super::{DataSourceRecord, JobRecord, TechniqueSummary, egui};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};

#[derive(Default)]
pub(super) struct SourceCoverage<'a> {
    pub complete: usize,
    pub skipped: usize,
    pub active: usize,
    pub missing: Vec<&'a str>,
    pub total: usize,
}

impl<'a> SourceCoverage<'a> {
    pub fn new(
        source: &DataSourceRecord,
        techniques: &'a [TechniqueSummary],
        latest: &[JobRecord],
    ) -> Self {
        let states: HashMap<_, _> = latest
            .iter()
            .filter(|j| {
                j.case_id == source.case_id
                    && j.data_source_id == source.id
                    && j.parent_job_id.is_some()
            })
            .filter_map(|j| {
                Some((
                    (j.technique_id.as_deref()?, j.technique_version.as_deref()?),
                    j.status.as_str(),
                ))
            })
            .collect();
        let mut result = Self::default();
        for t in techniques
            .iter()
            .filter(|t| t.supported_source_kinds.contains(&source.kind))
        {
            result.total += 1;
            match states.get(&(t.id.as_str(), t.version.as_str())).copied() {
                Some("complete") => result.complete += 1,
                Some("skipped") => result.skipped += 1,
                Some("running" | "queued") => result.active += 1,
                _ => result.missing.push(t.id.as_str()),
            }
        }
        result
    }

    pub fn caption(&self) -> String {
        format!(
            "Source coverage: {}/{} complete · {} skipped · {} active · {} missing",
            self.complete,
            self.total,
            self.skipped,
            self.active,
            self.missing.len()
        )
    }
}

#[derive(PartialEq, Eq)]
struct CacheKey {
    case: String,
    sources_ptr: usize,
    sources_len: usize,
    sources_fp: u64,
    jobs_ptr: usize,
    jobs_len: usize,
    jobs_fp: u64,
    techniques_ptr: usize,
    techniques_len: usize,
    query: String,
    gaps_only: bool,
}

struct CachedJob {
    job_index: usize,
    title: String,
    height: f32,
}

struct CachedSource {
    source_index: usize,
    subtitle: String,
    jobs: Vec<CachedJob>,
    requested_unseen: Vec<String>,
    unsupported: Vec<String>,
    absent: Vec<String>,
}

struct CachedProjection {
    key: CacheKey,
    source_count: usize,
    history_limit_reached: bool,
    totals: Vec<(String, usize)>,
    warnings: u64,
    sources: Vec<CachedSource>,
}

#[derive(Default)]
pub struct Dashboard {
    pub open: bool,
    case: String,
    query: String,
    gaps_only: bool,
    cache: Option<CachedProjection>,
}

fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() && haystack.is_ascii() && needle_lower.is_ascii() {
        return false;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let needle = needle_lower.as_bytes();
        haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    } else {
        haystack.to_lowercase().contains(needle_lower)
    }
}

fn sources_fingerprint(case: &str, sources: &[DataSourceRecord]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    sources.len().hash(&mut h);
    for s in sources {
        if s.case_id == case {
            s.id.hash(&mut h);
            s.name.hash(&mut h);
            s.kind.hash(&mut h);
            s.status.hash(&mut h);
            s.file_count.hash(&mut h);
            s.artifact_count.hash(&mut h);
            s.error.hash(&mut h);
            s.technique_ids.hash(&mut h);
        }
    }
    h.finish()
}

fn jobs_fingerprint(case: &str, jobs: &[JobRecord]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    jobs.len().hash(&mut h);
    for j in jobs {
        if j.case_id == case {
            j.id.hash(&mut h);
            j.data_source_id.hash(&mut h);
            j.technique_id.hash(&mut h);
            j.status.hash(&mut h);
            j.phase.hash(&mut h);
            j.processed.hash(&mut h);
            j.total.hash(&mut h);
            j.warning_count.hash(&mut h);
            j.message.hash(&mut h);
            j.error.hash(&mut h);
            j.completed_at.hash(&mut h);
        }
    }
    h.finish()
}

fn build_projection(
    key: CacheKey,
    sources: &[DataSourceRecord],
    jobs: &[JobRecord],
    techniques: &[TechniqueSummary],
) -> CachedProjection {
    let case = key.case.as_str();
    let gaps_only = key.gaps_only;
    let query = key.query.trim().to_lowercase();

    let ids: HashSet<&str> = sources
        .iter()
        .filter(|s| s.case_id == case)
        .map(|s| s.id.as_str())
        .collect();
    let limit_reached = history_limit_reached(case, jobs);

    let mut by_source: HashMap<&str, Vec<usize>> = HashMap::with_capacity(ids.len());
    let mut totals_map = BTreeMap::<&str, usize>::new();
    let mut warnings = 0u64;
    for (idx, job) in jobs.iter().enumerate() {
        if job.case_id == case && ids.contains(job.data_source_id.as_str()) {
            *totals_map.entry(job.status.as_str()).or_default() += 1;
            warnings = warnings.saturating_add(job.warning_count);
            by_source
                .entry(job.data_source_id.as_str())
                .or_default()
                .push(idx);
        }
    }
    let totals = totals_map
        .into_iter()
        .map(|(status, n)| (status.to_owned(), n))
        .collect();

    let mut cached_sources = Vec::with_capacity(ids.len());
    for (source_index, source) in sources.iter().enumerate() {
        if source.case_id != case {
            continue;
        }
        let subtitle = format!(
            "{} · {} · {}",
            source.status,
            crate::count_label(source.file_count, "indexed entry"),
            crate::count_label(source.artifact_count, "artifact")
        );
        let source_matches = query.is_empty() || contains_ignore_case(&source.name, &query);
        let matches = |text: &str| source_matches || contains_ignore_case(text, &query);

        let mut seen = HashSet::new();
        let mut cached_jobs = Vec::new();
        if let Some(indices) = by_source.get(source.id.as_str()) {
            for &job_index in indices {
                let job = &jobs[job_index];
                if let Some(id) = &job.technique_id {
                    seen.insert(id.as_str());
                }
                let difference = shortfall(job.processed, job.total);
                if gaps_only
                    && difference.is_none()
                    && !attention(&job.status, job.warning_count, job.error.is_some())
                {
                    continue;
                }
                let module = job.technique_id.as_deref().unwrap_or("Source job");
                let total = job
                    .total
                    .map(crate::grouped_count)
                    .unwrap_or_else(|| "?".into());
                let gap = difference
                    .map(|n| format!(" · {} below reported total", crate::count_label(n, "unit")))
                    .unwrap_or_default();
                let title = format!(
                    "{module} · {} · {}/{} · {}{gap}",
                    job.status,
                    crate::grouped_count(job.processed),
                    total,
                    crate::count_label(job.warning_count, "warning")
                );
                if !matches(&title)
                    && !matches(&job.message)
                    && !matches(job.error.as_deref().unwrap_or_default())
                {
                    continue;
                }
                cached_jobs.push(CachedJob {
                    job_index,
                    title,
                    height: 0.0,
                });
            }
        }

        let requested_set: HashSet<&str> = source
            .technique_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut requested_unseen = Vec::new();
        for id in &source.technique_ids {
            if !seen.contains(id.as_str()) && matches(id) {
                requested_unseen.push(format!("{id} · requested, no job in loaded history"));
            }
        }

        let mut unsupported = Vec::new();
        let mut absent = Vec::new();
        for t in techniques {
            if seen.contains(t.id.as_str())
                || requested_set.contains(t.id.as_str())
                || !(matches(&t.id) || matches(&t.name))
            {
                continue;
            }
            if !t.supported_source_kinds.is_empty()
                && !t.supported_source_kinds.contains(&source.kind)
                && !t.supported_source_kinds.iter().any(|k| k == "*")
            {
                unsupported.push(t.name.clone());
            } else {
                absent.push(t.name.clone());
            }
        }

        cached_sources.push(CachedSource {
            source_index,
            subtitle,
            jobs: cached_jobs,
            requested_unseen,
            unsupported,
            absent,
        });
    }

    CachedProjection {
        key,
        source_count: ids.len(),
        history_limit_reached: limit_reached,
        totals,
        warnings,
        sources: cached_sources,
    }
}

fn attention(status: &str, warnings: u64, error: bool) -> bool {
    warnings > 0 || error || !matches!(status, "complete" | "completed" | "succeeded" | "success")
}

fn shortfall(processed: u64, total: Option<u64>) -> Option<u64> {
    total
        .and_then(|expected| expected.checked_sub(processed))
        .filter(|n| *n > 0)
}

#[cfg(test)]
fn scoped_jobs<'a>(
    case: &str,
    sources: &HashSet<&str>,
    jobs: &'a [JobRecord],
) -> Vec<&'a JobRecord> {
    jobs.iter()
        .filter(|job| job.case_id == case && sources.contains(job.data_source_id.as_str()))
        .collect()
}

#[cfg(test)]
fn group_jobs<'a>(jobs: &[&'a JobRecord]) -> HashMap<&'a str, Vec<&'a JobRecord>> {
    let mut groups = HashMap::<_, Vec<_>>::new();
    for &job in jobs {
        groups
            .entry(job.data_source_id.as_str())
            .or_default()
            .push(job);
    }
    groups
}

fn history_limit_reached(case: &str, jobs: &[JobRecord]) -> bool {
    // ControlStore::list_jobs caps the case before we filter removed sources.
    jobs.iter()
        .filter(|job| job.case_id == case)
        .nth(499)
        .is_some()
}

impl CacheKey {
    #[allow(clippy::too_many_arguments)]
    fn matches(
        &self,
        case: &str,
        sources_ptr: usize,
        sources_len: usize,
        sources_fp: u64,
        jobs_ptr: usize,
        jobs_len: usize,
        jobs_fp: u64,
        techniques_ptr: usize,
        techniques_len: usize,
        query: &str,
        gaps_only: bool,
    ) -> bool {
        self.case == case
            && self.sources_ptr == sources_ptr
            && self.sources_len == sources_len
            && self.sources_fp == sources_fp
            && self.jobs_ptr == jobs_ptr
            && self.jobs_len == jobs_len
            && self.jobs_fp == jobs_fp
            && self.techniques_ptr == techniques_ptr
            && self.techniques_len == techniques_len
            && self.query == query
            && self.gaps_only == gaps_only
    }
}

impl Dashboard {
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        case: Option<&str>,
        sources: &[DataSourceRecord],
        jobs: &[JobRecord],
        techniques: &[TechniqueSummary],
    ) {
        let Some(case) = case else {
            *self = Self::default();
            return;
        };
        if self.case != case {
            self.case = case.to_owned();
            self.query.clear();
            self.gaps_only = false;
            self.cache = None;
        }
        if !self.open {
            return;
        }
        let sources_ptr = sources.as_ptr() as usize;
        let sources_len = sources.len();
        let sources_fp = sources_fingerprint(case, sources);
        let jobs_ptr = jobs.as_ptr() as usize;
        let jobs_len = jobs.len();
        let jobs_fp = jobs_fingerprint(case, jobs);
        let techniques_ptr = techniques.as_ptr() as usize;
        let techniques_len = techniques.len();

        let ensure_cache =
            |cache: &mut Option<CachedProjection>, query: &str, gaps_only: bool| {
                let hit = cache.as_ref().is_some_and(|c| {
                    c.key.matches(
                        case,
                        sources_ptr,
                        sources_len,
                        sources_fp,
                        jobs_ptr,
                        jobs_len,
                        jobs_fp,
                        techniques_ptr,
                        techniques_len,
                        query,
                        gaps_only,
                    )
                });
                if !hit {
                    let key = CacheKey {
                        case: case.to_owned(),
                        sources_ptr,
                        sources_len,
                        sources_fp,
                        jobs_ptr,
                        jobs_len,
                        jobs_fp,
                        techniques_ptr,
                        techniques_len,
                        query: query.to_owned(),
                        gaps_only,
                    };
                    *cache = Some(build_projection(key, sources, jobs, techniques));
                }
            };

        let Self {
            open,
            query,
            gaps_only,
            cache,
            ..
        } = self;

        let bounds = ctx.content_rect().shrink(12.);
        let size = egui::vec2(760., 520.).min(bounds.size());
        egui::Window::new("Evidence coverage")
            .default_rect(egui::Rect::from_center_size(bounds.center(), size))
            .min_size(egui::vec2(540., 310.).min(bounds.size()))
            .constrain_to(bounds)
            .max_size(bounds.size())
            .vscroll(true)
            .open(open)
            .show(ctx, |ui| {
                ensure_cache(cache, query, *gaps_only);
                if let Some(proj) = cache.as_ref() {
                    if proj.history_limit_reached {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            "500-job history limit reached. Parent jobs are listed first; module runs and older jobs may be missing.",
                        );
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(crate::count_label(proj.source_count as u64, "source"));
                        for (status, n) in &proj.totals {
                            ui.separator();
                            let color = match status.as_str() {
                                "failed" => ui.visuals().error_fg_color,
                                "running" | "queued" => ui.visuals().hyperlink_color,
                                _ => ui.visuals().text_color(),
                            };
                            ui.colored_label(color, format!("{n} {status}"));
                        }
                        ui.separator();
                        let color = if proj.warnings > 0 {
                            ui.visuals().warn_fg_color
                        } else {
                            ui.visuals().text_color()
                        };
                        ui.colored_label(
                            color,
                            crate::count_label(proj.warnings, "reported warning"),
                        );
                    });
                }
                ui.weak("Loaded history for listed sources, including retries. Counts are reported work units, not unique files. Missing results are not proof of a skip.");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(query)
                            .desired_width(265.)
                            .hint_text("Source, module, status or message"),
                    );
                    ui.checkbox(gaps_only, "Warnings, gaps & unfinished only");
                    if (!query.is_empty() || *gaps_only) && ui.button("Reset filters").clicked() {
                        query.clear();
                        *gaps_only = false;
                    }
                });
                ensure_cache(cache, query, *gaps_only);
                let query_empty = query.trim().is_empty();
                let gaps_only_val = *gaps_only;
                let proj = cache.as_mut().expect("cache populated above");
                crate::theme::tool_results(ui, "coverage-results", |ui| {
                    if proj.source_count == 0 {
                        ui.weak("No data sources in this case.");
                    }
                    let clip = ui.clip_rect();
                    for cached_source in &mut proj.sources {
                        let source = &sources[cached_source.source_index];
                        ui.separator();
                        ui.add(egui::Label::new(egui::RichText::new(&source.name).strong()).wrap());
                        ui.weak(&cached_source.subtitle);
                        let mut visible = false;
                        if let Some(err) = &source.error {
                            ui.colored_label(ui.visuals().error_fg_color, err);
                        }
                        let cull_jobs = cached_source.jobs.len() > 64;
                        let mut default_row_h = ui.spacing().interact_size.y;
                        for cached_job in &mut cached_source.jobs {
                            visible = true;
                            let job = &jobs[cached_job.job_index];
                            if cull_jobs {
                                let est_h = if cached_job.height > 0.0 {
                                    cached_job.height
                                } else {
                                    default_row_h
                                };
                                let y = ui.next_widget_position().y;
                                let id = ui.make_persistent_id((&source.id, &job.id));
                                let is_open =
                                    egui::collapsing_header::CollapsingState::load_with_default_open(
                                        ui.ctx(),
                                        id,
                                        false,
                                    )
                                    .is_open();
                                if !is_open && (y + est_h < clip.top() - 200.0 || y > clip.bottom() + 200.0) {
                                    ui.allocate_space(egui::vec2(0.0, est_h));
                                    continue;
                                }
                            }
                            let resp = egui::CollapsingHeader::new(&cached_job.title)
                                .id_salt((&source.id, &job.id))
                                .show(ui, |ui| {
                                    ui.label(format!("{} · {}", job.phase, job.created_at));
                                    ui.monospace(format!("Job: {}", job.id));
                                    if let Some(version) = &job.technique_version {
                                        ui.label(format!("Module version: {version}"));
                                    }
                                    if let Some(parent) = &job.parent_job_id {
                                        ui.monospace(format!("Parent job: {parent}"));
                                    }
                                    if let Some(start) = &job.started_at {
                                        ui.label(format!("Started: {start}"));
                                    }
                                    if let Some(end) = &job.completed_at {
                                        ui.label(format!("Completed: {end}"));
                                    }
                                    ui.label(&job.message);
                                    if let Some(err) = &job.error {
                                        ui.colored_label(ui.visuals().error_fg_color, err);
                                    }
                                });
                            if resp.body_response.is_none() {
                                let h = resp.header_response.rect.height();
                                if h > 0.0 {
                                    cached_job.height = h;
                                    default_row_h = h;
                                }
                            }
                        }
                        for line in &cached_source.requested_unseen {
                            visible = true;
                            ui.label(line);
                        }
                        for (label, list) in [
                            (
                                "Source kind not listed as supported",
                                &cached_source.unsupported,
                            ),
                            ("No matching request or job", &cached_source.absent),
                        ] {
                            if !list.is_empty() {
                                visible = true;
                                egui::CollapsingHeader::new(format!("{label} ({})", list.len()))
                                    .id_salt((&source.id, label))
                                    .show(ui, |ui| {
                                        for name in list {
                                            ui.label(name);
                                        }
                                    });
                            }
                        }
                        if !visible {
                            ui.weak(if query_empty && !gaps_only_val {
                                "No job history or module information available."
                            } else {
                                "No jobs or modules match these filters."
                            });
                        }
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coverage_keeps_retries_but_excludes_removed_sources_and_other_cases() {
        let job = |id: &str, case: &str, source: &str| JobRecord {
            id: id.into(),
            case_id: case.into(),
            data_source_id: source.into(),
            technique_id: Some("picture-analyzer".into()),
            technique_version: None,
            parent_job_id: None,
            status: "completed".into(),
            phase: String::new(),
            processed: 1,
            total: Some(1),
            warning_count: 1,
            message: String::new(),
            error: None,
            created_at: String::new(),
            started_at: None,
            completed_at: None,
        };
        let jobs = [
            job("first", "a", "s"),
            job("retry", "a", "s"),
            job("gone", "a", "old"),
            job("foreign", "b", "s"),
        ];
        let loaded = scoped_jobs("a", &HashSet::from(["s"]), &jobs);
        assert_eq!(
            loaded.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(),
            ["first", "retry"]
        );
        assert!(scoped_jobs("a", &HashSet::new(), &jobs).is_empty());
        let mixed = [&jobs[0], &jobs[2], &jobs[1], &jobs[0]];
        let groups = group_jobs(&mixed);
        assert_eq!(
            groups["s"]
                .iter()
                .map(|j| j.id.as_str())
                .collect::<Vec<_>>(),
            ["first", "retry", "first"]
        );
        assert_eq!(groups["old"][0].id, "gone");
        let mut capped = vec![jobs[0].clone(); 499];
        capped.push(jobs[3].clone()); // Foreign case must not trigger a warning.
        assert!(!history_limit_reached("a", &capped));
        capped.push(jobs[2].clone()); // Removed source still occupied a query slot.
        assert!(history_limit_reached("a", &capped));
        assert_eq!(scoped_jobs("a", &HashSet::from(["s"]), &capped).len(), 499);
    }
    #[test]
    fn counts_only_known_shortfalls() {
        assert_eq!(shortfall(17, Some(23)), Some(6));
        assert_eq!(shortfall(17, Some(17)), None);
        assert_eq!(shortfall(17, Some(12)), None);
        assert_eq!(shortfall(17, None), None);
    }
    #[test]
    fn warnings_and_unknown_states_remain_visible() {
        assert!(!attention("completed", 0, false));
        assert!(attention("completed", 1, false));
        assert!(attention("completed", 0, true));
        for state in ["failed", "skipped", "running", "unsupported", "unreported"] {
            assert!(attention(state, 0, false));
        }
    }
}
