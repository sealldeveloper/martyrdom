//! Case-level coverage is derived from reported jobs, not inferred from file counts.
use super::{DataSourceRecord, JobRecord, TechniqueSummary, egui};
use std::collections::{BTreeMap, HashMap, HashSet};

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
        let states: BTreeMap<_, _> = latest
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

#[derive(Default)]
pub struct Dashboard {
    pub open: bool,
    case: String,
    query: String,
    gaps_only: bool,
}

fn attention(status: &str, warnings: u64, error: bool) -> bool {
    warnings > 0 || error || !matches!(status, "complete" | "completed" | "succeeded" | "success")
}

fn shortfall(processed: u64, total: Option<u64>) -> Option<u64> {
    total
        .and_then(|expected| expected.checked_sub(processed))
        .filter(|n| *n > 0)
}

fn scoped_jobs<'a>(
    case: &str,
    sources: &HashSet<&str>,
    jobs: &'a [JobRecord],
) -> Vec<&'a JobRecord> {
    jobs.iter()
        .filter(|job| job.case_id == case && sources.contains(job.data_source_id.as_str()))
        .collect()
}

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
        }
        if !self.open {
            return;
        }
        let bounds = ctx.content_rect().shrink(12.);
        let size = egui::vec2(760., 520.).min(bounds.size());
        egui::Window::new("Evidence coverage")
            .default_rect(egui::Rect::from_center_size(bounds.center(), size))
            .min_size(egui::vec2(540., 310.).min(bounds.size()))
            .constrain_to(bounds).max_size(bounds.size()).vscroll(true).open(&mut self.open).show(ctx, |ui| {
            let ids: HashSet<_> = sources.iter().filter(|s| s.case_id == case).map(|s| s.id.as_str()).collect();
            let scoped = scoped_jobs(case, &ids, jobs);
            if history_limit_reached(case, jobs) {
                ui.colored_label(ui.visuals().warn_fg_color,
                    "500-job history limit reached. Parent jobs are listed first; module runs and older jobs may be missing.");
            }
            // Avoid scanning the whole history per source, but skip indexing small cases.
            let groups = (ids.len() >= 32 && scoped.len() >= 64).then(|| group_jobs(&scoped));
            let mut totals = BTreeMap::<&str,usize>::new();
            let mut warnings = 0u64;
            for job in &scoped {
                *totals.entry(&job.status).or_default()+=1;
                warnings=warnings.saturating_add(job.warning_count);
            }
            ui.horizontal_wrapped(|ui| {
                ui.strong(crate::count_label(ids.len() as u64, "source"));
                for (status,n) in totals {
                    ui.separator();
                    let color = match status {
                        "failed" => ui.visuals().error_fg_color,
                        "running" | "queued" => ui.visuals().hyperlink_color,
                        _ => ui.visuals().text_color(),
                    };
                    ui.colored_label(color, format!("{n} {status}"));
                }
                ui.separator();
                let color = if warnings > 0 { ui.visuals().warn_fg_color } else { ui.visuals().text_color() };
                ui.colored_label(color, crate::count_label(warnings, "reported warning"));
            });
            ui.weak("Loaded history for listed sources, including retries. Counts are reported work units, not unique files. Missing results are not proof of a skip.");
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.query).desired_width(265.).hint_text("Source, module, status or message"));
                ui.checkbox(&mut self.gaps_only,"Warnings, gaps & unfinished only");
                if (!self.query.is_empty() || self.gaps_only) && ui.button("Reset filters").clicked() {
                    self.query.clear();
                    self.gaps_only = false;
                }
            });
            let query=self.query.trim().to_lowercase();
            crate::theme::tool_results(ui, "coverage-results", |ui| {
                if ids.is_empty() {
                    ui.weak("No data sources in this case.");
                }
                for source in sources.iter().filter(|s|s.case_id==case) {
                    ui.separator();
                    ui.add(egui::Label::new(egui::RichText::new(&source.name).strong()).wrap());
                    ui.weak(format!("{} · {} · {}", source.status, crate::count_label(source.file_count,"indexed entry"), crate::count_label(source.artifact_count,"artifact")));
                    let mut visible = false;
                    if let Some(err)=&source.error {ui.colored_label(ui.visuals().error_fg_color,err);}
                    let mut seen=HashSet::new();
                    let source_matches = query.is_empty() || source.name.to_lowercase().contains(&query);
                    let matches = |text: &str| source_matches || text.to_lowercase().contains(&query);
                    let candidates = match &groups {
                        Some(by_source) => by_source.get(source.id.as_str()).map_or(&[][..], Vec::as_slice),
                        None => scoped.as_slice(),
                    };
                    for job in candidates.iter().copied().filter(|j|j.data_source_id==source.id) {
                        if let Some(id)=&job.technique_id {seen.insert(id.as_str());}
                        let difference=shortfall(job.processed,job.total);
                        if self.gaps_only && difference.is_none() && !attention(&job.status,job.warning_count,job.error.is_some()) {continue;}
                        let module=job.technique_id.as_deref().unwrap_or("Source job");
                        let total=job.total.map(crate::grouped_count).unwrap_or_else(||"?".into());
                        let gap=difference.map(|n|format!(" · {} below reported total",crate::count_label(n,"unit"))).unwrap_or_default();
                        let title=format!("{module} · {} · {}/{} · {}{gap}",job.status,crate::grouped_count(job.processed),total,crate::count_label(job.warning_count, "warning"));
                        if !matches(&title) && !matches(&job.message) && !matches(job.error.as_deref().unwrap_or_default()) {continue;}
                        visible = true;
                        egui::CollapsingHeader::new(title).id_salt((&source.id,&job.id)).show(ui, |ui| {
                            ui.label(format!("{} · {}", job.phase, job.created_at));
                            ui.monospace(format!("Job: {}", job.id));
                            if let Some(version) = &job.technique_version { ui.label(format!("Module version: {version}")); }
                            if let Some(parent) = &job.parent_job_id { ui.monospace(format!("Parent job: {parent}")); }
                            if let Some(start) = &job.started_at { ui.label(format!("Started: {start}")); }
                            if let Some(end) = &job.completed_at { ui.label(format!("Completed: {end}")); }
                            ui.label(&job.message);
                            if let Some(err)=&job.error {ui.colored_label(ui.visuals().error_fg_color,err);}
                        });
                    }
                    for id in &source.technique_ids {
                        if !seen.contains(id.as_str()) && matches(id) {
                            visible = true;
                            ui.label(format!("{id} · requested, no job in loaded history"));
                        }
                    }
                    let mut unsupported=vec![];
                    let mut absent=vec![];
                    for t in techniques {
                        if seen.contains(t.id.as_str()) || source.technique_ids.contains(&t.id) || !(matches(&t.id)||matches(&t.name)) {continue;}
                        if !t.supported_source_kinds.is_empty() && !t.supported_source_kinds.contains(&source.kind) && !t.supported_source_kinds.iter().any(|k|k=="*") {
                            unsupported.push(t.name.as_str());
                        } else {absent.push(t.name.as_str());}
                    }
                    for (label,list) in [("Source kind not listed as supported",unsupported),("No matching request or job",absent)] {
                        if !list.is_empty() {
                            visible = true;
                            egui::CollapsingHeader::new(format!("{label} ({})",list.len())).id_salt((&source.id,label)).show(ui, |ui| {
                                for name in list { ui.label(name); }
                            });
                        }
                    }
                    if !visible {
                        ui.weak(if query.is_empty() && !self.gaps_only { "No job history or module information available." } else { "No jobs or modules match these filters." });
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
