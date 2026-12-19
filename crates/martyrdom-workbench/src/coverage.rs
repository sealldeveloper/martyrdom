//! Headless case-level and per-source evidence coverage engine.
//! Coverage is derived from reported jobs, not inferred from file counts.

use std::collections::{BTreeMap, HashMap, HashSet};

use martyrdom_api::{
    NativeCore,
    models::{DataSourceRecord, JobRecord, TechniqueSummary},
};
use serde::Serialize;

#[derive(Debug, Clone, Default)]
pub struct SourceCoverage<'a> {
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

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageJobSummary {
    pub id: String,
    pub technique_id: Option<String>,
    pub technique_version: Option<String>,
    pub parent_job_id: Option<String>,
    pub status: String,
    pub phase: String,
    pub processed: u64,
    pub total: Option<u64>,
    pub shortfall: Option<u64>,
    pub warning_count: u64,
    pub needs_attention: bool,
    pub message: String,
    pub error: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceCoverageSummary {
    pub source_id: String,
    pub source_name: String,
    pub source_kind: String,
    pub status: String,
    pub file_count: u64,
    pub artifact_count: u64,
    pub error: Option<String>,
    pub complete: usize,
    pub skipped: usize,
    pub active: usize,
    pub missing: Vec<String>,
    pub total_compatible: usize,
    pub caption: String,
    pub jobs: Vec<CoverageJobSummary>,
    pub requested_unseen: Vec<String>,
    pub unsupported_techniques: Vec<String>,
    pub absent_techniques: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseCoverageReport {
    pub case_id: String,
    pub source_count: usize,
    pub history_limit_reached: bool,
    pub job_status_totals: BTreeMap<String, usize>,
    pub warnings: u64,
    pub sources: Vec<SourceCoverageSummary>,
}

pub fn attention(status: &str, warnings: u64, error: bool) -> bool {
    warnings > 0 || error || !matches!(status, "complete" | "completed" | "succeeded" | "success")
}

pub fn shortfall(processed: u64, total: Option<u64>) -> Option<u64> {
    total
        .and_then(|expected| expected.checked_sub(processed))
        .filter(|n| *n > 0)
}

pub fn history_limit_reached(case_id: &str, jobs: &[JobRecord]) -> bool {
    // ControlStore::list_jobs caps the case at 500 before filtering removed sources.
    jobs.iter()
        .filter(|job| job.case_id == case_id)
        .nth(499)
        .is_some()
}

pub fn compute_from_records(
    case_id: &str,
    sources: &[DataSourceRecord],
    jobs: &[JobRecord],
    latest_coverage: &[JobRecord],
    techniques: &[TechniqueSummary],
) -> CaseCoverageReport {
    let ids: HashSet<&str> = sources
        .iter()
        .filter(|s| s.case_id == case_id)
        .map(|s| s.id.as_str())
        .collect();
    let limit_reached = history_limit_reached(case_id, jobs);

    let mut by_source: HashMap<&str, Vec<&JobRecord>> = HashMap::with_capacity(ids.len());
    let mut job_status_totals = BTreeMap::<String, usize>::new();
    let mut warnings = 0u64;
    for job in jobs {
        if job.case_id == case_id && ids.contains(job.data_source_id.as_str()) {
            *job_status_totals.entry(job.status.clone()).or_default() += 1;
            warnings = warnings.saturating_add(job.warning_count);
            by_source
                .entry(job.data_source_id.as_str())
                .or_default()
                .push(job);
        }
    }

    let mut source_summaries = Vec::with_capacity(ids.len());
    for source in sources {
        if source.case_id != case_id {
            continue;
        }
        let cov = SourceCoverage::new(source, techniques, latest_coverage);
        let caption = cov.caption();
        let mut seen = HashSet::new();
        let mut job_summaries = Vec::new();
        if let Some(source_jobs) = by_source.get(source.id.as_str()) {
            for &job in source_jobs {
                if let Some(id) = &job.technique_id {
                    seen.insert(id.as_str());
                }
                let gap = shortfall(job.processed, job.total);
                let needs_attention =
                    gap.is_some() || attention(&job.status, job.warning_count, job.error.is_some());
                job_summaries.push(CoverageJobSummary {
                    id: job.id.clone(),
                    technique_id: job.technique_id.clone(),
                    technique_version: job.technique_version.clone(),
                    parent_job_id: job.parent_job_id.clone(),
                    status: job.status.clone(),
                    phase: job.phase.clone(),
                    processed: job.processed,
                    total: job.total,
                    shortfall: gap,
                    warning_count: job.warning_count,
                    needs_attention,
                    message: job.message.clone(),
                    error: job.error.clone(),
                    created_at: job.created_at.clone(),
                    started_at: job.started_at.clone(),
                    completed_at: job.completed_at.clone(),
                });
            }
        }

        let requested_set: HashSet<&str> = source.technique_ids.iter().map(String::as_str).collect();
        let mut requested_unseen = Vec::new();
        for id in &source.technique_ids {
            if !seen.contains(id.as_str()) {
                requested_unseen.push(id.clone());
            }
        }

        let mut unsupported_techniques = Vec::new();
        let mut absent_techniques = Vec::new();
        for t in techniques {
            if seen.contains(t.id.as_str()) || requested_set.contains(t.id.as_str()) {
                continue;
            }
            if !t.supported_source_kinds.is_empty()
                && !t.supported_source_kinds.contains(&source.kind)
                && !t.supported_source_kinds.iter().any(|k| k == "*")
            {
                unsupported_techniques.push(t.name.clone());
            } else {
                absent_techniques.push(t.name.clone());
            }
        }

        source_summaries.push(SourceCoverageSummary {
            source_id: source.id.clone(),
            source_name: source.name.clone(),
            source_kind: source.kind.clone(),
            status: source.status.clone(),
            file_count: source.file_count,
            artifact_count: source.artifact_count,
            error: source.error.clone(),
            complete: cov.complete,
            skipped: cov.skipped,
            active: cov.active,
            missing: cov.missing.into_iter().map(str::to_owned).collect(),
            total_compatible: cov.total,
            caption,
            jobs: job_summaries,
            requested_unseen,
            unsupported_techniques,
            absent_techniques,
        });
    }

    CaseCoverageReport {
        case_id: case_id.to_owned(),
        source_count: ids.len(),
        history_limit_reached: limit_reached,
        job_status_totals,
        warnings,
        sources: source_summaries,
    }
}

pub fn compute(core: &NativeCore, case_id: &str) -> Result<CaseCoverageReport, String> {
    if case_id.is_empty() {
        return Err("Case ID is required".into());
    }
    let sources = core.list_sources(case_id).map_err(|e| e.to_string())?;
    let jobs = core.list_jobs(case_id).map_err(|e| e.to_string())?;
    let latest = core
        .technique_coverage(case_id)
        .map_err(|e| e.to_string())?;
    let techniques = core.list_techniques();
    Ok(compute_from_records(
        case_id,
        &sources,
        &jobs,
        &latest,
        &techniques,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_job(id: &str, case: &str, source: &str) -> JobRecord {
        JobRecord {
            id: id.into(),
            case_id: case.into(),
            data_source_id: source.into(),
            technique_id: Some("picture-analyzer".into()),
            technique_version: Some("1.0".into()),
            parent_job_id: Some("parent".into()),
            status: "complete".into(),
            phase: String::new(),
            processed: 1,
            total: Some(1),
            warning_count: 1,
            message: String::new(),
            error: None,
            created_at: String::new(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        }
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

    #[test]
    fn history_limit_counts_only_current_case() {
        let mut capped = vec![sample_job("j", "a", "s"); 499];
        capped.push(sample_job("foreign", "b", "s"));
        assert!(!history_limit_reached("a", &capped));
        capped.push(sample_job("removed", "a", "old"));
        assert!(history_limit_reached("a", &capped));
    }
}
