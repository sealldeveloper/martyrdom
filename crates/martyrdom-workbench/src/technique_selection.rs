//! Headless technique selection, compatibility filtering, and run planning.
//!
//! Source kinds are enforced by the coordinator. Preserving the user's full
//! selection allows review across source-kind changes while ensuring only
//! compatible, installed technique IDs are submitted.

use std::collections::{HashMap, HashSet};

use martyrdom_core::models::{JobRecord, TechniqueSummary};
use serde::{Deserialize, Serialize};

/// A selected, known technique that cannot run against the target source kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedTechnique {
    pub id: String,
    pub name: String,
    pub reason: String,
}

/// Result of resolving a requested selection against the installed catalog
/// for a specific data source kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TechniqueSelectionPlan {
    pub source_kind: String,
    pub runnable: Vec<String>,
    pub skipped: Vec<SkippedTechnique>,
    pub unknown: Vec<String>,
}

fn supports_source_kind(technique: &TechniqueSummary, source_kind: &str) -> bool {
    technique
        .supported_source_kinds
        .iter()
        .any(|k| k == source_kind)
}

/// Return every installed technique ID in catalog order.
pub fn all_ids(catalog: &[TechniqueSummary]) -> Vec<String> {
    catalog.iter().map(|t| t.id.clone()).collect()
}

/// Return every installed technique ID that supports `source_kind`.
pub fn compatible_ids(catalog: &[TechniqueSummary], source_kind: &str) -> Vec<String> {
    catalog
        .iter()
        .filter(|t| supports_source_kind(t, source_kind))
        .map(|t| t.id.clone())
        .collect()
}

/// Return every compatible installed technique ID enabled by default.
pub fn default_ids(catalog: &[TechniqueSummary], source_kind: &str) -> Vec<String> {
    catalog
        .iter()
        .filter(|t| t.enabled_by_default && supports_source_kind(t, source_kind))
        .map(|t| t.id.clone())
        .collect()
}

/// Return compatible technique IDs that are failed, cancelled, or have never
/// completed/skipped/queued/started at their currently installed version for
/// `source_id`.
pub fn missing_ids(
    catalog: &[TechniqueSummary],
    source_kind: &str,
    latest_jobs: &[JobRecord],
    source_id: &str,
) -> Vec<String> {
    let mut latest_by_key: HashMap<(&str, &str), (&str, &str)> = HashMap::new();
    for job in latest_jobs {
        if job.data_source_id != source_id || job.parent_job_id.is_none() {
            continue;
        }
        let (Some(technique_id), Some(technique_version)) = (
            job.technique_id.as_deref(),
            job.technique_version.as_deref(),
        ) else {
            continue;
        };
        let key = (technique_id, technique_version);
        match latest_by_key.get_mut(&key) {
            Some((existing_status, existing_created_at)) => {
                if *existing_created_at <= job.created_at.as_str() {
                    *existing_status = job.status.as_str();
                    *existing_created_at = job.created_at.as_str();
                }
            }
            None => {
                latest_by_key.insert(key, (job.status.as_str(), job.created_at.as_str()));
            }
        }
    }

    catalog
        .iter()
        .filter(|t| supports_source_kind(t, source_kind))
        .filter(|t| {
            let status = latest_by_key
                .get(&(t.id.as_str(), t.version.as_str()))
                .map(|(status, _)| *status);
            !matches!(status, Some("complete" | "skipped" | "running" | "queued"))
        })
        .map(|t| t.id.clone())
        .collect()
}

/// Count how many entries in `selection` are compatible with `source_kind`.
pub fn runnable_count(
    catalog: &[TechniqueSummary],
    source_kind: &str,
    selection: &[String],
) -> usize {
    if selection.is_empty() || catalog.is_empty() {
        return 0;
    }
    let supported: HashSet<&str> = catalog
        .iter()
        .filter(|t| supports_source_kind(t, source_kind))
        .map(|t| t.id.as_str())
        .collect();
    selection
        .iter()
        .filter(|id| supported.contains(id.as_str()))
        .count()
}

/// Filter `selection` down to technique IDs compatible with `source_kind`,
/// preserving selection order.
pub fn runnable(
    catalog: &[TechniqueSummary],
    source_kind: &str,
    selection: &[String],
) -> Vec<String> {
    if selection.is_empty() || catalog.is_empty() {
        return Vec::new();
    }
    let supported: HashSet<&str> = catalog
        .iter()
        .filter(|t| supports_source_kind(t, source_kind))
        .map(|t| t.id.as_str())
        .collect();
    selection
        .iter()
        .filter(|id| supported.contains(id.as_str()))
        .cloned()
        .collect()
}

/// Partition `selection` into runnable IDs, skipped known techniques with
/// human-readable reasons, and unknown technique IDs.
pub fn plan_selection(
    catalog: &[TechniqueSummary],
    source_kind: &str,
    selection: &[String],
) -> TechniqueSelectionPlan {
    let by_id: HashMap<&str, &TechniqueSummary> =
        catalog.iter().map(|t| (t.id.as_str(), t)).collect();
    let mut runnable_ids = Vec::new();
    let mut skipped = Vec::new();
    let mut unknown = Vec::new();
    let mut seen_skipped = HashSet::new();
    let mut seen_unknown = HashSet::new();

    for id in selection {
        match by_id.get(id.as_str()) {
            Some(technique) if supports_source_kind(technique, source_kind) => {
                runnable_ids.push(id.clone());
            }
            Some(technique) => {
                if seen_skipped.insert(technique.id.as_str()) {
                    let reason = if technique.supported_source_kinds.is_empty() {
                        "no source runner available".to_owned()
                    } else {
                        format!("requires {}", technique.supported_source_kinds.join(" or "))
                    };
                    skipped.push(SkippedTechnique {
                        id: technique.id.clone(),
                        name: technique.name.clone(),
                        reason,
                    });
                }
            }
            None => {
                if seen_unknown.insert(id.as_str()) {
                    unknown.push(id.clone());
                }
            }
        }
    }

    TechniqueSelectionPlan {
        source_kind: source_kind.to_owned(),
        runnable: runnable_ids,
        skipped,
        unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(id: &str, version: &str, enabled_by_default: bool, kinds: &[&str]) -> TechniqueSummary {
        TechniqueSummary {
            id: id.into(),
            name: format!("Name for {id}"),
            description: String::new(),
            version: version.into(),
            category: "fixture".into(),
            enabled_by_default,
            supported_source_kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
        }
    }

    fn job(
        source_id: &str,
        technique_id: Option<&str>,
        version: Option<&str>,
        parent_job_id: Option<&str>,
        status: &str,
        created_at: &str,
    ) -> JobRecord {
        JobRecord {
            id: format!("job-{status}"),
            case_id: "case-1".into(),
            data_source_id: source_id.into(),
            technique_id: technique_id.map(str::to_owned),
            technique_version: version.map(str::to_owned),
            parent_job_id: parent_job_id.map(str::to_owned),
            status: status.into(),
            phase: String::new(),
            processed: 0,
            total: None,
            warning_count: 0,
            message: String::new(),
            error: None,
            created_at: created_at.into(),
            started_at: None,
            completed_at: None,
            elapsed_ms: 0,
        }
    }

    #[test]
    fn all_compatible_and_default_ids_filter_accurately() {
        let catalog = [
            fixture("optional", "1.0", false, &["directory", "disk-image"]),
            fixture("default-dir", "1.0", true, &["directory"]),
            fixture("container", "1.0", true, &["disk-image"]),
            fixture("unscheduled", "1.0", true, &[]),
        ];

        assert_eq!(
            all_ids(&catalog),
            ["optional", "default-dir", "container", "unscheduled"]
        );
        assert_eq!(
            compatible_ids(&catalog, "directory"),
            ["optional", "default-dir"]
        );
        assert_eq!(default_ids(&catalog, "directory"), ["default-dir"]);
        assert_eq!(
            compatible_ids(&catalog, "disk-image"),
            ["optional", "container"]
        );
        assert_eq!(default_ids(&catalog, "disk-image"), ["container"]);
    }

    #[test]
    fn runnable_and_count_preserve_skips_across_source_changes() {
        let catalog = [
            fixture("optional", "1", false, &["directory", "disk-image"]),
            fixture("container", "1", false, &["disk-image"]),
            fixture("unscheduled", "1", false, &[]),
        ];
        let selected = all_ids(&catalog);
        assert_eq!(selected, ["optional", "container", "unscheduled"]);
        assert_eq!(runnable(&catalog, "directory", &selected), ["optional"]);
        assert_eq!(runnable_count(&catalog, "directory", &selected), 1);
        assert_eq!(
            runnable(&catalog, "disk-image", &selected),
            ["optional", "container"]
        );
        assert_eq!(runnable_count(&catalog, "disk-image", &selected), 2);
        assert!(runnable(&catalog, "directory", &selected[1..]).is_empty());
        assert_eq!(runnable_count(&catalog, "directory", &selected[1..]), 0);
    }

    #[test]
    fn missing_ids_tracks_version_and_terminal_failures() {
        let catalog = [
            fixture("done", "2.0", true, &["directory"]),
            fixture("skipped", "1.0", true, &["directory"]),
            fixture("active", "1.0", true, &["directory"]),
            fixture("queued", "1.0", true, &["directory"]),
            fixture("failed", "1.0", true, &["directory"]),
            fixture("cancelled", "1.0", true, &["directory"]),
            fixture("outdated", "2.0", true, &["directory"]),
            fixture("never-run", "1.0", false, &["directory"]),
            fixture("disk-only", "1.0", true, &["disk-image"]),
        ];

        let jobs = [
            job("src-1", Some("done"), Some("2.0"), Some("p1"), "complete", "2026-01-01T00:00:00Z"),
            job("src-1", Some("skipped"), Some("1.0"), Some("p1"), "skipped", "2026-01-01T00:00:00Z"),
            job("src-1", Some("active"), Some("1.0"), Some("p1"), "running", "2026-01-01T00:00:00Z"),
            job("src-1", Some("queued"), Some("1.0"), Some("p1"), "queued", "2026-01-01T00:00:00Z"),
            job("src-1", Some("failed"), Some("1.0"), Some("p1"), "failed", "2026-01-01T00:00:00Z"),
            job("src-1", Some("cancelled"), Some("1.0"), Some("p1"), "cancelled", "2026-01-01T00:00:00Z"),
            // Older installed version completed, but version 2.0 never ran.
            job("src-1", Some("outdated"), Some("1.0"), Some("p1"), "complete", "2026-01-01T00:00:00Z"),
            // Different source must not satisfy src-1 coverage.
            job("src-2", Some("never-run"), Some("1.0"), Some("p2"), "complete", "2026-01-01T00:00:00Z"),
            // Top-level parent job (parent_job_id == None) must not count as module run.
            job("src-1", Some("never-run"), Some("1.0"), None, "complete", "2026-01-01T00:00:00Z"),
        ];

        assert_eq!(
            missing_ids(&catalog, "directory", &jobs, "src-1"),
            ["failed", "cancelled", "outdated", "never-run"]
        );
    }

    #[test]
    fn plan_selection_classifies_runnable_skipped_and_unknown_with_camel_case_json() {
        let catalog = [
            fixture("ok", "1", true, &["directory", "disk-image"]),
            fixture("disk", "1", true, &["disk-image", "memory-dump"]),
            fixture("none", "1", false, &[]),
        ];
        let selection: Vec<String> = ["ok", "disk", "none", "ghost", "disk", "ghost"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let plan = plan_selection(&catalog, "directory", &selection);
        assert_eq!(plan.source_kind, "directory");
        assert_eq!(plan.runnable, ["ok"]);
        assert_eq!(
            plan.skipped,
            [
                SkippedTechnique {
                    id: "disk".into(),
                    name: "Name for disk".into(),
                    reason: "requires disk-image or memory-dump".into(),
                },
                SkippedTechnique {
                    id: "none".into(),
                    name: "Name for none".into(),
                    reason: "no source runner available".into(),
                },
            ]
        );
        assert_eq!(plan.unknown, ["ghost"]);

        let json = serde_json::to_value(&plan).unwrap();
        assert_eq!(json["sourceKind"], "directory");
        assert_eq!(json["runnable"][0], "ok");
        assert_eq!(json["skipped"][0]["id"], "disk");
        assert_eq!(json["unknown"][0], "ghost");

        let roundtrip: TechniqueSelectionPlan = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip, plan);
    }
}
