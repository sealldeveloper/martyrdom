//! Fast, bounded DuckDB comparison engine for diffing 2 data sources or
//! 2 groups of data sources (e.g., initial vs final forensic drive sets)
//! across both indexed files and extracted artifacts.

use std::time::Instant;

use duckdb::{Connection, params_from_iter, types::Value as DuckValue};
use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

pub const DEFAULT_COMPARE_LIMIT: usize = 500;
pub const MAX_COMPARE_LIMIT: usize = 2_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceComparisonQuery {
    pub baseline_source_ids: Vec<String>,
    pub target_source_ids: Vec<String>,
    pub search: Option<String>,
    pub artifact_type: Option<String>,
    pub file_status: Option<String>,
    pub artifact_status: Option<String>,
    pub file_limit: Option<usize>,
    pub artifact_limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactTypeDelta {
    pub artifact_type: String,
    pub baseline_count: u64,
    pub target_count: u64,
    pub added: u64,
    pub removed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FileDiffRow {
    pub status: String, // "added" | "removed" | "modified"
    pub path: String,
    pub name: String,
    pub extension: String,
    pub is_directory: bool,
    pub baseline_size: Option<u64>,
    pub target_size: Option<u64>,
    pub baseline_modified: Option<String>,
    pub target_modified: Option<String>,
    pub baseline_allocation: Option<String>,
    pub target_allocation: Option<String>,
    pub baseline_file_id: Option<String>,
    pub baseline_source_id: Option<String>,
    pub target_file_id: Option<String>,
    pub target_source_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactDiffRow {
    pub status: String, // "added" | "removed"
    pub artifact_type: String,
    pub title: String,
    pub value: String,
    pub source: String,
    pub timestamp: Option<String>,
    pub delta_count: u64,
    pub artifact_id: String,
    pub file_id: Option<String>,
    pub data_source_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceComparisonResult {
    pub baseline_file_count: u64,
    pub target_file_count: u64,
    pub files_added: u64,
    pub files_removed: u64,
    pub files_modified: u64,
    pub files_unchanged: u64,
    pub baseline_artifact_count: u64,
    pub target_artifact_count: u64,
    pub artifacts_added: u64,
    pub artifacts_removed: u64,
    pub artifacts_unchanged: u64,
    pub by_type: Vec<ArtifactTypeDelta>,
    pub file_diffs: Vec<FileDiffRow>,
    pub artifact_diffs: Vec<ArtifactDiffRow>,
    pub files_truncated: bool,
    pub artifacts_truncated: bool,
    pub elapsed_ms: u64,
}

fn placeholders(n: usize) -> String {
    vec!["?"; n].join(",")
}

fn non_empty_ids(ids: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for id in ids {
        let trimmed = id.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

pub fn execute_source_comparison(
    connection: &Connection,
    case_id: &str,
    query: &SourceComparisonQuery,
) -> AppResult<SourceComparisonResult> {
    let t0 = Instant::now();
    let baseline = non_empty_ids(&query.baseline_source_ids);
    let target = non_empty_ids(&query.target_source_ids);
    if baseline.is_empty() || target.is_empty() {
        return Err(AppError::BadRequest(
            "Select at least one baseline source and at least one target source to compare".into(),
        ));
    }
    if baseline.len() > 64 || target.len() > 64 {
        return Err(AppError::BadRequest(
            "Comparison supports at most 64 sources per side".into(),
        ));
    }

    let file_limit = query
        .file_limit
        .unwrap_or(DEFAULT_COMPARE_LIMIT)
        .clamp(1, MAX_COMPARE_LIMIT);
    let artifact_limit = query
        .artifact_limit
        .unwrap_or(DEFAULT_COMPARE_LIMIT)
        .clamp(1, MAX_COMPARE_LIMIT);
    let search_lower = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let art_type = query
        .artifact_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let b_in = placeholders(baseline.len());
    let t_in = placeholders(target.len());

    // 1. File summary counts (exact across 100% of indexed files on both sides)
    let file_cte = format!(
        "WITH b AS ( \
            SELECT lower(relative_path) AS pkey, \
                   ANY_VALUE(relative_path) AS path, \
                   ANY_VALUE(name) AS name, \
                   ANY_VALUE(extension) AS extension, \
                   ANY_VALUE(kind) AS entry_type, \
                   MAX(size) AS size, \
                   MAX(COALESCE(modified_at, '')) AS modified_at, \
                   MAX(COALESCE(content_sha256, hash, '')) AS sha256, \
                   MIN(COALESCE(allocation, 'allocated')) AS allocation, \
                   ANY_VALUE(id) AS file_id, \
                   ANY_VALUE(data_source_id) AS source_id \
            FROM files \
            WHERE case_id = ? AND data_source_id IN ({b_in}) \
            GROUP BY lower(relative_path) \
         ), \
         t AS ( \
            SELECT lower(relative_path) AS pkey, \
                   ANY_VALUE(relative_path) AS path, \
                   ANY_VALUE(name) AS name, \
                   ANY_VALUE(extension) AS extension, \
                   ANY_VALUE(kind) AS entry_type, \
                   MAX(size) AS size, \
                   MAX(COALESCE(modified_at, '')) AS modified_at, \
                   MAX(COALESCE(content_sha256, hash, '')) AS sha256, \
                   MIN(COALESCE(allocation, 'allocated')) AS allocation, \
                   ANY_VALUE(id) AS file_id, \
                   ANY_VALUE(data_source_id) AS source_id \
            FROM files \
            WHERE case_id = ? AND data_source_id IN ({t_in}) \
            GROUP BY lower(relative_path) \
         ), \
         joined AS ( \
            SELECT \
                CASE \
                    WHEN b.pkey IS NULL THEN 'added' \
                    WHEN t.pkey IS NULL THEN 'removed' \
                    WHEN COALESCE(b.size, -1) <> COALESCE(t.size, -1) \
                      OR b.modified_at <> t.modified_at \
                      OR b.sha256 <> t.sha256 \
                      OR b.allocation <> t.allocation THEN 'modified' \
                    ELSE 'unchanged' \
                END AS status, \
                COALESCE(t.path, b.path) AS path, \
                COALESCE(t.name, b.name) AS name, \
                COALESCE(t.extension, b.extension, '') AS extension, \
                COALESCE(t.entry_type, b.entry_type, 'file') AS entry_type, \
                b.size AS b_size, t.size AS t_size, \
                NULLIF(b.modified_at, '') AS b_mod, NULLIF(t.modified_at, '') AS t_mod, \
                b.allocation AS b_alloc, t.allocation AS t_alloc, \
                b.file_id AS b_fid, b.source_id AS b_sid, \
                t.file_id AS t_fid, t.source_id AS t_sid, \
                b.pkey IS NOT NULL AS in_b, \
                t.pkey IS NOT NULL AS in_t \
            FROM b FULL OUTER JOIN t ON b.pkey = t.pkey \
         )"
    );

    let mut base_params = Vec::with_capacity(2 + baseline.len() + target.len());
    base_params.push(DuckValue::Text(case_id.to_owned()));
    for id in &baseline {
        base_params.push(DuckValue::Text(id.clone()));
    }
    base_params.push(DuckValue::Text(case_id.to_owned()));
    for id in &target {
        base_params.push(DuckValue::Text(id.clone()));
    }

    let file_counts_sql = format!(
        "{file_cte} \
         SELECT \
            CAST(COALESCE(SUM(CASE WHEN in_b THEN 1 ELSE 0 END), 0) AS BIGINT), \
            CAST(COALESCE(SUM(CASE WHEN in_t THEN 1 ELSE 0 END), 0) AS BIGINT), \
            CAST(COALESCE(SUM(CASE WHEN status='added' THEN 1 ELSE 0 END), 0) AS BIGINT), \
            CAST(COALESCE(SUM(CASE WHEN status='removed' THEN 1 ELSE 0 END), 0) AS BIGINT), \
            CAST(COALESCE(SUM(CASE WHEN status='modified' THEN 1 ELSE 0 END), 0) AS BIGINT), \
            CAST(COALESCE(SUM(CASE WHEN status='unchanged' THEN 1 ELSE 0 END), 0) AS BIGINT) \
         FROM joined"
    );
    let (
        baseline_file_count,
        target_file_count,
        files_added,
        files_removed,
        files_modified,
        files_unchanged,
    ): (u64, u64, u64, u64, u64, u64) = connection.query_row(
        &file_counts_sql,
        params_from_iter(base_params.iter()),
        |row| {
            Ok((
                row.get::<_, i64>(0)?.max(0) as u64,
                row.get::<_, i64>(1)?.max(0) as u64,
                row.get::<_, i64>(2)?.max(0) as u64,
                row.get::<_, i64>(3)?.max(0) as u64,
                row.get::<_, i64>(4)?.max(0) as u64,
                row.get::<_, i64>(5)?.max(0) as u64,
            ))
        },
    )?;

    // 2. Bounded file diff rows
    let mut f_where = vec!["status <> 'unchanged'".to_owned()];
    let mut f_params = base_params.clone();
    if let Some(fs) = query
        .file_status
        .as_deref()
        .filter(|s| matches!(*s, "added" | "removed" | "modified"))
    {
        f_where.push("status = ?".into());
        f_params.push(DuckValue::Text(fs.to_owned()));
    }
    if let Some(ref s) = search_lower {
        f_where.push("(contains(lower(path), ?) OR contains(lower(name), ?))".into());
        f_params.push(DuckValue::Text(s.clone()));
        f_params.push(DuckValue::Text(s.clone()));
    }
    f_params.push(DuckValue::BigInt((file_limit + 1) as i64));
    let file_rows_sql = format!(
        "{file_cte} \
         SELECT status, path, name, extension, entry_type, \
                b_size, t_size, b_mod, t_mod, b_alloc, t_alloc, \
                b_fid, b_sid, t_fid, t_sid \
         FROM joined \
         WHERE {} \
         ORDER BY CASE status WHEN 'added' THEN 0 WHEN 'modified' THEN 1 ELSE 2 END, lower(path) ASC \
         LIMIT ?",
        f_where.join(" AND ")
    );
    let mut stmt = connection.prepare(&file_rows_sql)?;
    let mut file_diffs = stmt
        .query_map(params_from_iter(f_params.iter()), |row| {
            let entry_type: String = row.get(4)?;
            Ok(FileDiffRow {
                status: row.get(0)?,
                path: row.get(1)?,
                name: row.get(2)?,
                extension: row.get(3)?,
                is_directory: entry_type == "directory",
                baseline_size: row.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as u64),
                target_size: row.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as u64),
                baseline_modified: row.get(7)?,
                target_modified: row.get(8)?,
                baseline_allocation: row.get(9)?,
                target_allocation: row.get(10)?,
                baseline_file_id: row.get(11)?,
                baseline_source_id: row.get(12)?,
                target_file_id: row.get(13)?,
                target_source_id: row.get(14)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let files_truncated = file_diffs.len() > file_limit;
    if files_truncated {
        file_diffs.truncate(file_limit);
    }

    // 3. Artifact comparison (by signature: type + title + value + source + timestamp)
    let art_cte = format!(
        "WITH b AS ( \
            SELECT artifact_type, title, value, source, COALESCE(event_timestamp, '') AS ts, \
                   CAST(COUNT(*) AS BIGINT) AS cnt, \
                   ANY_VALUE(id) AS aid, \
                   ANY_VALUE(file_id) AS fid, \
                   ANY_VALUE(data_source_id) AS sid \
            FROM artifacts \
            WHERE case_id = ? AND COALESCE(is_current, TRUE) = TRUE AND data_source_id IN ({b_in}) \
            GROUP BY artifact_type, title, value, source, COALESCE(event_timestamp, '') \
         ), \
         t AS ( \
            SELECT artifact_type, title, value, source, COALESCE(event_timestamp, '') AS ts, \
                   CAST(COUNT(*) AS BIGINT) AS cnt, \
                   ANY_VALUE(id) AS aid, \
                   ANY_VALUE(file_id) AS fid, \
                   ANY_VALUE(data_source_id) AS sid \
            FROM artifacts \
            WHERE case_id = ? AND COALESCE(is_current, TRUE) = TRUE AND data_source_id IN ({t_in}) \
            GROUP BY artifact_type, title, value, source, COALESCE(event_timestamp, '') \
         ), \
         joined AS ( \
            SELECT \
                COALESCE(t.artifact_type, b.artifact_type) AS artifact_type, \
                COALESCE(t.title, b.title) AS title, \
                COALESCE(t.value, b.value) AS value, \
                COALESCE(t.source, b.source) AS source, \
                NULLIF(COALESCE(t.ts, b.ts), '') AS ts, \
                COALESCE(b.cnt, 0) AS b_cnt, \
                COALESCE(t.cnt, 0) AS t_cnt, \
                GREATEST(COALESCE(t.cnt, 0) - COALESCE(b.cnt, 0), 0) AS added_cnt, \
                GREATEST(COALESCE(b.cnt, 0) - COALESCE(t.cnt, 0), 0) AS removed_cnt, \
                LEAST(COALESCE(b.cnt, 0), COALESCE(t.cnt, 0)) AS same_cnt, \
                COALESCE(t.aid, b.aid) AS aid, \
                COALESCE(t.fid, b.fid) AS fid, \
                COALESCE(t.sid, b.sid) AS sid \
            FROM b FULL OUTER JOIN t \
              ON b.artifact_type = t.artifact_type \
             AND b.title = t.title \
             AND b.value = t.value \
             AND b.source = t.source \
             AND b.ts = t.ts \
         )"
    );

    // Per-artifact-type breakdown (also yields exact totals!)
    let by_type_sql = format!(
        "{art_cte} \
         SELECT artifact_type, \
                CAST(SUM(b_cnt) AS BIGINT), \
                CAST(SUM(t_cnt) AS BIGINT), \
                CAST(SUM(added_cnt) AS BIGINT), \
                CAST(SUM(removed_cnt) AS BIGINT), \
                CAST(SUM(same_cnt) AS BIGINT) \
         FROM joined \
         GROUP BY artifact_type \
         ORDER BY (SUM(added_cnt) + SUM(removed_cnt)) DESC, artifact_type ASC"
    );
    let mut by_type_stmt = connection.prepare(&by_type_sql)?;
    let mut baseline_artifact_count = 0u64;
    let mut target_artifact_count = 0u64;
    let mut artifacts_added = 0u64;
    let mut artifacts_removed = 0u64;
    let mut artifacts_unchanged = 0u64;
    let mut by_type = Vec::new();
    let type_rows = by_type_stmt.query_map(params_from_iter(base_params.iter()), |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?.max(0) as u64,
            row.get::<_, i64>(2)?.max(0) as u64,
            row.get::<_, i64>(3)?.max(0) as u64,
            row.get::<_, i64>(4)?.max(0) as u64,
            row.get::<_, i64>(5)?.max(0) as u64,
        ))
    })?;
    for row in type_rows {
        let (artifact_type, bc, tc, add, rem, same) = row?;
        baseline_artifact_count += bc;
        target_artifact_count += tc;
        artifacts_added += add;
        artifacts_removed += rem;
        artifacts_unchanged += same;
        by_type.push(ArtifactTypeDelta {
            artifact_type,
            baseline_count: bc,
            target_count: tc,
            added: add,
            removed: rem,
        });
    }

    // 4. Bounded artifact diff rows
    let mut a_where = vec!["(added_cnt > 0 OR removed_cnt > 0)".to_owned()];
    let mut a_params = base_params;
    if let Some(st) = query.artifact_status.as_deref() {
        match st {
            "added" => a_where.push("added_cnt > 0".into()),
            "removed" => a_where.push("removed_cnt > 0".into()),
            _ => {}
        }
    }
    if let Some(ref at) = art_type {
        a_where.push("artifact_type = ?".into());
        a_params.push(DuckValue::Text(at.clone()));
    }
    if let Some(ref s) = search_lower {
        a_where.push(
            "(contains(lower(title), ?) OR contains(lower(value), ?) OR contains(lower(source), ?) OR contains(lower(artifact_type), ?))"
                .into(),
        );
        for _ in 0..4 {
            a_params.push(DuckValue::Text(s.clone()));
        }
    }
    a_params.push(DuckValue::BigInt((artifact_limit + 1) as i64));
    let art_rows_sql = format!(
        "{art_cte} \
         SELECT \
            CASE WHEN added_cnt > 0 THEN 'added' ELSE 'removed' END AS status, \
            artifact_type, title, value, source, ts, \
            CASE WHEN added_cnt > 0 THEN added_cnt ELSE removed_cnt END AS delta_cnt, \
            aid, fid, sid \
         FROM joined \
         WHERE {} \
         ORDER BY CASE WHEN added_cnt > 0 THEN 0 ELSE 1 END, COALESCE(ts, '') DESC, artifact_type ASC, title ASC \
         LIMIT ?",
        a_where.join(" AND ")
    );
    let mut a_stmt = connection.prepare(&art_rows_sql)?;
    let mut artifact_diffs = a_stmt
        .query_map(params_from_iter(a_params.iter()), |row| {
            Ok(ArtifactDiffRow {
                status: row.get(0)?,
                artifact_type: row.get(1)?,
                title: row.get(2)?,
                value: row.get(3)?,
                source: row.get(4)?,
                timestamp: row.get(5)?,
                delta_count: row.get::<_, i64>(6)?.max(0) as u64,
                artifact_id: row.get(7)?,
                file_id: row.get(8)?,
                data_source_id: row.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let artifacts_truncated = artifact_diffs.len() > artifact_limit;
    if artifacts_truncated {
        artifact_diffs.truncate(artifact_limit);
    }

    Ok(SourceComparisonResult {
        baseline_file_count,
        target_file_count,
        files_added,
        files_removed,
        files_modified,
        files_unchanged,
        baseline_artifact_count,
        target_artifact_count,
        artifacts_added,
        artifacts_removed,
        artifacts_unchanged,
        by_type,
        file_diffs,
        artifact_diffs,
        files_truncated,
        artifacts_truncated,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analytics::{AnalyticsStore, DuckDbAnalyticsStore};
    use martyrdom_core::models::{ArtifactBatch, ArtifactRecord, FileBatch, FileRecord};

    fn mk_file(id: &str, src: &str, name: &str, path: &str, size: u64, mtime: &str) -> FileRecord {
        FileRecord {
            id: id.into(),
            case_id: "C_CMP".into(),
            data_source_id: src.into(),
            parent_id: None,
            name: name.into(),
            path: path.into(),
            extension: name.rsplit_once('.').map(|(_, e)| e.into()).unwrap_or_default(),
            mime_type: "application/octet-stream".into(),
            acquisition_mime_type: String::new(),
            detected_mime_type: None,
            detected_mime_confidence: None,
            detected_mime_parser: None,
            detected_mime_version: None,
            size: Some(size),
            kind: "file".into(),
            allocation: "allocated".into(),
            derivation_depth: 0,
            created_at: Some(mtime.into()),
            modified_at: Some(mtime.into()),
            accessed_at: None,
            hash: None,
            content_sha256: None,
            ancestry_hashes: Vec::new(),
            owner: None,
            permissions: None,
            preview_text: None,
            content_path: None,
            tags: Vec::new(),
            artifact_count: 0,
        }
    }

    fn mk_art(id: &str, src: &str, atype: &str, title: &str, val: &str) -> ArtifactRecord {
        ArtifactRecord {
            id: id.into(),
            case_id: "C_CMP".into(),
            data_source_id: src.into(),
            file_id: Some("f1".into()),
            artifact_type: atype.into(),
            title: title.into(),
            value: val.into(),
            source: "/Content/data.bin".into(),
            domain: None,
            timestamp: Some("2026-03-01T10:00:00Z".into()),
            parser_id: "test".into(),
            parser_version: "1.0.0".into(),
            provenance: serde_json::json!({}),
            details: serde_json::json!({"attributes": {}}),
        }
    }

    #[test]
    fn compares_two_drive_groups_for_files_and_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let store = DuckDbAnalyticsStore::new(dir.path().join("analytics.duckdb"));
        store.initialize().unwrap();

        // Time 0 group: D2_T0 + D3_T0
        store
            .append_file_batch(&FileBatch {
                case_id: "C_CMP".into(),
                source_id: "D2_T0".into(),
                batch_sequence: 1,
                rows: vec![
                    mk_file("f_same_b", "D2_T0", "same.bin", "/Content/same.bin", 100, "2026-01-01T00:00:00Z"),
                    mk_file("f_mod_b", "D2_T0", "save.dat", "/Content/save.dat", 200, "2026-01-01T00:00:00Z"),
                    mk_file("f_rem_b", "D2_T0", "old.tmp", "/Cache/old.tmp", 50, "2026-01-01T00:00:00Z"),
                ],
            })
            .unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "C_CMP".into(),
                source_id: "D3_T0".into(),
                batch_sequence: 2,
                rows: vec![mk_file("f_d3_same_b", "D3_T0", "d3.bin", "/D3/d3.bin", 500, "2026-01-01T00:00:00Z")],
            })
            .unwrap();

        // Time Final group: D2_TF + D3_TF
        store
            .append_file_batch(&FileBatch {
                case_id: "C_CMP".into(),
                source_id: "D2_TF".into(),
                batch_sequence: 3,
                rows: vec![
                    mk_file("f_same_t", "D2_TF", "same.bin", "/Content/same.bin", 100, "2026-01-01T00:00:00Z"),
                    mk_file("f_mod_t", "D2_TF", "save.dat", "/Content/save.dat", 420, "2026-02-01T00:00:00Z"),
                    mk_file("f_add_t", "D2_TF", "new_dlc.xex", "/Content/new_dlc.xex", 999, "2026-02-01T00:00:00Z"),
                ],
            })
            .unwrap();
        store
            .append_file_batch(&FileBatch {
                case_id: "C_CMP".into(),
                source_id: "D3_TF".into(),
                batch_sequence: 4,
                rows: vec![mk_file("f_d3_same_t", "D3_TF", "d3.bin", "/D3/d3.bin", 500, "2026-01-01T00:00:00Z")],
            })
            .unwrap();

        store
            .append_mixed_artifact_batches(&[
                ArtifactBatch {
                    case_id: "C_CMP".into(),
                    source_id: "D2_T0".into(),
                    rows: vec![
                        mk_art("a1", "D2_T0", "os.event_log_record", "Event 4624", "alice"),
                        mk_art("a2", "D2_T0", "os.account", "old_user", "old_user"),
                    ],
                    batch_sequence: 5,
                    module_run_id: Some("R1".into()),
                    technique_id: Some("t1".into()),
                },
                ArtifactBatch {
                    case_id: "C_CMP".into(),
                    source_id: "D2_TF".into(),
                    rows: vec![
                        mk_art("a3", "D2_TF", "os.event_log_record", "Event 4624", "alice"),
                        mk_art("a4", "D2_TF", "os.event_log_record", "Event 4688", "cmd.exe"),
                    ],
                    batch_sequence: 6,
                    module_run_id: Some("R2".into()),
                    technique_id: Some("t1".into()),
                },
            ])
            .unwrap();
        store
            .promote_artifact_runs_bulk("C_CMP", "D2_T0", &[("t1".into(), "1.0.0".into(), "R1".into())])
            .unwrap();
        store
            .promote_artifact_runs_bulk("C_CMP", "D2_TF", &[("t1".into(), "1.0.0".into(), "R2".into())])
            .unwrap();

        let result = store
            .compare_sources(
                "C_CMP",
                &SourceComparisonQuery {
                    baseline_source_ids: vec!["D2_T0".into(), "D3_T0".into()],
                    target_source_ids: vec!["D2_TF".into(), "D3_TF".into()],
                    ..Default::default()
                },
            )
            .unwrap();

        assert_eq!(result.files_added, 1);
        assert_eq!(result.files_removed, 1);
        assert_eq!(result.files_modified, 1);
        assert_eq!(result.files_unchanged, 2);
        assert_eq!(result.artifacts_added, 1);
        assert_eq!(result.artifacts_removed, 1);
        assert_eq!(result.artifacts_unchanged, 1);
        assert_eq!(result.file_diffs.len(), 3);
        assert_eq!(result.artifact_diffs.len(), 2);
    }
}
