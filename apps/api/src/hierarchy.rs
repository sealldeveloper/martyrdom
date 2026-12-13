//! Transport-neutral, read-only source explorer projections. Run these blocking
//! store calls on a worker thread, not the desktop render or Tokio executor thread.

use postmortem_source_summary::{DEFAULT_FACET_LIMIT, DataSourceSummarySnapshot};

use crate::{
    AppState,
    error::{AppError, AppResult},
    models::{FileHierarchyQuery, FileRecord, Page},
};

/// The same source-scoped, cursor-paged root listing as the HTTP explorer.
pub fn source_file_roots(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    query: FileHierarchyQuery,
) -> AppResult<Page<FileRecord>> {
    let (_lease, _source) = read_source_lease(state, case_id, source_id)?;
    state
        .analytics
        .list_file_hierarchy(case_id, source_id, None, &query)
}

/// List children of a directory belonging to this case AND source. A file ID
/// from another source is not a valid parent, even when it belongs to the case.
pub fn file_children(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    parent_id: &str,
    query: FileHierarchyQuery,
) -> AppResult<Page<FileRecord>> {
    let (_lease, _source) = read_source_lease(state, case_id, source_id)?;
    let parent = state
        .analytics
        .get_file(case_id, parent_id)?
        .filter(|file| file.data_source_id == source_id)
        .ok_or_else(|| AppError::NotFound("file".into()))?;
    if parent.kind != "directory" {
        return Err(AppError::BadRequest(
            "only directories can have hierarchy children".into(),
        ));
    }
    if let Some(requested_source) = query.data_source_id.as_deref()
        && requested_source != source_id
    {
        return Err(AppError::BadRequest(
            "data source filter does not match the parent directory".into(),
        ));
    }
    state
        .analytics
        .list_file_hierarchy(case_id, source_id, Some(parent_id), &query)
}

/// Return the canonical summary projection, including its bounded facets and
/// watermark. HTTP's ETag/304 and JSON navigation normalization are transport
/// concerns; this returns the typed source-summary snapshot unchanged.
pub fn source_summary(
    state: &AppState,
    case_id: &str,
    source_id: &str,
    facet_limit: impl Into<Option<u16>>,
) -> AppResult<DataSourceSummarySnapshot> {
    let (_lease, source) = read_source_lease(state, case_id, source_id)?;
    let runs = state.control.list_module_runs(case_id, source_id)?;
    state.analytics.source_summary(
        case_id,
        &source,
        &runs,
        facet_limit.into().unwrap_or(DEFAULT_FACET_LIMIT),
    )
}

fn read_source_lease(
    state: &AppState,
    case_id: &str,
    source_id: &str,
) -> AppResult<(crate::deletion::WorkLease, crate::models::DataSourceRecord)> {
    // Durable pending intent must be checked before taking the in-process
    // lease. A new deletion cannot reserve this scope until the lease drops.
    if state.deletion.pending(case_id, Some(source_id))? {
        return Err(AppError::Conflict(
            "deletion cleanup remains pending; retry the same DELETE after resolving the cause"
                .into(),
        ));
    }
    let lease = state.deletion.activity.track(case_id, Some(source_id))?;
    state
        .control
        .get_case(case_id)?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    let source = state
        .control
        .get_source(case_id, source_id)?
        .ok_or_else(|| AppError::NotFound("data source".into()))?;
    Ok((lease, source))
}
