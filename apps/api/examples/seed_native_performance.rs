//! Disposable *indexed* performance fixture for native GUI page/RSS measurements.
//!
//! There are no original evidence bytes, acquisition paths, or parser outputs in
//! this fixture. It can exercise query paging and UI responsiveness, but cannot
//! prove ingest, content inspection, worker execution, or three-OS parity.
//! Usage: seed_native_performance [--check] /absolute/disposable/workspace
use std::{collections::HashSet, env, error::Error, fs, io, io::Write, path::PathBuf};

use postmortem_api::{
    AppState, Config,
    models::{
        ArtifactBatch, ArtifactQuery, ArtifactRecord, CaseRecord, DataSourceRecord, FileBatch,
        FileQuery, FileRecord,
    },
};
use serde_json::json;

const DATE: &str = "2026-01-01T00:00:00Z";
const CASE: &str = "native-performance-fixture";
const MARKER: &str = ".native-performance-fixture-v1";
const LARGE: &str = "native-performance-source-large";
const SMALL: &str = "native-performance-source-small";
const LARGE_ROWS: usize = 320;
const SMALL_ROWS: usize = 17;

fn source(id: &str, name: &str, count: usize) -> DataSourceRecord {
    DataSourceRecord {
        id: id.into(),
        case_id: CASE.into(),
        name: name.into(),
        path: "synthetic://indexed-performance-not-original-evidence".into(),
        canonical_path: "synthetic://indexed-performance-not-original-evidence".into(),
        kind: "directory".into(),
        status: "ready".into(),
        file_count: count as u64,
        artifact_count: count as u64,
        technique_ids: vec!["org.postmortem.synthetic.performance".into()],
        error: None,
        created_at: DATE.into(),
        updated_at: DATE.into(),
    }
}

fn indexed_file(source: &str, index: usize) -> FileRecord {
    let id = format!("{source}-file-{index:04}");
    FileRecord {
        id,
        case_id: CASE.into(),
        data_source_id: source.into(),
        parent_id: None,
        name: format!("Performance file {index:04}.txt"),
        path: format!("performance/{source}/file-{index:04}.txt"),
        extension: "txt".into(),
        mime_type: "text/plain".into(),
        acquisition_mime_type: "text/plain".into(),
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: Some(64),
        modified_at: None,
        created_at: None,
        accessed_at: None,
        hash: None,
        kind: "file".into(),
        allocation: "allocated".into(),
        artifact_count: 1,
        tags: vec![],
        owner: None,
        permissions: None,
        preview_text: None,
        content_path: None,
        derivation_depth: 0,
        content_sha256: None,
        ancestry_hashes: vec![],
    }
}

fn indexed_artifact(source: &str, index: usize) -> ArtifactRecord {
    ArtifactRecord {
        id: format!("{source}-artifact-{index:04}"),
        case_id: CASE.into(),
        data_source_id: source.into(),
        file_id: Some(format!("{source}-file-{index:04}")),
        artifact_type: "perf.synthetic".into(),
        title: format!("Performance artifact {index:04}"),
        value: format!("synthetic-value-{index:04}"),
        source: format!("performance/{source}/file-{index:04}.txt"),
        timestamp: Some(DATE.into()),
        domain: None,
        details: json!({"synthetic": true, "ordinal": index}),
        parser_id: "org.postmortem.synthetic.performance".into(),
        parser_version: "0.1.0".into(),
        provenance: json!({"fixture": "indexed-only", "sourceId": source}),
    }
}

fn verify_page_ids<T>(
    first_ids: &[T],
    second_ids: &[T],
    total: u64,
    expected: usize,
) -> Result<(), Box<dyn Error>>
where
    T: AsRef<str>,
{
    if total != expected as u64 || first_ids.len() != 100 || second_ids.len() != 100 {
        return Err("fixture query page size or total changed".into());
    }
    let first: HashSet<&str> = first_ids.iter().map(AsRef::as_ref).collect();
    let second: HashSet<&str> = second_ids.iter().map(AsRef::as_ref).collect();
    if first.len() != 100 || second.len() != 100 || !first.is_disjoint(&second) {
        return Err("fixture cursor page contains duplicate or overlapping IDs".into());
    }
    Ok(())
}

fn verify_workspace(state: &AppState) -> Result<(), Box<dyn Error>> {
    let case = state
        .control
        .get_case(CASE)?
        .ok_or("fixture case missing")?;
    if case.name != "Synthetic indexed performance" {
        return Err("fixture case name changed".into());
    }
    let sources = state.control.list_sources(CASE)?;
    if sources.len() != 2
        || !sources.iter().any(|row| {
            row.id == LARGE
                && row.file_count == LARGE_ROWS as u64
                && row.artifact_count == LARGE_ROWS as u64
        })
        || !sources.iter().any(|row| {
            row.id == SMALL
                && row.file_count == SMALL_ROWS as u64
                && row.artifact_count == SMALL_ROWS as u64
        })
    {
        return Err("fixture source inventory changed".into());
    }
    let file_scope = FileQuery {
        data_source_id: Some(LARGE.into()),
        sort_by: Some("name".into()),
        sort_direction: Some("asc".into()),
        limit: Some(100),
        ..Default::default()
    };
    let first = state.analytics.list_files(CASE, &file_scope)?;
    let second = state.analytics.list_files(
        CASE,
        &FileQuery {
            cursor: Some(
                first
                    .next_cursor
                    .ok_or("large file page has no next cursor")?,
            ),
            page: Some(2),
            ..file_scope
        },
    )?;
    let first_ids: Vec<String> = first.items.iter().map(|row| row.id.clone()).collect();
    let second_ids: Vec<String> = second.items.iter().map(|row| row.id.clone()).collect();
    verify_page_ids(&first_ids, &second_ids, first.total, LARGE_ROWS)?;
    if first.items.first().map(|row| row.name.as_str()) != Some("Performance file 0000.txt")
        || second.items.first().map(|row| row.name.as_str()) != Some("Performance file 0100.txt")
        || first
            .items
            .iter()
            .chain(&second.items)
            .any(|row| row.data_source_id != LARGE)
    {
        return Err("large file pages have unexpected ordering or source".into());
    }
    let artifact_scope = ArtifactQuery {
        data_source_id: Some(LARGE.into()),
        sort_by: Some("title".into()),
        sort_direction: Some("asc".into()),
        limit: Some(100),
        ..Default::default()
    };
    let first = state.analytics.list_artifacts(CASE, &artifact_scope)?;
    let second = state.analytics.list_artifacts(
        CASE,
        &ArtifactQuery {
            cursor: Some(
                first
                    .next_cursor
                    .ok_or("large artifact page has no next cursor")?,
            ),
            page: Some(2),
            ..artifact_scope
        },
    )?;
    let first_ids: Vec<String> = first.items.iter().map(|row| row.id.clone()).collect();
    let second_ids: Vec<String> = second.items.iter().map(|row| row.id.clone()).collect();
    verify_page_ids(&first_ids, &second_ids, first.total, LARGE_ROWS)?;
    if first.items.first().map(|row| row.title.as_str()) != Some("Performance artifact 0000")
        || second.items.first().map(|row| row.title.as_str()) != Some("Performance artifact 0100")
        || first
            .items
            .iter()
            .chain(&second.items)
            .any(|row| row.data_source_id != LARGE)
    {
        return Err("large artifact pages have unexpected ordering or source".into());
    }
    for (source, expected) in [(SMALL, SMALL_ROWS), (LARGE, LARGE_ROWS)] {
        let file = state.analytics.list_files(
            CASE,
            &FileQuery {
                data_source_id: Some(source.into()),
                ..Default::default()
            },
        )?;
        let artifact = state.analytics.list_artifacts(
            CASE,
            &ArtifactQuery {
                data_source_id: Some(source.into()),
                ..Default::default()
            },
        )?;
        if file.total != expected as u64 || artifact.total != expected as u64 {
            return Err("source-specific count changed".into());
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args_os().collect();
    let check = arguments.len() == 3 && arguments[1].to_str() == Some("--check");
    let workspace = arguments
        .last()
        .map(PathBuf::from)
        .ok_or("workspace required")?;
    if !(arguments.len() == 2 || check) || !workspace.is_absolute() {
        return Err("provide [--check] and one absolute disposable workspace path".into());
    }
    if check {
        if !workspace.is_dir() || fs::symlink_metadata(&workspace)?.file_type().is_symlink() {
            return Err("--check requires an ordinary disposable fixture workspace".into());
        }
        let marker = workspace.join(MARKER);
        if !fs::symlink_metadata(&marker)?.file_type().is_file()
            || fs::read_to_string(&marker)? != CASE
        {
            return Err("--check refuses an unmarked or different workspace".into());
        }
        let state = AppState::bootstrap(Config::for_data_dir(workspace))?;
        verify_workspace(&state)?;
        println!("Verified {CASE}: two isolated cursor pages of 100 files and artifacts");
        return Ok(());
    }
    if workspace.exists()
        && (fs::symlink_metadata(&workspace)?.file_type().is_symlink()
            || !workspace.is_dir()
            || workspace.read_dir()?.next().is_some())
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "workspace is not an empty ordinary directory",
        )
        .into());
    }
    let marker = workspace.join(MARKER);
    let state = AppState::bootstrap(Config::for_data_dir(workspace))?;
    state.control.create_case(&CaseRecord {
        id: CASE.into(),
        name: "Synthetic indexed performance".into(),
        number: String::new(),
        examiner: String::new(),
        description: "Disposable index-only performance fixture; not original evidence".into(),
        status: "open".into(),
        created_at: DATE.into(),
        updated_at: DATE.into(),
        data_source_count: 2,
    })?;
    for (id, name, count) in [
        (LARGE, "Large performance source", LARGE_ROWS),
        (SMALL, "Small performance source", SMALL_ROWS),
    ] {
        state.control.create_source(&source(id, name, count))?;
        state.analytics.append_file_batch(&FileBatch {
            case_id: CASE.into(),
            source_id: id.into(),
            rows: (0..count).map(|index| indexed_file(id, index)).collect(),
            batch_sequence: 1,
        })?;
        state.analytics.append_artifact_batch(&ArtifactBatch {
            case_id: CASE.into(),
            source_id: id.into(),
            rows: (0..count)
                .map(|index| indexed_artifact(id, index))
                .collect(),
            batch_sequence: 2,
            module_run_id: None,
            technique_id: None,
        })?;
    }
    verify_workspace(&state)?;
    drop(state);
    // --check must not bootstrap an arbitrary preexisting workspace. Publish a
    // no-clobber marker only after the disposable projection passes validation.
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(marker)?;
    file.write_all(CASE.as_bytes())?;
    file.sync_all()?;
    println!("Seeded {CASE}: {LARGE_ROWS} file/artifact rows and {SMALL_ROWS} second-source rows");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::verify_page_ids;

    #[test]
    fn page_verification_rejects_duplicate_overlapping_and_short_rows() {
        let first: Vec<_> = (0..100).map(|index| format!("file-{index:03}")).collect();
        let second: Vec<_> = (100..200).map(|index| format!("file-{index:03}")).collect();
        assert!(verify_page_ids(&first, &second, 320, 320).is_ok());
        assert!(verify_page_ids(&first, &second, 319, 320).is_err());
        assert!(verify_page_ids(&first[..99], &second, 320, 320).is_err());
        let mut duplicate = second.clone();
        duplicate[99] = duplicate[0].clone();
        assert!(verify_page_ids(&first, &duplicate, 320, 320).is_err());
        duplicate[99] = first[0].clone();
        assert!(verify_page_ids(&first, &duplicate, 320, 320).is_err());
    }
}
