//! Standalone, opt-in offline Windows BITS (Background Intelligent Transfer Service) forensic
//! parser for Martyrdom.
//!
//! Supports both modern Windows 10/11 ESE `qmgr.db` databases (`Jobs` and `Files` tables with
//! inline and separated Long Values) and legacy Windows Vista/7/8 `qmgr0.dat` / `qmgr1.dat`
//! binary queue files.

pub mod bits;
pub mod ese;
pub mod legacy;
pub mod model;
pub mod time;

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, json};
use sha2::{Digest, Sha256};

use crate::{
    bits::{
        ParsedFile, ParsedJob, find_referenced_guid, format_guid, job_priority_name,
        job_state_name, job_type_name, parse_files_blob, parse_job_blob,
    },
    ese::{is_ese_database, parse_qmgr_ese},
    legacy::{is_legacy_qmgr, parse_legacy_qmgr},
    model::{HARD_MAX_LEGACY_INPUT_BYTES, input_basename, source_name},
};

pub use model::{
    Artifact, ArtifactSink, CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
    ParseStats, PluginError, Provenance, Warning,
};

pub const ARTIFACT_TYPE_BITS_JOB: &str = "windows.bits_job";

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;

    let basename = input_basename(input);
    let max_bytes = if basename.eq_ignore_ascii_case("qmgr0.dat")
        || basename.eq_ignore_ascii_case("qmgr1.dat")
    {
        config.max_input_bytes.min(HARD_MAX_LEGACY_INPUT_BYTES)
    } else {
        config.max_input_bytes
    };

    let bytes = read_bounded_regular_file(&input.staged_path, max_bytes, &cancelled)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    let source = source_name(input);

    let mut stats = ParseStats {
        bytes_read,
        ..ParseStats::default()
    };

    if is_ese_database(&bytes) {
        parse_ese_input(
            input, &bytes, &source, &sha256, &config, &cancelled, sink, &mut stats,
        )?;
    } else if is_legacy_qmgr(&bytes) {
        parse_legacy_input(
            input, &bytes, &source, &sha256, &config, &cancelled, sink, &mut stats,
        )?;
    } else {
        return Err(PluginError::Malformed(format!(
            "unrecognized BITS file format for {basename:?}: expected ESE signature (0x89ABCDEF) or legacy qmgr*.dat queue header"
        )));
    }

    sink.progress(bytes_read, Some(bytes_read), "Windows BITS parsing complete")?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_ese_input(
    input: &InputMessage,
    bytes: &[u8],
    source: &str,
    sha256: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let tables = parse_qmgr_ese(bytes, config, cancelled)?;

    for (code, message) in tables.warnings {
        sink.warning(Warning { code, message })?;
        stats.warnings += 1;
    }

    // Index parsed Files rows by their 16-byte row GUID for correlation.
    let mut files_by_id: HashMap<[u8; 16], Vec<ParsedFile>> = HashMap::new();
    let mut file_row_meta: HashMap<[u8; 16], (u32, u64, u64)> = HashMap::new();
    for file_row in &tables.files {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        let parsed_files = parse_files_blob(&file_row.blob, config.max_text_bytes);
        if parsed_files.is_empty() {
            continue;
        }
        if let Some(id) = file_row.id {
            files_by_id.entry(id).or_default().extend(parsed_files);
            file_row_meta.entry(id).or_insert((
                file_row.page_number,
                file_row.byte_offset,
                file_row.byte_length,
            ));
        }
    }

    let mut matched_file_ids: HashSet<[u8; 16]> = HashSet::new();
    let known_file_ids: Vec<[u8; 16]> = files_by_id.keys().copied().collect();

    for job_row in &tables.jobs {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;

        let Some(job) = parse_job_blob(&job_row.blob, job_row.id, config.max_text_bytes) else {
            sink.warning(Warning {
                code: "BITS_UNPARSED_JOB_BLOB".into(),
                message: format!(
                    "skipped unrecognized Jobs.Blob on ESE page {}",
                    job_row.page_number
                ),
            })?;
            stats.warnings += 1;
            continue;
        };

        // Correlate Files rows:
        // 1. Direct match on Jobs.Id
        // 2. Direct match on Jobs.Blob embedded job_id
        // 3. GUID reference in the tail of Jobs.Blob pointing to a Files.Id key
        let mut associated_files = Vec::new();
        if let Some(row_id) = job_row.id
            && let Some(entries) = files_by_id.get(&row_id)
        {
            matched_file_ids.insert(row_id);
            associated_files.extend(entries.iter().cloned());
        }
        if associated_files.is_empty()
            && let Some(entries) = files_by_id.get(&job.job_id)
        {
            matched_file_ids.insert(job.job_id);
            associated_files.extend(entries.iter().cloned());
        }
        if associated_files.is_empty()
            && job.tail_offset < job_row.blob.len()
            && let Some(ref_id) =
                find_referenced_guid(&job_row.blob[job.tail_offset..], &known_file_ids)
            && let Some(entries) = files_by_id.get(&ref_id)
        {
            matched_file_ids.insert(ref_id);
            associated_files.extend(entries.iter().cloned());
        }

        let locator = format!(
            "ese:table=Jobs:page={}:job_id={}",
            job_row.page_number,
            format_guid(&job.job_id)
        );
        emit_job_artifact(
            input,
            source,
            sha256,
            "qmgr_ese",
            &locator,
            Some(job_row.byte_offset),
            Some(job_row.byte_length),
            &job,
            &associated_files,
            config,
            sink,
            stats,
        )?;
    }

    // Emit any uncorrelated Files rows so orphaned transfer URLs / paths are never lost.
    let mut orphan_ids: Vec<[u8; 16]> = files_by_id
        .keys()
        .copied()
        .filter(|id| !matched_file_ids.contains(id))
        .collect();
    orphan_ids.sort();

    for file_id in orphan_ids {
        check_cancelled(cancelled)?;
        let entries = &files_by_id[&file_id];
        let (page_num, byte_offset, byte_length) =
            file_row_meta.get(&file_id).copied().unwrap_or((0, 0, 0));
        let synthetic_job = ParsedJob {
            job_id: file_id,
            job_type: 0,
            priority: 2,
            job_state: 0,
            display_name: String::new(),
            description: None,
            notify_command: None,
            notify_args: None,
            owner_sid: None,
            notify_flags: None,
            created_at: None,
            modified_at: None,
            completed_at: None,
            tail_offset: 0,
        };
        let locator = format!(
            "ese:table=Files:page={page_num}:file_id={}",
            format_guid(&file_id)
        );
        emit_job_artifact(
            input,
            source,
            sha256,
            "qmgr_ese",
            &locator,
            Some(byte_offset),
            Some(byte_length),
            &synthetic_job,
            entries,
            config,
            sink,
            stats,
        )?;
    }

    if stats.artifacts == 0 {
        sink.warning(Warning {
            code: "BITS_NO_JOBS_FOUND".into(),
            message: format!(
                "ESE qmgr.db (page_size={}, pages={}) contained no active BITS job records",
                tables.header.page_size, tables.header.data_page_count
            ),
        })?;
        stats.warnings += 1;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_legacy_input(
    input: &InputMessage,
    bytes: &[u8],
    source: &str,
    sha256: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let records = parse_legacy_qmgr(bytes, config, cancelled)?;

    for record in &records {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;

        let locator = format!(
            "legacy:offset=0x{:x}:delimiter={}:job_id={}",
            record.byte_offset,
            record.delimiter,
            format_guid(&record.job.job_id)
        );
        emit_job_artifact(
            input,
            source,
            sha256,
            "qmgr_legacy",
            &locator,
            Some(record.byte_offset),
            Some(record.byte_length),
            &record.job,
            &record.files,
            config,
            sink,
            stats,
        )?;
    }

    if stats.artifacts == 0 {
        sink.warning(Warning {
            code: "BITS_NO_JOBS_FOUND".into(),
            message: "legacy qmgr*.dat queue file contained no BITS job records".into(),
        })?;
        stats.warnings += 1;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_job_artifact(
    input: &InputMessage,
    source: &str,
    sha256: &str,
    source_format: &str,
    locator: &str,
    byte_offset: Option<u64>,
    byte_length: Option<u64>,
    job: &ParsedJob,
    files: &[ParsedFile],
    config: &ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }

    let job_id_str = format_guid(&job.job_id);
    let has_persistence_command = job.notify_command.is_some();
    if has_persistence_command {
        stats.persistence_jobs += 1;
    }

    let mut remote_urls: Vec<String> = Vec::new();
    let mut local_paths: Vec<String> = Vec::new();
    let mut tmp_paths: Vec<String> = Vec::new();
    let mut volume_guids: Vec<String> = Vec::new();
    let mut bytes_transferred: u64 = 0;
    let mut bytes_total_acc: Option<u64> = None;

    for file in files {
        if let Some(url) = &file.remote_url {
            remote_urls.push(url.clone());
        }
        if let Some(path) = &file.local_path {
            local_paths.push(path.clone());
        }
        if let Some(tmp) = &file.tmp_path {
            tmp_paths.push(tmp.clone());
        }
        if let Some(vol) = &file.volume_guid {
            volume_guids.push(vol.clone());
        }
        bytes_transferred = bytes_transferred.saturating_add(file.bytes_transferred);
        if let Some(total) = file.bytes_total {
            bytes_total_acc = Some(bytes_total_acc.unwrap_or(0).saturating_add(total));
        }
    }

    let primary_timestamp = job
        .created_at
        .clone()
        .or_else(|| job.modified_at.clone())
        .or_else(|| job.completed_at.clone());

    let mut attributes = Map::new();
    attributes.insert("source_format".into(), json!(source_format));
    attributes.insert("job_id".into(), json!(job_id_str));
    attributes.insert("job_name".into(), json!(job.display_name));
    attributes.insert("description".into(), json!(job.description));
    attributes.insert("job_type".into(), json!(job_type_name(job.job_type)));
    attributes.insert("priority".into(), json!(job_priority_name(job.priority)));
    attributes.insert("job_state".into(), json!(job_state_name(job.job_state)));
    attributes.insert("owner_sid".into(), json!(job.owner_sid));
    attributes.insert("remote_urls".into(), json!(remote_urls));
    attributes.insert("local_paths".into(), json!(local_paths));
    attributes.insert("tmp_paths".into(), json!(tmp_paths));
    attributes.insert("volume_guids".into(), json!(volume_guids));
    attributes.insert("notify_command".into(), json!(job.notify_command));
    attributes.insert("notify_args".into(), json!(job.notify_args));
    attributes.insert(
        "has_persistence_command".into(),
        json!(has_persistence_command),
    );
    attributes.insert("bytes_transferred".into(), json!(bytes_transferred));
    attributes.insert("bytes_total".into(), json!(bytes_total_acc));
    attributes.insert("file_count".into(), json!(files.len()));
    attributes.insert("created_at".into(), json!(job.created_at));
    attributes.insert("modified_at".into(), json!(job.modified_at));
    attributes.insert("completed_at".into(), json!(job.completed_at));
    if let Some(flags) = job.notify_flags {
        attributes.insert("notify_flags".into(), json!(flags));
    }

    let artifact = Artifact {
        artifact_type: ARTIFACT_TYPE_BITS_JOB.into(),
        category: "execution".into(),
        timestamp: primary_timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            source_object_id: input.object_id.clone(),
            input_id: input.input_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: source_format.into(),
            locator: locator.into(),
            sha256: sha256.to_owned(),
            byte_offset,
            byte_length,
        },
        sensitivity: "private".into(),
    };

    sink.artifact(artifact)?;
    stats.record(ARTIFACT_TYPE_BITS_JOB);

    if stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(stats.artifacts, None, "extracting Windows BITS transfer jobs")?;
    }

    Ok(())
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded_regular_file(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, PluginError> {
    check_cancelled(cancelled)?;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(format!(
            "refusing to read symlink {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: meta.len(),
            limit,
        });
    }

    let mut file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            path.display()
        )));
    }

    let mut buffer = Vec::with_capacity((meta.len() as usize).min(16 * 1024 * 1024));
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let next_len = buffer.len() as u64 + n as u64;
        if next_len > limit {
            return Err(PluginError::InputTooLarge {
                actual: next_len,
                limit,
            });
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    Ok(buffer)
}
