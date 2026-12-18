use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use fs2::available_space;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Artifact, ByteRun, CarveStats, CarverConfig, DerivedFile, InputMessage, PluginError,
    Provenance, Warning,
    dfxml::{ReportEntry, discover_reports, parse_report},
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const METRICS_INTERVAL: Duration = Duration::from_secs(1);
const MAX_BACKEND_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_WARNING_FRAMES: u64 = 100;

#[derive(Debug, Clone)]
pub struct BackendInfo {
    executable: PathBuf,
    pub version: String,
    pub sha256: String,
    pub source: &'static str,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Capability {
    pub native_available: bool,
    pub backend: &'static str,
    pub backend_version: Option<String>,
    pub backend_sha256: Option<String>,
    pub backend_source: Option<&'static str>,
    pub external_license: &'static str,
    pub unallocated_range_only: bool,
    pub derived_files: bool,
    pub byte_run_provenance: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, derived: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub derived_files: Vec<DerivedFile>,
    pub warnings: Vec<Warning>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn derived_file(&mut self, derived: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(derived);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
}

pub fn probe_backend(config: &CarverConfig) -> Result<Option<BackendInfo>, PluginError> {
    let (candidate, source) = if let Some(explicit) = &config.backend_executable {
        (explicit.clone(), "configured")
    } else if let Some(packaged) = packaged_candidate() {
        (packaged, "packaged")
    } else {
        let standard = standard_candidates().into_iter().find(|path| path.exists());
        let Some(standard) = standard else {
            return Ok(None);
        };
        (standard, "system")
    };

    let metadata = match fs::symlink_metadata(&candidate) {
        Ok(metadata) => metadata,
        Err(error)
            if config.backend_executable.is_none()
                && error.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(PluginError::BackendUnavailable(
            "backend must be a regular non-symlink file".into(),
        ));
    }
    if metadata.len() == 0 || metadata.len() > MAX_BACKEND_BYTES {
        return Err(PluginError::BackendUnavailable(format!(
            "backend size must be between 1 and {MAX_BACKEND_BYTES} bytes"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(PluginError::BackendUnavailable(
                "backend is not executable".into(),
            ));
        }
    }
    let sha256 = sha256_file(&candidate, MAX_BACKEND_BYTES)?;
    let version = probe_version(&candidate)?;
    if !version.to_ascii_lowercase().contains("photorec") {
        return Err(PluginError::BackendUnavailable(
            "backend version response does not identify PhotoRec".into(),
        ));
    }
    Ok(Some(BackendInfo {
        executable: candidate,
        version: compact_version(&version),
        sha256,
        source,
    }))
}

pub fn capability(config: &CarverConfig) -> Capability {
    match probe_backend(config) {
        Ok(Some(backend)) => Capability {
            native_available: true,
            backend: "photorec-executable",
            backend_version: Some(backend.version),
            backend_sha256: Some(backend.sha256),
            backend_source: Some(backend.source),
            external_license: "GPL-2.0-or-later",
            unallocated_range_only: true,
            derived_files: true,
            byte_run_provenance: true,
        },
        Ok(None) | Err(_) => Capability {
            native_available: false,
            backend: "photorec-executable",
            backend_version: None,
            backend_sha256: None,
            backend_source: None,
            external_license: "GPL-2.0-or-later",
            unallocated_range_only: true,
            derived_files: true,
            byte_run_provenance: true,
        },
    }
}

pub fn carve_input(
    input: &InputMessage,
    config: &CarverConfig,
    backend: &BackendInfo,
    run_id: &str,
    cancelled: Arc<AtomicBool>,
    sink: &mut impl ArtifactSink,
) -> Result<CarveStats, PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let contract = validate_input(input, config)?;
    let output_root = validate_output_root(config, &input.staged_path)?;
    let run_component = safe_component(run_id);
    let input_component = safe_component(&input.input_id);
    let input_root = output_root.join(format!("photorec-{run_component}-input-{input_component}"));
    create_private_directory(&input_root)?;

    let result = carve_in_directory(
        input,
        config,
        backend,
        &contract,
        &output_root,
        &input_root,
        cancelled,
        sink,
    );
    if result.is_err() && !config.keep_failed_output {
        let _ = fs::remove_dir_all(&input_root);
    }
    result
}

fn carve_in_directory(
    input: &InputMessage,
    config: &CarverConfig,
    backend: &BackendInfo,
    contract: &InputContract,
    output_root: &Path,
    input_root: &Path,
    cancelled: Arc<AtomicBool>,
    sink: &mut impl ArtifactSink,
) -> Result<CarveStats, PluginError> {
    preflight_disk(input_root, contract.source_length, config)?;
    let output_prefix = input_root.join("results");
    let log_path = input_root.join("run_log.txt");
    let log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&log_path)?;
    let stderr = log.try_clone()?;

    let mut command = Command::new(&backend.executable);
    command
        .arg("/d")
        .arg(&output_prefix)
        .arg("/cmd")
        .arg(&input.staged_path)
        .arg(config.photorec_commands())
        .current_dir(input_root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr))
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("HOME", input_root)
        .env("TMPDIR", input_root);

    let mut child = command.spawn().map_err(|error| {
        PluginError::BackendUnavailable(format!("failed to start configured backend: {error}"))
    })?;
    let started = Instant::now();
    let mut last_metrics_check = started;
    let exit_status = loop {
        if cancelled.load(Ordering::Relaxed) {
            terminate(&mut child);
            return Err(PluginError::Cancelled);
        }
        if started.elapsed() > Duration::from_secs(config.timeout_seconds) {
            terminate(&mut child);
            return Err(PluginError::Timeout(config.timeout_seconds));
        }
        if last_metrics_check.elapsed() >= METRICS_INTERVAL {
            let metrics = directory_metrics(
                input_root,
                config.max_recovered_files.saturating_add(1024),
            )?;
            if metrics.bytes > config.max_recovered_bytes {
                terminate(&mut child);
                return Err(PluginError::RecoveredLimit(config.max_recovered_bytes));
            }
            if metrics.files > config.max_recovered_files.saturating_add(1024) {
                terminate(&mut child);
                return Err(PluginError::FileCountLimit(config.max_recovered_files));
            }
            if config.min_free_bytes > 0 && available_space(input_root)? < config.min_free_bytes {
                terminate(&mut child);
                return Err(PluginError::DiskReserve(config.min_free_bytes));
            }
            last_metrics_check = Instant::now();
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        thread::sleep(POLL_INTERVAL);
    };

    if !exit_status.success() {
        return Err(PluginError::BackendFailed {
            status: exit_status.code().unwrap_or(-1),
            detail: "the isolated backend log was retained only when keepFailedOutput is enabled"
                .into(),
        });
    }

    // The redirected console log can contain host staging paths. It is useful
    // only for a failed run retained by explicit policy, never as case output.
    let _ = fs::remove_file(&log_path);

    let recovered = collect_recovered_files(input_root, config.max_recovered_files)?;
    let recovered_bytes = recovered.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.size)
            .ok_or(PluginError::RecoveredLimit(config.max_recovered_bytes))
    })?;
    if recovered_bytes > config.max_recovered_bytes {
        return Err(PluginError::RecoveredLimit(config.max_recovered_bytes));
    }

    let reports = discover_reports(input_root, config.max_recovered_files)?;
    let mut report_entries = Vec::<(ReportEntry, String)>::new();
    let mut warning_count = 0_u64;
    for report in &reports {
        let relative = relative_slash(input_root, report)?;
        match parse_report(report, config.max_report_bytes, config.max_recovered_files) {
            Ok(entries) => {
                report_entries.extend(entries.into_iter().map(|entry| (entry, relative.clone())))
            }
            Err(error) => emit_warning_limited(
                sink,
                &mut warning_count,
                Warning {
                    code: "PHOTOREC_REPORT_INVALID",
                    message: format!("PhotoRec DFXML report was not usable: {error}"),
                },
            )?,
        }
    }
    if reports.is_empty() {
        emit_warning_limited(
            sink,
            &mut warning_count,
            Warning {
                code: "PHOTOREC_REPORT_MISSING",
                message: "PhotoRec produced recovered files without a DFXML report; exact source byte runs are unavailable".into(),
            },
        )?;
    }

    let report_index = index_report_entries(&report_entries);
    let mut stats = CarveStats {
        backend_exit_code: exit_status.code().unwrap_or(0),
        ..CarveStats::default()
    };
    for recovered_file in recovered {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let report_match = match_report(
            &recovered_file.relative_path,
            &report_entries,
            &report_index,
        );
        let (byte_runs, report_relative_path) = if let Some((entry, report_path)) = report_match {
            match entry.source_runs(contract.source_offset, contract.source_length) {
                Ok(runs) => {
                    if entry
                        .declared_size
                        .is_some_and(|size| size != recovered_file.size)
                    {
                        emit_warning_limited(
                            sink,
                            &mut warning_count,
                            Warning {
                                code: "PHOTOREC_SIZE_MISMATCH",
                                message: format!(
                                    "DFXML size differs from recovered file for {}",
                                    recovered_file.name
                                ),
                            },
                        )?;
                    }
                    (runs, Some(report_path.clone()))
                }
                Err(error) => {
                    emit_warning_limited(
                        sink,
                        &mut warning_count,
                        Warning {
                            code: "PHOTOREC_BYTE_RUN_INVALID",
                            message: format!(
                                "DFXML byte runs were rejected for {}: {error}",
                                recovered_file.name
                            ),
                        },
                    )?;
                    (Vec::new(), Some(report_path.clone()))
                }
            }
        } else {
            emit_warning_limited(
                sink,
                &mut warning_count,
                Warning {
                    code: "PHOTOREC_FILE_UNMAPPED",
                    message: format!(
                        "no DFXML byte-run mapping was found for {}",
                        recovered_file.name
                    ),
                },
            )?;
            (Vec::new(), None)
        };

        let sha256 = sha256_file(&recovered_file.path, recovered_file.size)?;
        let extension = Path::new(&recovered_file.name)
            .extension()
            .and_then(|value| value.to_str())
            .map(str::to_owned);
        let mut attributes = BTreeMap::new();
        attributes.insert("name".into(), json!(recovered_file.name));
        attributes.insert("extension".into(), json!(extension));
        attributes.insert("size".into(), json!(recovered_file.size));
        attributes.insert("sha256".into(), json!(sha256));
        attributes.insert(
            "recovery_relative_path".into(),
            json!(recovered_file.relative_path),
        );
        attributes.insert("report_mapped".into(), json!(!byte_runs.is_empty()));
        attributes.insert("byte_run_count".into(), json!(byte_runs.len()));
        attributes.insert(
            "keep_corrupted_files_requested".into(),
            json!(config.keep_corrupted_files),
        );
        attributes.insert(
            "file_type_filter".into(),
            json!({
                "mode": match config.file_type_filter.mode {
                    crate::FileTypeFilterMode::All => "all",
                    crate::FileTypeFilterMode::Include => "include",
                    crate::FileTypeFilterMode::Exclude => "exclude",
                },
                "types": config.file_type_filter.types,
            }),
        );
        let provenance = Provenance {
            source: contract.source_path.clone(),
            source_object_id: input.object_id.clone(),
            allocation_status: "unallocated",
            source_range_offset: contract.source_offset,
            source_range_length: contract.source_length,
            backend: "photorec",
            backend_version: backend.version.clone(),
            backend_sha256: backend.sha256.clone(),
            byte_runs: byte_runs.clone(),
            report_relative_path,
        };
        sink.artifact(Artifact {
            artifact_type: "file.carved",
            category: "data",
            attributes,
            provenance,
            sensitivity: "private",
        })?;

        let (source_offset, source_length) = contiguous_source_range(&byte_runs);
        let controlled_relative_path = relative_slash(output_root, &recovered_file.path)?;
        sink.derived_file(DerivedFile {
            path: recovered_file.path,
            relative_path: controlled_relative_path,
            name: recovered_file.name,
            relationship: "carved_from_unallocated",
            size: recovered_file.size,
            sha256,
            source_offset,
            source_length,
        })?;
        stats.artifacts += 1;
        stats.derived_files += 1;
        stats.recovered_bytes = stats.recovered_bytes.saturating_add(recovered_file.size);
    }
    stats.warnings = warning_count;
    Ok(stats)
}

#[derive(Debug)]
struct InputContract {
    source_path: String,
    source_offset: u64,
    source_length: u64,
}

fn validate_input(
    input: &InputMessage,
    config: &CarverConfig,
) -> Result<InputContract, PluginError> {
    if !input.companions.is_empty() {
        return Err(PluginError::InvalidInput(
            "unallocated ranges do not accept companion files".into(),
        ));
    }
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(PluginError::InvalidInput(
            "staged_path must be a regular non-symlink file".into(),
        ));
    }
    if metadata.len() == 0 || metadata.len() > config.max_input_bytes {
        return Err(PluginError::InvalidInput(format!(
            "staged range size {} is outside 1..={} bytes",
            metadata.len(),
            config.max_input_bytes
        )));
    }
    let allocation_status =
        string_metadata(&input.metadata, &["allocation_status", "allocationStatus"]);
    let is_unallocated = bool_metadata(&input.metadata, &["is_unallocated", "isUnallocated"]);
    if allocation_status != Some("unallocated") && is_unallocated != Some(true) {
        return Err(PluginError::InvalidInput(
            "metadata must explicitly mark allocation_status as unallocated".into(),
        ));
    }
    let source_path = string_metadata(&input.metadata, &["source_path", "sourcePath"])
        .filter(|value| !value.is_empty() && value.len() <= 4096 && !value.contains('\0'))
        .ok_or_else(|| PluginError::InvalidInput("metadata.source_path is required".into()))?
        .to_owned();
    let source_offset = u64_metadata(&input.metadata, &["source_offset", "sourceOffset"])
        .ok_or_else(|| PluginError::InvalidInput("metadata.source_offset is required".into()))?;
    let source_length = u64_metadata(&input.metadata, &["source_length", "sourceLength"])
        .ok_or_else(|| PluginError::InvalidInput("metadata.source_length is required".into()))?;
    if source_length != metadata.len() {
        return Err(PluginError::InvalidInput(format!(
            "metadata.source_length {source_length} does not match staged length {}",
            metadata.len()
        )));
    }
    source_offset
        .checked_add(source_length)
        .ok_or_else(|| PluginError::InvalidInput("source range overflows u64".into()))?;
    Ok(InputContract {
        source_path,
        source_offset,
        source_length,
    })
}

fn validate_output_root(config: &CarverConfig, staged_path: &Path) -> Result<PathBuf, PluginError> {
    let root = config
        .output_directory
        .as_ref()
        .ok_or_else(|| PluginError::Config("outputDirectory is required for carving".into()))?;
    let metadata = fs::symlink_metadata(root).map_err(|error| {
        PluginError::Config(format!("outputDirectory cannot be inspected: {error}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        return Err(PluginError::Config(
            "outputDirectory must be a pre-existing non-symlink directory".into(),
        ));
    }
    let root = root.canonicalize()?;
    let staged = staged_path.canonicalize()?;
    if staged.starts_with(&root) {
        return Err(PluginError::Config(
            "staged evidence must not be inside outputDirectory".into(),
        ));
    }
    Ok(root)
}

fn preflight_disk(root: &Path, input_bytes: u64, config: &CarverConfig) -> Result<(), PluginError> {
    let projected = input_bytes
        .saturating_add(input_bytes / 5)
        .min(config.max_recovered_bytes);
    let required = projected.saturating_add(config.min_free_bytes);
    if available_space(root)? < required {
        return Err(PluginError::DiskReserve(required));
    }
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<(), PluginError> {
    fs::create_dir(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn terminate(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[derive(Debug, Default)]
struct DirectoryMetrics {
    bytes: u64,
    files: u64,
}

fn directory_metrics(root: &Path, visit_limit: u64) -> Result<DirectoryMetrics, PluginError> {
    let mut metrics = DirectoryMetrics::default();
    let mut pending = vec![root.to_path_buf()];
    let mut visited = 0_u64;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            visited += 1;
            if visited > visit_limit {
                return Err(PluginError::FileCountLimit(visit_limit));
            }
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() {
                return Err(PluginError::InvalidInput(
                    "backend output contained a symbolic link".into(),
                ));
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                metrics.files += 1;
                metrics.bytes = metrics.bytes.saturating_add(metadata.len());
            } else {
                return Err(PluginError::InvalidInput(
                    "backend output contained a special file".into(),
                ));
            }
        }
    }
    Ok(metrics)
}

#[derive(Debug)]
struct RecoveredFile {
    path: PathBuf,
    relative_path: String,
    name: String,
    size: u64,
}

fn collect_recovered_files(root: &Path, max_files: u64) -> Result<Vec<RecoveredFile>, PluginError> {
    let mut recovered = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let mut entries: Vec<_> = fs::read_dir(directory)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() {
                return Err(PluginError::InvalidInput(
                    "backend output contained a symbolic link".into(),
                ));
            }
            if metadata.is_dir() {
                pending.push(entry.path());
                continue;
            }
            if !metadata.is_file() {
                return Err(PluginError::InvalidInput(
                    "backend output contained a special file".into(),
                ));
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_control_file(&name) {
                continue;
            }
            recovered.push(RecoveredFile {
                relative_path: relative_slash(root, &entry.path())?,
                path: entry.path(),
                name,
                size: metadata.len(),
            });
            if recovered.len() as u64 > max_files {
                return Err(PluginError::FileCountLimit(max_files));
            }
        }
    }
    recovered.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(recovered)
}

fn is_control_file(name: &str) -> bool {
    name.eq_ignore_ascii_case("report.xml")
        || name.eq_ignore_ascii_case("run_log.txt")
        || name.eq_ignore_ascii_case("photorec.log")
        || name.eq_ignore_ascii_case("photorec.ses")
}

fn index_report_entries(entries: &[(ReportEntry, String)]) -> HashMap<&str, Vec<usize>> {
    let mut by_basename: HashMap<&str, Vec<usize>> = HashMap::with_capacity(entries.len());
    for (index, (entry, _)) in entries.iter().enumerate() {
        let basename = entry
            .filename
            .rsplit('/')
            .next()
            .unwrap_or(&entry.filename);
        by_basename.entry(basename).or_default().push(index);
    }
    by_basename
}

fn ends_with_path_segment(haystack: &str, needle: &str) -> bool {
    haystack.len() > needle.len()
        && haystack.ends_with(needle)
        && haystack.as_bytes()[haystack.len() - needle.len() - 1] == b'/'
}

fn match_report<'a>(
    relative_path: &str,
    entries: &'a [(ReportEntry, String)],
    by_basename: &HashMap<&str, Vec<usize>>,
) -> Option<&'a (ReportEntry, String)> {
    let basename = relative_path.rsplit('/').next().unwrap_or(relative_path);
    let candidates = by_basename.get(basename)?;
    let mut matched = None;
    for &index in candidates {
        let candidate = &entries[index];
        let filename = candidate.0.filename.as_str();
        if filename == relative_path
            || ends_with_path_segment(filename, relative_path)
            || ends_with_path_segment(relative_path, filename)
            || filename.rsplit('/').next() == Some(basename)
        {
            if matched.is_some() {
                return None;
            }
            matched = Some(candidate);
        }
    }
    matched
}

fn contiguous_source_range(runs: &[ByteRun]) -> (Option<u64>, Option<u64>) {
    if runs.is_empty() {
        return (None, None);
    }
    let mut ordered = runs.to_vec();
    ordered.sort_by_key(|run| run.file_offset);
    let first = &ordered[0];
    let mut expected_file = 0_u64;
    let mut expected_source = first.source_offset;
    let mut total = 0_u64;
    for run in &ordered {
        if run.file_offset != expected_file || run.source_offset != expected_source {
            return (None, None);
        }
        expected_file = expected_file.saturating_add(run.length);
        expected_source = expected_source.saturating_add(run.length);
        total = total.saturating_add(run.length);
    }
    (Some(first.source_offset), Some(total))
}

fn emit_warning_limited(
    sink: &mut impl ArtifactSink,
    count: &mut u64,
    warning: Warning,
) -> Result<(), PluginError> {
    *count += 1;
    if *count <= MAX_WARNING_FRAMES {
        sink.warning(warning)?;
    } else if *count == MAX_WARNING_FRAMES + 1 {
        sink.warning(Warning {
            code: "WARNING_LIMIT",
            message: "additional PhotoRec warnings were suppressed".into(),
        })?;
    }
    Ok(())
}

fn sha256_file(path: &Path, max_bytes: u64) -> Result<String, PluginError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > max_bytes
    {
        return Err(PluginError::InvalidInput(
            "hash target is not a bounded regular file".into(),
        ));
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut read_total = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        read_total = read_total.saturating_add(read as u64);
        if read_total > max_bytes {
            return Err(PluginError::RecoveredLimit(max_bytes));
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn relative_slash(root: &Path, path: &Path) -> Result<String, PluginError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| PluginError::InvalidInput("path escaped controlled output root".into()))?;
    Ok(relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/"))
}

fn safe_component(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    hex::encode(&digest[..8])
}

fn string_metadata<'a>(
    metadata: &'a serde_json::Map<String, Value>,
    names: &[&str],
) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| metadata.get(*name).and_then(Value::as_str))
}

fn bool_metadata(metadata: &serde_json::Map<String, Value>, names: &[&str]) -> Option<bool> {
    names
        .iter()
        .find_map(|name| metadata.get(*name).and_then(Value::as_bool))
}

fn u64_metadata(metadata: &serde_json::Map<String, Value>, names: &[&str]) -> Option<u64> {
    names
        .iter()
        .find_map(|name| metadata.get(*name).and_then(Value::as_u64))
}

fn compact_version(output: &str) -> String {
    output
        .lines()
        .find(|line| line.to_ascii_lowercase().contains("photorec"))
        .unwrap_or("PhotoRec (version not reported)")
        .trim()
        .chars()
        .take(160)
        .collect()
}

fn probe_version(executable: &Path) -> Result<String, PluginError> {
    let mut child = Command::new(executable)
        .arg("/version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .spawn()
        .map_err(|error| PluginError::BackendUnavailable(error.to_string()))?;
    let started = Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            let output = child.wait_with_output()?;
            let mut combined = output.stdout;
            combined.extend_from_slice(&output.stderr);
            return Ok(String::from_utf8_lossy(&combined).into_owned());
        }
        if started.elapsed() > PROBE_TIMEOUT {
            terminate(&mut child);
            return Err(PluginError::BackendUnavailable(
                "version probe timed out".into(),
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn packaged_candidate() -> Option<PathBuf> {
    let current = std::env::current_exe().ok()?;
    let directory = current.parent()?;
    let candidates = if cfg!(windows) {
        vec![
            directory.join("photorec_win.exe"),
            directory.join("photorec").join("photorec_win.exe"),
        ]
    } else {
        vec![
            directory.join("photorec"),
            directory.join("photorec").join("photorec"),
        ]
    };
    candidates.into_iter().find(|path| path.exists())
}

fn standard_candidates() -> Vec<PathBuf> {
    if cfg!(windows) {
        Vec::new()
    } else {
        vec![
            PathBuf::from("/usr/bin/photorec"),
            PathBuf::from("/usr/local/bin/photorec"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_mapping_requires_file_and_source_contiguity() {
        let runs = vec![
            ByteRun {
                file_offset: 0,
                source_offset: 100,
                length: 5,
            },
            ByteRun {
                file_offset: 5,
                source_offset: 105,
                length: 7,
            },
        ];
        assert_eq!(contiguous_source_range(&runs), (Some(100), Some(12)));
        let fragmented = vec![
            ByteRun {
                file_offset: 0,
                source_offset: 100,
                length: 5,
            },
            ByteRun {
                file_offset: 5,
                source_offset: 200,
                length: 7,
            },
        ];
        assert_eq!(contiguous_source_range(&fragmented), (None, None));
    }

    #[test]
    fn control_files_are_not_imported_as_carved_evidence() {
        assert!(is_control_file("report.xml"));
        assert!(is_control_file("PHOTOREC.LOG"));
        assert!(!is_control_file("f0000001.jpg"));
    }
}
