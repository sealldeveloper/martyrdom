//! Single-file evidence adapter. Never invoke disk representation, enumeration,
//! staging, or derived-file import for a memory source.
use super::*;
use serde_json::{Map, Value};

#[path = "memory_detect.rs"]
mod memory_detect;

const VOLATILITY: &str = "org.martyrdom.volatility";
const OVERVIEW: &str = "org.martyrdom.memory-overview";

pub(crate) fn validated_config(kind: &str, config: Option<Value>) -> AppResult<Map<String, Value>> {
    if kind != "memory-dump" {
        return if config.is_none() {
            Ok(Map::new())
        } else {
            Err(AppError::BadRequest(
                "memory configuration requires a memory dump".into(),
            ))
        };
    }
    let invalid = || AppError::BadRequest("invalid memory inventory configuration".into());
    let Value::Object(mut options) = config.unwrap_or_else(|| json!({})) else {
        return Err(invalid());
    };
    if options.keys().any(|k| {
        !matches!(
            k.as_str(),
            "volatilityVersion"
                | "plugins"
                | "profile"
                | "includeVolatility2"
                | "autoDetectOs"
                | "remoteIsf"
                | "remoteIsfUrl"
        )
    }) {
        return Err(invalid());
    }
    let version = options
        .entry("volatilityVersion")
        .or_insert(json!(3))
        .as_u64();
    for flag in ["includeVolatility2", "autoDetectOs", "remoteIsf"] {
        if options.get(flag).is_some_and(|value| !value.is_boolean()) {
            return Err(invalid());
        }
    }
    if options.get("remoteIsf") == Some(&Value::Bool(true)) {
        // Older plans carried only the flag. Never let a case choose a network endpoint.
        let url = options
            .entry("remoteIsfUrl")
            .or_insert(json!(crate::NativeCore::REMOTE_ISF_URL));
        if url.as_str() != Some(crate::NativeCore::REMOTE_ISF_URL) {
            return Err(AppError::BadRequest(
                "Expected the configured remote ISF index URL".into(),
            ));
        }
    } else if options.contains_key("remoteIsfUrl") {
        return Err(invalid());
    }
    let both = options.get("includeVolatility2") == Some(&Value::Bool(true));
    let auto_os = options.get("autoDetectOs") == Some(&Value::Bool(true));
    if version == Some(2)
        && (options.contains_key("includeVolatility2") || options.contains_key("remoteIsf"))
    {
        return Err(invalid());
    }
    if let Some(p_val) = options.get("profile") {
        let p = p_val.as_str().ok_or_else(invalid)?;
        if !p.is_empty()
            && (!p.starts_with("Win")
                || !(4..=64).contains(&p.len())
                || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        {
            return Err(invalid());
        }
    }
    let has_profile = options
        .get("profile")
        .and_then(Value::as_str)
        .is_some_and(|p| !p.is_empty());
    if (both || version == Some(2)) && !has_profile && !auto_os {
        return Err(invalid());
    }
    if !has_profile {
        options.remove("profile");
    }
    let allowed: &[&str] = match version {
        Some(2) => &[
            "pslist",
            "psscan",
            "pstree",
            "psxview",
            "cmdline",
            "envars",
            "filescan",
            "cmdscan",
            "consoles",
            "modules",
            "netscan",
            "svcscan",
            "hivelist",
            "malfind",
        ],
        Some(3) if both || !options.contains_key("profile") => {
            // Select exactly one OS family. Missing plugins retain worker defaults.
            match options
                .get("plugins")
                .and_then(|v| v.get(0))
                .and_then(Value::as_str)
                .and_then(|name| name.split_once('.'))
                .map(|(os, _)| os)
            {
                Some("linux") => &[
                    "linux.pslist.PsList",
                    "linux.pstree.PsTree",
                    "linux.psaux.PsAux",
                    "linux.envvars.Envvars",
                    "linux.lsof.Lsof",
                    "linux.pagecache.Files",
                    "linux.mountinfo.MountInfo",
                    "linux.elfs.Elfs",
                    "linux.proc.Maps",
                    "linux.lsmod.Lsmod",
                    "linux.hidden_modules.Hidden_modules",
                    "linux.sockstat.Sockstat",
                    "linux.bash.Bash",
                    "linux.malfind.Malfind",
                ],
                Some("mac") => &[
                    "mac.pslist.PsList",
                    "mac.pstree.PsTree",
                    "mac.psaux.Psaux",
                    "mac.lsmod.Lsmod",
                    "mac.proc_maps.Maps",
                    "mac.netstat.Netstat",
                    "mac.ifconfig.Ifconfig",
                    "mac.bash.Bash",
                    "mac.envars.Envars",
                    "mac.lsof.Lsof",
                    "mac.list_files.List_Files",
                    "mac.mount.Mount",
                    "mac.malfind.Malfind",
                ],
                _ => &[
                    "windows.pslist.PsList",
                    "windows.psscan.PsScan",
                    "windows.pstree.PsTree",
                    "windows.cmdline.CmdLine",
                    "windows.envvars.Envars",
                    "windows.filescan.FileScan",
                    "windows.handles.Handles",
                    "windows.modules.Modules",
                    "windows.dlllist.DllList",
                    "windows.netscan.NetScan",
                    "windows.netstat.NetStat",
                    "windows.svcscan.SvcScan",
                    "windows.registry.hivelist.HiveList",
                    "windows.registry.printkey.PrintKey",
                    "windows.malfind.Malfind",
                ],
            }
        }
        _ => return Err(invalid()),
    };
    if let Some(plugins) = options.get("plugins") {
        let plugins = plugins.as_array().ok_or_else(invalid)?;
        let mut seen = HashSet::new();
        if both
            && !plugins.iter().any(|p| {
                matches!(
                    p.as_str(),
                    Some(
                        "windows.pslist.PsList"
                            | "windows.psscan.PsScan"
                            | "windows.pstree.PsTree"
                            | "windows.cmdline.CmdLine"
                            | "windows.modules.Modules"
                            | "windows.netscan.NetScan"
                            | "windows.svcscan.SvcScan"
                            | "windows.registry.hivelist.HiveList"
                            | "windows.malfind.Malfind"
                    )
                )
            })
        {
            return Err(invalid());
        }
        if plugins.is_empty()
            || plugins.len() > allowed.len()
            || !plugins.iter().all(|v| {
                v.as_str()
                    .is_some_and(|name| allowed.contains(&name) && seen.insert(name))
            })
        {
            return Err(invalid());
        }
    }
    Ok(options)
}

fn route(options: &mut Map<String, Value>, path: &Path) -> Result<&'static str, &'static str> {
    if options.remove("autoDetectOs") != Some(Value::Bool(true)) {
        return Ok(
            match options
                .get("plugins")
                .and_then(|v| v.get(0))
                .and_then(Value::as_str)
            {
                Some(p) if p.starts_with("linux.") => "linux",
                Some(p) if p.starts_with("mac.") => "mac",
                _ => "windows",
            },
        );
    }
    let os = memory_detect::detect(path)
        .ok()
        .flatten()
        .ok_or("OS not identified. Choose the platform manually and rerun Volatility.")?;
    if os != "windows" {
        if options["volatilityVersion"] == 2 {
            return Err("Detected non-Windows dump. Select Volatility 3.");
        }
        options.remove("profile");
        options.remove("includeVolatility2");
    } else if !options
        .get("profile")
        .and_then(Value::as_str)
        .is_some_and(|p| !p.is_empty())
        && (options["volatilityVersion"] == 2
            || options.get("includeVolatility2") == Some(&Value::Bool(true)))
    {
        // Auto-detect a Volatility 2 Windows profile from kernel PDB/PE/KUSER_SHARED_DATA.
        if let Ok(Some(profile)) = memory_detect::detect_windows_vol2_profile(path) {
            options.insert("profile".into(), json!(profile));
        } else if options.get("includeVolatility2") == Some(&Value::Bool(true)) {
            options.remove("includeVolatility2");
        } else {
            return Err("Could not auto-detect a Volatility 2 Windows profile. Enter a profile manually or select Volatility 3.");
        }
    }
    if options["volatilityVersion"] == 3 {
        let mut mapped: Vec<String> = Vec::new();
        let mut push_unique = |name: String| {
            if !mapped.contains(&name) {
                mapped.push(name);
            }
        };
        for plugin in options
            .get("plugins")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if os == "windows" {
                push_unique(plugin.into());
            } else if plugin.ends_with(".PsList") {
                push_unique(format!("{os}.pslist.PsList"));
            } else if plugin.ends_with(".PsTree") {
                push_unique(format!("{os}.pstree.PsTree"));
            } else if plugin.ends_with(".CmdLine") {
                if os == "linux" {
                    push_unique("linux.psaux.PsAux".into());
                } else {
                    push_unique("mac.psaux.Psaux".into());
                }
            } else if plugin.ends_with(".Envars") {
                if os == "linux" {
                    push_unique("linux.envvars.Envvars".into());
                } else {
                    push_unique("mac.envars.Envars".into());
                }
            } else if plugin.ends_with(".Handles") || plugin.ends_with(".FileScan") {
                if os == "linux" {
                    push_unique("linux.lsof.Lsof".into());
                } else {
                    push_unique("mac.lsof.Lsof".into());
                }
            } else if plugin.ends_with(".DllList") {
                if os == "linux" {
                    push_unique("linux.elfs.Elfs".into());
                } else {
                    push_unique("mac.proc_maps.Maps".into());
                }
            } else if plugin.ends_with(".Modules") || plugin.ends_with(".Lsmod") {
                push_unique(format!("{os}.lsmod.Lsmod"));
            } else if plugin.ends_with(".NetScan") || plugin.ends_with(".NetStat") {
                if os == "linux" {
                    push_unique("linux.sockstat.Sockstat".into());
                } else {
                    push_unique("mac.netstat.Netstat".into());
                    push_unique("mac.ifconfig.Ifconfig".into());
                }
            } else if plugin.ends_with(".Malfind") {
                if os == "linux" {
                    push_unique("linux.malfind.Malfind".into());
                    push_unique("linux.bash.Bash".into());
                } else {
                    push_unique("mac.malfind.Malfind".into());
                    push_unique("mac.bash.Bash".into());
                }
            }
        }
        if !options.contains_key("plugins") && os != "windows" {
            if os == "linux" {
                mapped = vec![
                    "linux.pslist.PsList".into(),
                    "linux.pstree.PsTree".into(),
                    "linux.psaux.PsAux".into(),
                    "linux.lsmod.Lsmod".into(),
                    "linux.sockstat.Sockstat".into(),
                    "linux.bash.Bash".into(),
                    "linux.malfind.Malfind".into(),
                ];
            } else {
                mapped = vec![
                    "mac.pslist.PsList".into(),
                    "mac.pstree.PsTree".into(),
                    "mac.lsmod.Lsmod".into(),
                    "mac.netstat.Netstat".into(),
                    "mac.bash.Bash".into(),
                ];
            }
        }
        if mapped.is_empty() && options.contains_key("plugins") {
            return Err("No selected inventories support the detected OS.");
        }
        if !mapped.is_empty() {
            options.insert("plugins".into(), json!(mapped));
        }
    }
    Ok(os)
}

impl crate::NativeCore {
    pub fn memory_platform(&self, case: &str, source: &str) -> AppResult<Option<&'static str>> {
        let path = self.verified_memory_path(case, source)?;
        Ok(memory_detect::detect(&path)?)
    }

    pub const REMOTE_ISF_URL: &'static str = "https://raw.githubusercontent.com/Abyss-W4tcher/volatility3-symbols/master/banners/banners.json";

    /// Fixed per-user ISF store, never selected by case data or a plugin request.
    pub fn memory_symbol_root() -> Option<PathBuf> {
        let home = std::env::home_dir()?;
        let text = home.to_str()?;
        (home.is_absolute()
            && !text.starts_with(['\\'])
            && !text.starts_with("//")
            && !text.contains(';'))
        .then(|| home.join(".martyrdom-symbols"))
    }
}

impl TechniqueRunConfig {
    pub(crate) fn for_source(id: &str, options: &Map<String, Value>) -> Self {
        let mut result = Self::default();
        if id == VOLATILITY {
            result.volatility = options.clone();
            // The offline worker has a disposable home and cannot discover these itself.
            if options.get("volatilityVersion").and_then(Value::as_u64) == Some(3)
                && let Some(root) = crate::NativeCore::memory_symbol_root()
                && root.symlink_metadata().is_ok_and(|m| m.is_dir())
            {
                result
                    .volatility
                    .insert("symbolDirectories".into(), json!([root]));
            }
        }
        result
    }
}

fn provision(
    path: &Path,
    os: &str,
    url: &str,
    cancelled: impl Fn() -> bool,
) -> Result<PathBuf, &'static str> {
    use std::process::Stdio;
    let root =
        crate::NativeCore::memory_symbol_root().ok_or("No safe local symbol cache directory.")?;
    let python = if cfg!(windows) {
        "python.exe"
    } else {
        "python3"
    };
    let mut child = crate::background_command(python)
        .args(["-I", "-B", "-c", include_str!("remote_isf.py")])
        .arg(path)
        .arg(&root)
        .arg(os)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove("MARTYRDOM_MCP_TOKEN")
        .spawn()
        .map_err(|_| "Cannot start the ISF helper. Install Python 3 on PATH.")?;
    let start = std::time::Instant::now();
    loop {
        let reason = match child.try_wait() {
            Ok(Some(status)) => {
                return match status.code() {
                    Some(0) if root.symlink_metadata().is_ok_and(|m| m.is_dir()) => Ok(root),
                    Some(0) => Err("ISF cache directory missing after lookup."),
                    Some(1) => {
                        Err("ISF helper failed. Check dump access and symbol cache permissions.")
                    }
                    Some(2) => Err(
                        "No unique ISF match for the kernel banner. Import a matching ISF manually.",
                    ),
                    Some(3) => {
                        Err("Could not download or validate the remote ISF index from GitHub.")
                    }
                    Some(4) => Err("Found a matching ISF but its download failed."),
                    Some(5) => Err("The matching ISF failed validation."),
                    Some(6) => Err("ISF lookup timed out."),
                    _ => Err("ISF helper stopped unexpectedly."),
                };
            }
            Ok(None) if cancelled() => "ISF lookup cancelled.",
            Ok(None) if start.elapsed().as_secs() >= 60 => "ISF lookup timed out.",
            Ok(None) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            Err(_) => "Could not monitor the ISF helper.",
        };
        let _ = child.kill();
        let _ = child.wait();
        return Err(reason);
    }
}

fn pin(path: &Path) -> AppResult<EvidenceFile> {
    let invalid = || {
        AppError::BadRequest("memory dump must be one non-empty regular file, not a link".into())
    };
    let metadata = fs::symlink_metadata(path).map_err(|_| invalid())?;
    if !metadata.is_file() || metadata.len() == 0 || path.to_str().is_none() {
        return Err(invalid());
    }
    let parent = path.parent().ok_or_else(invalid)?;
    let root =
        EvidenceRoot::open(parent, RootOptions::default()).map_err(map_staging_evidence_error)?;
    let file = root
        .open_file(Path::new(path.file_name().ok_or_else(invalid)?))
        .map_err(map_staging_evidence_error)?;
    if file.len() != metadata.len() || path.canonicalize()? != path {
        return Err(invalid());
    }
    Ok(file)
}

pub(crate) fn validate_path(path: &Path) -> AppResult<PathBuf> {
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return Err(AppError::BadRequest(
            "expected a regular memory dump file".into(),
        ));
    }
    let path = path.canonicalize()?;
    pin(&path)?;
    Ok(path)
}

fn row(source: &DataSourceRecord, pinned: &EvidenceFile) -> AppResult<FileRecord> {
    let path = Path::new(&source.canonical_path);
    let metadata = fs::symlink_metadata(path)?;
    pinned
        .verify_geometry()
        .map_err(map_staging_evidence_error)?;
    let current = pin(path)?;
    if current.metadata().identity != pinned.metadata().identity || metadata.len() != pinned.len() {
        return Err(AppError::Conflict("memory evidence changed".into()));
    }
    // Bind the indexed object to its original file identity, including on re-analysis.
    let identity = serde_json::to_vec(&pinned.metadata().identity)?;
    let id = format!("{}:memory:{:x}", source.id, Sha256::digest(identity));
    let relative = Path::new(
        path.file_name()
            .ok_or_else(|| AppError::BadRequest("invalid dump path".into()))?,
    );
    let mut record = file_record(
        &source.case_id,
        &source.id,
        id,
        None,
        path,
        relative,
        &metadata,
        false,
    );
    record.mime_type = "application/octet-stream".into();
    record.acquisition_mime_type = record.mime_type.clone();
    Ok(record)
}

const MAX_DECOMPRESSED_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GiB

impl IngestService {
    /// If `raw_path` is a single-stream compressed memory dump (`.gz`, `.xz`, `.bz2`, `.zst`),
    /// transparently materializes (or reuses) a read-only decompressed copy inside the case
    /// workspace (`memory-cache/<source.id>/<inner_name>`) so all native memory workers and
    /// Volatility can analyze it without mutating original evidence.
    fn resolve_memory_analysis_path(
        &self,
        source: &DataSourceRecord,
        raw_path: &Path,
        pinned: &EvidenceFile,
    ) -> AppResult<(PathBuf, u64)> {
        let Some(inner_name) = crate::archive_image::compressed_stream_inner_name(raw_path) else {
            return Ok((raw_path.to_owned(), pinned.len()));
        };
        let identity = serde_json::to_vec(&pinned.metadata().identity)?;
        let fingerprint = format!("{:x}", Sha256::digest(&identity));
        let cache_dir = self
            .config
            .data_dir
            .join("memory-cache")
            .join(&source.id)
            .join(&fingerprint[..16]);
        let dst = cache_dir.join(&inner_name);
        if let Ok(meta) = fs::symlink_metadata(&dst)
            && meta.is_file()
            && meta.len() > 0
        {
            return Ok((dst, meta.len()));
        }
        let size = crate::archive_image::decompress_single_stream_to_file(
            raw_path,
            &dst,
            MAX_DECOMPRESSED_MEMORY_BYTES,
        )?;
        Ok((dst, size))
    }

    pub(super) fn run_memory_dump(
        &self,
        mut source: DataSourceRecord,
        mut job: JobRecord,
        mut techniques: Vec<ScheduledTechnique>,
    ) -> AppResult<()> {
        let pinned = pin(Path::new(&source.canonical_path))?;
        let file = row(&source, &pinned)?;
        source.status = "ingesting".into();
        source.updated_at = now();
        job.status = "running".into();
        job.phase = "indexing".into();
        job.started_at = Some(now());
        job.total = Some(1);
        self.control.update_source(&source)?;
        self.publish_nonfatal(&source.case_id, "source.updated", &source);
        self.flush_file_batch(&source, &mut job, &mut vec![file], 1, 0)?;
        job.phase = "techniques".into();
        job.message = "Running memory metadata inventories".into();
        self.control.update_job(&job)?;
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        let outcome = self.run_memory_techniques(&source, &mut techniques)?;
        source.status = "ready".into();
        source.file_count = 1;
        source.artifact_count = self
            .analytics
            .current_artifact_count(&source.case_id, &source.id)?;
        source.updated_at = now();
        job.status = "complete".into();
        job.phase = "complete".into();
        job.processed = 1;
        job.warning_count = outcome.warnings;
        job.message = "Indexed one memory dump".into();
        job.completed_at = Some(now());
        self.control.update_source(&source)?;
        self.control.update_job(&job)?;
        self.publish_nonfatal(&source.case_id, "source.updated", &source);
        self.publish_nonfatal(&job.case_id, "job.updated", &job);
        Ok(())
    }

    pub(crate) fn verified_memory_path(&self, source: &DataSourceRecord) -> AppResult<PathBuf> {
        if source.kind != "memory-dump" || source.status != "ready" || source.file_count != 1 {
            return Err(AppError::Conflict(
                "expected a ready single-file memory dump".into(),
            ));
        }
        let path = Path::new(&source.canonical_path);
        let pinned = pin(path)?;
        self.verify_memory_record(source, &pinned)?;
        let (analysis_path, _) = self.resolve_memory_analysis_path(source, path, &pinned)?;
        Ok(analysis_path)
    }

    fn verify_memory_record(
        &self,
        source: &DataSourceRecord,
        pinned: &EvidenceFile,
    ) -> AppResult<FileRecord> {
        let file = row(source, pinned)?;
        let indexed = self
            .analytics
            .get_file(&source.case_id, &file.id)?
            .ok_or_else(|| {
                AppError::Conflict("memory evidence no longer matches the indexed file".into())
            })?;
        if indexed.data_source_id != source.id
            || indexed.path != file.path
            || indexed.size != file.size
            || indexed.modified_at != file.modified_at
        {
            return Err(AppError::Conflict(
                "memory evidence changed since indexing".into(),
            ));
        }
        let current = row(source, pinned)?;
        if current.modified_at != indexed.modified_at {
            return Err(AppError::Conflict(
                "memory evidence changed during verification".into(),
            ));
        }
        Ok(file)
    }

    pub(super) fn run_memory_techniques(
        &self,
        source: &DataSourceRecord,
        techniques: &mut [ScheduledTechnique],
    ) -> AppResult<TechniqueOutcome> {
        let path = Path::new(&source.canonical_path);
        let pinned = pin(path)?;
        let file = self.verify_memory_record(source, &pinned)?;
        let (analysis_path, analysis_size) =
            self.resolve_memory_analysis_path(source, path, &pinned)?;
        let mut aggregate = TechniqueOutcome::default();
        for technique in techniques {
            let manifest = &technique.definition.manifest;
            if manifest.mode != TechniqueMode::DataSource
                || !matches!(
                    manifest.id.as_str(),
                    VOLATILITY
                        | OVERVIEW
                        | "org.martyrdom.memory-map"
                        | "org.martyrdom.memory-psscan"
                        | "org.martyrdom.memory-modules"
                        | "org.martyrdom.memory-media"
                        | "org.martyrdom.memory-netstrings"
                )
                || !technique.definition.supports_source_kind("memory-dump")
            {
                return Err(AppError::BadRequest("invalid memory inventory".into()));
            }
            if self.technique_cancelled(technique) {
                self.finish_technique(
                    technique,
                    "cancelled",
                    "cancelled",
                    ANALYSIS_CANCELLED,
                    None,
                );
                continue;
            }
            let Some(executable) = self.resolve_technique_executable(&technique.definition) else {
                self.finish_technique(
                    technique,
                    "skipped",
                    "worker-unavailable",
                    "Memory inventory worker not installed",
                    None,
                );
                aggregate.warnings += 1;
                continue;
            };
            let run_id = technique.run.id.clone();
            let input = StagedInput {
                input_id: Ulid::new().to_string(),
                worker_run_id: run_id.clone(),
                file_id: file.id.clone(),
                source_path: file.path.clone(),
                staged_path: analysis_path.clone(),
                companions: Vec::new(),
                metadata: Map::from_iter([
                    ("source_kind".into(), json!("memory-dump")),
                    ("relative_path".into(), json!(file.path)),
                    ("size".into(), json!(analysis_size)),
                ]),
                derivation_depth: 0,
                content_sha256: None,
                ancestry_hashes: Vec::new(),
            };
            technique.job.status = "running".into();
            technique.job.phase = "analyzing".into();
            technique.job.started_at = Some(now());
            technique.job.total = Some(1);
            technique.run.status = "running".into();
            technique.run.started_at = technique.job.started_at.clone();
            self.persist_technique(technique);
            let mut note = String::new();
            let mut lookup_failed = false;
            if technique.definition.manifest.id == VOLATILITY {
                let options = &mut technique.run_config.volatility;
                // Consume coordinator-only settings before starting the offline worker.
                let remote = options.remove("remoteIsf") == Some(Value::Bool(true));
                let url = options.remove("remoteIsfUrl");
                let auto = options.get("autoDetectOs") == Some(&Value::Bool(true));
                let os = match route(options, &analysis_path) {
                    Ok(os) => os,
                    Err(message) => {
                        self.finish_technique(technique, "skipped", "os-unknown", message, None);
                        aggregate.warnings += 1;
                        continue;
                    }
                };
                if auto {
                    note = format!("Detected {os}. ");
                }
                if remote && matches!(os, "linux" | "mac") {
                    let url = url
                        .as_ref()
                        .and_then(Value::as_str)
                        .unwrap_or(crate::NativeCore::REMOTE_ISF_URL);
                    technique.job.message =
                        "Checking the remote ISF index for matching kernel symbols".into();
                    self.persist_technique(technique);
                    match provision(&analysis_path, os, url, || self.technique_cancelled(technique)) {
                        Ok(root) => {
                            // A first download may have created the store after the plan was queued.
                            technique
                                .run_config
                                .volatility
                                .insert("symbolDirectories".into(), json!([root]));
                            note.push_str("Matching ISF cached for offline Volatility 3. ");
                        }
                        Err(reason) => {
                            lookup_failed = true;
                            note.push_str(reason);
                            note.push_str(" Continuing with local symbols. ");
                        }
                    }
                    if self.technique_cancelled(technique) {
                        self.finish_technique(
                            technique,
                            "cancelled",
                            "cancelled",
                            ANALYSIS_CANCELLED,
                            None,
                        );
                        continue;
                    }
                } else if remote {
                    note.push_str("Windows uses local symbols only. The remote ISF index covers Linux and macOS. ");
                }
            }
            let result = (|| {
                self.verify_memory_record(source, &pinned)?;
                let mut outcome = self.execute_technique(
                    source,
                    technique,
                    &executable,
                    &run_id,
                    &[input],
                    None,
                )?;
                self.verify_memory_record(source, &pinned)?;
                outcome.message.insert_str(0, &note);
                outcome.warnings += u64::from(lookup_failed);
                Ok::<_, AppError>(outcome)
            })();
            match result {
                _ if self.technique_cancelled(technique) => self.finish_technique(
                    technique,
                    "cancelled",
                    "cancelled",
                    ANALYSIS_CANCELLED,
                    None,
                ),
                Ok(outcome) => {
                    technique.job.warning_count = outcome.warnings;
                    technique.run.warning_count = outcome.warnings;
                    if outcome.all_rejected() {
                        self.finish_technique(
                            technique,
                            "skipped",
                            "input-rejected",
                            &outcome.message,
                            None,
                        );
                    } else {
                        self.finish_technique(
                            technique,
                            "complete",
                            "complete",
                            &outcome.message,
                            None,
                        );
                    }
                    merge_outcome(&mut aggregate, outcome);
                }
                Err(error) => {
                    aggregate.warnings += 1;
                    note.push_str("Memory inventory failed");
                    self.finish_technique(
                        technique,
                        "failed",
                        "failed",
                        &note,
                        Some(error.to_string()),
                    );
                }
            }
        }
        Ok(aggregate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_isf_requires_the_pinned_index() {
        let url = crate::NativeCore::REMOTE_ISF_URL;
        assert!(include_str!("remote_isf.py").contains(url));
        for config in [
            json!({"remoteIsf":true}),
            json!({"remoteIsf":true,"remoteIsfUrl":url}),
        ] {
            let options = validated_config("memory-dump", Some(config)).unwrap();
            assert_eq!(options["remoteIsfUrl"], url);
        }
        for bad in [
            json!({"remoteIsf":false,"remoteIsfUrl":url}),
            json!({"remoteIsfUrl":url}),
            json!({"remoteIsf":true,"remoteIsfUrl":null}),
            json!({"remoteIsf":true,"remoteIsfUrl":format!("{url}?override")}),
            json!({"volatilityVersion":2,"profile":"Win7SP1x64","remoteIsf":true,"remoteIsfUrl":url}),
        ] {
            assert!(validated_config("memory-dump", Some(bad)).is_err());
        }
    }

    #[test]
    fn memory_config_is_version_bound_and_worker_local() {
        let defaults = validated_config("memory-dump", None).unwrap();
        assert_eq!(defaults["volatilityVersion"], json!(3));
        let options = validated_config(
            "memory-dump",
            Some(json!({"volatilityVersion":2,"profile":"Win7SP1x64","plugins":["pslist"]})),
        )
        .unwrap();
        assert_eq!(
            TechniqueRunConfig::for_source(VOLATILITY, &options).volatility,
            options
        );
        assert!(
            TechniqueRunConfig::for_source(OVERVIEW, &options)
                .volatility
                .is_empty()
        );
        for bad in [
            json!({"volatilityVersion":2}),
            json!({"profile":"Win7SP1x64"}),
            json!({"plugins":["pslist"]}),
            json!({"plugins":["unknown"]}),
            json!({"pythonPath":"/untrusted"}),
        ] {
            assert!(validated_config("memory-dump", Some(bad)).is_err());
        }
    }

    #[test]
    fn dual_engine_routing_and_unknown_os() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("dump.raw");
        let config = json!({"autoDetectOs":true,"remoteIsf":true,"includeVolatility2":true,"profile":"Win7SP1x64","plugins":["windows.pslist.PsList","windows.netscan.NetScan"]});
        let options = validated_config("memory-dump", Some(config)).unwrap();
        fs::write(&path, b"PAGEDU64").unwrap();
        let mut win = options.clone();
        assert_eq!(route(&mut win, &path), Ok("windows"));
        assert_eq!(win["includeVolatility2"], true);
        fs::write(&path, b"\0Linux version 6.8.0-1").unwrap();
        let mut linux = options.clone();
        assert_eq!(route(&mut linux, &path), Ok("linux"));
        assert_eq!(
            linux["plugins"],
            json!(["linux.pslist.PsList", "linux.sockstat.Sockstat"])
        );
        assert!(!linux.contains_key("profile") && !linux.contains_key("includeVolatility2"));
        fs::write(&path, b"unknown").unwrap();
        assert!(route(&mut options.clone(), &path).is_err());
        for bad in [
            json!({"remoteIsf":"url"}),
            json!({"includeVolatility2":true}),
            json!({"autoDetectOs":1}),
        ] {
            assert!(validated_config("memory-dump", Some(bad)).is_err());
        }
    }

    #[test]
    fn version_three_has_one_os_and_no_path_overrides() {
        for plugins in [
            ["linux.pslist.PsList", "linux.lsmod.Lsmod"],
            ["mac.lsmod.Lsmod", "mac.pslist.PsList"],
            [
                "windows.svcscan.SvcScan",
                "windows.registry.hivelist.HiveList",
            ],
        ] {
            let options =
                validated_config("memory-dump", Some(json!({"plugins":plugins}))).unwrap();
            assert_eq!(options["plugins"], json!(plugins));
        }
        for invalid in [
            json!({"plugins":["mac.pslist.PsList", "linux.lsmod.Lsmod"]}),
            json!({"plugins":["windows.svcscan.SvcScan", "windows.svcscan.SvcScan"]}),
            json!({"plugins":["windows.registry.hivelist.HiveList"], "volatilityVersion":2,"profile":"Win7SP1x64"}),
            json!({"symbolDirectories":["/tmp"]}),
        ] {
            assert!(validated_config("memory-dump", Some(invalid)).is_err());
        }
    }

    #[test]
    fn compressed_memory_stream_decompresses_cleanly() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write;
        let temp = tempfile::tempdir().unwrap();
        let gz_path = temp.path().join("sample.raw.gz");
        let mut enc = GzEncoder::new(fs::File::create(&gz_path).unwrap(), Compression::fast());
        enc.write_all(b"PAGEDU64\x0f\0\0\0\x61\x4a\0\0").unwrap();
        enc.finish().unwrap();

        assert_eq!(
            crate::archive_image::compressed_stream_inner_name(&gz_path).as_deref(),
            Some("sample.raw")
        );
        let dst = temp.path().join("out").join("sample.raw");
        let n = crate::archive_image::decompress_single_stream_to_file(&gz_path, &dst, 1024 * 1024)
            .unwrap();
        assert_eq!(n, 16);
        assert!(fs::read(&dst).unwrap().starts_with(b"PAGEDU64"));
    }

    #[test]
    fn memory_admission_requires_one_regular_file() {
        let temp = tempfile::tempdir().unwrap();
        let dump = temp.path().join("fixture.bin");
        assert!(validate_path(temp.path()).is_err());
        assert!(validate_path(&dump).is_err());
        fs::write(&dump, b"").unwrap();
        assert!(validate_path(&dump).is_err());
        fs::write(&dump, b"fixture").unwrap();
        assert_eq!(validate_path(&dump).unwrap(), dump.canonicalize().unwrap());
        #[cfg(unix)]
        {
            let link = temp.path().join("link");
            std::os::unix::fs::symlink(&dump, &link).unwrap();
            assert!(validate_path(&link).is_err());
        }
    }
}
