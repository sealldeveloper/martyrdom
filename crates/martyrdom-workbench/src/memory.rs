//! Headless memory forensics engines shared by Martyrdom Desktop and the
//! `libmartyrdom` C ABI.
//!
//! Covers:
//! - Memory metadata snapshots (`is_snapshot`, `attach`, `run`)
//! - Source-scoped memory inventory loading (`MemoryExplorerRequest`, `load`, `coverage_report`)
//! - Inventory comparison and process timelines (`compare_inventories`, `compare_sources`,
//!   `build_timeline`, `timeline_for_source`, `export_timeline_csv`)
//! - Offline process tree & ownership inference (`process_owner`, `build_process_tree`,
//!   `process_tree_for_source`)
//! - Cross-source and process-scoped related evidence (`related_evidence`, `related_for_sources`)

use chrono::{DateTime, Datelike, NaiveDateTime, SecondsFormat, Utc};
use martyrdom_api::{
    NativeCore,
    models::{ArtifactQuery, ArtifactRecord, CreateDataSource, DataSourceRecord, JobRecord},
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::{self, BufWriter, ErrorKind, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const MEMORY_ARTIFACT_TYPES: &[(&str, &str)] = &[
    ("Overview", "memory.overview"),
    ("Processes", "memory.process"),
    ("Network", "memory.network"),
    ("Modules", "memory.module"),
    ("Services", "memory.service"),
    ("Hives", "memory.hive"),
    ("Map", "memory.map"),
];

pub const DISK_CORRELATION_TYPES: &[&str] = &[
    "os.prefetch_execution",
    "os.program_presence",
    "fs.mft_record",
];

pub const MAX_PROCESS_ROWS: usize = 32_768;
pub const TIMELINE_EXPORT_LIMIT: usize = 10_000;
pub const RELATED_PAIR_LIMIT: usize = 1_000;

const PROCESS_TYPE: &str = "memory.process";
const NETWORK_TYPE: &str = "memory.network";
const MODULE_TYPE: &str = "memory.module";
const SERVICE_TYPE: &str = "memory.service";
const INVENTORY_BYTE_BUDGET: usize = 48 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Memory metadata snapshots (MemProcFS / synthetic Linux snapshot)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemorySnapshotReport {
    pub case_id: String,
    pub source_id: String,
    pub engine: String,
    pub platform: String,
    pub snapshot_path: Option<String>,
    pub attached: bool,
    pub already_attached: bool,
    pub partial: bool,
    pub message: String,
}

impl MemorySnapshotReport {
    pub fn path(&self) -> Option<PathBuf> {
        self.snapshot_path.as_deref().map(PathBuf::from)
    }
}

pub fn is_snapshot(source: &DataSourceRecord) -> bool {
    source.kind == "directory"
        && (source.name.starts_with("MemProcFS · ")
            || source.name == "MemProcFS metadata snapshot"
            || Path::new(&source.path)
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("MemProcFS-")))
}

pub fn attach(
    core: &NativeCore,
    case_id: &str,
    source_id: &str,
    workspace: &Path,
) -> Result<MemorySnapshotReport, String> {
    let dump = core
        .verified_memory_path(case_id, source_id)
        .map_err(|e| e.to_string())?;
    let workspace = workspace.canonicalize().map_err(|e| e.to_string())?;
    // Directory evidence must never overlap the workspace. Use a private sibling,
    // keyed by the original source rather than its potentially ambiguous basename.
    let parent = workspace
        .parent()
        .ok_or("No parent directory for derived evidence")?;
    let key = format!("{:x}", Sha256::digest(format!("{case_id}\0{source_id}")));
    let platform = core
        .memory_platform(case_id, source_id)
        .map_err(|e| e.to_string())?;
    let linux = platform == Some("linux");
    let engine = if linux { "Linux memory" } else { "MemProcFS" };
    let platform_label = platform.unwrap_or("other").to_owned();
    let prefix = format!("{engine}-{}-", &key[..20]);
    let sources = core.list_sources(case_id).map_err(|e| e.to_string())?;
    for item in &sources {
        let path = Path::new(&item.canonical_path);
        if item.kind != "directory" {
            continue;
        }
        if path.parent() == Some(parent)
            && path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(&prefix))
            && !linux
            && path.join("martyrdom-memprocfs.json").is_file()
        {
            return Ok(MemorySnapshotReport {
                case_id: case_id.to_owned(),
                source_id: source_id.to_owned(),
                engine: engine.to_owned(),
                platform: platform_label,
                snapshot_path: Some(item.canonical_path.clone()),
                attached: true,
                already_attached: true,
                partial: false,
                message: "MemProcFS filesystem already attached.".into(),
            });
        }
        if parent.starts_with(path) {
            return Err("Cannot write inside an evidence directory.".into());
        }
    }
    let (dir, partial) = if linux {
        let (dir, fingerprint, partial) =
            crate::linux_snapshot::build(core, case_id, source_id, parent, &prefix)?;
        for item in sources.iter().filter(|s| s.kind == "directory") {
            let path = Path::new(&item.canonical_path);
            if path.parent() == Some(parent)
                && path.is_dir()
                && path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with(&fingerprint))
            {
                return Ok(MemorySnapshotReport {
                    case_id: case_id.to_owned(),
                    source_id: source_id.to_owned(),
                    engine: engine.to_owned(),
                    platform: platform_label,
                    snapshot_path: Some(item.canonical_path.clone()),
                    attached: true,
                    already_attached: true,
                    partial,
                    message: "Linux memory filesystem already attached.".into(),
                });
            }
        }
        (dir, partial)
    } else {
        (
            build_memprocfs(core, case_id, source_id, parent, &prefix)?,
            false,
        )
    };
    let label = dump.file_name().unwrap_or_default().to_string_lossy();
    if !linux && !dir.path().join("martyrdom-memprocfs.json").is_file() {
        return Err("MemProcFS helper is outdated. Update the desktop memory bundle.".into());
    }
    let path_str = dir
        .path()
        .to_str()
        .ok_or("Invalid snapshot path")?
        .to_owned();
    let input = CreateDataSource {
        name: Some(format!("{engine} · {label}")),
        path: path_str.clone(),
        kind: "directory".into(),
        technique_ids: None,
        bitlocker_unlock: None,
    };
    core.create_source(case_id, input)
        .map_err(|e| e.to_string())?;
    let _ = dir.keep();
    let coverage = if partial {
        " Some inventory entries were unavailable or filtered."
    } else {
        ""
    };
    Ok(MemorySnapshotReport {
        case_id: case_id.to_owned(),
        source_id: source_id.to_owned(),
        engine: engine.to_owned(),
        platform: platform_label,
        snapshot_path: Some(path_str),
        attached: true,
        already_attached: false,
        partial,
        message: format!("{engine} filesystem added to Data sources.{coverage}"),
    })
}

pub fn run(
    core: &NativeCore,
    case_id: &str,
    source_id: &str,
    parent: &Path,
) -> Result<MemorySnapshotReport, String> {
    let platform = core
        .memory_platform(case_id, source_id)
        .map_err(|e| e.to_string())?;
    let linux = platform == Some("linux");
    let engine = if linux { "Linux memory" } else { "MemProcFS" };
    let platform_label = platform.unwrap_or("other").to_owned();
    let (path, partial) = if linux {
        let (dir, _, partial) =
            crate::linux_snapshot::build(core, case_id, source_id, parent, "Linux memory-")?;
        (dir.keep(), partial)
    } else {
        let dir = build_memprocfs(core, case_id, source_id, parent, "MemProcFS-")?;
        (dir.keep(), false)
    };
    let path_str = path.to_string_lossy().into_owned();
    let coverage = if partial {
        " Some inventory entries were unavailable or filtered."
    } else {
        ""
    };
    Ok(MemorySnapshotReport {
        case_id: case_id.to_owned(),
        source_id: source_id.to_owned(),
        engine: engine.to_owned(),
        platform: platform_label,
        snapshot_path: Some(path_str),
        attached: false,
        already_attached: false,
        partial,
        message: format!("{engine} snapshot generated.{coverage}"),
    })
}

fn build_memprocfs(
    core: &NativeCore,
    case: &str,
    source: &str,
    parent: &Path,
    prefix: &str,
) -> Result<tempfile::TempDir, String> {
    let verify = || {
        core.verified_memory_path(case, source)
            .map_err(|e| e.to_string())
    };
    let dump = verify()?;
    let helper = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("memory")
        .join("snapshot.py");
    if !helper.is_file() {
        return Err("MemProcFS is not installed beside this desktop build. Use a supported x64 Windows or Linux package.".into());
    }
    let parent = parent.canonicalize().map_err(|e| e.to_string())?;
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder
        .prefix(prefix)
        .tempdir_in(parent)
        .map_err(|e| e.to_string())?;
    let python = if cfg!(windows) {
        "python.exe"
    } else {
        "python3"
    };
    let mut child = Command::new(python)
        .args(["-I", "-B"])
        .arg(helper)
        .arg(&dump)
        .arg(dir.path())
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove("MARTYRDOM_SESSION_TOKEN")
        .env_remove("MARTYRDOM_SESSION_PORT")
        .spawn()
        .map_err(|_| "MemProcFS requires Python 3 on PATH.".to_string())?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => {
                return Err(
                    "MemProcFS could not build a metadata snapshot. Check Python compatibility and the dump format."
                        .into(),
                );
            }
            Ok(None) if started.elapsed() < Duration::from_secs(300) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("MemProcFS timed out or stopped responding.".into());
            }
        }
    }
    if verify()? != dump
        || !dir
            .path()
            .read_dir()
            .is_ok_and(|mut iter| matches!(iter.next(), Some(Ok(_))))
    {
        return Err("Memory source changed or snapshot is empty.".into());
    }
    Ok(dir)
}

// ---------------------------------------------------------------------------
// Memory explorer inventory loader (independent source-scoped reader)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryExplorerRequest {
    pub case_id: String,
    pub primary_source_id: String,
    pub other_source_id: Option<String>,
    pub other_is_disk: bool,
    pub revision: Vec<(String, u64, String)>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryExplorerSnapshot {
    pub primary: Vec<ArtifactRecord>,
    pub other: Vec<ArtifactRecord>,
    pub partial: Vec<String>,
}

impl MemoryExplorerRequest {
    pub fn for_source(case_id: impl Into<String>, source_id: impl Into<String>) -> Self {
        Self {
            case_id: case_id.into(),
            primary_source_id: source_id.into(),
            other_source_id: None,
            other_is_disk: false,
            revision: Vec::new(),
        }
    }

    pub fn for_compare(
        case_id: impl Into<String>,
        before_source_id: impl Into<String>,
        after_source_id: impl Into<String>,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            primary_source_id: before_source_id.into(),
            other_source_id: Some(after_source_id.into()),
            other_is_disk: false,
            revision: Vec::new(),
        }
    }

    pub fn for_related(
        case_id: impl Into<String>,
        memory_source_id: impl Into<String>,
        disk_source_id: impl Into<String>,
    ) -> Self {
        Self {
            case_id: case_id.into(),
            primary_source_id: memory_source_id.into(),
            other_source_id: Some(disk_source_id.into()),
            other_is_disk: true,
            revision: Vec::new(),
        }
    }

    pub fn load(&self, core: &NativeCore) -> Result<MemoryExplorerSnapshot, String> {
        let mut data = MemoryExplorerSnapshot::default();
        let mut remaining = INVENTORY_BYTE_BUDGET;
        'sources: for (source, rows, disk) in [
            (Some(&self.primary_source_id), &mut data.primary, false),
            (
                self.other_source_id.as_ref(),
                &mut data.other,
                self.other_is_disk,
            ),
        ] {
            let Some(source) = source else { continue };
            let kinds: Vec<&str> = if disk {
                DISK_CORRELATION_TYPES.to_vec()
            } else {
                MEMORY_ARTIFACT_TYPES.iter().map(|(_, k)| *k).collect()
            };
            for kind in kinds {
                let mut cursor = None;
                let mut mark = None;
                let mut seen = HashSet::new();
                let mut count = 0u64;
                let page_limit = if kind == MODULE_TYPE { 32 } else { 10 };
                for page_no in 1..=page_limit {
                    let page = core
                        .list_artifacts(
                            &self.case_id,
                            ArtifactQuery {
                                data_source_id: Some(source.clone()),
                                artifact_type: Some(kind.into()),
                                page: Some(page_no),
                                limit: Some(500),
                                cursor: cursor.take(),
                                ..Default::default()
                            },
                        )
                        .map_err(|e| e.to_string())?;
                    if mark.is_some_and(|m| m != (page.as_of_watermark, page.total))
                        || page.items.iter().any(|r| {
                            r.case_id != self.case_id
                                || r.data_source_id != *source
                                || r.artifact_type != kind
                        })
                    {
                        return Err("Inventory changed while loading. Refresh to retry.".into());
                    }
                    mark = Some((page.as_of_watermark, page.total));
                    for row in page.items {
                        let bytes = serde_json::to_vec(&row)
                            .map_err(|e| e.to_string())?
                            .len();
                        if bytes > remaining {
                            data.partial.push("48 MiB inventory limit".into());
                            break 'sources;
                        }
                        remaining -= bytes;
                        rows.push(row);
                        count += 1;
                    }
                    if count >= page.total {
                        break;
                    }
                    cursor = page.next_cursor;
                    if page_no == page_limit
                        || !cursor
                            .as_ref()
                            .is_some_and(|c| !c.is_empty() && seen.insert(c.clone()))
                    {
                        data.partial
                            .push(format!("{kind}: {count} of {}", page.total));
                        break;
                    }
                }
            }
        }
        Ok(data)
    }
}

pub fn load(
    core: &NativeCore,
    case_id: &str,
    primary_source_id: &str,
    other_source_id: Option<&str>,
    other_is_disk: bool,
) -> Result<MemoryExplorerSnapshot, String> {
    let request = MemoryExplorerRequest {
        case_id: case_id.to_owned(),
        primary_source_id: primary_source_id.to_owned(),
        other_source_id: other_source_id.map(str::to_owned),
        other_is_disk,
        revision: Vec::new(),
    };
    request.load(core)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryTechniqueRun {
    pub name: String,
    pub technique_id: String,
    pub status: Option<String>,
    pub warning_count: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryTypeCount {
    pub label: String,
    pub artifact_type: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryCoverageReport {
    pub source_id: String,
    pub snapshot: bool,
    pub technique_runs: Vec<MemoryTechniqueRun>,
    pub loaded_counts: Vec<MemoryTypeCount>,
    pub note: String,
}

pub fn coverage_report(
    jobs: &[JobRecord],
    source_id: &str,
    rows: &[ArtifactRecord],
    snapshot: bool,
) -> MemoryCoverageReport {
    let names: &[&str] = if snapshot {
        &["memprocfs"]
    } else {
        &[
            "memory-overview",
            "memory-psscan",
            "memory-modules",
            "memory-media",
            "memory-netstrings",
            "memory-map",
            "volatility",
        ]
    };
    let technique_runs = names
        .iter()
        .map(|&name| {
            let technique_id = format!("org.martyrdom.{name}");
            let latest = jobs
                .iter()
                .filter(|j| {
                    j.data_source_id == source_id
                        && j.technique_id.as_deref() == Some(technique_id.as_str())
                })
                .max_by_key(|j| &j.created_at);
            MemoryTechniqueRun {
                name: name.to_owned(),
                technique_id,
                status: latest.map(|j| j.status.clone()),
                warning_count: latest.map_or(0, |j| j.warning_count),
                error: latest.and_then(|j| j.error.clone()),
            }
        })
        .collect();
    let loaded_counts = MEMORY_ARTIFACT_TYPES
        .iter()
        .map(|&(label, kind)| MemoryTypeCount {
            label: label.to_owned(),
            artifact_type: kind.to_owned(),
            count: rows.iter().filter(|r| r.artifact_type == kind).count(),
        })
        .collect();
    MemoryCoverageReport {
        source_id: source_id.to_owned(),
        snapshot,
        technique_runs,
        loaded_counts,
        note: "Zero rows may indicate a skipped plugin, missing symbols, unsupported input or no matches. Check Jobs for warnings.".into(),
    }
}

// ---------------------------------------------------------------------------
// Memory inventory comparison & process timeline
// ---------------------------------------------------------------------------

fn compare_field(row: &ArtifactRecord, key: &str) -> Option<String> {
    match &row.details["attributes"][key] {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if s.len() <= 256 && !s.chars().any(char::is_control) => {
            let s = s.trim();
            (!matches!(s, "" | "-" | "?" | "N/A" | "Not Available")).then(|| s.to_owned())
        }
        _ => None,
    }
}

// Separate fields in the key so punctuation in names cannot merge observations.
type ObservationKey = Vec<(&'static str, String)>;

fn observation(row: &ArtifactRecord) -> Option<ObservationKey> {
    let (required, optional): (&[&'static str], &[&'static str]) = match row.artifact_type.as_str()
    {
        PROCESS_TYPE => (
            &["process_name", "pid"],
            &["create_time", "exit_time", "ppid"],
        ),
        MODULE_TYPE => (&["module_name"], &["size"]),
        NETWORK_TYPE => (
            &["protocol", "local_address", "local_port"],
            &["remote_address", "remote_port", "pid", "state"],
        ),
        SERVICE_TYPE => (
            &["service_name"],
            &["state", "start_type", "service_type", "pid"],
        ),
        _ => return None,
    };
    let mut key = Vec::with_capacity(required.len() + optional.len());
    for &name in required {
        key.push((name, compare_field(row, name)?));
    }
    for &name in optional {
        if let Some(value) = compare_field(row, name) {
            key.push((name, value));
        }
    }
    Some(key)
}

#[derive(Default)]
struct CompareInventory {
    usable: [usize; 2],
    skipped: [usize; 2],
    counts: BTreeMap<ObservationKey, [usize; 2]>,
}

impl CompareInventory {
    fn differences(self) -> Option<Vec<(ObservationKey, [usize; 2])>> {
        if self.usable.contains(&0) {
            return None;
        }
        Some(
            self.counts
                .into_iter()
                .filter(|(_, [a, b])| a != b)
                .collect(),
        )
    }
}

fn build_compare_inventories(
    before: &[ArtifactRecord],
    after: &[ArtifactRecord],
) -> [CompareInventory; 4] {
    let mut result: [CompareInventory; 4] = Default::default();
    for (side, rows) in [before, after].into_iter().enumerate() {
        for row in rows {
            let index = match row.artifact_type.as_str() {
                PROCESS_TYPE => 0,
                MODULE_TYPE => 1,
                NETWORK_TYPE => 2,
                SERVICE_TYPE => 3,
                _ => continue,
            };
            let inventory = &mut result[index];
            if let Some(key) = observation(row) {
                inventory.usable[side] += 1;
                inventory.counts.entry(key).or_default()[side] += 1;
            } else {
                inventory.skipped[side] += 1;
            }
        }
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryCompareField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryCompareDifference {
    pub fields: Vec<MemoryCompareField>,
    pub before_count: usize,
    pub after_count: usize,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryCompareSection {
    pub label: String,
    pub artifact_type: String,
    pub usable_before: usize,
    pub usable_after: usize,
    pub skipped_before: usize,
    pub skipped_after: usize,
    pub insufficient_coverage: bool,
    pub differences: Vec<MemoryCompareDifference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryCompareReport {
    pub sections: Vec<MemoryCompareSection>,
    pub partial: Vec<String>,
    pub note: String,
}

pub fn compare_inventories(
    before: &[ArtifactRecord],
    after: &[ArtifactRecord],
) -> MemoryCompareReport {
    let meta = [
        ("Processes", PROCESS_TYPE),
        ("Modules", MODULE_TYPE),
        ("Network", NETWORK_TYPE),
        ("Services", SERVICE_TYPE),
    ];
    let sections = build_compare_inventories(before, after)
        .into_iter()
        .zip(meta)
        .map(|(inv, (label, artifact_type))| {
            let [usable_before, usable_after] = inv.usable;
            let [skipped_before, skipped_after] = inv.skipped;
            match inv.differences() {
                None => MemoryCompareSection {
                    label: label.to_owned(),
                    artifact_type: artifact_type.to_owned(),
                    usable_before,
                    usable_after,
                    skipped_before,
                    skipped_after,
                    insufficient_coverage: true,
                    differences: Vec::new(),
                },
                Some(diffs) => {
                    let differences = diffs
                        .into_iter()
                        .map(|(key, [before_count, after_count])| {
                            let joined = key
                                .iter()
                                .map(|(name, value)| format!("{name}: {value}"))
                                .collect::<Vec<_>>()
                                .join(" · ");
                            let summary = format!("{before_count} to {after_count}   {joined}");
                            let fields = key
                                .into_iter()
                                .map(|(name, value)| MemoryCompareField {
                                    name: name.to_owned(),
                                    value,
                                })
                                .collect();
                            MemoryCompareDifference {
                                fields,
                                before_count,
                                after_count,
                                summary,
                            }
                        })
                        .collect();
                    MemoryCompareSection {
                        label: label.to_owned(),
                        artifact_type: artifact_type.to_owned(),
                        usable_before,
                        usable_after,
                        skipped_before,
                        skipped_after,
                        insufficient_coverage: false,
                        differences,
                    }
                }
            }
        })
        .collect();
    MemoryCompareReport {
        sections,
        partial: Vec::new(),
        note: "Before and after: loaded record counts by metadata. Missing fields, repeated runs or incomplete captures can change counts. Differences do not prove creation or removal. Confirm both dumps are from the same host and in capture order. Names and PIDs can be reused.".into(),
    }
}

pub fn compare_sources(
    core: &NativeCore,
    case_id: &str,
    before_source_id: &str,
    after_source_id: &str,
) -> Result<MemoryCompareReport, String> {
    let snapshot = MemoryExplorerRequest::for_compare(case_id, before_source_id, after_source_id)
        .load(core)?;
    let mut report = compare_inventories(&snapshot.primary, &snapshot.other);
    report.partial = snapshot.partial;
    Ok(report)
}

fn parse_timeline_time(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim().replace(" UTC+", "+").replace(" UTC-", "-");
    if let Ok(seconds) = s.parse::<i64>() {
        return DateTime::from_timestamp(seconds, 0);
    }
    DateTime::parse_from_rfc3339(&s)
        .or_else(|_| DateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f%z"))
        .map(|t| t.to_utc())
        .or_else(|_| {
            NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f").map(|t| t.and_utc())
        })
        .ok()
}

#[derive(Default)]
struct RawTimeline {
    events: Vec<(DateTime<Utc>, usize, &'static str)>,
    processes: usize,
    undated: usize,
    invalid: usize,
}

fn collect_process_events(rows: &[ArtifactRecord]) -> RawTimeline {
    let mut result = RawTimeline::default();
    for (index, row) in rows.iter().enumerate() {
        if row.artifact_type != PROCESS_TYPE {
            continue;
        }
        result.processes += 1;
        let previous = result.events.len();
        for (name, label) in [("create_time", "Created"), ("exit_time", "Exited")] {
            if let Some(raw) = compare_field(row, name) {
                if let Some(time) = parse_timeline_time(&raw) {
                    result.events.push((time, index, label));
                } else {
                    result.invalid += 1;
                }
            }
        }
        // A generic artifact timestamp does not necessarily denote process creation.
        if result.events.len() == previous {
            if let Some(time) = row.timestamp.as_deref().and_then(parse_timeline_time) {
                result.events.push((time, index, "Record time"));
            } else {
                result.undated += 1;
            }
        }
    }
    result.events.sort_unstable();
    result
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryTimelineEvent {
    pub timestamp_utc: String,
    pub display_time: String,
    pub event: String,
    pub row_index: usize,
    pub artifact_id: String,
    pub process_name: String,
    pub pid: Option<u32>,
    pub pid_display: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryTimelineReport {
    pub processes: usize,
    pub undated: usize,
    pub invalid: usize,
    pub events: Vec<MemoryTimelineEvent>,
    pub partial: Vec<String>,
    pub note: String,
}

pub fn build_timeline(rows: &[ArtifactRecord]) -> MemoryTimelineReport {
    let raw = collect_process_events(rows);
    let events = raw
        .events
        .into_iter()
        .map(|(time, row_index, event)| {
            let row = &rows[row_index];
            let process_name =
                compare_field(row, "process_name").unwrap_or_else(|| "Unknown process".into());
            let pid_raw = compare_field(row, "pid");
            let pid = pid_raw.as_deref().and_then(|s| s.parse::<u32>().ok());
            let pid_display = pid_raw.unwrap_or_else(|| "?".into());
            MemoryTimelineEvent {
                timestamp_utc: time.to_rfc3339_opts(SecondsFormat::AutoSi, true),
                display_time: time.format("%Y-%m-%d %H:%M:%S%.f").to_string(),
                event: event.to_owned(),
                row_index,
                artifact_id: row.id.clone(),
                process_name,
                pid,
                pid_display,
            }
        })
        .collect();
    MemoryTimelineReport {
        processes: raw.processes,
        undated: raw.undated,
        invalid: raw.invalid,
        events,
        partial: Vec::new(),
        note: "UTC (assumed for unzoned times). Missing exit times do not establish that a process was running.".into(),
    }
}

pub fn timeline_for_source(
    core: &NativeCore,
    case_id: &str,
    source_id: &str,
) -> Result<MemoryTimelineReport, String> {
    let snapshot = MemoryExplorerRequest::for_source(case_id, source_id).load(core)?;
    let mut report = build_timeline(&snapshot.primary);
    report.partial = snapshot.partial;
    Ok(report)
}

fn export_raw_timeline_csv(
    path: &Path,
    data: &RawTimeline,
    rows: &[ArtifactRecord],
) -> io::Result<usize> {
    if !(1..=TIMELINE_EXPORT_LIMIT).contains(&data.events.len()) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let parent = path.parent().ok_or(ErrorKind::InvalidInput)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    {
        let mut out = BufWriter::new(&mut temp);
        out.write_all(b"datetime,timestamp_desc,message\r\n")?;
        for (time, index, event) in &data.events {
            let row = rows.get(*index).ok_or(ErrorKind::InvalidInput)?;
            if row.artifact_type != PROCESS_TYPE || !(1..=9999).contains(&time.year()) {
                return Err(ErrorKind::InvalidInput.into());
            }
            let name =
                compare_field(row, "process_name").unwrap_or_else(|| "Unknown process".into());
            let pid = compare_field(row, "pid")
                .and_then(|s| s.parse::<u32>().ok())
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".into());
            // Only this quoted cell contains evidence text. Always start it with
            // a literal word, not a formula marker, and escape embedded quotes.
            let message = format!("Process: {name} (PID {pid})").replace('"', "\"\"");
            let utc = time.to_rfc3339_opts(SecondsFormat::AutoSi, true);
            write!(out, "{utc},{event},\"{message}\"\r\n")?;
        }
        out.flush()?;
    }
    temp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(data.events.len())
}

pub fn export_timeline_csv_io(path: &Path, rows: &[ArtifactRecord]) -> io::Result<usize> {
    let data = collect_process_events(rows);
    export_raw_timeline_csv(path, &data, rows)
}

pub fn export_timeline_csv(path: &Path, rows: &[ArtifactRecord]) -> Result<usize, String> {
    export_timeline_csv_io(path, rows).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => "File already exists. Choose another filename.".to_owned(),
        _ => "Could not save CSV. Check the destination and timestamp range.".to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Offline process tree & ownership inference
// ---------------------------------------------------------------------------

fn attrs(row: &ArtifactRecord) -> &Value {
    &row.details["attributes"]
}

fn decimal_u32(value: &Value) -> Option<u32> {
    if let Some(s) = value.as_str() {
        let s = s.trim();
        return (s.len() <= 10 && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten();
    }
    value.as_u64()?.try_into().ok()
}

fn clean_text(s: &str) -> String {
    let mut text: String = s
        .chars()
        .take(160)
        .map(|c| match c {
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    if s.len() > text.len() {
        text.push('…');
    }
    text
}

fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(clean_text(s.trim())),
        Value::Bool(_) | Value::Number(_) => Some(v.to_string()),
        _ => None,
    }
}

fn process_time(value: &Value) -> Option<DateTime<Utc>> {
    if let Some(seconds) = value.as_i64() {
        return DateTime::from_timestamp(seconds, 0).filter(|_| seconds > 0);
    }
    let s = value.as_str()?.trim();
    if s.len() > 64 {
        return None;
    }
    let s = s.replace(" UTC+", "+").replace(" UTC-", "-");
    DateTime::parse_from_rfc3339(&s)
        .or_else(|_| DateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f%z"))
        .map(|d| d.with_timezone(&Utc))
        .ok()
        .or_else(|| {
            NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f")
                .ok()
                .map(|d| d.and_utc())
        })
        .filter(|d| d.timestamp() > 0)
}

fn engine_version(row: &ArtifactRecord) -> Option<u32> {
    decimal_u32(&attrs(row)["engine_version"])
}

fn process_compatible(process: &ArtifactRecord, event: &ArtifactRecord) -> bool {
    let a = attrs(process);
    let b = attrs(event);
    let network = event.artifact_type == NETWORK_TYPE;
    if network
        && let (Some(left), Some(right)) = (a["process_name"].as_str(), b["process_name"].as_str())
        && !left.trim().eq_ignore_ascii_case(right.trim())
    {
        return false;
    }
    let Some(when) = process_time(&b[if network { "created" } else { "create_time" }]) else {
        return true;
    };
    !process_time(&a["create_time"]).is_some_and(|start| when < start)
        && !process_time(&a["exit_time"]).is_some_and(|end| when > end)
}

/// A PID is a candidate link only within one dump. Never break ties by row order.
pub fn process_owner(rows: &[ArtifactRecord], record_index: usize) -> Option<usize> {
    let net = rows.get(record_index)?;
    let snapshot_link = matches!(net.artifact_type.as_str(), MODULE_TYPE | SERVICE_TYPE)
        && attrs(net)["backend"] == "memprocfs";
    if (!snapshot_link && net.artifact_type != NETWORK_TYPE)
        || rows.len() > MAX_PROCESS_ROWS
        || net.data_source_id.is_empty()
    {
        return None;
    }
    let pid = decimal_u32(&attrs(net)["pid"]).filter(|&pid| pid != 0)?;
    let mut matches = rows.iter().enumerate().filter(|(_, row)| {
        row.artifact_type == PROCESS_TYPE
            && row.case_id == net.case_id
            && engine_version(row) == engine_version(net)
            && (!snapshot_link || attrs(row)["backend"] == "memprocfs")
            && row.data_source_id == net.data_source_id
            && decimal_u32(&attrs(row)["pid"]) == Some(pid)
    });
    let (i, process) = matches.next()?;
    (matches.next().is_none() && process_compatible(process, net)).then_some(i)
}

struct ProcessTree {
    parent: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    order: Vec<(usize, usize)>,
    unique: HashMap<(Option<u32>, u32), Option<usize>>,
}

impl ProcessTree {
    fn new(rows: &[ArtifactRecord]) -> Self {
        let mut unique = HashMap::new();
        let mut processes = Vec::new();
        for (i, row) in rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.artifact_type == PROCESS_TYPE)
        {
            processes.push(i);
            if let Some(pid) = decimal_u32(&attrs(row)["pid"]).filter(|&pid| pid != 0) {
                unique
                    .entry((engine_version(row), pid))
                    .and_modify(|v| *v = None)
                    .or_insert(Some(i));
            }
        }
        let mut parent = vec![None; rows.len()];
        for &i in &processes {
            parent[i] = decimal_u32(&attrs(&rows[i])["ppid"])
                .and_then(|pid| {
                    unique
                        .get(&(engine_version(&rows[i]), pid))
                        .copied()
                        .flatten()
                })
                .filter(|&p| p != i && process_compatible(&rows[p], &rows[i]));
        }
        // Iteratively cut every edge inside a cycle, retaining non-cyclic descendants.
        let mut done = vec![false; rows.len()];
        let mut path: Vec<usize> = Vec::new();
        let mut visiting = vec![None; rows.len()];
        for &start in &processes {
            let mut next = Some(start);
            while let Some(i) = next {
                if done[i] {
                    break;
                }
                if let Some(offset) = visiting[i] {
                    for &j in &path[offset..] {
                        parent[j] = None;
                    }
                    break;
                }
                visiting[i] = Some(path.len());
                path.push(i);
                next = parent[i];
            }
            for i in path.drain(..) {
                done[i] = true;
            }
        }
        let mut children = vec![Vec::new(); rows.len()];
        let mut stack = Vec::new();
        for i in processes {
            if let Some(p) = parent[i] {
                children[p].push(i);
            } else {
                stack.push((i, 0));
            }
        }
        stack.reverse();
        let mut order = Vec::new();
        while let Some((i, depth)) = stack.pop() {
            order.push((i, depth));
            stack.extend(children[i].iter().rev().map(|&child| (child, depth + 1)));
        }
        Self {
            parent,
            children,
            order,
            unique,
        }
    }

    fn visible(
        &self,
        rows: &[ArtifactRecord],
        filter: Option<&MemoryProcessFilter>,
    ) -> (Vec<(usize, usize)>, bool) {
        let Some(filter) = filter else {
            return (self.order.clone(), false);
        };
        let query = filter.query.trim().to_lowercase();
        if query.is_empty() && !filter.terminated_only {
            return (self.order.clone(), false);
        }
        // Filtered results are flat: hiding ancestors must not imply a different parent.
        let visible = self
            .order
            .iter()
            .filter_map(|&(i, _)| {
                let a = attrs(&rows[i]);
                if filter.terminated_only && process_time(&a["exit_time"]).is_none() {
                    return None;
                }
                (query.is_empty()
                    || decimal_u32(&a["pid"]).is_some_and(|pid| pid.to_string().contains(&query))
                    || scalar_text(&a["process_name"])
                        .is_some_and(|name| name.to_lowercase().contains(&query)))
                .then_some((i, 0))
            })
            .collect();
        (visible, true)
    }
}

fn process_label(row: &ArtifactRecord) -> String {
    let a = attrs(row);
    let name = scalar_text(&a["process_name"]).unwrap_or_else(|| "Unnamed".into());
    let pid = decimal_u32(&a["pid"]).map_or_else(|| "?".into(), |n| n.to_string());
    let status = if process_time(&a["exit_time"]).is_some() {
        " · exited"
    } else {
        ""
    };
    let backend = engine_version(row).map_or_else(String::new, |v| format!(" · Vol{v}"));
    format!("{pid}  {name}{status}{backend}")
}

fn format_endpoint(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryProcessFilter {
    pub query: String,
    pub terminated_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryProcessConnection {
    pub row_index: usize,
    pub artifact_id: String,
    pub protocol: String,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    pub state: String,
    pub created: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryProcessSnapshotLink {
    pub row_index: usize,
    pub artifact_id: String,
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryProcessNode {
    pub row_index: usize,
    pub artifact_id: String,
    pub depth: usize,
    pub label: String,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub process_name: String,
    pub parent_row_index: Option<usize>,
    pub child_row_indices: Vec<usize>,
    pub terminated: bool,
    pub engine_version: Option<u32>,
    pub backend: Option<String>,
    pub threads: Option<String>,
    pub handles: Option<String>,
    pub session_id: Option<String>,
    pub wow64: Option<String>,
    pub create_time: Option<String>,
    pub exit_time: Option<String>,
    pub connection_count: usize,
    pub connections: Vec<MemoryProcessConnection>,
    pub snapshot_links: Vec<MemoryProcessSnapshotLink>,
    pub parser_id: String,
    pub parser_version: String,
    pub plugin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryProcessOwnerLink {
    pub record_row_index: usize,
    pub record_artifact_id: String,
    pub record_type: String,
    pub owner_row_index: usize,
    pub owner_artifact_id: String,
    pub owner_pid: Option<u32>,
    pub owner_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryProcessTreeReport {
    pub case_id: Option<String>,
    pub source_id: Option<String>,
    pub valid_scope: bool,
    pub scope_error: Option<String>,
    pub total_processes: usize,
    pub visible_processes: usize,
    pub filtered: bool,
    pub processes: Vec<MemoryProcessNode>,
    pub owner_links: Vec<MemoryProcessOwnerLink>,
    pub partial: Vec<String>,
    pub note: String,
}

pub fn build_process_tree(
    rows: &[ArtifactRecord],
    filter: Option<&MemoryProcessFilter>,
) -> MemoryProcessTreeReport {
    let note =
        "Inferred from unique PIDs in loaded records. PID reuse is possible. A missing exit time does not prove the process was running.".to_owned();
    let Some(first) = rows.first() else {
        return MemoryProcessTreeReport {
            case_id: None,
            source_id: None,
            valid_scope: true,
            scope_error: None,
            total_processes: 0,
            visible_processes: 0,
            filtered: false,
            processes: Vec::new(),
            owner_links: Vec::new(),
            partial: Vec::new(),
            note,
        };
    };
    let valid_scope = rows.len() <= MAX_PROCESS_ROWS
        && !first.data_source_id.is_empty()
        && !rows
            .iter()
            .any(|row| row.data_source_id != first.data_source_id || row.case_id != first.case_id);
    if !valid_scope {
        return MemoryProcessTreeReport {
            case_id: Some(first.case_id.clone()),
            source_id: Some(first.data_source_id.clone()),
            valid_scope: false,
            scope_error: Some(format!(
                "Select one dump with at most {MAX_PROCESS_ROWS} loaded records."
            )),
            total_processes: 0,
            visible_processes: 0,
            filtered: false,
            processes: Vec::new(),
            owner_links: Vec::new(),
            partial: Vec::new(),
            note,
        };
    }

    let tree = ProcessTree::new(rows);
    let (visible, filtered) = tree.visible(rows, filter);

    // Pre-index network and MemProcFS module/service rows by (engine, pid) in O(R).
    let mut network_by_pid: HashMap<(Option<u32>, u32), Vec<usize>> = HashMap::new();
    let mut snapshot_by_pid: HashMap<(Option<u32>, u32), Vec<usize>> = HashMap::new();
    let mut owner_links = Vec::new();
    for (j, row) in rows.iter().enumerate() {
        let a = attrs(row);
        if row.artifact_type == NETWORK_TYPE {
            if let Some(pid) = decimal_u32(&a["pid"]).filter(|&pid| pid != 0) {
                let key = (engine_version(row), pid);
                network_by_pid.entry(key).or_default().push(j);
                if let Some(Some(owner_idx)) = tree.unique.get(&key)
                    && process_compatible(&rows[*owner_idx], row)
                {
                    let owner = &rows[*owner_idx];
                    owner_links.push(MemoryProcessOwnerLink {
                        record_row_index: j,
                        record_artifact_id: row.id.clone(),
                        record_type: row.artifact_type.clone(),
                        owner_row_index: *owner_idx,
                        owner_artifact_id: owner.id.clone(),
                        owner_pid: decimal_u32(&attrs(owner)["pid"]),
                        owner_name: scalar_text(&attrs(owner)["process_name"])
                            .unwrap_or_else(|| "Unnamed".into()),
                    });
                }
            }
        } else if matches!(row.artifact_type.as_str(), MODULE_TYPE | SERVICE_TYPE)
            && a["backend"] == "memprocfs"
            && let Some(pid) = decimal_u32(&a["pid"]).filter(|&pid| pid != 0)
        {
            let key = (engine_version(row), pid);
            snapshot_by_pid.entry(key).or_default().push(j);
            if let Some(Some(owner_idx)) = tree.unique.get(&key)
                && attrs(&rows[*owner_idx])["backend"] == "memprocfs"
                && process_compatible(&rows[*owner_idx], row)
            {
                let owner = &rows[*owner_idx];
                owner_links.push(MemoryProcessOwnerLink {
                    record_row_index: j,
                    record_artifact_id: row.id.clone(),
                    record_type: row.artifact_type.clone(),
                    owner_row_index: *owner_idx,
                    owner_artifact_id: owner.id.clone(),
                    owner_pid: decimal_u32(&attrs(owner)["pid"]),
                    owner_name: scalar_text(&attrs(owner)["process_name"])
                        .unwrap_or_else(|| "Unnamed".into()),
                });
            }
        }
    }

    let processes = visible
        .iter()
        .map(|&(i, depth)| {
            let row = &rows[i];
            let a = attrs(row);
            let pid = decimal_u32(&a["pid"]);
            let eng = engine_version(row);
            let is_unique = pid
                .filter(|&p| p != 0)
                .is_some_and(|p| tree.unique.get(&(eng, p)) == Some(&Some(i)));
            let is_memprocfs = a["backend"] == "memprocfs";

            let connections = if is_unique && !is_memprocfs {
                pid.and_then(|p| network_by_pid.get(&(eng, p)))
                    .map(|indices| {
                        indices
                            .iter()
                            .copied()
                            .filter(|&j| process_compatible(row, &rows[j]))
                            .map(|j| {
                                let net = &rows[j];
                                let na = attrs(net);
                                let text = |key: &str| {
                                    scalar_text(&na[key]).unwrap_or_else(|| "?".into())
                                };
                                let protocol = text("protocol");
                                let local_endpoint =
                                    format_endpoint(&text("local_address"), &text("local_port"));
                                let remote_endpoint =
                                    format_endpoint(&text("remote_address"), &text("remote_port"));
                                let state = text("state");
                                let created = scalar_text(&na["created"]);
                                let summary = format!(
                                    "{protocol}  {local_endpoint} to {remote_endpoint}  {state}"
                                );
                                MemoryProcessConnection {
                                    row_index: j,
                                    artifact_id: net.id.clone(),
                                    protocol,
                                    local_endpoint,
                                    remote_endpoint,
                                    state,
                                    created,
                                    summary,
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            let snapshot_links = if is_unique && is_memprocfs {
                pid.and_then(|p| snapshot_by_pid.get(&(eng, p)))
                    .map(|indices| {
                        indices
                            .iter()
                            .copied()
                            .map(|j| {
                                let rec = &rows[j];
                                let (kind, key) = if rec.artifact_type == MODULE_TYPE {
                                    ("Module", "module_name")
                                } else {
                                    ("Service", "service_name")
                                };
                                MemoryProcessSnapshotLink {
                                    row_index: j,
                                    artifact_id: rec.id.clone(),
                                    kind: kind.to_owned(),
                                    name: scalar_text(&attrs(rec)[key]).unwrap_or_default(),
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            MemoryProcessNode {
                row_index: i,
                artifact_id: row.id.clone(),
                depth,
                label: process_label(row),
                pid,
                ppid: decimal_u32(&a["ppid"]),
                process_name: scalar_text(&a["process_name"]).unwrap_or_else(|| "Unnamed".into()),
                parent_row_index: tree.parent[i],
                child_row_indices: tree.children[i].clone(),
                terminated: process_time(&a["exit_time"]).is_some(),
                engine_version: eng,
                backend: scalar_text(&a["backend"]),
                threads: scalar_text(&a["threads"]),
                handles: scalar_text(&a["handles"]),
                session_id: scalar_text(&a["session_id"]),
                wow64: scalar_text(&a["wow64"]),
                create_time: scalar_text(&a["create_time"]),
                exit_time: scalar_text(&a["exit_time"]),
                connection_count: connections.len(),
                connections,
                snapshot_links,
                parser_id: clean_text(&row.parser_id),
                parser_version: clean_text(&row.parser_version),
                plugin: scalar_text(&row.provenance["volatility_plugin"]),
            }
        })
        .collect();

    MemoryProcessTreeReport {
        case_id: Some(first.case_id.clone()),
        source_id: Some(first.data_source_id.clone()),
        valid_scope: true,
        scope_error: None,
        total_processes: tree.order.len(),
        visible_processes: visible.len(),
        filtered,
        processes,
        owner_links,
        partial: Vec::new(),
        note,
    }
}

pub fn process_tree_for_source(
    core: &NativeCore,
    case_id: &str,
    source_id: &str,
    filter: Option<&MemoryProcessFilter>,
) -> Result<MemoryProcessTreeReport, String> {
    let snapshot = MemoryExplorerRequest::for_source(case_id, source_id).load(core)?;
    let mut report = build_process_tree(&snapshot.primary, filter);
    report.partial = snapshot.partial;
    Ok(report)
}

// ---------------------------------------------------------------------------
// Candidate related evidence (cross-source disk correlation + process scope)
// ---------------------------------------------------------------------------

fn safe_basename(path: &str) -> Option<&str> {
    if path.len() > 32_768 || path.contains(char::is_control) || path.contains('"') {
        return None;
    }
    let name = path.rsplit(['/', '\\']).next()?;
    if name.len() > 255
        || name.trim() != name
        || name.ends_with('.')
        || !name.chars().any(char::is_alphanumeric)
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-+()[]".contains(c))
    {
        return None;
    }
    Some(name)
}

fn memory_item_name(row: &ArtifactRecord) -> Option<&str> {
    let a = attrs(row);
    let name = match row.artifact_type.as_str() {
        PROCESS_TYPE => a["process_name"].as_str(),
        MODULE_TYPE => a["module_name"].as_str().or_else(|| a["path"].as_str()),
        _ => None,
    }?;
    safe_basename(name)
}

fn disk_item_names(row: &ArtifactRecord) -> BTreeSet<String> {
    let a = attrs(row);
    let mut names = BTreeSet::new();
    let mut add = |field: &Value| {
        if let Some(name) = field.as_str().and_then(safe_basename) {
            names.insert(name.to_ascii_lowercase());
        }
    };
    match row.artifact_type.as_str() {
        "os.program_presence" => {
            add(&a["file_name"]);
            add(&a["path"]);
        }
        "os.prefetch_execution" => add(&a["executableName"]),
        "fs.mft_record" if a["isDirectory"] == false => {
            for alias in a["fileNames"].as_array().into_iter().flatten() {
                add(&alias["filename"]);
            }
        }
        _ => {}
    }
    names
}

fn disk_observation(row: &ArtifactRecord) -> String {
    let disk = attrs(row);
    match row.artifact_type.as_str() {
        "os.prefetch_execution" => disk["run_count"].as_u64().map_or_else(
            || "Prefetch".into(),
            |n| format!("Prefetch · run count {n}"),
        ),
        "fs.mft_record" => String::from(match disk["inUse"].as_bool() {
            Some(true) => "MFT · allocated",
            Some(false) => "MFT · unallocated",
            None => "MFT record",
        }),
        _ => String::from("Program presence"),
    }
}

fn candidate_description(name: &str, memory: &ArtifactRecord, disk: &ArtifactRecord) -> String {
    let mem = attrs(memory);
    let kind = if memory.artifact_type == PROCESS_TYPE {
        mem["pid"]
            .as_u64()
            .map_or_else(|| "Process".into(), |pid| format!("PID {pid}"))
    } else {
        String::from("Module")
    };
    let observation = disk_observation(disk);
    format!("{name} · {kind} · {observation}")
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryRelatedFilter {
    pub pid: Option<u32>,
    pub name: Option<String>,
}

impl MemoryRelatedFilter {
    fn is_active(&self) -> bool {
        self.pid.is_some() || self.name.as_deref().is_some_and(|s| !s.trim().is_empty())
    }

    fn normalized_name(&self) -> Option<String> {
        let raw = self.name.as_deref()?.trim();
        if raw.is_empty() {
            return None;
        }
        Some(safe_basename(raw).unwrap_or(raw).to_ascii_lowercase())
    }

    fn matches_memory_row(&self, row: &ArtifactRecord) -> bool {
        if let Some(target_pid) = self.pid
            && decimal_u32(&attrs(row)["pid"]) != Some(target_pid)
        {
            return false;
        }
        if let Some(target_name) = self.normalized_name() {
            let a = attrs(row);
            let candidate = match row.artifact_type.as_str() {
                PROCESS_TYPE | NETWORK_TYPE => a["process_name"].as_str().and_then(safe_basename),
                MODULE_TYPE => a["module_name"]
                    .as_str()
                    .or_else(|| a["path"].as_str())
                    .and_then(safe_basename),
                SERVICE_TYPE => a["service_name"].as_str().and_then(safe_basename),
                _ => None,
            };
            if !candidate.is_some_and(|n| n.eq_ignore_ascii_case(&target_name)) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryRelatedPair {
    pub name: String,
    pub description: String,
    pub memory_row_index: usize,
    pub memory_artifact_id: String,
    pub memory_source_id: String,
    pub memory_artifact_type: String,
    pub memory_pid: Option<u32>,
    pub disk_row_index: usize,
    pub disk_artifact_id: String,
    pub disk_source_id: String,
    pub disk_artifact_type: String,
    pub observation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryRelatedRecord {
    pub row_index: usize,
    pub artifact_id: String,
    pub source_id: String,
    pub artifact_type: String,
    pub pid: Option<u32>,
    pub name: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryRelatedReport {
    pub has_memory_names: bool,
    pub disk_record_count: usize,
    pub total_returned: usize,
    pub truncated: bool,
    pub limit: usize,
    pub pairs: Vec<MemoryRelatedPair>,
    pub memory_matches: Vec<MemoryRelatedRecord>,
    pub partial: Vec<String>,
    pub note: String,
}

fn summarize_memory_record(row: &ArtifactRecord) -> (Option<String>, String) {
    let a = attrs(row);
    match row.artifact_type.as_str() {
        PROCESS_TYPE => {
            let name = scalar_text(&a["process_name"]);
            (name, process_label(row))
        }
        MODULE_TYPE => {
            let name = scalar_text(&a["module_name"]).or_else(|| {
                a["path"]
                    .as_str()
                    .and_then(safe_basename)
                    .map(str::to_owned)
            });
            let summary = match (&name, decimal_u32(&a["pid"])) {
                (Some(n), Some(pid)) => format!("Module · {n} · PID {pid}"),
                (Some(n), None) => format!("Module · {n}"),
                (None, Some(pid)) => format!("Module · PID {pid}"),
                (None, None) => "Module".into(),
            };
            (name, summary)
        }
        NETWORK_TYPE => {
            let name = scalar_text(&a["process_name"]);
            let text = |key: &str| scalar_text(&a[key]).unwrap_or_else(|| "?".into());
            let summary = format!(
                "{}  {} to {}  {}",
                text("protocol"),
                format_endpoint(&text("local_address"), &text("local_port")),
                format_endpoint(&text("remote_address"), &text("remote_port")),
                text("state")
            );
            (name, summary)
        }
        SERVICE_TYPE => {
            let name = scalar_text(&a["service_name"]);
            let summary = match (&name, scalar_text(&a["state"])) {
                (Some(n), Some(state)) => format!("Service · {n} · {state}"),
                (Some(n), None) => format!("Service · {n}"),
                (None, Some(state)) => format!("Service · {state}"),
                (None, None) => "Service".into(),
            };
            (name, summary)
        }
        _ => (None, clean_text(&row.artifact_type)),
    }
}

pub fn related_evidence(
    memory: &[ArtifactRecord],
    disk: &[ArtifactRecord],
    filter: Option<&MemoryRelatedFilter>,
) -> MemoryRelatedReport {
    let active_filter = filter.filter(|f| f.is_active());
    let mut index: BTreeMap<(&str, String), Vec<(usize, &ArtifactRecord, &str)>> = BTreeMap::new();
    let mut has_memory_names = false;
    let mut memory_matches = Vec::new();

    for (mem_idx, row) in memory.iter().enumerate() {
        if let Some(f) = active_filter
            && matches!(
                row.artifact_type.as_str(),
                PROCESS_TYPE | MODULE_TYPE | NETWORK_TYPE | SERVICE_TYPE
            )
            && f.matches_memory_row(row)
        {
            let (name, summary) = summarize_memory_record(row);
            memory_matches.push(MemoryRelatedRecord {
                row_index: mem_idx,
                artifact_id: row.id.clone(),
                source_id: row.data_source_id.clone(),
                artifact_type: row.artifact_type.clone(),
                pid: decimal_u32(&attrs(row)["pid"]),
                name,
                summary,
            });
        }

        if let Some(name) = memory_item_name(row) {
            has_memory_names = true;
            if active_filter.is_some_and(|f| !f.matches_memory_row(row)) {
                continue;
            }
            if !row.case_id.is_empty() && !row.data_source_id.is_empty() {
                index
                    .entry((row.case_id.as_str(), name.to_ascii_lowercase()))
                    .or_default()
                    .push((mem_idx, row, name));
            }
        }
    }

    let mut pairs = Vec::new();
    let mut truncated = false;
    if !index.is_empty() {
        'disk: for (disk_idx, row) in disk.iter().enumerate() {
            if row.data_source_id.is_empty() {
                continue;
            }
            for key in disk_item_names(row) {
                if let Some(matches) = index.get(&(row.case_id.as_str(), key)) {
                    for &(mem_idx, memory_row, name) in matches {
                        if memory_row.data_source_id != row.data_source_id {
                            // One extra pair distinguishes truncation from an exact fit.
                            if pairs.len() >= RELATED_PAIR_LIMIT {
                                truncated = true;
                                break 'disk;
                            }
                            pairs.push(MemoryRelatedPair {
                                name: name.to_owned(),
                                description: candidate_description(name, memory_row, row),
                                memory_row_index: mem_idx,
                                memory_artifact_id: memory_row.id.clone(),
                                memory_source_id: memory_row.data_source_id.clone(),
                                memory_artifact_type: memory_row.artifact_type.clone(),
                                memory_pid: decimal_u32(&attrs(memory_row)["pid"]),
                                disk_row_index: disk_idx,
                                disk_artifact_id: row.id.clone(),
                                disk_source_id: row.data_source_id.clone(),
                                disk_artifact_type: row.artifact_type.clone(),
                                observation: disk_observation(row),
                            });
                        }
                    }
                }
            }
        }
    }

    MemoryRelatedReport {
        has_memory_names,
        disk_record_count: disk.len(),
        total_returned: pairs.len(),
        truncated,
        limit: RELATED_PAIR_LIMIT,
        pairs,
        memory_matches,
        partial: Vec::new(),
        note: "Exact filenames across sources, ignoring ASCII case. A shared name does not establish the same host, binary or execution.".into(),
    }
}

pub fn related_for_sources(
    core: &NativeCore,
    case_id: &str,
    memory_source_id: &str,
    disk_source_id: Option<&str>,
    filter: Option<&MemoryRelatedFilter>,
) -> Result<MemoryRelatedReport, String> {
    let snapshot = load(core, case_id, memory_source_id, disk_source_id, true)?;
    let mut report = related_evidence(&snapshot.primary, &snapshot.other, filter);
    report.partial = snapshot.partial;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_row(source: &str, kind: &str, attributes: Value) -> ArtifactRecord {
        ArtifactRecord {
            id: "record".into(),
            case_id: "case".into(),
            data_source_id: source.into(),
            file_id: None,
            artifact_type: kind.into(),
            title: "PRIVATE".into(),
            value: "PRIVATE".into(),
            source: String::new(),
            timestamp: None,
            domain: None,
            details: json!({"attributes": attributes}),
            parser_id: "test".into(),
            parser_version: "1".into(),
            provenance: Value::Null,
        }
    }

    #[test]
    fn missing_or_malformed_inventory_is_not_an_empty_snapshot() {
        let valid = make_row("s", PROCESS_TYPE, json!({"pid":2,"process_name":"app"}));
        let bad = make_row("s", PROCESS_TYPE, json!({"pid":2}));
        let report = compare_inventories(&[valid], &[bad]);
        assert_eq!(report.sections[0].skipped_before, 0);
        assert_eq!(report.sections[0].skipped_after, 1);
        assert!(report.sections.iter().all(|s| s.insufficient_coverage));
    }

    #[test]
    fn keeps_multiplicity_pid_reuse_and_state_differences_without_raw_fields() {
        let before = vec![
            make_row(
                "s",
                PROCESS_TYPE,
                json!({"pid":2,"process_name":"app","create_time":100}),
            ),
            make_row("s", MODULE_TYPE, json!({"module_name":"a","path":"PRIVATE"})),
            make_row(
                "s",
                NETWORK_TYPE,
                json!({"protocol":"TCP","local_address":"::1","local_port":5,"state":"LISTEN"}),
            ),
            make_row(
                "s",
                SERVICE_TYPE,
                json!({"service_name":"svc","start_type":"Manual","command":"PRIVATE"}),
            ),
        ];
        let mut after = before.clone();
        after[0].details["attributes"]["create_time"] = json!(200);
        after.push(before[1].clone());
        after[2].details["attributes"]["state"] = json!("CLOSED");
        after[3].details["attributes"]["start_type"] = json!("Automatic");

        let report = compare_inventories(&before, &after);
        assert_eq!(report.sections[1].differences[0].before_count, 1);
        assert_eq!(report.sections[1].differences[0].after_count, 2);
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("PRIVATE"));
        let counts: Vec<usize> = report
            .sections
            .iter()
            .map(|s| s.differences.len())
            .collect();
        assert_eq!(counts, vec![2, 1, 2, 2]);
    }

    #[test]
    fn csv_uses_utc_safe_cells_and_only_process_metadata() {
        let rows = [
            make_row(
                "s",
                PROCESS_TYPE,
                json!({"pid":"=1", "process_name":"=a,\"b\"", "command":"PRIVATE",
                "create_time":"2024-01-01T01:30:00.125+02:00"}),
            ),
            make_row("s", MODULE_TYPE, json!({"create_time":1})),
        ];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.csv");
        assert_eq!(export_timeline_csv(&path, &rows).unwrap(), 1);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            concat!(
                "datetime,timestamp_desc,message\r\n",
                "2023-12-31T23:30:00.125Z,Created,\"Process: =a,\"\"b\"\" (PID ?)\"\r\n"
            )
        );
        std::fs::write(&path, b"keep").unwrap();
        assert!(export_timeline_csv(&path, &rows).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    }

    #[test]
    fn csv_rejects_excess_events_without_partial_file() {
        let rows = [make_row("s", PROCESS_TYPE, json!({"pid":1,"create_time":1}))];
        let mut data = collect_process_events(&rows);
        let event = data.events[0];
        data.events.resize(TIMELINE_EXPORT_LIMIT + 1, event);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oversized.csv");
        assert!(export_raw_timeline_csv(&path, &data, &rows).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn timeline_keeps_source_indices_normalizes_offsets_and_marks_uncertainty() {
        let mut rows = vec![
            make_row("s", MODULE_TYPE, json!({"create_time":1})),
            make_row(
                "s",
                PROCESS_TYPE,
                json!({"create_time":"2024-01-01T01:00:00+01:00","exit_time":"2024-01-01 00:03:00 UTC+0000"}),
            ),
            make_row(
                "s",
                PROCESS_TYPE,
                json!({"create_time":"2024-01-01 00:01:00"}),
            ),
            make_row("s", PROCESS_TYPE, json!({"exit_time":"bad"})),
            make_row("s", PROCESS_TYPE, json!({})),
        ];
        rows[4].timestamp = Some("2024-01-01T00:02:00Z".into());
        let report = build_timeline(&rows);
        assert_eq!((report.processes, report.undated, report.invalid), (4, 1, 1));
        let order: Vec<_> = report
            .events
            .iter()
            .map(|e| (e.row_index, e.event.as_str()))
            .collect();
        assert_eq!(
            order,
            [
                (1, "Created"),
                (2, "Created"),
                (4, "Record time"),
                (1, "Exited")
            ]
        );
    }

    #[test]
    fn snapshot_links_require_unique_owner_and_same_source() {
        let mut rows = vec![
            make_row("dump", PROCESS_TYPE, json!({"pid":4,"backend":"memprocfs"})),
            make_row("dump", MODULE_TYPE, json!({"pid":4,"backend":"memprocfs"})),
            make_row("dump", SERVICE_TYPE, json!({"pid":4,"backend":"memprocfs"})),
        ];
        assert_eq!(process_owner(&rows, 1), Some(0));
        assert_eq!(process_owner(&rows, 2), Some(0));
        rows[1].data_source_id = "another".into();
        assert_eq!(process_owner(&rows, 1), None);
        rows.push(rows[0].clone());
        assert_eq!(process_owner(&rows, 2), None);
    }

    #[test]
    fn owner_respects_engine_when_both_report_the_same_pid() {
        let rows = vec![
            make_row("dump", PROCESS_TYPE, json!({"pid":7,"engine_version":2})),
            make_row("dump", PROCESS_TYPE, json!({"pid":7,"engine_version":3})),
            make_row("dump", NETWORK_TYPE, json!({"pid":7,"engine_version":3})),
        ];
        assert_eq!(process_owner(&rows, 2), Some(1));
        let report = build_process_tree(&rows, None);
        assert!(report.processes[0].connections.is_empty());
        assert_eq!(report.processes[1].connections.len(), 1);
    }

    #[test]
    fn ownership_is_source_scoped_and_rejects_reuse() {
        let mut rows = vec![
            make_row("dump", NETWORK_TYPE, json!({"pid":"42"})),
            make_row("dump", PROCESS_TYPE, json!({"pid":42})),
        ];
        assert_eq!(process_owner(&rows, 0), Some(1));
        assert_eq!(process_owner(&rows, 1), None);
        assert_eq!(process_owner(&rows, 2), None);
        rows.push(make_row("dump", PROCESS_TYPE, json!({"pid":42})));
        assert_eq!(process_owner(&rows, 0), None);
        let report = build_process_tree(&rows, None);
        assert!(report.processes.iter().all(|p| p.connections.is_empty()));
        rows[2].data_source_id = "other".into();
        assert_eq!(process_owner(&rows, 0), Some(1));
        rows[1].case_id = "different".into();
        assert_eq!(process_owner(&rows, 0), None);
    }

    #[test]
    fn conflicting_name_or_time_blocks_links_in_both_directions() {
        let rows = vec![
            make_row(
                "dump",
                PROCESS_TYPE,
                json!({"pid":7,"process_name":"demo","create_time":100,"exit_time":200}),
            ),
            make_row("dump", NETWORK_TYPE, json!({"pid":7,"created":99})),
            make_row("dump", NETWORK_TYPE, json!({"pid":7,"created":201})),
            make_row(
                "dump",
                NETWORK_TYPE,
                json!({"pid":7,"process_name":"other"}),
            ),
            make_row(
                "dump",
                NETWORK_TYPE,
                json!({"pid":7,"process_name":"demo","created":150}),
            ),
        ];
        for i in 1..4 {
            assert_eq!(process_owner(&rows, i), None);
        }
        assert_eq!(process_owner(&rows, 4), Some(0));
        let report = build_process_tree(&rows, None);
        assert_eq!(
            report.processes[0]
                .connections
                .iter()
                .map(|c| c.row_index)
                .collect::<Vec<_>>(),
            vec![4]
        );
    }

    #[test]
    fn cycles_are_cut_without_losing_children_or_original_indices() {
        let rows = vec![
            make_row("dump", PROCESS_TYPE, json!({"pid":3,"ppid":2})),
            make_row("dump", NETWORK_TYPE, json!({"pid":3})),
            make_row("dump", PROCESS_TYPE, json!({"pid":1,"ppid":2})),
            make_row("dump", PROCESS_TYPE, json!({"pid":2,"ppid":1})),
            make_row("dump", PROCESS_TYPE, json!({"pid":4,"ppid":4})),
        ];
        let tree = ProcessTree::new(&rows);
        assert_eq!(tree.order, vec![(2, 0), (3, 0), (0, 1), (4, 0)]);
        assert_eq!(tree.parent, vec![Some(3), None, None, None, None]);
    }

    #[test]
    fn deep_chain_does_not_recurse() {
        let rows: Vec<_> = (1..=4096)
            .rev()
            .map(|pid| make_row("dump", PROCESS_TYPE, json!({"pid":pid,"ppid":pid-1})))
            .collect();
        assert_eq!(ProcessTree::new(&rows).order.last(), Some(&(0, 4095)));
    }

    #[test]
    fn filters_only_consider_inventory_fields_and_real_exit_times() {
        let rows = vec![
            make_row(
                "dump",
                PROCESS_TYPE,
                json!({"pid":1,"process_name":"Demo","exit_time":"N/A"}),
            ),
            make_row(
                "dump",
                PROCESS_TYPE,
                json!({"pid":2,"ppid":1,"process_name":"Demo","exit_time":"2024-02-01T10:00:00Z"}),
            ),
        ];
        let filter = MemoryProcessFilter {
            query: "demo".into(),
            terminated_only: true,
        };
        let report = build_process_tree(&rows, Some(&filter));
        assert_eq!(
            report
                .processes
                .iter()
                .map(|p| (p.row_index, p.depth))
                .collect::<Vec<_>>(),
            vec![(1, 0)]
        );
        let hidden_filter = MemoryProcessFilter {
            query: "PRIVATE".into(),
            terminated_only: false,
        };
        assert!(build_process_tree(&rows, Some(&hidden_filter))
            .processes
            .is_empty());
        assert!(!process_label(&rows[0]).contains("PRIVATE"));
    }

    #[test]
    fn related_joins_only_named_metadata_and_deduplicates_aliases() {
        let memory = [
            make_row(
                "ram",
                PROCESS_TYPE,
                json!({"process_name":"Demo.exe", "pid":7}),
            ),
            make_row("ram", MODULE_TYPE, json!({"path":"/lib/Demo.sys"})),
        ];
        let disk = [
            make_row(
                "disk",
                "os.program_presence",
                json!({"path": r"C:\bin\demo.exe", "file_name":"DEMO.EXE"}),
            ),
            make_row(
                "disk",
                "os.prefetch_execution",
                json!({"executableName":"DEMO.EXE", "run_count":3}),
            ),
            make_row(
                "disk",
                "fs.mft_record",
                json!({"isDirectory":false,"inUse":false,
                "fileNames":[{"filename":"other.sys"},{"filename":"demo.sys"},{"filename":"DEMO.SYS"}]}),
            ),
        ];
        let report = related_evidence(&memory, &disk, None);
        assert_eq!(report.pairs.len(), 3);
        assert_eq!(
            report.pairs[1].description,
            "Demo.exe · PID 7 · Prefetch · run count 3"
        );
        assert_eq!(
            report.pairs[2].description,
            "Demo.sys · Module · MFT · unallocated"
        );

        let pid_filter = MemoryRelatedFilter {
            pid: Some(7),
            name: None,
        };
        let filtered = related_evidence(&memory, &disk, Some(&pid_filter));
        assert_eq!(filtered.pairs.len(), 2);
        assert_eq!(filtered.memory_matches.len(), 1);
    }

    #[test]
    fn related_rejects_wrong_scope_substrings_directories_and_unrelated_fields() {
        let memory = [make_row(
            "ram",
            PROCESS_TYPE,
            json!({"process_name":"ignored.exe"}),
        )];
        let mut foreign = make_row(
            "disk",
            "os.program_presence",
            json!({"file_name":"ignored.exe"}),
        );
        foreign.case_id = "other".into();
        let disk = [
            foreign,
            make_row(
                "ram",
                "os.program_presence",
                json!({"file_name":"ignored.exe"}),
            ),
            make_row(
                "disk",
                "os.program_presence",
                json!({"path":"notignored.exe"}),
            ),
            make_row(
                "disk",
                "fs.mft_record",
                json!({"isDirectory":true,"fileNames":[{"filename":"ignored.exe"}]}),
            ),
            make_row(
                "disk",
                "os.prefetch_execution",
                json!({"referencedFiles":["ignored.exe"]}),
            ),
            make_row("disk", "other", json!({"file_name":"ignored.exe"})),
        ];
        assert!(related_evidence(&memory, &disk, None).pairs.is_empty());
    }
}
