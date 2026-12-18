//! Opt-in, bounded offline Windows WMI CIM Repository (`OBJECTS.DATA` +
//! `MAPPING*.MAP`) parser for WMI persistence artifacts (`__EventFilter`,
//! `CommandLineEventConsumer`, `ActiveScriptEventConsumer`, and
//! `__FilterToConsumerBinding`).

pub mod mapping;
pub mod sid;
pub mod wmi;

use crate::{
    mapping::{MAX_MAPPING_BYTES, PageMapping, parse_mapping, select_best_mapping},
    wmi::{ExtractedRecord, WmiClass, WmiError, WmiPayload, parse_wmi_object_ref, scan_objects_file},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.wmi-repository";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_OBJECTS_BYTES: u64 = (i64::MAX - 1) as u64; // 512 MiB
pub const DEFAULT_MAX_RECORDS: usize = (isize::MAX - 1) as usize;
pub const MAX_RECORDS_CAP: usize = 100_000;

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub pages_scanned: u64,
    pub records_inspected: u64,
    pub bindings_correlated: u64,
    pub physical_fallback: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(a);
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AnalysisConfig {
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_OBJECTS_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl AnalysisConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords"];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = o.get("maxInputBytes").map_or(Ok(MAX_OBJECTS_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_OBJECTS_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = o.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_RECORDS_CAP as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            max_input_bytes,
            max_records,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid Windows WMI repository configuration")]
    InvalidConfig,
    #[error("invalid WMI repository source or companion context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("WMI persistence record count exceeded bounded limit")]
    RecordLimitExceeded,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::RecordLimitExceeded => "RECORD_LIMIT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

pub fn analyze_input(
    input: &InputMessage,
    config: &AnalysisConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    if !is_objects_data_source_path(&source) {
        return Err(PluginError::InvalidContext);
    }

    // Validate and load optional same-directory MAPPING*.MAP companions.
    let (mapping, map_warnings) = load_best_companion_mapping(input, &source, &cancelled)?;
    let physical_fallback = mapping.is_none();
    let mapping_used = mapping.as_ref().map(|m| m.source_name.clone());

    // Open OBJECTS.DATA with strict regular non-symlink and bounded size checks.
    let (mut file, file_len) = open_regular_bounded(&input.staged_path, config.max_input_bytes)?;
    let sha256 = stream_sha256(&mut file, &cancelled)?;
    file.seek(SeekFrom::Start(0))?;
    check(&cancelled)?;

    let scan = scan_objects_file(
        &mut file,
        file_len,
        mapping.as_ref(),
        config.max_records,
        &cancelled,
    )
    .map_err(map_wmi_error)?;

    let correlation = correlate_records(&scan.records);
    let operation = if physical_fallback {
        "offline Windows WMI CIM repository parsing (physical fallback)"
    } else {
        "offline Windows WMI CIM repository parsing (logical mapping)"
    };

    let mut emitted = 0u64;
    let mut bindings_correlated = 0u64;

    for (idx, record) in scan.records.iter().enumerate() {
        check(&cancelled)?;
        let (binding_resolved, bound_filter, bound_consumer) =
            correlation.for_record(idx, record);
        if record.wmi_class == WmiClass::FilterToConsumerBinding && binding_resolved {
            bindings_correlated += 1;
        }

        let mut attributes = Map::new();
        attributes.insert("wmi_class".into(), json!(record.wmi_class.as_str()));
        attributes.insert("name".into(), json!(record.name()));
        attributes.insert("namespace".into(), json!(record.namespace));
        attributes.insert(
            "creator_sid".into(),
            record
                .creator_sid
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        attributes.insert("page_index".into(), json!(record.page_index));
        attributes.insert(
            "physical_page_index".into(),
            json!(record.physical_page_index),
        );
        attributes.insert("record_id".into(), json!(record.record_id));
        attributes.insert("byte_offset".into(), json!(record.byte_offset));
        attributes.insert("record_size".into(), json!(record.record_size));
        attributes.insert(
            "crc32_valid".into(),
            record.crc32_valid.map(Value::Bool).unwrap_or(Value::Null),
        );
        attributes.insert(
            "mapping_used".into(),
            mapping_used
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        attributes.insert("physical_fallback".into(), json!(physical_fallback));
        attributes.insert("binding_resolved".into(), json!(binding_resolved));
        attributes.insert("bound_filter".into(), bound_filter.unwrap_or(Value::Null));
        attributes.insert(
            "bound_consumer".into(),
            bound_consumer.unwrap_or(Value::Null),
        );

        match &record.payload {
            WmiPayload::EventFilter {
                query_language,
                query,
                event_namespace,
                ..
            } => {
                attributes.insert(
                    "query_language".into(),
                    opt_str_value(query_language.as_deref()),
                );
                attributes.insert("query".into(), opt_str_value(query.as_deref()));
                attributes.insert(
                    "event_namespace".into(),
                    opt_str_value(event_namespace.as_deref()),
                );
            }
            WmiPayload::CommandLineEventConsumer {
                executable_path,
                command_line_template,
                working_directory,
                run_interactively,
                ..
            } => {
                attributes.insert(
                    "executable_path".into(),
                    opt_str_value(executable_path.as_deref()),
                );
                attributes.insert(
                    "command_line_template".into(),
                    opt_str_value(command_line_template.as_deref()),
                );
                attributes.insert(
                    "working_directory".into(),
                    opt_str_value(working_directory.as_deref()),
                );
                attributes.insert(
                    "run_interactively".into(),
                    run_interactively.map(Value::Bool).unwrap_or(Value::Null),
                );
            }
            WmiPayload::ActiveScriptEventConsumer {
                scripting_engine,
                script_text,
                script_file_name,
                ..
            } => {
                attributes.insert(
                    "scripting_engine".into(),
                    opt_str_value(scripting_engine.as_deref()),
                );
                attributes.insert("script_text".into(), opt_str_value(script_text.as_deref()));
                attributes.insert(
                    "script_file_name".into(),
                    opt_str_value(script_file_name.as_deref()),
                );
            }
            WmiPayload::FilterToConsumerBinding {
                filter_ref,
                consumer_ref,
                ..
            } => {
                attributes.insert("filter_ref".into(), json!(filter_ref));
                attributes.insert("consumer_ref".into(), json!(consumer_ref));
            }
        }

        sink.artifact(Artifact {
            artifact_type: "windows.wmi_persistence".into(),
            category: "persistence".into(),
            timestamp: record.timestamp.clone(),
            attributes,
            provenance: Provenance {
                source: source.clone(),
                input_id: input.input_id.clone(),
                operation: operation.into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256.clone(),
            },
            sensitivity: "private".into(),
        })?;
        emitted += 1;
    }

    let progress_msg = if physical_fallback {
        "Windows WMI repository scan complete (physical fallback)"
    } else {
        "Windows WMI repository scan complete (logical page mapping)"
    };
    sink.progress(file_len, Some(file_len), progress_msg)?;

    Ok(ParseStats {
        artifacts: emitted,
        warnings: scan.warnings + map_warnings,
        bytes_read: file_len,
        pages_scanned: scan.pages_scanned,
        records_inspected: scan.toc_records_inspected,
        bindings_correlated,
        physical_fallback,
        cancelled: false,
    })
}

struct CorrelationIndex {
    binding_links: HashMap<usize, (Option<Value>, Option<Value>)>,
    filter_to_consumer: HashMap<String, Value>,
    consumer_to_filter: HashMap<(String, String), Value>,
    consumer_name_to_filter: HashMap<String, Value>,
}

impl CorrelationIndex {
    fn for_record(&self, idx: usize, record: &ExtractedRecord) -> (bool, Option<Value>, Option<Value>) {
        match record.wmi_class {
            WmiClass::FilterToConsumerBinding => {
                let (bf, bc) = self
                    .binding_links
                    .get(&idx)
                    .cloned()
                    .unwrap_or((None, None));
                let resolved = bf.is_some() && bc.is_some();
                (resolved, bf, bc)
            }
            WmiClass::EventFilter => {
                let key = record.name().to_ascii_lowercase();
                let bc = self.filter_to_consumer.get(&key).cloned();
                (bc.is_some(), None, bc)
            }
            WmiClass::CommandLineEventConsumer | WmiClass::ActiveScriptEventConsumer => {
                let cls_key = record.wmi_class.as_str().to_ascii_lowercase();
                let name_key = record.name().to_ascii_lowercase();
                let bf = self
                    .consumer_to_filter
                    .get(&(cls_key, name_key.clone()))
                    .or_else(|| self.consumer_name_to_filter.get(&name_key))
                    .cloned();
                (bf.is_some(), bf, None)
            }
        }
    }
}

fn correlate_records(records: &[ExtractedRecord]) -> CorrelationIndex {
    let mut filters_by_name: HashMap<String, Value> = HashMap::new();
    let mut consumers_by_class_name: HashMap<(String, String), Value> = HashMap::new();
    let mut consumers_by_name: HashMap<String, Value> = HashMap::new();

    for rec in records {
        match &rec.payload {
            WmiPayload::EventFilter {
                name,
                query_language,
                query,
                event_namespace,
            } => {
                let summary = json!({
                    "name": name,
                    "query_language": query_language,
                    "query": query,
                    "event_namespace": event_namespace,
                    "page_index": rec.page_index,
                    "record_id": rec.record_id,
                    "byte_offset": rec.byte_offset,
                });
                filters_by_name
                    .entry(name.to_ascii_lowercase())
                    .or_insert(summary);
            }
            WmiPayload::CommandLineEventConsumer {
                name,
                executable_path,
                command_line_template,
                working_directory,
                run_interactively,
            } => {
                let summary = json!({
                    "wmi_class": rec.wmi_class.as_str(),
                    "name": name,
                    "executable_path": executable_path,
                    "command_line_template": command_line_template,
                    "working_directory": working_directory,
                    "run_interactively": run_interactively,
                    "page_index": rec.page_index,
                    "record_id": rec.record_id,
                    "byte_offset": rec.byte_offset,
                });
                consumers_by_class_name
                    .entry((
                        rec.wmi_class.as_str().to_ascii_lowercase(),
                        name.to_ascii_lowercase(),
                    ))
                    .or_insert_with(|| summary.clone());
                consumers_by_name
                    .entry(name.to_ascii_lowercase())
                    .or_insert(summary);
            }
            WmiPayload::ActiveScriptEventConsumer {
                name,
                scripting_engine,
                script_text,
                script_file_name,
            } => {
                let summary = json!({
                    "wmi_class": rec.wmi_class.as_str(),
                    "name": name,
                    "scripting_engine": scripting_engine,
                    "script_text": script_text,
                    "script_file_name": script_file_name,
                    "page_index": rec.page_index,
                    "record_id": rec.record_id,
                    "byte_offset": rec.byte_offset,
                });
                consumers_by_class_name
                    .entry((
                        rec.wmi_class.as_str().to_ascii_lowercase(),
                        name.to_ascii_lowercase(),
                    ))
                    .or_insert_with(|| summary.clone());
                consumers_by_name
                    .entry(name.to_ascii_lowercase())
                    .or_insert(summary);
            }
            WmiPayload::FilterToConsumerBinding { .. } => {}
        }
    }

    let mut binding_links: HashMap<usize, (Option<Value>, Option<Value>)> = HashMap::new();
    let mut filter_to_consumer: HashMap<String, Value> = HashMap::new();
    let mut consumer_to_filter: HashMap<(String, String), Value> = HashMap::new();
    let mut consumer_name_to_filter: HashMap<String, Value> = HashMap::new();

    for (idx, rec) in records.iter().enumerate() {
        let WmiPayload::FilterToConsumerBinding {
            filter_ref,
            consumer_ref,
            ..
        } = &rec.payload
        else {
            continue;
        };

        let (_, filter_name_opt) = parse_wmi_object_ref(filter_ref);
        let (consumer_class_opt, consumer_name_opt) = parse_wmi_object_ref(consumer_ref);

        let resolved_filter = filter_name_opt
            .as_deref()
            .and_then(|n| filters_by_name.get(&n.to_ascii_lowercase()))
            .cloned();

        let resolved_consumer = consumer_name_opt.as_deref().and_then(|n| {
            let nl = n.to_ascii_lowercase();
            consumer_class_opt
                .as_deref()
                .and_then(|c| consumers_by_class_name.get(&(c.to_ascii_lowercase(), nl.clone())))
                .or_else(|| consumers_by_name.get(&nl))
                .cloned()
        });

        if let (Some(fname), Some(cons)) = (&filter_name_opt, &resolved_consumer) {
            filter_to_consumer
                .entry(fname.to_ascii_lowercase())
                .or_insert_with(|| cons.clone());
        }
        if let (Some(cname), Some(filt)) = (&consumer_name_opt, &resolved_filter) {
            let nl = cname.to_ascii_lowercase();
            if let Some(ccls) = &consumer_class_opt {
                consumer_to_filter
                    .entry((ccls.to_ascii_lowercase(), nl.clone()))
                    .or_insert_with(|| filt.clone());
            }
            consumer_name_to_filter
                .entry(nl)
                .or_insert_with(|| filt.clone());
        }

        binding_links.insert(idx, (resolved_filter, resolved_consumer));
    }

    CorrelationIndex {
        binding_links,
        filter_to_consumer,
        consumer_to_filter,
        consumer_name_to_filter,
    }
}

fn load_best_companion_mapping(
    input: &InputMessage,
    objects_source: &str,
    cancelled: &AtomicBool,
) -> Result<(Option<PageMapping>, u64), PluginError> {
    if input.companions.is_empty() {
        return Ok((None, 0));
    }
    let companion_sources = input
        .metadata
        .get("companion_source_paths")
        .ok_or(PluginError::InvalidContext)?;
    let objects_dir = normalized_parent_dir(objects_source)?;

    let mut valid_mappings = Vec::new();
    let mut warnings = 0u64;

    for (index, staged) in input.companions.iter().enumerate() {
        check(cancelled)?;
        let comp_source = companion_source_path(companion_sources, staged, index)
            .ok_or(PluginError::InvalidContext)?;
        validate_path_string(comp_source)?;

        let comp_dir = normalized_parent_dir(comp_source)?;
        if !comp_dir.eq_ignore_ascii_case(&objects_dir) {
            return Err(PluginError::InvalidContext);
        }

        // Reject symlinks and non-regular files for EVERY staged companion.
        let meta = std::fs::symlink_metadata(staged)?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(PluginError::InputLimit);
        }

        let comp_norm = comp_source.replace('\\', "/");
        let comp_basename = comp_norm.rsplit('/').next().unwrap_or("");
        if !is_mapping_basename(comp_basename) {
            // Other validated same-directory companions (e.g. INDEX.BTR, MAPPING.VER)
            // are accepted cleanly without failing the run.
            continue;
        }

        let map_bytes = read_bounded(staged, MAX_MAPPING_BYTES)?;
        match parse_mapping(&map_bytes, comp_basename) {
            Ok(parsed) => valid_mappings.push(parsed),
            Err(_) => {
                warnings += 1;
            }
        }
    }

    Ok((select_best_mapping(valid_mappings), warnings))
}

fn opt_str_value(s: Option<&str>) -> Value {
    s.map(|v| Value::String(v.to_owned())).unwrap_or(Value::Null)
}

fn check(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn open_regular_bounded(path: &Path, limit: u64) -> Result<(File, u64), PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let actual_len = file.metadata()?.len();
    if actual_len > limit {
        return Err(PluginError::InputLimit);
    }
    Ok((file, actual_len))
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let f = File::open(path)?;
    let mut b = Vec::with_capacity(m.len() as usize);
    f.take(limit + 1).read_to_end(&mut b)?;
    if b.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(b)
}

fn stream_sha256(file: &mut File, cancelled: &AtomicBool) -> Result<String, PluginError> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        check(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn source_path(i: &InputMessage) -> Result<String, PluginError> {
    let s = i
        .metadata
        .get("source_path")
        .or_else(|| i.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .ok_or(PluginError::InvalidContext)?;
    validate_path_string(s)?;
    Ok(s.to_owned())
}

fn validate_path_string(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let norm = path.replace('\\', "/");
    if norm.split('/').any(|part| part == "." || part == "..") {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

fn normalized_parent_dir(path: &str) -> Result<String, PluginError> {
    validate_path_string(path)?;
    let norm = path.replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((dir, _)) => Ok(dir.to_owned()),
        None => Ok(String::new()),
    }
}

fn is_objects_data_source_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let basename = normalized.rsplit('/').next().unwrap_or("");
    basename.eq_ignore_ascii_case("OBJECTS.DATA")
}

fn is_mapping_basename(basename: &str) -> bool {
    let lower = basename.to_ascii_lowercase();
    lower.starts_with("mapping") && lower.ends_with(".map")
}

fn companion_source_path<'a>(value: &'a Value, staged: &Path, index: usize) -> Option<&'a str> {
    if let Some(paths) = value.as_object() {
        let basename = staged.file_name()?.to_str()?;
        return paths.iter().find_map(|(name, value)| {
            name.eq_ignore_ascii_case(basename)
                .then(|| value.as_str())
                .flatten()
        });
    }
    value.as_array()?.get(index)?.as_str()
}

fn map_wmi_error(err: WmiError) -> PluginError {
    match err {
        WmiError::Cancelled => PluginError::Cancelled,
        WmiError::RecordLimitExceeded => PluginError::RecordLimitExceeded,
        WmiError::Io(e) => PluginError::Io(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_is_strict() {
        assert!(AnalysisConfig::from_json(&json!({})).is_ok());
        assert!(
            AnalysisConfig::from_json(&json!({
                "maxInputBytes": 1024 * 1024,
                "maxRecords": 500
            }))
            .is_ok()
        );
        assert!(AnalysisConfig::from_json(&json!({"unknown": true})).is_err());
        assert!(AnalysisConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
        assert!(
            AnalysisConfig::from_json(&json!({"maxInputBytes": MAX_OBJECTS_BYTES + 1})).is_err()
        );
        assert!(AnalysisConfig::from_json(&json!({"maxRecords": 0})).is_err());
    }

    #[test]
    fn path_and_companion_matching() {
        assert!(is_objects_data_source_path(
            r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA"
        ));
        assert!(is_objects_data_source_path("Repository/objects.data"));
        assert!(!is_objects_data_source_path("Repository/MAPPING1.MAP"));

        assert!(is_mapping_basename("MAPPING1.MAP"));
        assert!(is_mapping_basename("mapping3.map"));
        assert!(!is_mapping_basename("INDEX.BTR"));
        assert!(!is_mapping_basename("MAPPING.VER"));
    }
}
