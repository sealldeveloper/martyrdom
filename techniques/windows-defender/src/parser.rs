use std::{
    fs::File,
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{DateTime, SecondsFormat};
use serde_json::{Map, Value, json};

use crate::model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};

const MAX_ARTIFACT_BYTES: u64 = (i64::MAX - 1) as u64;
const SUPPORT_PATH: &str = "/programdata/microsoft/windows defender/support/";

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogKind {
    Service,
    Detection,
}

impl LogKind {
    fn format(self) -> &'static str {
        match self {
            Self::Service => "Microsoft Defender MPLog text log",
            Self::Detection => "Microsoft Defender MPDetection text log",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Service => "mplog",
            Self::Detection => "mpdetection",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl TextEncoding {
    fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf16Le => "utf-16le",
            Self::Utf16Be => "utf-16be",
        }
    }
}

#[derive(Debug, Clone)]
struct Line {
    number: usize,
    offset: usize,
    length: usize,
    text: String,
}

#[derive(Debug, Clone)]
struct TimestampEvidence {
    raw: String,
    normalized_utc: Option<String>,
    timezone: &'static str,
    basis: &'static str,
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let (source, kind) = identify_input(input)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }

    let bytes = read_bounded(&input.staged_path, config.max_input_bytes, &cancelled)?;
    if bytes.is_empty() {
        return Err(PluginError::Malformed("empty log".into()));
    }
    let (encoding, body_offset) = detect_encoding(&bytes);
    let lines = decode_lines(&bytes, encoding, body_offset, config, &cancelled)?;
    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        records_seen: lines.len() as u64,
        ..ParseStats::default()
    };
    sink.progress(
        0,
        Some(bytes.len() as u64),
        "parsing Microsoft Defender log",
    )?;

    if kind == LogKind::Detection {
        emit_detection_blocks(
            &lines, &source, input, kind, encoding, config, &cancelled, sink, &mut stats,
        )?;
    }

    let mut lower_buf = String::new();
    for line in &lines {
        check_cancelled(&cancelled)?;
        if stats.artifacts as usize >= config.max_records {
            warn(
                sink,
                &mut stats,
                "RECORD_LIMIT_REACHED",
                "configured record limit reached; remaining log lines were not emitted",
            )?;
            break;
        }
        let trimmed = line.text.trim_matches(['\u{feff}', '\r', '\n', ' ']);
        if trimmed.is_empty() {
            continue;
        }
        if kind == LogKind::Detection && is_detection_field_line(trimmed) {
            continue;
        }
        lower_buf.clear();
        lower_buf.push_str(trimmed);
        lower_buf.make_ascii_lowercase();
        if kind == LogKind::Detection && explicit_detection(&lower_buf) {
            continue;
        }
        if let Some(classification) = classify_line(&lower_buf, kind) {
            let (raw_message, timestamp) = split_timestamp(trimmed);
            let attributes = base_attributes(
                classification.artifact_type,
                kind,
                encoding,
                classification.event_kind,
                classification.status,
                raw_message,
                timestamp.as_ref(),
            );
            emit_artifact(
                classification.artifact_type,
                classification.category,
                attributes,
                timestamp
                    .as_ref()
                    .and_then(|value| value.normalized_utc.clone()),
                &source,
                input,
                kind,
                line.number,
                line.offset,
                line.length,
                sink,
                &mut stats,
            )?;
        }
    }

    if stats.artifacts == 0 {
        warn(
            sink,
            &mut stats,
            "NO_SUPPORTED_RECORDS",
            "the validated Defender text log contained no supported service, scan, or detection records",
        )?;
    }
    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "Microsoft Defender log parsed",
    )?;
    Ok(stats)
}

struct Classification {
    artifact_type: &'static str,
    category: &'static str,
    event_kind: &'static str,
    status: Option<&'static str>,
}

fn classify_line(lower: &str, kind: LogKind) -> Option<Classification> {
    if explicit_detection(lower) {
        return Some(Classification {
            artifact_type: "analysis.malware_finding",
            category: "analysis",
            event_kind: "threat-detected",
            status: Some("detected"),
        });
    }
    if lower.contains("task(scan") && lower.contains("scheduled to run") {
        return Some(scan("scan-scheduled", "scheduled"));
    }
    if lower.contains("scan") && lower.contains("skipped") {
        return Some(scan("scan-skipped", "skipped"));
    }
    if lower.contains("scan")
        && (lower.contains(" started")
            || lower.contains("scanstart")
            || lower.contains("scan start"))
    {
        return Some(scan("scan-started", "started"));
    }
    if lower.contains("scan")
        && (lower.contains(" completed")
            || lower.contains(" finished")
            || lower.contains("scancomplete")
            || lower.contains("scan complete"))
    {
        return Some(scan("scan-completed", "completed"));
    }
    if lower.contains("scan") && (lower.contains(" cancelled") || lower.contains(" canceled")) {
        return Some(scan("scan-cancelled", "cancelled"));
    }
    if lower.contains("microsoft defender antivirus") && lower.contains("service log") {
        return Some(security("service-log-header", None));
    }
    if lower.starts_with("started on ") {
        return Some(security("service-log-started", None));
    }
    if lower.contains("service launched successfully") {
        return Some(security("service-launched", Some("success")));
    }
    if lower.starts_with("service version:")
        || lower.starts_with("engine version:")
        || lower.starts_with("as signature version:")
        || lower.starts_with("av signature version:")
    {
        return Some(security("product-version", None));
    }
    if lower.contains("calling mpupdatestart") {
        return Some(security("signature-update-requested", Some("started")));
    }
    if lower.contains("platform update started")
        || lower.contains("management platform update started")
    {
        return Some(security("platform-update", Some("started")));
    }
    if lower.contains("platform update completed")
        || lower.contains("management platform update completed")
    {
        return Some(security("platform-update", Some("completed")));
    }
    if lower.contains("signature") && lower.contains("update") && lower.contains("failed") {
        return Some(security("signature-update", Some("failed")));
    }
    if lower.contains("[mini-filter] denied access to file:") {
        return Some(security("protected-path-access-denied", Some("denied")));
    }
    if lower.contains("iwscavstatus::updatestatus()")
        || lower.contains("iwscasstatus::updatestatus()")
    {
        return Some(security("security-center-status", Some("updated")));
    }
    if kind == LogKind::Detection && lower.contains("remediation") {
        return Some(security("threat-remediation", None));
    }
    None
}

fn scan(event_kind: &'static str, status: &'static str) -> Classification {
    Classification {
        artifact_type: "analysis.scan_event",
        category: "analysis",
        event_kind,
        status: Some(status),
    }
}

fn security(event_kind: &'static str, status: Option<&'static str>) -> Classification {
    Classification {
        artifact_type: "os.security_product_event",
        category: "operating-system",
        event_kind,
        status,
    }
}

fn explicit_detection(lower: &str) -> bool {
    (lower.contains("threat detected")
        || lower.contains("malware detected")
        || lower.contains("detection name:"))
        && !lower.contains("threat:0,0,0")
}

#[allow(clippy::too_many_arguments)]
fn emit_detection_blocks(
    lines: &[Line],
    source: &str,
    input: &InputMessage,
    kind: LogKind,
    encoding: TextEncoding,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mut start = 0usize;
    while start < lines.len() {
        check_cancelled(cancelled)?;
        while start < lines.len() && lines[start].text.trim().is_empty() {
            start += 1;
        }
        if start >= lines.len() {
            break;
        }
        let mut end = start + 1;
        while end < lines.len() && !lines[end].text.trim().is_empty() {
            if split_timestamp(lines[end].text.trim()).1.is_some()
                && split_timestamp(lines[start].text.trim()).1.is_some()
            {
                break;
            }
            end += 1;
        }
        if stats.artifacts as usize >= config.max_records {
            return Ok(());
        }
        let block = &lines[start..end];
        if let Some((attributes, timestamp)) = detection_attributes(block, encoding) {
            let first = &block[0];
            let last = block.last().expect("nonempty detection block");
            let block_length = last.offset + last.length - first.offset;
            emit_artifact(
                "analysis.malware_finding",
                "analysis",
                attributes,
                timestamp
                    .as_ref()
                    .and_then(|value| value.normalized_utc.clone()),
                source,
                input,
                kind,
                first.number,
                first.offset,
                block_length,
                sink,
                stats,
            )?;
        }
        start = end;
    }
    Ok(())
}

fn detection_attributes(
    block: &[Line],
    encoding: TextEncoding,
) -> Option<(Map<String, Value>, Option<TimestampEvidence>)> {
    let mut fields = Map::new();
    let mut threat_name = None;
    let mut timestamp = None;
    let mut header = None;
    for line in block {
        let trimmed = line.text.trim_matches(['\u{feff}', '\r', '\n', ' ']);
        let (message, parsed_timestamp) = split_timestamp(trimmed);
        if timestamp.is_none() {
            timestamp = parsed_timestamp;
        }
        if header.is_none() && !message.is_empty() {
            header = Some(message.to_owned());
        }
        let Some((key, value)) = message.split_once(':') else {
            continue;
        };
        let Some(canonical) = canonical_detection_key(key.trim()) else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if canonical == "threatName" || canonical == "detectionName" {
            threat_name = Some(value.to_owned());
        }
        fields.insert(canonical.into(), json!(value));
    }
    let threat_name = threat_name.or_else(|| {
        header.as_deref().and_then(|value| {
            let lower = value.to_ascii_lowercase();
            ["threat detected", "malware detected"]
                .iter()
                .find_map(|marker| {
                    lower.find(marker).map(|index| {
                        value[index + marker.len()..]
                            .trim_matches([':', '-', ' '])
                            .to_owned()
                    })
                })
        })
    })?;
    if threat_name.is_empty() || threat_name == "0,0,0" {
        return None;
    }
    let mut attributes = base_attributes(
        "analysis.malware_finding",
        LogKind::Detection,
        encoding,
        "threat-detected",
        Some("detected"),
        header
            .as_deref()
            .unwrap_or("Microsoft Defender detection record"),
        timestamp.as_ref(),
    );
    attributes.insert("threatName".into(), json!(threat_name));
    if !fields.is_empty() {
        attributes.insert("fields".into(), Value::Object(fields));
    }
    Some((attributes, timestamp))
}

fn canonical_detection_key(key: &str) -> Option<&'static str> {
    let normalized = key
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    match normalized.as_str() {
        "threatname" => Some("threatName"),
        "detectionname" => Some("detectionName"),
        "threatid" => Some("threatId"),
        "severity" | "severityname" => Some("severity"),
        "category" | "categoryname" => Some("category"),
        "action" | "actionname" => Some("action"),
        "status" => Some("status"),
        "path" | "resource" | "resources" | "filename" => Some("resource"),
        "detectionsource" | "source" => Some("detectionSource"),
        "user" => Some("user"),
        "processname" | "process" => Some("process"),
        _ => None,
    }
}

fn is_detection_field_line(line: &str) -> bool {
    line.split_once(':')
        .and_then(|(key, _)| canonical_detection_key(key.trim()))
        .is_some()
}

fn base_attributes(
    semantic_type: &str,
    kind: LogKind,
    encoding: TextEncoding,
    event_kind: &str,
    status: Option<&str>,
    message: &str,
    timestamp: Option<&TimestampEvidence>,
) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), json!(semantic_type));
    attributes.insert("platform".into(), json!("windows"));
    attributes.insert("product".into(), json!("Microsoft Defender Antivirus"));
    attributes.insert("logKind".into(), json!(kind.name()));
    attributes.insert("encoding".into(), json!(encoding.name()));
    attributes.insert("eventKind".into(), json!(event_kind));
    attributes.insert("message".into(), json!(message));
    attributes.insert("networkAccessed".into(), json!(false));
    if let Some(status) = status {
        attributes.insert("status".into(), json!(status));
    }
    if let Some(timestamp) = timestamp {
        let mut evidence = Map::new();
        evidence.insert("raw".into(), json!(timestamp.raw));
        evidence.insert("timezone".into(), json!(timestamp.timezone));
        evidence.insert("basis".into(), json!(timestamp.basis));
        if let Some(normalized) = &timestamp.normalized_utc {
            evidence.insert("normalizedUtc".into(), json!(normalized));
        }
        attributes.insert("timestampEvidence".into(), Value::Object(evidence));
    } else {
        attributes.insert("timestampStatus".into(), json!("absent"));
    }
    attributes
}

#[allow(clippy::too_many_arguments)]
fn emit_artifact(
    artifact_type: &str,
    category: &str,
    attributes: Map<String, Value>,
    timestamp: Option<String>,
    source: &str,
    input: &InputMessage,
    kind: LogKind,
    line_number: usize,
    byte_offset: usize,
    byte_length: usize,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let artifact = Artifact {
        artifact_type: artifact_type.into(),
        category: category.into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source.into(),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: kind.format().into(),
            locator: format!("line {line_number}"),
            schema_version: "1".into(),
            byte_offset: byte_offset as u64,
            byte_length: byte_length as u64,
        },
        sensitivity: "private".into(),
    };
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, &artifact)?;
    if counter.0 as u64 > MAX_ARTIFACT_BYTES {
        return Err(PluginError::OutputLimit(MAX_ARTIFACT_BYTES));
    }
    sink.artifact(artifact)?;
    stats.record(artifact_type);
    Ok(())
}

fn identify_input(input: &InputMessage) -> Result<(String, LogKind), PluginError> {
    let source = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            PluginError::UnsupportedInput(
                "source_path metadata is required for strict Defender path validation".into(),
            )
        })?
        .to_owned();
    let normalized = source.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if !lower.contains(SUPPORT_PATH) {
        return Err(PluginError::UnsupportedInput(
            "log is outside ProgramData/Microsoft/Windows Defender/Support".into(),
        ));
    }
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    let kind = if basename.starts_with("mplog-") && basename.ends_with(".log") {
        LogKind::Service
    } else if basename.starts_with("mpdetection-") && basename.ends_with(".log") {
        LogKind::Detection
    } else {
        return Err(PluginError::UnsupportedInput(
            "only MPLog-*.log and MPDetection-*.log are supported".into(),
        ));
    };
    Ok((source, kind))
}

fn read_bounded(
    path: &std::path::Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, PluginError> {
    let mut file = File::open(path)?;
    let mut output = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let count = file.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        let next = output.len() as u64 + count as u64;
        if next > limit {
            return Err(PluginError::InputTooLarge {
                actual: next,
                limit,
            });
        }
        output.extend_from_slice(&chunk[..count]);
    }
    Ok(output)
}

fn detect_encoding(bytes: &[u8]) -> (TextEncoding, usize) {
    if bytes.starts_with(&[0xff, 0xfe]) {
        return (TextEncoding::Utf16Le, 2);
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        return (TextEncoding::Utf16Be, 2);
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return (TextEncoding::Utf8, 3);
    }
    let sample = &bytes[..bytes.len().min(512)];
    let even_nuls = sample.iter().step_by(2).filter(|&&byte| byte == 0).count();
    let odd_nuls = sample
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|&&byte| byte == 0)
        .count();
    if odd_nuls > sample.len() / 8 && odd_nuls > even_nuls * 2 {
        (TextEncoding::Utf16Le, 0)
    } else if even_nuls > sample.len() / 8 && even_nuls > odd_nuls * 2 {
        (TextEncoding::Utf16Be, 0)
    } else {
        (TextEncoding::Utf8, 0)
    }
}

fn decode_lines(
    bytes: &[u8],
    encoding: TextEncoding,
    body_offset: usize,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Vec<Line>, PluginError> {
    let delimiter = match encoding {
        TextEncoding::Utf8 => vec![b'\n'],
        TextEncoding::Utf16Le => vec![b'\n', 0],
        TextEncoding::Utf16Be => vec![0, b'\n'],
    };
    let mut lines = Vec::new();
    let mut start = body_offset;
    let mut cursor = body_offset;
    while cursor < bytes.len() {
        check_cancelled(cancelled)?;
        if bytes[cursor..].starts_with(&delimiter) {
            push_line(
                bytes,
                start,
                cursor + delimiter.len() - start,
                encoding,
                config,
                &mut lines,
            )?;
            cursor += delimiter.len();
            start = cursor;
        } else {
            cursor += match encoding {
                TextEncoding::Utf8 => 1,
                TextEncoding::Utf16Le | TextEncoding::Utf16Be => 2,
            };
        }
        if lines.len() > config.max_lines {
            return Err(PluginError::Malformed(format!(
                "line count exceeds configured limit ({})",
                config.max_lines
            )));
        }
    }
    if start < bytes.len() {
        push_line(
            bytes,
            start,
            bytes.len() - start,
            encoding,
            config,
            &mut lines,
        )?;
    }
    if lines.len() > config.max_lines {
        return Err(PluginError::Malformed(format!(
            "line count exceeds configured limit ({})",
            config.max_lines
        )));
    }
    Ok(lines)
}

fn push_line(
    bytes: &[u8],
    offset: usize,
    length: usize,
    encoding: TextEncoding,
    config: ParseConfig,
    output: &mut Vec<Line>,
) -> Result<(), PluginError> {
    if length > config.max_line_bytes {
        return Err(PluginError::Malformed(format!(
            "line {} exceeds configured byte limit",
            output.len() + 1
        )));
    }
    let slice = &bytes[offset..offset + length];
    let text = match encoding {
        TextEncoding::Utf8 => String::from_utf8(slice.to_vec())
            .map_err(|_| PluginError::Malformed("invalid UTF-8 text".into()))?,
        TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
            if slice.len() % 2 != 0 {
                return Err(PluginError::Malformed("odd-length UTF-16 line".into()));
            }
            let units = slice
                .chunks_exact(2)
                .map(|pair| match encoding {
                    TextEncoding::Utf16Le => u16::from_le_bytes([pair[0], pair[1]]),
                    TextEncoding::Utf16Be => u16::from_be_bytes([pair[0], pair[1]]),
                    TextEncoding::Utf8 => unreachable!(),
                })
                .collect::<Vec<_>>();
            String::from_utf16(&units)
                .map_err(|_| PluginError::Malformed("invalid UTF-16 text".into()))?
        }
    };
    output.push(Line {
        number: output.len() + 1,
        offset,
        length,
        text,
    });
    Ok(())
}

fn split_timestamp(line: &str) -> (&str, Option<TimestampEvidence>) {
    if line.len() >= 24 {
        let candidate = &line[..24];
        if candidate.ends_with('Z') {
            if let Ok(parsed) = DateTime::parse_from_rfc3339(candidate) {
                return (
                    line[24..].trim_start(),
                    Some(TimestampEvidence {
                        raw: candidate.into(),
                        normalized_utc: Some(
                            parsed.to_utc().to_rfc3339_opts(SecondsFormat::Millis, true),
                        ),
                        timezone: "UTC",
                        basis: "explicit trailing Z in log record",
                    }),
                );
            }
        }
    }
    if let Some(raw) = line.strip_prefix("Started On ") {
        return (
            line,
            Some(TimestampEvidence {
                raw: raw.trim().into(),
                normalized_utc: None,
                timezone: "unknown",
                basis: "service-log local timestamp without offset",
            }),
        );
    }
    (line, None)
}

fn warn(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: &str,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
