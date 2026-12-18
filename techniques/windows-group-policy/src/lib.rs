//! Bounded, read-only parser for Windows Group Policy files.
//!
//! Each protocol input is interpreted independently. Policy identity is derived
//! only from the evidence-relative source path supplied for that input; the
//! parser never correlates records across unrelated inputs or host paths.

use std::{
    collections::BTreeMap,
    fs,
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use aes::Aes256;
use base64::{Engine, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

type Aes256CbcDec = cbc::Decryptor<Aes256>;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.group-policy";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TEXT_CHARS: usize = 16 * 1024 * 1024;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_STRING_CHARS: usize = 65_536;
pub const HARD_MAX_XML_NODES: usize = 100_000;
pub const HARD_MAX_XML_DEPTH: usize = 64;
pub const HARD_MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const GPP_AES_KEY: [u8; 32] = [
    0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8,
    0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90, 0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b,
];

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_object_id: Option<Value>,
    pub parser: String,
    pub parser_version: String,
    pub format: String,
    pub locator: String,
    pub schema_version: String,
    pub byte_offset: u64,
    pub byte_length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_text_chars: usize,
    pub max_records: u64,
    pub max_string_chars: usize,
    pub max_xml_nodes: usize,
    pub max_xml_depth: usize,
    pub max_output_bytes: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: (i64::MAX - 1) as u64,
            max_text_chars: 8 * 1024 * 1024,
            max_records: (i64::MAX - 1) as u64,
            max_string_chars: 16_384,
            max_xml_nodes: 50_000,
            max_xml_depth: 48,
            max_output_bytes: (i64::MAX - 1) as u64,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if !value.is_object() && !value.is_null() {
            return Err(PluginError::InvalidConfig(
                "configuration must be an object".into(),
            ));
        }
        if let Some(v) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded_u64(v, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = value.get("maxTextChars") {
            config.max_text_chars = bounded_usize(v, 1, HARD_MAX_TEXT_CHARS, "maxTextChars")?;
        }
        if let Some(v) = value.get("maxRecords") {
            config.max_records = bounded_u64(v, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(v) = value.get("maxStringChars") {
            config.max_string_chars = bounded_usize(v, 1, HARD_MAX_STRING_CHARS, "maxStringChars")?;
        }
        if let Some(v) = value.get("maxXmlNodes") {
            config.max_xml_nodes = bounded_usize(v, 1, HARD_MAX_XML_NODES, "maxXmlNodes")?;
        }
        if let Some(v) = value.get("maxXmlDepth") {
            config.max_xml_depth = bounded_usize(v, 1, HARD_MAX_XML_DEPTH, "maxXmlDepth")?;
        }
        if let Some(v) = value.get("maxOutputBytes") {
            config.max_output_bytes =
                bounded_u64(v, 1024, HARD_MAX_OUTPUT_BYTES, "maxOutputBytes")?;
        }
        Ok(config)
    }
}

fn bounded_u64(value: &Value, min: u64, max: u64, name: &str) -> Result<u64, PluginError> {
    let n = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(min..=max).contains(&n) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(n)
}

fn bounded_usize(value: &Value, min: usize, max: usize, name: &str) -> Result<usize, PluginError> {
    let n = bounded_u64(value, min as u64, max as u64, name)?;
    usize::try_from(n).map_err(|_| PluginError::InvalidConfig(format!("{name} is too large")))
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub bytes_scanned: u64,
    pub artifact_types: BTreeMap<String, u64>,
    pub cancelled: bool,
    pub partial: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_reason: Option<String>,
}

impl ParseStats {
    fn record(&mut self, artifact_type: &str) {
        self.artifacts += 1;
        *self
            .artifact_types
            .entry(artifact_type.to_owned())
            .or_default() += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("malformed Group Policy data: {0}")]
    Malformed(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::Malformed(_) => "MALFORMED_GROUP_POLICY",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::InvalidConfig(_))
    }
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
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

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct PolicyContext {
    source: String,
    policy_guid: Option<String>,
    scope: Option<String>,
}

impl PolicyContext {
    fn from_input(input: &InputMessage) -> Self {
        let source = source_name(input);
        let normalized = source.replace('\\', "/");
        let policy_guid = normalized
            .split('/')
            .find(|part| is_braced_guid(part))
            .map(|part| part.to_ascii_uppercase());
        let lower = normalized.to_ascii_lowercase();
        let scope = if lower.contains("/machine/") {
            Some("machine".into())
        } else if lower.contains("/user/") {
            Some("user".into())
        } else {
            None
        };
        Self {
            source,
            policy_guid,
            scope,
        }
    }

    fn add(&self, attributes: &mut Map<String, Value>) {
        if let Some(guid) = &self.policy_guid {
            attributes.insert("policy_guid".into(), json!(guid));
        }
        if let Some(scope) = &self.scope {
            attributes.insert("scope".into(), json!(scope));
        }
    }
}

fn is_braced_guid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 38 || bytes.first() != Some(&b'{') || bytes.last() != Some(&b'}') {
        return false;
    }
    for (index, byte) in bytes[1..37].iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancel(&cancelled)?;
    let link_metadata = fs::symlink_metadata(&input.staged_path)?;
    if link_metadata.file_type().is_symlink() || !link_metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input must be a regular, non-symlink file".into(),
        ));
    }
    let size = link_metadata.len();
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    let bytes = read_bounded(&input.staged_path, size, &cancelled)?;
    let context = PolicyContext::from_input(input);
    let basename = Path::new(&context.source)
        .file_name()
        .and_then(|value| value.to_str())
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut state = ParseState {
        input,
        config,
        cancelled,
        sink,
        stats: ParseStats {
            bytes_scanned: size,
            ..ParseStats::default()
        },
    };
    state
        .sink
        .progress(0, Some(size), "Validating Group Policy input")?;
    match basename.as_str() {
        "gpt.ini" => parse_gpt_ini(&bytes, &context, &mut state)?,
        "registry.pol" => parse_registry_pol(&bytes, &context, &mut state)?,
        "gpttmpl.inf" => parse_security_template(&bytes, &context, &mut state)?,
        "groups.xml" => parse_groups_xml(&bytes, &context, &mut state)?,
        "scripts.ini" | "psscripts.ini" => parse_scripts_ini(&bytes, &context, &mut state)?,
        _ if is_script_name(&basename) => {
            parse_script_file(&bytes, &basename, &context, &mut state)?
        }
        _ => {
            return Err(PluginError::UnsupportedInput(format!(
                "unrecognized Group Policy file {basename:?}"
            )));
        }
    }
    state
        .sink
        .progress(size, Some(size), "Group Policy input parsed")?;
    Ok(state.stats)
}

fn read_bounded(
    path: &Path,
    expected: u64,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, PluginError> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() != expected {
        return Err(PluginError::UnsupportedInput(
            "staged input changed during validation".into(),
        ));
    }
    let capacity = usize::try_from(expected).map_err(|_| PluginError::InputTooLarge {
        actual: expected,
        limit: usize::MAX as u64,
    })?;
    let mut out = Vec::with_capacity(capacity);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancel(cancelled)?;
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..read]);
        if out.len() > capacity {
            return Err(PluginError::UnsupportedInput(
                "staged input grew during read".into(),
            ));
        }
    }
    if out.len() != capacity {
        return Err(PluginError::UnsupportedInput(
            "staged input changed during read".into(),
        ));
    }
    Ok(out)
}

fn check_cancel(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

struct ParseState<'a> {
    input: &'a InputMessage,
    config: &'a ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &'a mut dyn ArtifactSink,
    stats: ParseStats,
}

impl ParseState<'_> {
    fn emit(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        check_cancel(&self.cancelled)?;
        self.stats.records_seen += 1;
        if self.stats.records_seen > self.config.max_records {
            return Err(PluginError::RecordLimit(self.config.max_records));
        }
        self.stats.record(&artifact.artifact_type);
        self.sink.artifact(artifact)
    }

    fn warn(&mut self, code: &str, message: impl Into<String>) -> Result<(), PluginError> {
        self.stats.warnings += 1;
        self.sink.warning(Warning {
            code: code.into(),
            message: message.into(),
        })
    }

    fn artifact(
        &self,
        artifact_type: &str,
        category: &str,
        sensitivity: &str,
        attributes: Map<String, Value>,
        format: &str,
        locator: String,
        schema_version: &str,
        span: Range<usize>,
    ) -> Artifact {
        Artifact {
            artifact_type: artifact_type.into(),
            category: category.into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: source_name(self.input),
                source_object_id: self.input.object_id.clone(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                format: format.into(),
                locator,
                schema_version: schema_version.into(),
                byte_offset: span.start as u64,
                byte_length: span.end.saturating_sub(span.start) as u64,
            },
            sensitivity: sensitivity.into(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum TextEncoding {
    Utf8(usize),
    Utf16Le(usize),
    Utf16Be(usize),
    Latin1,
}

struct DecodedText {
    text: String,
    encoding: TextEncoding,
    original_len: usize,
}

impl DecodedText {
    fn decode(bytes: &[u8], config: &ParseConfig) -> Result<Self, PluginError> {
        let (text, encoding) = if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
            (
                String::from_utf8(bytes[3..].to_vec())
                    .map_err(|_| PluginError::Malformed("invalid UTF-8 text".into()))?,
                TextEncoding::Utf8(3),
            )
        } else if bytes.starts_with(&[0xff, 0xfe]) {
            (decode_utf16(&bytes[2..], true)?, TextEncoding::Utf16Le(2))
        } else if bytes.starts_with(&[0xfe, 0xff]) {
            (decode_utf16(&bytes[2..], false)?, TextEncoding::Utf16Be(2))
        } else if let Ok(text) = String::from_utf8(bytes.to_vec()) {
            (text, TextEncoding::Utf8(0))
        } else if looks_utf16le(bytes) {
            (decode_utf16(bytes, true)?, TextEncoding::Utf16Le(0))
        } else {
            (
                bytes.iter().map(|byte| char::from(*byte)).collect(),
                TextEncoding::Latin1,
            )
        };
        if text.chars().count() > config.max_text_chars {
            return Err(PluginError::Malformed(format!(
                "decoded text exceeds {} characters",
                config.max_text_chars
            )));
        }
        if text.contains('\0') {
            return Err(PluginError::Malformed(
                "decoded text contains embedded NUL characters".into(),
            ));
        }
        Ok(Self {
            text,
            encoding,
            original_len: bytes.len(),
        })
    }

    fn original_span(&self, range: Range<usize>) -> Range<usize> {
        let start = self.original_offset(range.start);
        let end = self.original_offset(range.end);
        start.min(self.original_len)..end.min(self.original_len)
    }

    fn original_offset(&self, utf8_offset: usize) -> usize {
        let prefix = &self.text[..utf8_offset.min(self.text.len())];
        match self.encoding {
            TextEncoding::Utf8(bom) => bom + utf8_offset,
            TextEncoding::Utf16Le(bom) | TextEncoding::Utf16Be(bom) => {
                bom + prefix.encode_utf16().count() * 2
            }
            TextEncoding::Latin1 => prefix.chars().count(),
        }
    }
}

fn decode_utf16(bytes: &[u8], little: bool) -> Result<String, PluginError> {
    if bytes.len() % 2 != 0 {
        return Err(PluginError::Malformed("odd-length UTF-16 text".into()));
    }
    let units = bytes.chunks_exact(2).map(|pair| {
        if little {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        }
    });
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| PluginError::Malformed("invalid UTF-16 text".into()))
}

fn looks_utf16le(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes.len() % 2 == 0
        && bytes
            .chunks_exact(2)
            .take(64)
            .filter(|pair| pair[1] == 0)
            .count()
            * 2
            >= bytes.chunks_exact(2).take(64).count()
}

#[derive(Clone)]
struct IniEntry {
    section: String,
    key: String,
    value: String,
    line: usize,
    range: Range<usize>,
}

fn parse_ini(decoded: &DecodedText, config: &ParseConfig) -> Result<Vec<IniEntry>, PluginError> {
    let mut section = String::new();
    let mut entries = Vec::new();
    let mut offset = 0usize;
    for (index, line_with_end) in decoded.text.split_inclusive('\n').enumerate() {
        let line_end = offset + line_with_end.len();
        let line = line_with_end.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim();
        if trimmed.len() > config.max_string_chars {
            return Err(PluginError::Malformed(format!(
                "line {} exceeds string limit",
                index + 1
            )));
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_owned();
        } else if !trimmed.is_empty() && !trimmed.starts_with(';') && !trimmed.starts_with('#') {
            if let Some((key, value)) = trimmed.split_once('=') {
                entries.push(IniEntry {
                    section: section.clone(),
                    key: key.trim().into(),
                    value: value.trim().into(),
                    line: index + 1,
                    range: offset..line_end,
                });
            }
        }
        offset = line_end;
    }
    if offset < decoded.text.len() {
        let line = &decoded.text[offset..];
        if let Some((key, value)) = line.trim().split_once('=') {
            entries.push(IniEntry {
                section,
                key: key.trim().into(),
                value: value.trim().into(),
                line: decoded.text.lines().count(),
                range: offset..decoded.text.len(),
            });
        }
    }
    Ok(entries)
}

fn parse_gpt_ini(
    bytes: &[u8],
    context: &PolicyContext,
    state: &mut ParseState<'_>,
) -> Result<(), PluginError> {
    let decoded = DecodedText::decode(bytes, state.config)?;
    let entries = parse_ini(&decoded, state.config)?;
    let version = entries.iter().find(|entry| {
        entry.section.eq_ignore_ascii_case("General") && entry.key.eq_ignore_ascii_case("Version")
    });
    let Some(version_entry) = version else {
        return Err(PluginError::Malformed(
            "GPT.INI is missing [General] Version".into(),
        ));
    };
    let raw_version: u32 = version_entry
        .value
        .parse()
        .map_err(|_| PluginError::Malformed("GPT.INI Version is not a 32-bit integer".into()))?;
    let display_name = entries
        .iter()
        .find(|entry| {
            entry.section.eq_ignore_ascii_case("General")
                && entry.key.eq_ignore_ascii_case("displayName")
        })
        .map(|entry| entry.value.clone());
    let mut attributes = Map::new();
    context.add(&mut attributes);
    attributes.insert("version".into(), json!(raw_version));
    attributes.insert("machine_version".into(), json!(raw_version & 0xffff));
    attributes.insert("user_version".into(), json!(raw_version >> 16));
    if let Some(name) = display_name {
        attributes.insert("display_name".into(), json!(name));
    }
    let artifact = state.artifact(
        "os.group_policy_policy",
        "system",
        "private",
        attributes,
        "group-policy-gpt-ini",
        "[General]/Version".into(),
        "os.group_policy_policy/v1",
        decoded.original_span(version_entry.range.clone()),
    );
    state.emit(artifact)
}

fn parse_security_template(
    bytes: &[u8],
    context: &PolicyContext,
    state: &mut ParseState<'_>,
) -> Result<(), PluginError> {
    let decoded = DecodedText::decode(bytes, state.config)?;
    let entries = parse_ini(&decoded, state.config)?;
    if !entries.iter().any(|entry| {
        entry.section.eq_ignore_ascii_case("Version")
            && entry.key.eq_ignore_ascii_case("signature")
            && entry.value.contains("CHICAGO")
    }) {
        state.warn(
            "SECURITY_TEMPLATE_SIGNATURE_MISSING",
            "GptTmpl.inf did not contain the usual $CHICAGO$ signature",
        )?;
    }
    for entry in entries {
        check_cancel(&state.cancelled)?;
        if entry.section.eq_ignore_ascii_case("Unicode")
            || entry.section.eq_ignore_ascii_case("Version")
        {
            continue;
        }
        let mut attributes = Map::new();
        context.add(&mut attributes);
        attributes.insert("section".into(), json!(entry.section));
        attributes.insert("name".into(), json!(entry.key));
        attributes.insert("raw_value".into(), json!(entry.value));
        enrich_security_value(&mut attributes);
        let span = decoded.original_span(entry.range.clone());
        let locator = format!("line:{} [{}]/{}", entry.line, entry.section, entry.key);
        let artifact = state.artifact(
            "os.group_policy_security_setting",
            "system",
            "private",
            attributes.clone(),
            "group-policy-security-template",
            locator.clone(),
            "os.group_policy_security_setting/v1",
            span.clone(),
        );
        state.emit(artifact)?;
        for risk in security_risks(&entry.section, &entry.key, &entry.value) {
            emit_finding(
                context,
                state,
                risk,
                "os.group_policy_security_setting",
                format!("[{}]/{}", entry.section, entry.key),
                span.clone(),
                &locator,
            )?;
        }
    }
    Ok(())
}

fn enrich_security_value(attributes: &mut Map<String, Value>) {
    let section = attributes
        .get("section")
        .and_then(Value::as_str)
        .unwrap_or("");
    let raw = attributes
        .get("raw_value")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if section.eq_ignore_ascii_case("Registry Values") {
        if let Some((kind, value)) = raw.split_once(',') {
            attributes.insert("registry_type".into(), json!(kind.trim()));
            attributes.insert("registry_data".into(), json!(value.trim()));
        }
    } else if section.eq_ignore_ascii_case("Privilege Rights") || raw.contains(',') {
        let values: Vec<Value> = raw.split(',').map(|value| json!(value.trim())).collect();
        attributes.insert("values".into(), Value::Array(values));
    } else if let Ok(value) = raw.parse::<i64>() {
        attributes.insert("numeric_value".into(), json!(value));
    }
}

#[derive(Clone, Copy)]
struct Risk {
    rule: &'static str,
    title: &'static str,
    severity: &'static str,
    description: &'static str,
    remediation: &'static str,
}

fn security_risks(section: &str, key: &str, raw: &str) -> Vec<Risk> {
    let section = section.to_ascii_lowercase();
    let key_lower = key.to_ascii_lowercase();
    let numeric = raw
        .split(',')
        .next_back()
        .unwrap_or(raw)
        .trim()
        .parse::<i64>()
        .ok();
    let mut out = Vec::new();
    if section == "system access" && key_lower == "cleartextpassword" && numeric == Some(1) {
        out.push(Risk { rule:"GPO_CLEAR_TEXT_PASSWORD", title:"Reversible password storage is enabled", severity:"high", description:"The security template enables ClearTextPassword, allowing reversibly encrypted password material.", remediation:"Disable reversible password storage and rotate affected credentials." });
    }
    if section == "system access"
        && key_lower == "minimumpasswordlength"
        && numeric.is_some_and(|value| value < 12)
    {
        out.push(Risk { rule:"GPO_WEAK_MINIMUM_PASSWORD_LENGTH", title:"Minimum password length is below 12", severity:"medium", description:"The configured minimum password length is below the conservative 12-character baseline used by this parser.", remediation:"Adopt an organization-approved password policy with an appropriate minimum length." });
    }
    if section == "system access" && key_lower == "lockoutbadcount" && numeric == Some(0) {
        out.push(Risk { rule:"GPO_ACCOUNT_LOCKOUT_DISABLED", title:"Account lockout is disabled", severity:"medium", description:"LockoutBadCount is zero, so repeated password guesses are not limited by this policy.", remediation:"Configure an account lockout threshold consistent with organizational policy." });
    }
    if section == "registry values" {
        let path = key_lower.replace('/', "\\");
        if path.ends_with("\\lanmanserver\\parameters\\requiresecuritysignature")
            && numeric == Some(0)
        {
            out.push(Risk { rule:"GPO_SMB_SIGNING_NOT_REQUIRED", title:"SMB signing is not required", severity:"high", description:"The policy explicitly disables the requirement for SMB server signing.", remediation:"Require SMB signing where compatible and investigate why the setting was weakened." });
        }
        if path.ends_with("\\ntds\\parameters\\ldapserverintegrity") && numeric == Some(0) {
            out.push(Risk {
                rule: "GPO_LDAP_SIGNING_NOT_REQUIRED",
                title: "LDAP signing is not required",
                severity: "high",
                description: "The policy explicitly disables the LDAP server signing requirement.",
                remediation: "Require LDAP signing after validating client compatibility.",
            });
        }
    }
    out
}

fn parse_registry_pol(
    bytes: &[u8],
    context: &PolicyContext,
    state: &mut ParseState<'_>,
) -> Result<(), PluginError> {
    if bytes.len() < 8
        || &bytes[..4] != b"PReg"
        || u32::from_le_bytes(bytes[4..8].try_into().unwrap()) != 1
    {
        return Err(PluginError::Malformed(
            "Registry.pol header/version is invalid".into(),
        ));
    }
    let mut cursor = 8usize;
    let mut record = 0u64;
    while cursor < bytes.len() {
        check_cancel(&state.cancelled)?;
        if bytes[cursor..].iter().all(|byte| *byte == 0) {
            break;
        }
        record += 1;
        let start = cursor;
        expect_u16(bytes, &mut cursor, b'[' as u16, "record start")?;
        let key = read_utf16z(bytes, &mut cursor, state.config.max_string_chars)?;
        expect_u16(bytes, &mut cursor, b';' as u16, "key separator")?;
        let value_name = read_utf16z(bytes, &mut cursor, state.config.max_string_chars)?;
        expect_u16(bytes, &mut cursor, b';' as u16, "value separator")?;
        let value_type = read_u32(bytes, &mut cursor, "registry type")?;
        expect_u16(bytes, &mut cursor, b';' as u16, "type separator")?;
        let data_len = read_u32(bytes, &mut cursor, "data length")? as usize;
        expect_u16(bytes, &mut cursor, b';' as u16, "length separator")?;
        if data_len > state.config.max_input_bytes as usize
            || cursor
                .checked_add(data_len)
                .is_none_or(|end| end > bytes.len())
        {
            return Err(PluginError::Malformed(format!(
                "Registry.pol record {record} data is truncated or excessive"
            )));
        }
        let data = &bytes[cursor..cursor + data_len];
        cursor += data_len;
        expect_u16(bytes, &mut cursor, b']' as u16, "record end")?;
        let end = cursor;
        let decoded = decode_registry_value(value_type, data, state.config.max_string_chars)?;
        let mut attributes = Map::new();
        context.add(&mut attributes);
        attributes.insert("key".into(), json!(key));
        attributes.insert("value_name".into(), json!(value_name));
        attributes.insert("operation".into(), json!(registry_operation(&value_name)));
        attributes.insert(
            "registry_type".into(),
            json!(registry_type_name(value_type)),
        );
        attributes.insert("registry_type_code".into(), json!(value_type));
        attributes.insert("data_size_bytes".into(), json!(data_len));
        attributes.insert("data".into(), decoded.clone());
        attributes.insert("data_sha256".into(), json!(hex_sha256(data)));
        let locator = format!("record:{record}");
        let artifact = state.artifact(
            "os.group_policy_registry_setting",
            "system",
            "private",
            attributes,
            "group-policy-registry-pol-v1",
            locator.clone(),
            "os.group_policy_registry_setting/v1",
            start..end,
        );
        state.emit(artifact)?;
        for risk in registry_risks(&key, &value_name, &decoded) {
            emit_finding(
                context,
                state,
                risk,
                "os.group_policy_registry_setting",
                format!("{key}\\{value_name}"),
                start..end,
                &locator,
            )?;
        }
    }
    if record == 0 {
        state.warn(
            "EMPTY_REGISTRY_POLICY",
            "Registry.pol contained no policy records",
        )?;
    }
    Ok(())
}

fn expect_u16(
    bytes: &[u8],
    cursor: &mut usize,
    expected: u16,
    label: &str,
) -> Result<(), PluginError> {
    if cursor.checked_add(2).is_none_or(|end| end > bytes.len()) {
        return Err(PluginError::Malformed(format!("truncated {label}")));
    }
    let actual = u16::from_le_bytes([bytes[*cursor], bytes[*cursor + 1]]);
    *cursor += 2;
    if actual != expected {
        return Err(PluginError::Malformed(format!("invalid {label}")));
    }
    Ok(())
}

fn read_u32(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<u32, PluginError> {
    if cursor.checked_add(4).is_none_or(|end| end > bytes.len()) {
        return Err(PluginError::Malformed(format!("truncated {label}")));
    }
    let out = u32::from_le_bytes(bytes[*cursor..*cursor + 4].try_into().unwrap());
    *cursor += 4;
    Ok(out)
}

fn read_utf16z(bytes: &[u8], cursor: &mut usize, max_chars: usize) -> Result<String, PluginError> {
    let mut units = Vec::new();
    loop {
        if units.len() > max_chars {
            return Err(PluginError::Malformed(
                "Registry.pol string exceeds configured limit".into(),
            ));
        }
        if cursor.checked_add(2).is_none_or(|end| end > bytes.len()) {
            return Err(PluginError::Malformed(
                "unterminated Registry.pol string".into(),
            ));
        }
        let unit = u16::from_le_bytes([bytes[*cursor], bytes[*cursor + 1]]);
        *cursor += 2;
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16(&units)
        .map_err(|_| PluginError::Malformed("invalid UTF-16 in Registry.pol".into()))
}

fn decode_registry_value(
    value_type: u32,
    data: &[u8],
    max_chars: usize,
) -> Result<Value, PluginError> {
    match value_type {
        0 => Ok(Value::Null),
        1 | 2 => Ok(json!(decode_utf16_data(data, max_chars)?)),
        3 => Ok(
            json!({"kind":"binary","size_bytes":data.len(),"sha256":hex_sha256(data),"prefix_hex":hex_prefix(data, 32)}),
        ),
        4 => {
            if data.len() != 4 {
                return Err(PluginError::Malformed(
                    "REG_DWORD data is not four bytes".into(),
                ));
            }
            Ok(json!(u32::from_le_bytes(data.try_into().unwrap())))
        }
        7 => {
            let text = decode_utf16_data(data, max_chars)?;
            Ok(Value::Array(
                text.split('\0')
                    .filter(|value| !value.is_empty())
                    .map(|value| json!(value))
                    .collect(),
            ))
        }
        11 => {
            if data.len() != 8 {
                return Err(PluginError::Malformed(
                    "REG_QWORD data is not eight bytes".into(),
                ));
            }
            Ok(json!(
                u64::from_le_bytes(data.try_into().unwrap()).to_string()
            ))
        }
        _ => Ok(
            json!({"kind":"unknown","size_bytes":data.len(),"sha256":hex_sha256(data),"prefix_hex":hex_prefix(data, 32)}),
        ),
    }
}

fn decode_utf16_data(data: &[u8], max_chars: usize) -> Result<String, PluginError> {
    if data.len() % 2 != 0 {
        return Err(PluginError::Malformed(
            "Registry.pol UTF-16 data has odd length".into(),
        ));
    }
    let mut units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    if units.len() > max_chars {
        return Err(PluginError::Malformed(
            "Registry.pol string data exceeds configured limit".into(),
        ));
    }
    String::from_utf16(&units)
        .map_err(|_| PluginError::Malformed("invalid Registry.pol UTF-16 data".into()))
}

fn registry_type_name(value: u32) -> &'static str {
    match value {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        7 => "REG_MULTI_SZ",
        11 => "REG_QWORD",
        _ => "REG_UNKNOWN",
    }
}

fn registry_operation(value_name: &str) -> &'static str {
    let lower = value_name.to_ascii_lowercase();
    if lower.starts_with("**del.") {
        "delete_value"
    } else if lower == "**delvals." {
        "delete_all_values"
    } else if lower.starts_with("**deletekeys") {
        "delete_keys"
    } else if lower.starts_with("**securekey") {
        "secure_key"
    } else {
        "set"
    }
}

fn registry_risks(key: &str, value_name: &str, value: &Value) -> Vec<Risk> {
    let path = format!("{}\\{}", key, value_name).to_ascii_lowercase();
    let number = value.as_u64();
    let text = value.as_str().unwrap_or("").to_ascii_lowercase();
    let mut out = Vec::new();
    if path.ends_with("software\\policies\\microsoft\\windows defender\\disableantispyware")
        && number == Some(1)
    {
        out.push(Risk {
            rule: "GPO_DEFENDER_DISABLED",
            title: "Microsoft Defender antispyware is disabled",
            severity: "high",
            description: "Group Policy sets DisableAntiSpyware to 1.",
            remediation: "Remove the disabling policy and confirm endpoint protection is active.",
        });
    }
    if path.ends_with("windows defender\\real-time protection\\disablerealtimemonitoring")
        && number == Some(1)
    {
        out.push(Risk {
            rule: "GPO_DEFENDER_REALTIME_DISABLED",
            title: "Microsoft Defender real-time monitoring is disabled",
            severity: "high",
            description: "Group Policy disables Defender real-time monitoring.",
            remediation: "Re-enable real-time monitoring and investigate the policy change.",
        });
    }
    if path.ends_with("windows defender\\disableroutinelytakingaction") && number == Some(1) {
        out.push(Risk {
            rule: "GPO_DEFENDER_ACTIONS_DISABLED",
            title: "Microsoft Defender remediation actions are disabled",
            severity: "high",
            description: "Group Policy prevents Defender from routinely taking remediation action.",
            remediation: "Restore normal Defender remediation behavior.",
        });
    }
    if path.ends_with("windows\\powershell\\executionpolicy")
        && matches!(text.as_str(), "unrestricted" | "bypass")
    {
        out.push(Risk { rule:"GPO_POWERSHELL_EXECUTION_POLICY_WEAK", title:"PowerShell execution policy is weak", severity:"medium", description:"Group Policy configures PowerShell with Unrestricted or Bypass execution policy.", remediation:"Use an organization-approved execution policy and rely on application control for enforcement." });
    }
    if (path.contains("\\run\\") || path.contains("\\runonce\\"))
        && registry_operation(value_name) == "set"
    {
        out.push(Risk { rule:"GPO_PERSISTENT_RUN_VALUE", title:"Group Policy configures an automatic Run value", severity:"medium", description:"A policy registry setting writes a Run or RunOnce value, which creates automatic execution.", remediation:"Validate that the configured command is authorized and required." });
    }
    out
}

fn parse_groups_xml(
    bytes: &[u8],
    context: &PolicyContext,
    state: &mut ParseState<'_>,
) -> Result<(), PluginError> {
    let decoded = DecodedText::decode(bytes, state.config)?;
    let document = roxmltree::Document::parse(&decoded.text)
        .map_err(|error| PluginError::Malformed(format!("Groups.xml parse failed: {error}")))?;
    let mut nodes = 0usize;
    let mut max_depth = 0usize;
    for node in document.descendants() {
        nodes += 1;
        max_depth = max_depth.max(node.ancestors().count());
        if nodes > state.config.max_xml_nodes || max_depth > state.config.max_xml_depth {
            return Err(PluginError::Malformed(
                "Groups.xml exceeds XML node/depth limits".into(),
            ));
        }
    }
    let root = document.root_element();
    if !root.tag_name().name().eq_ignore_ascii_case("Groups") {
        return Err(PluginError::Malformed(
            "Groups.xml root is not Groups".into(),
        ));
    }
    for node in root
        .descendants()
        .filter(|node| node.is_element() && matches!(node.tag_name().name(), "User" | "Group"))
    {
        check_cancel(&state.cancelled)?;
        let Some(properties) = node
            .children()
            .find(|child| child.is_element() && child.tag_name().name() == "Properties")
        else {
            state.warn(
                "GPP_PROPERTIES_MISSING",
                format!(
                    "{} preference item omitted because Properties is missing",
                    node.tag_name().name()
                ),
            )?;
            continue;
        };
        let mut attributes = Map::new();
        context.add(&mut attributes);
        attributes.insert(
            "preference_kind".into(),
            json!(node.tag_name().name().to_ascii_lowercase()),
        );
        copy_xml_attr(
            node,
            "name",
            "item_name",
            &mut attributes,
            state.config.max_string_chars,
        )?;
        copy_xml_attr(
            node,
            "uid",
            "uid",
            &mut attributes,
            state.config.max_string_chars,
        )?;
        copy_xml_attr(
            node,
            "changed",
            "changed_raw",
            &mut attributes,
            state.config.max_string_chars,
        )?;
        copy_xml_attr(
            properties,
            "action",
            "action",
            &mut attributes,
            state.config.max_string_chars,
        )?;
        for (source, target) in [
            ("userName", "account_name"),
            ("groupName", "account_name"),
            ("newName", "new_name"),
            ("fullName", "full_name"),
            ("description", "description"),
            ("acctDisabled", "account_disabled"),
            ("neverExpires", "password_never_expires"),
            ("noChange", "user_cannot_change_password"),
            ("changeLogon", "change_password_at_logon"),
        ] {
            copy_xml_attr(
                properties,
                source,
                target,
                &mut attributes,
                state.config.max_string_chars,
            )?;
        }
        let members: Vec<Value> = node.descendants().filter(|child| child.is_element() && child.tag_name().name() == "Member").take(state.config.max_records as usize).map(|member| {
            json!({"name":member.attribute("name"),"action":member.attribute("action"),"sid":member.attribute("sid")})
        }).collect();
        if !members.is_empty() {
            attributes.insert("members".into(), Value::Array(members));
        }
        let cpassword = properties
            .attribute("cpassword")
            .filter(|value| !value.is_empty());
        let mut recovered = false;
        if let Some(ciphertext) = cpassword {
            if ciphertext.chars().count() > state.config.max_string_chars {
                return Err(PluginError::Malformed(
                    "GPP cpassword exceeds string limit".into(),
                ));
            }
            attributes.insert("cpassword_present".into(), json!(true));
            attributes.insert("cpassword_length".into(), json!(ciphertext.len()));
            attributes.insert(
                "cpassword_sha256".into(),
                json!(hex_sha256(ciphertext.as_bytes())),
            );
            match decrypt_cpassword(ciphertext, state.config.max_string_chars) {
                Ok(password) => {
                    attributes.insert("cpassword_valid".into(), json!(true));
                    attributes.insert("recovered_password".into(), json!(password));
                    attributes.insert(
                        "password_recovery_method".into(),
                        json!("Microsoft published Group Policy Preferences AES-256 key"),
                    );
                    recovered = true;
                }
                Err(_) => {
                    attributes.insert("cpassword_valid".into(), json!(false));
                    state.warn("INVALID_GPP_CPASSWORD", "A cpassword attribute was present but did not validate as GPP AES ciphertext")?;
                }
            }
        } else {
            attributes.insert("cpassword_present".into(), json!(false));
        }
        let range = node.range();
        let original_span = decoded.original_span(range.clone());
        let locator = format!(
            "{}[{}]",
            node.tag_name().name(),
            node.attribute("uid")
                .or_else(|| node.attribute("name"))
                .unwrap_or("unknown")
        );
        let sensitivity = if cpassword.is_some() {
            "secret"
        } else {
            "private"
        };
        let artifact = state.artifact(
            "os.group_policy_preference_account",
            "identity",
            sensitivity,
            attributes,
            "group-policy-preferences-groups-xml",
            locator.clone(),
            "os.group_policy_preference_account/v1",
            original_span.clone(),
        );
        state.emit(artifact)?;
        if recovered {
            let risk = Risk {
                rule: "GPP_RECOVERABLE_CPASSWORD",
                title: "Group Policy Preferences contains a recoverable password",
                severity: "critical",
                description: "The cpassword value was valid and decrypted with Microsoft's published static Group Policy Preferences key. The recovered secret is confined to the secret-sensitive preference artifact and is not copied into this finding.",
                remediation: "Remove cpassword from SYSVOL, rotate the exposed credential, and review access and use of the account.",
            };
            emit_finding(
                context,
                state,
                risk,
                "os.group_policy_preference_account",
                locator.clone(),
                original_span,
                &locator,
            )?;
        }
    }
    Ok(())
}

fn copy_xml_attr(
    node: roxmltree::Node<'_, '_>,
    source: &str,
    target: &str,
    out: &mut Map<String, Value>,
    max: usize,
) -> Result<(), PluginError> {
    if let Some(value) = node.attribute(source) {
        if value.chars().count() > max {
            return Err(PluginError::Malformed(format!(
                "XML attribute {source} exceeds string limit"
            )));
        }
        out.insert(target.into(), json!(value));
    }
    Ok(())
}

fn decrypt_cpassword(value: &str, max_chars: usize) -> Result<String, PluginError> {
    let mut encoded = value.trim().to_owned();
    while encoded.len() % 4 != 0 {
        encoded.push('=');
    }
    let ciphertext = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| PluginError::Malformed("invalid cpassword base64".into()))?;
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(PluginError::Malformed(
            "invalid cpassword ciphertext length".into(),
        ));
    }
    let plaintext = Aes256CbcDec::new(&GPP_AES_KEY.into(), &[0u8; 16].into())
        .decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
        .map_err(|_| PluginError::Malformed("invalid cpassword padding".into()))?;
    if plaintext.len() % 2 != 0 {
        return Err(PluginError::Malformed(
            "invalid cpassword UTF-16 length".into(),
        ));
    }
    let units: Vec<u16> = plaintext
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    if units.len() > max_chars {
        return Err(PluginError::Malformed(
            "decrypted cpassword exceeds string limit".into(),
        ));
    }
    let password = String::from_utf16(&units)
        .map_err(|_| PluginError::Malformed("invalid cpassword UTF-16".into()))?;
    if password
        .chars()
        .any(|ch| ch == '\0' || (ch.is_control() && !matches!(ch, '\t' | '\r' | '\n')))
    {
        return Err(PluginError::Malformed(
            "decrypted cpassword contains invalid control characters".into(),
        ));
    }
    Ok(password)
}

fn parse_scripts_ini(
    bytes: &[u8],
    context: &PolicyContext,
    state: &mut ParseState<'_>,
) -> Result<(), PluginError> {
    let decoded = DecodedText::decode(bytes, state.config)?;
    let entries = parse_ini(&decoded, state.config)?;
    #[derive(Default)]
    struct ScriptRecord {
        command: Option<String>,
        parameters: Option<String>,
        start: usize,
        end: usize,
        line: usize,
    }
    let mut scripts: BTreeMap<(String, u64), ScriptRecord> = BTreeMap::new();
    for entry in entries {
        let (index, field) = split_number_prefix(&entry.key);
        let Some(index) = index else {
            continue;
        };
        if !matches!(
            field.to_ascii_lowercase().as_str(),
            "cmdline" | "parameters"
        ) {
            continue;
        }
        let record = scripts.entry((entry.section.clone(), index)).or_default();
        if record.start == 0 {
            record.start = entry.range.start;
            record.line = entry.line;
        }
        record.end = record.end.max(entry.range.end);
        if field.eq_ignore_ascii_case("CmdLine") {
            record.command = Some(entry.value);
        } else {
            record.parameters = Some(entry.value);
        }
    }
    for ((phase, index), record) in scripts {
        check_cancel(&state.cancelled)?;
        let Some(command) = record.command else {
            state.warn(
                "SCRIPT_COMMAND_MISSING",
                format!("{phase} script {index} has parameters but no command"),
            )?;
            continue;
        };
        let mut attributes = Map::new();
        context.add(&mut attributes);
        attributes.insert("phase".into(), json!(phase));
        attributes.insert("order".into(), json!(index));
        attributes.insert("command".into(), json!(command));
        if let Some(parameters) = &record.parameters {
            attributes.insert("parameters".into(), json!(parameters));
        }
        attributes.insert(
            "remote_path".into(),
            json!(command.starts_with("\\\\") || command.starts_with("//")),
        );
        let span = decoded.original_span(record.start..record.end);
        let locator = format!("line:{} script:{}:{}", record.line, phase, index);
        let artifact = state.artifact(
            "os.group_policy_script",
            "execution",
            "private",
            attributes,
            "group-policy-scripts-ini",
            locator.clone(),
            "os.group_policy_script/v1",
            span.clone(),
        );
        state.emit(artifact)?;
        let combined =
            format!("{} {}", command, record.parameters.unwrap_or_default()).to_ascii_lowercase();
        if command.starts_with("\\\\") || command.starts_with("//") {
            emit_finding(
                context,
                state,
                Risk {
                    rule: "GPO_REMOTE_SCRIPT",
                    title: "Group Policy executes a script from a remote path",
                    severity: "medium",
                    description: "The policy script command uses a UNC or network-style path. This can be legitimate but expands the trust boundary for code execution.",
                    remediation: "Validate the share, ACLs, signing, and business need for remote script execution.",
                },
                "os.group_policy_script",
                command.clone(),
                span.clone(),
                &locator,
            )?;
        }
        if combined.contains("-encodedcommand") || combined.contains(" -enc ") {
            emit_finding(
                context,
                state,
                Risk {
                    rule: "GPO_ENCODED_POWERSHELL",
                    title: "Group Policy script uses encoded PowerShell",
                    severity: "medium",
                    description: "The configured command includes PowerShell encoded-command syntax. This may be administrative, but it impedes review and is commonly abused.",
                    remediation: "Decode and review the command, then replace it with transparent, signed administration where possible.",
                },
                "os.group_policy_script",
                command,
                span,
                &locator,
            )?;
        }
    }
    Ok(())
}

fn split_number_prefix(value: &str) -> (Option<u64>, &str) {
    let count = value
        .bytes()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if count == 0 {
        return (None, value);
    }
    (value[..count].parse().ok(), &value[count..])
}

fn parse_script_file(
    bytes: &[u8],
    basename: &str,
    context: &PolicyContext,
    state: &mut ParseState<'_>,
) -> Result<(), PluginError> {
    let decoded = DecodedText::decode(bytes, state.config).ok();
    let mut attributes = Map::new();
    context.add(&mut attributes);
    attributes.insert("script_name".into(), json!(basename));
    attributes.insert(
        "extension".into(),
        json!(basename.rsplit('.').next().unwrap_or("")),
    );
    attributes.insert("size_bytes".into(), json!(bytes.len()));
    attributes.insert("sha256".into(), json!(hex_sha256(bytes)));
    if let Some(decoded) = decoded {
        attributes.insert("line_count".into(), json!(decoded.text.lines().count()));
        attributes.insert(
            "contains_signature_block".into(),
            json!(
                decoded
                    .text
                    .to_ascii_lowercase()
                    .contains("begin signature block")
            ),
        );
    }
    let artifact = state.artifact(
        "os.group_policy_script",
        "execution",
        "private",
        attributes,
        "group-policy-script-file",
        basename.into(),
        "os.group_policy_script/v1",
        0..bytes.len(),
    );
    state.emit(artifact)
}

fn is_script_name(name: &str) -> bool {
    matches!(
        name.rsplit('.').next(),
        Some("ps1" | "bat" | "cmd" | "vbs" | "js")
    )
}

fn emit_finding(
    context: &PolicyContext,
    state: &mut ParseState<'_>,
    risk: Risk,
    evidence_type: &str,
    setting: String,
    span: Range<usize>,
    locator: &str,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    context.add(&mut attributes);
    attributes.insert("rule_id".into(), json!(risk.rule));
    attributes.insert("title".into(), json!(risk.title));
    attributes.insert("severity".into(), json!(risk.severity));
    attributes.insert("confidence".into(), json!("high"));
    attributes.insert("description".into(), json!(risk.description));
    attributes.insert("remediation".into(), json!(risk.remediation));
    attributes.insert("evidence_artifact_type".into(), json!(evidence_type));
    attributes.insert("setting".into(), json!(setting));
    let artifact = state.artifact(
        "security.finding",
        "security",
        "private",
        attributes,
        "windows-group-policy-risk-rule-v1",
        format!("finding:{}:{locator}", risk.rule),
        "security.finding.group_policy/v1",
        span,
    );
    state.emit(artifact)
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_prefix(bytes: &[u8], max: usize) -> String {
    bytes
        .iter()
        .take(max)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn decrypts_known_gpp_password() {
        assert_eq!(
            decrypt_cpassword("VPe/o9YRyz2cksnYRbNeQoC7S+/HhWsGEcuvup04p1E=", 100).unwrap(),
            "Password123!"
        );
    }

    #[test]
    fn validates_policy_guid_exactly() {
        assert!(is_braced_guid("{B6EF39A3-E84F-4C1D-A032-00F042BE99B5}"));
        assert!(!is_braced_guid("B6EF39A3-E84F-4C1D-A032-00F042BE99B5"));
    }
}
