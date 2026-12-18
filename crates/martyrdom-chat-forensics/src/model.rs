use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use thiserror::Error;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
/// Maximum path-backed SQLite input. Buffered JSON/CSV/log inputs retain the
/// separate 32 MiB ceiling below.
pub const MAX_INPUT: u64 = (i64::MAX - 1) as u64;
pub const MAX_BUFFERED_INPUT: u64 = (i64::MAX - 1) as u64;
pub const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;
pub const MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const MAX_TEXT: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Slack,
    Signal,
    Telegram,
    Discord,
    Teams,
}
impl Service {
    pub fn key(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Signal => "signal",
            Self::Telegram => "telegram",
            Self::Discord => "discord",
            Self::Teams => "teams",
        }
    }
    pub fn id(self) -> String {
        format!("org.martyrdom.chat.{}", self.key())
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "slack" => Some(Self::Slack),
            "signal" => Some(Self::Signal),
            "telegram" => Some(Self::Telegram),
            "discord" => Some(Self::Discord),
            "teams" => Some(Self::Teams),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Input {
    pub input_id: String,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub object_id: Option<Value>,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}
impl Input {
    fn source_with_kind(&self) -> (String, &'static str) {
        // Preserve source()'s existing precedence, including non-string supplied
        // values falling back to staging; label the branch that actually won.
        let supplied = self
            .metadata
            .get("source_path")
            .map(|v| (v, "coordinator_source_path"))
            .or_else(|| {
                self.metadata
                    .get("sourcePath")
                    .map(|v| (v, "legacy_source_path"))
            });
        match supplied.and_then(|(value, kind)| value.as_str().map(|path| (path, kind))) {
            Some((path, kind)) => (path.replace('\\', "/"), kind),
            None => (
                self.staged_path.to_string_lossy().replace('\\', "/"),
                "staged_input",
            ),
        }
    }
    pub fn source(&self) -> String {
        self.source_with_kind().0
    }
    pub fn basename(&self) -> String {
        self.source().rsplit('/').next().unwrap_or("").to_owned()
    }
    pub fn export_directory(&self) -> Option<ExportDirectory> {
        // Staging paths and sourcePath aliases are not evidence of an export
        // conversation. Only the explicit host source_path can supply a label.
        let source = self
            .metadata
            .get("source_path")?
            .as_str()?
            .replace('\\', "/");
        let (directory, _) = source.rsplit_once('/')?;
        let name = directory.rsplit('/').next()?;
        if directory.is_empty() || name.is_empty() || name == "." || name == ".." {
            return None;
        }
        Some(ExportDirectory {
            directory: directory.to_owned(),
            name: name.to_owned(),
        })
    }
}

pub struct ExportDirectory {
    pub directory: String,
    pub name: String,
}
impl ExportDirectory {
    pub fn apply(&self, fields: &mut Map<String, Value>) {
        put(fields, "conversation_key", &self.directory);
        put(fields, "conversation_key_kind", "export_directory");
        put(fields, "source_directory", &self.directory);
        put(fields, "conversation_name", &self.name);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub max_input_bytes: u64,
    pub max_total_input_bytes: u64,
    pub max_records: u64,
    pub max_output_bytes: u64,
    pub deadline_ms: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT,
            max_total_input_bytes: MAX_INPUT,
            max_records: MAX_RECORDS,
            max_output_bytes: MAX_OUTPUT,
            deadline_ms: 30_000,
        }
    }
}
impl Config {
    pub fn from_json(v: &Value) -> Result<Self, Error> {
        if !v.is_object() {
            return Err(Error::Config("config must be an object"));
        }
        let mut c = Self::default();
        for (key, value) in v.as_object().expect("checked object") {
            let (target, maximum) = match key.as_str() {
                "maxInputBytes" => (&mut c.max_input_bytes, MAX_INPUT),
                "maxTotalInputBytes" => (&mut c.max_total_input_bytes, MAX_INPUT),
                "maxRecords" => (&mut c.max_records, MAX_RECORDS),
                "maxOutputBytes" => (&mut c.max_output_bytes, MAX_OUTPUT),
                "deadlineMs" => (&mut c.deadline_ms, 120_000),
                _ => return Err(Error::Config("unknown configuration field")),
            };
            let n = value
                .as_u64()
                .ok_or(Error::Config("limits must be positive integers"))?;
            if n == 0 || n > maximum {
                return Err(Error::Config("limit exceeds hard bounds"));
            }
            *target = n;
        }
        if c.max_input_bytes > c.max_total_input_bytes {
            return Err(Error::Config("maxInputBytes exceeds maxTotalInputBytes"));
        }
        Ok(c)
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("operation cancelled")]
    Cancelled,
    #[error("parser deadline exceeded")]
    Deadline,
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    #[error("invalid protocol: {0}")]
    Protocol(&'static str),
    #[error("bounded protocol queue overflow")]
    Queue,
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
    #[error("malformed admitted evidence: {0}")]
    Malformed(&'static str),
    #[error("unsafe staged input: {0}")]
    Unsafe(&'static str),
    #[error("I/O operation failed")]
    Io(#[from] std::io::Error),
    #[error("SQLite operation failed")]
    Sqlite(#[from] rusqlite::Error),
}
impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::Deadline => "DEADLINE",
            Self::Config(_) => "INVALID_CONFIG",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Queue => "QUEUE_OVERFLOW",
            Self::Limit(_) => "LIMIT_EXCEEDED",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::Unsafe(_) => "UNSAFE_INPUT",
            Self::Io(_) => "IO_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool {
        matches!(self, Self::Malformed(_) | Self::Io(_) | Self::Sqlite(_))
    }
}

#[derive(Clone)]
pub struct Guard {
    pub cancelled: Arc<AtomicBool>,
    pub deadline: Instant,
}
impl Guard {
    pub fn new(cancelled: Arc<AtomicBool>, ms: u64) -> Self {
        Self {
            cancelled,
            deadline: Instant::now() + Duration::from_millis(ms),
        }
    }
    pub fn check(&self) -> Result<(), Error> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(Error::Cancelled)
        } else if Instant::now() >= self.deadline {
            Err(Error::Deadline)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub sensitivity: &'static str,
    pub attributes: Map<String, Value>,
    pub provenance: Value,
}
#[derive(Debug, Default, Serialize)]
pub struct Stats {
    pub artifacts: u64,
    pub records_seen: u64,
    pub messages: u64,
    pub warnings: u64,
    pub bytes_read: u64,
}

pub trait Sink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), Error>;
    fn warning(&mut self, code: &str, message: &str) -> Result<(), Error>;
}

pub struct Context<'a> {
    pub service: Service,
    pub input: &'a Input,
    pub config: Config,
    pub guard: Guard,
    pub stats: Stats,
    pub sink: &'a mut dyn Sink,
}
impl Context<'_> {
    pub fn record(&mut self) -> Result<(), Error> {
        self.guard.check()?;
        self.stats.records_seen += 1;
        if self.stats.records_seen > self.config.max_records {
            return Err(Error::Limit("records"));
        }
        Ok(())
    }
    pub fn emit(
        &mut self,
        kind: &str,
        format: &str,
        locator: &str,
        mut fields: Map<String, Value>,
    ) -> Result<(), Error> {
        self.guard.check()?;
        if self.stats.artifacts >= 300_000 {
            return Err(Error::Limit("artifacts"));
        }
        if matches!(kind, "message" | "attachment")
            && matches!(self.service, Service::Slack | Service::Discord)
        {
            if let Some(directory) = self.input.export_directory() {
                directory.apply(&mut fields);
            }
        }
        for key in [
            "message_id",
            "conversation_id",
            "contact_id",
            "conversation_key",
        ] {
            if fields
                .get(key)
                .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
            {
                return Err(Error::Malformed("empty or nontext emitted identifier"));
            }
        }
        let (source, source_kind) = self.input.source_with_kind();
        fields.insert("schema_version".into(), json!("1"));
        fields.insert("service".into(), json!(self.service.key()));
        fields.insert("source_file".into(), json!(source));
        fields.insert("source_kind".into(), json!(source_kind));
        fields.insert("record_locator".into(), json!(locator));
        validate_tree(&Value::Object(fields.clone()), 0)?;
        let timestamp = normalized_time(&fields);
        self.sink.artifact(Artifact {
            artifact_type: format!("chat.{kind}"), category: "communications", sensitivity: "private", timestamp,
            attributes: fields,
            provenance: json!({"source":source,"sourceKind":source_kind,"parser":self.service.id(),"parserVersion":VERSION,"format":format,"locator":locator,"schemaVersion":"1"}),
        })?;
        self.stats.artifacts += 1;
        if kind == "message" {
            self.stats.messages += 1;
        }
        Ok(())
    }
    pub fn warn(&mut self, code: &str, message: &str) -> Result<(), Error> {
        self.guard.check()?;
        self.sink.warning(code, message)?;
        self.stats.warnings += 1;
        Ok(())
    }
    pub fn store(&mut self, state: &str, format: &str, reason: &str) -> Result<(), Error> {
        let mut fields = obj();
        put(&mut fields, "state", state);
        put(&mut fields, "format", format);
        put(&mut fields, "reason", reason);
        if state == "parsed" {
            fields.insert("message_count".into(), json!(self.stats.messages));
        }
        self.emit("store", format, "$store", fields)
    }
    pub fn attachment(
        &mut self,
        format: &str,
        locator: &str,
        message: Option<&str>,
        conversation: Option<&str>,
        reference: Option<&str>,
        name: Option<&str>,
        mime: Option<&str>,
    ) -> Result<(), Error> {
        self.record()?;
        let mut f = obj();
        if let Some(v) = message {
            put(&mut f, "message_id", v);
        }
        if let Some(v) = conversation {
            put(&mut f, "conversation_id", v);
        }
        if let Some(v) = name {
            put(&mut f, "name", v);
        }
        if let Some(v) = mime {
            put(&mut f, "mime_type", v);
        }
        let safe = reference.and_then(sanitize_reference);
        if let Some((value, kind)) = safe {
            put(&mut f, "reference", &value);
            put(&mut f, "reference_kind", kind);
        } else {
            put(&mut f, "reference_kind", "omitted_unsafe");
            self.warn(
                "UNSAFE_ATTACHMENT_REFERENCE",
                "Attachment reference omitted; it is not a recovered local file.",
            )?;
        }
        f.insert("recovered".into(), json!(false));
        self.emit("attachment", format, locator, f)
    }
}

pub fn obj() -> Map<String, Value> {
    Map::new()
}
pub fn put(o: &mut Map<String, Value>, k: &str, s: &str) {
    o.insert(k.into(), json!(s));
}
pub fn scalar(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
pub fn required(v: &Value, key: &str) -> Result<String, Error> {
    scalar(v.get(key))
        .filter(|s| !s.is_empty())
        .ok_or(Error::Malformed(
            "required identifier or text field missing",
        ))
}
pub fn copy(o: &mut Map<String, Value>, target: &str, v: Option<&Value>) {
    if let Some(s) = scalar(v) {
        put(o, target, &s);
    }
}
pub fn array(v: &Value) -> Result<&Vec<Value>, Error> {
    v.as_array().ok_or(Error::Malformed("expected array"))
}
pub fn strings(v: &Value) -> Result<Value, Error> {
    let values = array(v)?;
    if values.len() > MAX_RECORDS as usize {
        return Err(Error::Limit("identifier array elements"));
    }
    Ok(Value::Array(
        values
            .iter()
            .map(|x| {
                scalar(Some(x))
                    .filter(|s| !s.is_empty())
                    .map(Value::String)
                    .ok_or(Error::Malformed("expected nonempty identifier array"))
            })
            .collect::<Result<Vec<_>, _>>()?,
    ))
}

pub fn validate_tree(v: &Value, depth: usize) -> Result<(), Error> {
    if depth > 64 {
        return Err(Error::Limit("JSON depth"));
    }
    match v {
        Value::String(s) if s.len() > MAX_TEXT => {
            return Err(Error::Limit("string bytes (no truncation)"));
        }
        Value::Array(a) => {
            for x in a {
                validate_tree(x, depth + 1)?;
            }
        }
        Value::Object(o) => {
            for (k, x) in o {
                if k.len() > MAX_TEXT {
                    return Err(Error::Limit("key bytes"));
                }
                validate_tree(x, depth + 1)?;
            }
        }
        _ => (),
    }
    Ok(())
}

// References are descriptive only. Never pass this return value to a filesystem or HTTP API.
pub fn sanitize_reference(s: &str) -> Option<(String, &'static str)> {
    if s.is_empty() || s.len() > MAX_TEXT || s.chars().any(char::is_control) {
        return None;
    }
    if s.starts_with("https://") || s.starts_with("http://") {
        let mut url = url::Url::parse(s).ok()?;
        if url.host_str().is_none() {
            return None;
        }
        url.set_username("").ok()?;
        url.set_password(None).ok()?;
        url.set_query(None);
        url.set_fragment(None);
        return Some((url.to_string(), "remote_link"));
    }
    if s.contains(':') || s.starts_with(['/', '\\']) || s.contains(['?', '#']) {
        return None;
    }
    // Reject percent-encoded separators/dot segments, Windows separators, and traversal.
    let normalized = s.replace('\\', "/");
    if normalized
        .split('/')
        .any(|p| p.is_empty() || p == "." || p == "..")
        || normalized.contains('%')
    {
        return None;
    }
    Some((normalized, "relative_path"))
}
fn normalized_time(f: &Map<String, Value>) -> Option<String> {
    let s = f.get("timestamp_raw")?.as_str()?;
    let fmt = f.get("timestamp_format")?.as_str()?;
    let dt = match fmt {
        "rfc3339" => chrono::DateTime::parse_from_rfc3339(s)
            .ok()?
            .with_timezone(&chrono::Utc),
        "unix_milliseconds" => chrono::DateTime::from_timestamp_millis(s.parse().ok()?)?,
        "unix_seconds" | "unix_decimal_seconds" => {
            let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
            if !fraction.bytes().all(|b| b.is_ascii_digit()) || fraction.len() > 9 {
                return None;
            }
            let nanos = if fraction.is_empty() {
                0
            } else {
                format!("{fraction:0<9}").parse().ok()?
            };
            chrono::DateTime::from_timestamp(whole.parse().ok()?, nanos)?
        }
        _ => return None,
    };
    Some(dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
}
