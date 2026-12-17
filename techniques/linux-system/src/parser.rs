use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value, json};

use crate::model::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning, provenance, source_name,
};

pub trait ArtifactSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        input_id: &str,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<(String, Artifact)>,
    pub warnings: Vec<(String, Warning)>,
    pub progress: Vec<(String, u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push((input_id.to_owned(), artifact));
        Ok(())
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push((input_id.to_owned(), warning));
        Ok(())
    }

    fn progress(
        &mut self,
        input_id: &str,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress
            .push((input_id.to_owned(), completed, total, message.to_owned()));
        Ok(())
    }
}

pub struct Emitter<'a> {
    pub config: ParseConfig,
    pub cancelled: Arc<AtomicBool>,
    sink: &'a mut dyn ArtifactSink,
    total_artifacts: u64,
}

impl<'a> Emitter<'a> {
    pub fn new(
        config: ParseConfig,
        cancelled: Arc<AtomicBool>,
        sink: &'a mut dyn ArtifactSink,
    ) -> Self {
        Self {
            config,
            cancelled,
            sink,
            total_artifacts: 0,
        }
    }

    pub fn check_cancelled(&self) -> Result<(), PluginError> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(PluginError::Cancelled)
        } else {
            Ok(())
        }
    }

    pub fn artifact(
        &mut self,
        input: &InputMessage,
        artifact: Artifact,
        stats: &mut ParseStats,
    ) -> Result<(), PluginError> {
        self.check_cancelled()?;
        if self.total_artifacts >= self.config.max_artifacts {
            return Err(PluginError::ArtifactLimit(self.config.max_artifacts));
        }
        let artifact_type = artifact.artifact_type.clone();
        self.sink.artifact(&input.input_id, artifact)?;
        self.total_artifacts += 1;
        stats.record(&artifact_type);
        if self.total_artifacts % self.config.progress_interval == 0 {
            self.sink.progress(
                &input.input_id,
                self.total_artifacts,
                Some(self.config.max_artifacts),
                "normalizing Linux evidence",
            )?;
        }
        Ok(())
    }

    pub fn warning(
        &mut self,
        input: &InputMessage,
        code: &str,
        message: impl Into<String>,
        stats: &mut ParseStats,
    ) -> Result<(), PluginError> {
        self.sink.warning(
            &input.input_id,
            Warning {
                code: code.into(),
                message: message.into(),
            },
        )?;
        stats.warnings += 1;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct LineRecord {
    pub number: u64,
    pub offset: u64,
    pub byte_length: u64,
    pub text: String,
}

pub struct BoundedLineReader {
    reader: BufReader<File>,
    line: Vec<u8>,
    number: u64,
    offset: u64,
    total_read: u64,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
}

const READER_BUFFER_CAPACITY: usize = 64 * 1024;
const MAX_RETAINED_LINE_CAPACITY: usize = 64 * 1024;

impl BoundedLineReader {
    pub fn open(
        input: &InputMessage,
        config: ParseConfig,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self, PluginError> {
        validate_regular_file(input, config)?;
        Ok(Self {
            reader: BufReader::with_capacity(
                READER_BUFFER_CAPACITY,
                File::open(&input.staged_path)?,
            ),
            line: Vec::with_capacity(1024),
            number: 0,
            offset: 0,
            total_read: 0,
            config,
            cancelled,
        })
    }

    pub fn next_line(&mut self) -> Result<Option<LineRecord>, PluginError> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        if self.line.capacity() > MAX_RETAINED_LINE_CAPACITY {
            self.line = Vec::with_capacity(MAX_RETAINED_LINE_CAPACITY);
        } else {
            self.line.clear();
        }
        let count = self.reader.read_until(b'\n', &mut self.line)?;
        if count == 0 {
            return Ok(None);
        }
        self.total_read = self.total_read.saturating_add(count as u64);
        if self.total_read > self.config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: self.total_read,
                limit: self.config.max_input_bytes,
            });
        }
        if self.line.len() > self.config.max_text_bytes {
            return Err(PluginError::Malformed(format!(
                "line {} exceeds the configured text limit",
                self.number + 1
            )));
        }
        self.number += 1;
        let offset = self.offset;
        self.offset = self.offset.saturating_add(count as u64);
        let mut end = self.line.len();
        while end > 0 && matches!(self.line[end - 1], b'\r' | b'\n') {
            end -= 1;
        }
        let text = match std::str::from_utf8(&self.line[..end]) {
            Ok(valid) => valid.to_owned(),
            Err(_) => String::from_utf8_lossy(&self.line[..end]).into_owned(),
        };
        Ok(Some(LineRecord {
            number: self.number,
            offset,
            byte_length: count as u64,
            text,
        }))
    }

    pub fn bytes_read(&self) -> u64 {
        self.total_read
    }
}

pub fn validate_regular_file(
    input: &InputMessage,
    config: ParseConfig,
) -> Result<u64, PluginError> {
    let metadata = std::fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(format!(
            "staged input {} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    Ok(metadata.len())
}

pub fn read_text_bounded(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
) -> Result<String, PluginError> {
    let size = validate_regular_file(input, config)?;
    if size > config.max_text_bytes as u64 {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_text_bytes as u64,
        });
    }
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let mut bytes = Vec::with_capacity(size as usize);
    File::open(&input.staged_path)?
        .take(config.max_text_bytes as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > config.max_text_bytes {
        return Err(PluginError::InputTooLarge {
            actual: bytes.len() as u64,
            limit: config.max_text_bytes as u64,
        });
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn base_attributes(artifact_type: &str, input: &InputMessage) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), json!(artifact_type));
    attributes.insert("platform".into(), json!("linux"));
    attributes.insert("evidence_path".into(), json!(source_name(input)));
    attributes
}

pub fn line_provenance(line: &LineRecord, source_field: &str) -> Value {
    json!({
        "coordinateSpace": "source",
        "sourceField": source_field,
        "lineNumber": line.number.to_string(),
        "byteOffset": line.offset.to_string(),
        "byteLength": line.byte_length.to_string()
    })
}

pub fn artifact_for_line(
    input: &InputMessage,
    artifact_type: &str,
    format: &str,
    line: &LineRecord,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    sensitivity: &str,
) -> Artifact {
    Artifact {
        artifact_type: artifact_type.into(),
        category: if artifact_type.starts_with("analysis.") {
            "analysis".into()
        } else {
            "data".into()
        },
        timestamp,
        attributes,
        provenance: provenance(
            input,
            format,
            format!("line:{}", line.number),
            Some(line.offset),
            Some(line.byte_length),
        ),
        sensitivity: sensitivity.into(),
    }
}

pub fn artifact_for_file(
    input: &InputMessage,
    artifact_type: &str,
    format: &str,
    locator: impl Into<String>,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    sensitivity: &str,
) -> Artifact {
    Artifact {
        artifact_type: artifact_type.into(),
        category: if artifact_type.starts_with("analysis.") {
            "analysis".into()
        } else {
            "data".into()
        },
        timestamp,
        attributes,
        provenance: provenance(input, format, locator, None, None),
        sensitivity: sensitivity.into(),
    }
}

#[derive(Debug, Clone)]
pub struct IniEntry {
    pub section: String,
    pub key: String,
    pub value: String,
    pub line: LineRecord,
}

pub fn parse_ini(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
) -> Result<(Vec<IniEntry>, u64), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let mut section = String::new();
    let mut entries = Vec::new();
    while let Some(line) = reader.next_line()? {
        let text = line.text.trim();
        if text.is_empty() || text.starts_with('#') || text.starts_with(';') {
            continue;
        }
        if text.starts_with('[') && text.ends_with(']') {
            section = text[1..text.len() - 1].trim().to_owned();
            continue;
        }
        if let Some((key, value)) = text.split_once('=') {
            entries.push(IniEntry {
                section: section.clone(),
                key: key.trim().to_owned(),
                value: value.trim().to_owned(),
                line,
            });
        }
    }
    Ok((entries, reader.bytes_read()))
}

pub fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    let first = n[0];
    let first_upper = first.to_ascii_uppercase();
    let mut i = 0;
    let limit = h.len() - n.len();
    while i <= limit {
        let b = h[i];
        if (b == first || b == first_upper) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
        i += 1;
    }
    false
}

pub fn starts_with_ascii_ignore_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|slice| slice.eq_ignore_ascii_case(prefix.as_bytes()))
}

pub fn redact_command(command: &str) -> (String, bool) {
    let sensitive = [
        "password",
        "passwd",
        "token",
        "secret",
        "api_key",
        "api-key",
        "apikey",
        "authorization",
        "bearer ",
        "private_key",
        "private-key",
        "aws_access_key",
        "client_secret",
        "begin private key",
        "psk=",
        "--password",
        "-p=",
    ]
    .iter()
    .any(|needle| contains_ascii_ignore_case(command, needle));
    if sensitive {
        (
            "[REDACTED: command contained credential-like material]".into(),
            true,
        )
    } else {
        (command.trim().to_owned(), false)
    }
}

pub fn command_path(command: &str) -> Option<String> {
    let mut tokens = shell_tokens(command);
    if tokens.is_empty() {
        return None;
    }
    while matches!(
        tokens.first().map(String::as_str),
        Some("env" | "command" | "exec" | "nohup")
    ) {
        tokens.remove(0);
        while tokens
            .first()
            .is_some_and(|value| value.contains('=') && !value.starts_with('/'))
        {
            tokens.remove(0);
        }
    }
    let first = tokens.first()?.trim_start_matches('-');
    let interpreters = [
        "sh",
        "bash",
        "dash",
        "zsh",
        "fish",
        "python",
        "python3",
        "perl",
        "ruby",
        "node",
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/env",
        "/usr/bin/python",
        "/usr/bin/python3",
        "/usr/bin/perl",
        "/usr/bin/ruby",
        "/usr/bin/node",
    ];
    if interpreters.contains(&first) || first.ends_with("/env") {
        return tokens
            .iter()
            .skip(1)
            .find(|token| !token.starts_with('-') && token.starts_with('/'))
            .cloned();
    }
    first.starts_with('/').then(|| first.to_owned())
}

fn shell_tokens(command: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for ch in command.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else if matches!(ch, ';' | '|' | '&') {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            break;
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub fn unusual_startup_reason(path: &str) -> Option<&'static str> {
    if starts_with_ascii_ignore_case(path, "/tmp/")
        || starts_with_ascii_ignore_case(path, "/var/tmp/")
        || starts_with_ascii_ignore_case(path, "/dev/shm/")
    {
        Some("temporary-or-memory-backed-location")
    } else if contains_ascii_ignore_case(path, "/downloads/")
        || contains_ascii_ignore_case(path, "/desktop/")
    {
        Some("user-download-or-desktop-location")
    } else if starts_with_ascii_ignore_case(path, "/mnt/")
        || starts_with_ascii_ignore_case(path, "/media/")
    {
        Some("removable-or-mounted-location")
    } else if starts_with_ascii_ignore_case(path, "/run/user/") {
        Some("per-user-runtime-location")
    } else if starts_with_ascii_ignore_case(path, "/home/")
        && path
            .split('/')
            .any(|part| part.starts_with('.') && part.len() > 1)
    {
        Some("hidden-user-location")
    } else {
        None
    }
}

pub fn emit_unusual_startup(
    input: &InputMessage,
    source_kind: &str,
    entry_name: &str,
    command: &str,
    line: Option<&LineRecord>,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let Some(path) = command_path(command) else {
        return Ok(());
    };
    let Some(reason) = unusual_startup_reason(&path) else {
        return Ok(());
    };
    let mut attributes = base_attributes("analysis.unusual_startup_location", input);
    attributes.insert("entry_name".into(), json!(entry_name));
    attributes.insert("source_kind".into(), json!(source_kind));
    attributes.insert("target_path".into(), json!(path));
    attributes.insert("reason_code".into(), json!(reason));
    attributes.insert("assessment".into(), json!("location-only-review-signal"));
    attributes.insert("maliciousness_asserted".into(), json!(false));
    attributes.insert(
        "explanation".into(),
        json!("The startup target uses a location that is uncommon for stable system startup. This is neutral review evidence, not a maliciousness determination."),
    );
    let artifact = if let Some(line) = line {
        attributes.insert(
            "field_provenance".into(),
            json!({"command": line_provenance(line, "command")}),
        );
        artifact_for_line(
            input,
            "analysis.unusual_startup_location",
            source_kind,
            line,
            None,
            attributes,
            "private",
        )
    } else {
        artifact_for_file(
            input,
            "analysis.unusual_startup_location",
            source_kind,
            entry_name,
            None,
            attributes,
            "private",
        )
    };
    emitter.artifact(input, artifact, stats)
}
