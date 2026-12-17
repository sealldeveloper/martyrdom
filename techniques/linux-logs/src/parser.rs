use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use flate2::read::GzDecoder;
use serde_json::{Map, Value, json};

use crate::model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};

const READER_BUFFER_CAPACITY: usize = 64 * 1024;
const MAX_RETAINED_LINE_CAPACITY: usize = 64 * 1024;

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
    fn artifact(&mut self, id: &str, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push((id.into(), a));
        Ok(())
    }
    fn warning(&mut self, id: &str, w: Warning) -> Result<(), PluginError> {
        self.warnings.push((id.into(), w));
        Ok(())
    }
    fn progress(&mut self, id: &str, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError> {
        self.progress.push((id.into(), c, t, m.into()));
        Ok(())
    }
}

pub struct Emitter<'a> {
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &'a mut dyn ArtifactSink,
    total_artifacts: u64,
    total_records: u64,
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
            total_records: 0,
        }
    }
    pub fn check_cancelled(&self) -> Result<(), PluginError> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(PluginError::Cancelled)
        } else {
            Ok(())
        }
    }
    pub fn seen_record(&mut self, stats: &mut ParseStats) -> Result<(), PluginError> {
        self.check_cancelled()?;
        if self.total_records >= self.config.max_records {
            return Err(PluginError::RecordLimit(self.config.max_records));
        }
        self.total_records += 1;
        stats.records_seen += 1;
        Ok(())
    }
    pub fn artifact(
        &mut self,
        input: &InputMessage,
        a: Artifact,
        stats: &mut ParseStats,
    ) -> Result<(), PluginError> {
        self.check_cancelled()?;
        if self.total_artifacts >= self.config.max_artifacts {
            return Err(PluginError::ArtifactLimit(self.config.max_artifacts));
        }
        let t = a.artifact_type.clone();
        self.sink.artifact(&input.input_id, a)?;
        self.total_artifacts += 1;
        stats.record(&t);
        if self.total_artifacts % self.config.progress_interval == 0 {
            self.sink.progress(
                &input.input_id,
                self.total_artifacts,
                Some(self.config.max_artifacts),
                "normalizing Linux log evidence",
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

#[derive(Debug, Clone, Copy)]
pub struct LineRecord<'a> {
    pub number: u64,
    pub offset: u64,
    pub byte_length: u64,
    pub text: &'a str,
}
pub struct BoundedLineReader {
    reader: BufReader<Box<dyn Read>>,
    line: Vec<u8>,
    text: String,
    number: u64,
    offset: u64,
    total_read: u64,
    input_bytes: u64,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
}
impl BoundedLineReader {
    pub fn open(
        input: &InputMessage,
        config: ParseConfig,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self, PluginError> {
        let input_bytes = validate_regular_file(input, config)?;
        let mut file = File::open(&input.staged_path)?;
        let gzip = crate::model::input_basename(input)
            .to_ascii_lowercase()
            .ends_with(".gz")
            || {
                let mut h = [0u8; 2];
                let is_gz = file.read_exact(&mut h).is_ok() && h == [0x1f, 0x8b];
                file.seek(SeekFrom::Start(0))?;
                is_gz
            };
        let reader: Box<dyn Read> = if gzip {
            Box::new(GzDecoder::new(file))
        } else {
            Box::new(file)
        };
        Ok(Self {
            reader: BufReader::with_capacity(READER_BUFFER_CAPACITY, reader),
            line: Vec::with_capacity(1024),
            text: String::new(),
            number: 0,
            offset: 0,
            total_read: 0,
            input_bytes,
            config,
            cancelled,
        })
    }
    pub fn next_line(&mut self) -> Result<Option<LineRecord<'_>>, PluginError> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        if self.line.capacity() > MAX_RETAINED_LINE_CAPACITY {
            self.line = Vec::with_capacity(MAX_RETAINED_LINE_CAPACITY);
        } else {
            self.line.clear();
        }
        if self.text.capacity() > MAX_RETAINED_LINE_CAPACITY {
            self.text = String::new();
        } else {
            self.text.clear();
        }
        let n = self.reader.read_until(b'\n', &mut self.line)?;
        if n == 0 {
            return Ok(None);
        }
        self.total_read = self.total_read.saturating_add(n as u64);
        if self.total_read > self.config.max_decoded_bytes {
            return Err(PluginError::DecodedTooLarge {
                actual: self.total_read,
                limit: self.config.max_decoded_bytes,
            });
        }
        if self.line.len() > self.config.max_text_bytes {
            return Err(PluginError::TextTooLarge {
                actual: self.line.len(),
                limit: self.config.max_text_bytes,
            });
        }
        self.number += 1;
        let offset = self.offset;
        self.offset += n as u64;
        let mut end = self.line.len();
        while end > 0 && matches!(self.line[end - 1], b'\r' | b'\n') {
            end -= 1;
        }
        let text = match std::str::from_utf8(&self.line[..end]) {
            Ok(valid) => valid,
            Err(_) => {
                self.text
                    .push_str(String::from_utf8_lossy(&self.line[..end]).as_ref());
                self.text.as_str()
            }
        };
        Ok(Some(LineRecord {
            number: self.number,
            offset,
            byte_length: n as u64,
            text,
        }))
    }
    pub fn decoded_bytes(&self) -> u64 {
        self.total_read
    }
    pub fn input_bytes(&self) -> u64 {
        self.input_bytes
    }
}

pub fn validate_regular_file(
    input: &InputMessage,
    config: ParseConfig,
) -> Result<u64, PluginError> {
    let m = std::fs::symlink_metadata(&input.staged_path)?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(PluginError::Malformed(format!(
            "staged input {} is not a regular file",
            input.staged_path.display()
        )));
    }
    if m.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: m.len(),
            limit: config.max_input_bytes,
        });
    }
    Ok(m.len())
}
pub fn base_attributes(t: &str, source: &str) -> Map<String, Value> {
    let mut a = Map::new();
    a.insert("semantic_type".into(), json!(t));
    a.insert("platform".into(), json!("linux"));
    a.insert("evidence_path".into(), json!(source));
    a
}
pub fn line_provenance(l: &LineRecord<'_>, field: &str) -> Value {
    json!({"coordinateSpace":"decoded-stream","sourceField":field,"lineNumber":l.number.to_string(),"byteOffset":l.offset.to_string(),"byteLength":l.byte_length.to_string()})
}
fn provenance_with_source(
    i: &InputMessage,
    source: &str,
    format: &str,
    locator: impl Into<String>,
    off: Option<u64>,
    len: Option<u64>,
) -> Provenance {
    Provenance {
        source: source.to_owned(),
        source_object_id: i.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: format.into(),
        locator: locator.into(),
        schema_version: "1".into(),
        byte_offset: off,
        byte_length: len,
    }
}
pub fn artifact_for_line(
    input: &InputMessage,
    source: &str,
    t: &str,
    format: &str,
    l: &LineRecord<'_>,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    sensitivity: &str,
) -> Artifact {
    Artifact {
        artifact_type: t.into(),
        category: if t.starts_with("analysis.") {
            "analysis".into()
        } else {
            "data".into()
        },
        timestamp,
        attributes,
        provenance: provenance_with_source(
            input,
            source,
            format,
            format!("decoded-line:{}", l.number),
            Some(l.offset),
            Some(l.byte_length),
        ),
        sensitivity: sensitivity.into(),
    }
}
pub fn artifact_for_file(
    input: &InputMessage,
    source: &str,
    t: &str,
    format: &str,
    locator: impl Into<String>,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    sensitivity: &str,
) -> Artifact {
    Artifact {
        artifact_type: t.into(),
        category: if t.starts_with("analysis.") {
            "analysis".into()
        } else {
            "data".into()
        },
        timestamp,
        attributes,
        provenance: provenance_with_source(input, source, format, locator, None, None),
        sensitivity: sensitivity.into(),
    }
}
pub fn artifact_for_region(
    input: &InputMessage,
    source: &str,
    t: &str,
    format: &str,
    locator: impl Into<String>,
    offset: u64,
    length: u64,
    timestamp: Option<String>,
    attributes: Map<String, Value>,
    sensitivity: &str,
) -> Artifact {
    Artifact {
        artifact_type: t.into(),
        category: if t.starts_with("analysis.") {
            "analysis".into()
        } else {
            "data".into()
        },
        timestamp,
        attributes,
        provenance: provenance_with_source(
            input,
            source,
            format,
            locator,
            Some(offset),
            Some(length),
        ),
        sensitivity: sensitivity.into(),
    }
}
pub fn capped(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.into();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1
    }
    format!("{}…", &value[..end])
}
