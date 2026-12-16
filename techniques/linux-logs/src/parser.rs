use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use flate2::read::GzDecoder;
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

#[derive(Debug, Clone)]
pub struct LineRecord {
    pub number: u64,
    pub offset: u64,
    pub byte_length: u64,
    pub text: String,
}
pub struct BoundedLineReader {
    reader: BufReader<Box<dyn Read>>,
    line: Vec<u8>,
    number: u64,
    offset: u64,
    total_read: u64,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
}
impl BoundedLineReader {
    pub fn open(
        input: &InputMessage,
        config: ParseConfig,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self, PluginError> {
        validate_regular_file(input, config)?;
        let file = File::open(&input.staged_path)?;
        let gzip = crate::model::input_basename(input)
            .to_ascii_lowercase()
            .ends_with(".gz")
            || {
                let mut h = [0u8; 2];
                use std::io::Read as _;
                let mut f = &file;
                f.read_exact(&mut h).is_ok() && h == [0x1f, 0x8b]
            };
        let file = File::open(&input.staged_path)?;
        let reader: Box<dyn Read> = if gzip {
            Box::new(GzDecoder::new(file))
        } else {
            Box::new(file)
        };
        Ok(Self {
            reader: BufReader::new(reader),
            line: Vec::new(),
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
        self.line.clear();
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
        let text = String::from_utf8_lossy(&self.line)
            .trim_end_matches(['\r', '\n'])
            .to_owned();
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
pub fn base_attributes(t: &str, input: &InputMessage) -> Map<String, Value> {
    let mut a = Map::new();
    a.insert("semantic_type".into(), json!(t));
    a.insert("platform".into(), json!("linux"));
    a.insert("evidence_path".into(), json!(source_name(input)));
    a
}
pub fn line_provenance(l: &LineRecord, field: &str) -> Value {
    json!({"coordinateSpace":"decoded-stream","sourceField":field,"lineNumber":l.number.to_string(),"byteOffset":l.offset.to_string(),"byteLength":l.byte_length.to_string()})
}
pub fn artifact_for_line(
    input: &InputMessage,
    t: &str,
    format: &str,
    l: &LineRecord,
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
        provenance: provenance(
            input,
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
        provenance: provenance(input, format, locator, None, None),
        sensitivity: sensitivity.into(),
    }
}
pub fn artifact_for_region(
    input: &InputMessage,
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
        provenance: provenance(input, format, locator, Some(offset), Some(length)),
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
