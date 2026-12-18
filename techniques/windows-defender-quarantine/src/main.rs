#![forbid(unsafe_code)]

use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_windows_defender_quarantine::{
    Artifact, DerivedFile, InputMessage, MAX_PROTOCOL_OUTPUT_BYTES, PLUGIN_VERSION, ParseStats,
    PluginError, QuarantineConfig, QuarantineSink, Warning, parse_input,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_INBOUND_LINE_BYTES: usize = 2 * 1024 * 1024;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct Capabilities {
    derived_file: bool,
    metadata_only: bool,
    controlled_output_config: &'static str,
    sample_extraction_opt_in_config: &'static str,
    formats: &'static [&'static str],
}

#[derive(Serialize)]
struct ReadyFrame {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'static str,
    capabilities: Capabilities,
}

#[derive(Serialize)]
struct ErrorFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_id: Option<&'a str>,
    code: &'a str,
    message: &'a str,
    recoverable: bool,
}

#[derive(Serialize)]
struct CompleteFrame<'a, S: Serialize> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: S,
}

#[derive(Serialize)]
struct ErrorCompleteStats {
    artifacts: u64,
    derived_files: u64,
    warnings: u64,
    cancelled: bool,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    artifact: &'a Artifact,
}

#[derive(Serialize)]
struct DerivedFileFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    path: &'a PathBuf,
    relative_path: &'a str,
    name: &'a str,
    relationship: &'static str,
    mime_type: &'static str,
    sensitivity: &'static str,
    parent_container: &'a str,
    size: u64,
    sha256: &'a str,
    source_offset: u64,
    source_length: u64,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
struct ProgressFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    completed: u64,
    total: Option<u64>,
    message: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        #[allow(dead_code)]
        run_id: String,
        #[serde(default)]
        config: Value,
    },
    Input {
        input_id: String,
        #[serde(default)]
        object_id: Option<Value>,
        staged_path: PathBuf,
        #[serde(default)]
        companions: Vec<PathBuf>,
        #[serde(default)]
        metadata: serde_json::Map<String, Value>,
    },
    Cancel,
    Finish,
}

enum Inbound {
    Command(Command),
    Invalid(String),
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-windows-defender-quarantine: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("defender-quarantine-reader".into())
        .spawn(move || read_commands(sender, reader_cancelled))
        .map_err(PluginError::Io)?;

    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
        MAX_PROTOCOL_OUTPUT_BYTES,
    );
    let mut config: Option<QuarantineConfig> = None;

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config: requested,
            }) => {
                if protocol != PROTOCOL {
                    config = None;
                    let message = format!("unsupported protocol {protocol:?}");
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: &message,
                        recoverable: false,
                    })?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match QuarantineConfig::from_json(&requested) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        output.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: Capabilities {
                                derived_file: true,
                                metadata_only: true,
                                controlled_output_config: "outputDirectory",
                                sample_extraction_opt_in_config: "extractQuarantinedSample",
                                formats: &[
                                    "defender_quarantine_entry",
                                    "defender_quarantine_resource_data",
                                ],
                            },
                        })?;
                    }
                    Err(error) => {
                        config = None;
                        let message = error.to_string();
                        output.control(&ErrorFrame {
                            kind: "error",
                            input_id: None,
                            code: error.code(),
                            message: &message,
                            recoverable: false,
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                object_id,
                staged_path,
                companions,
                metadata,
            }) => {
                let Some(active_config) = config.as_ref() else {
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "PROTOCOL_ERROR",
                        message: "a valid start message must precede input",
                        recoverable: false,
                    })?;
                    continue;
                };
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let (result, artifacts, derived_files, warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result = parse_input(&input, active_config, cancelled.clone(), &mut sink);
                    (result, sink.artifacts, sink.derived_files, sink.warnings)
                };
                match result {
                    Ok(stats) => output.control(&CompleteFrame::<ParseStats> {
                        kind: "complete",
                        input_id: &input_id,
                        stats,
                    })?,
                    Err(error) => {
                        let message = error.to_string();
                        output.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: error.code(),
                            message: &message,
                            recoverable: error.recoverable(),
                        })?;
                        output.control(&CompleteFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: ErrorCompleteStats {
                                artifacts,
                                derived_files,
                                warnings,
                                cancelled: matches!(error, PluginError::Cancelled),
                            },
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => output.control(&ErrorFrame {
                kind: "error",
                input_id: None,
                code: "PROTOCOL_ERROR",
                message: &message,
                recoverable: false,
            })?,
        }
    }

    output.flush()
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let bytes = match read_bounded_line(&mut reader, &mut raw, MAX_INBOUND_LINE_BYTES) {
            Ok(Some(n)) => n,
            Ok(None) => {
                if sender
                    .send(Inbound::Invalid(
                        "inbound protocol line exceeded maximum allowed size".into(),
                    ))
                    .is_err()
                {
                    return;
                }
                continue;
            }
            Err(error) => {
                let _ = sender.send(Inbound::Invalid(format!("stdin read failed: {error}")));
                return;
            }
        };
        if bytes == 0 {
            break;
        }
        let line = match std::str::from_utf8(&raw) {
            Ok(text) => text.trim(),
            Err(error) => {
                if sender
                    .send(Inbound::Invalid(format!("invalid UTF-8 command: {error}")))
                    .is_err()
                {
                    return;
                }
                continue;
            }
        };
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Command>(line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = sender.send(Inbound::Command(Command::Cancel));
            }
            Ok(command) => {
                if sender.send(Inbound::Command(command)).is_err() {
                    return;
                }
            }
            Err(error) => {
                if sender.send(Inbound::Invalid(error.to_string())).is_err() {
                    return;
                }
            }
        }
    }
    let _ = sender.send(Inbound::End);
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<Option<usize>> {
    let mut total = 0usize;
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if oversized { None } else { Some(total) });
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.map(|pos| pos + 1).unwrap_or(available.len());
        if !oversized {
            if total.saturating_add(take) > max_bytes {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&available[..take]);
                total += take;
            }
        }
        reader.consume(take);
        if newline.is_some() {
            return Ok(if oversized { None } else { Some(total) });
        }
    }
}

struct ProtocolOutput<W> {
    writer: W,
    encoded: Vec<u8>,
    written: u64,
    limit: u64,
}

impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W, limit: u64) -> Self {
        Self {
            writer,
            encoded: Vec::with_capacity(4096),
            written: 0,
            limit,
        }
    }

    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) -> Result<(), PluginError> {
        self.encoded.clear();
        serde_json::to_writer(&mut self.encoded, value)?;
        self.encoded.push(b'\n');
        let next = self
            .written
            .checked_add(self.encoded.len() as u64)
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(&self.encoded)?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        Ok(())
    }

    fn frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, false)
    }

    fn control<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, true)
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}

struct ProtocolSink<'a, W> {
    input_id: &'a str,
    output: &'a mut ProtocolOutput<W>,
    artifacts: u64,
    derived_files: u64,
    warnings: u64,
}

impl<'a, W: Write> ProtocolSink<'a, W> {
    fn new(input_id: &'a str, output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            input_id,
            output,
            artifacts: 0,
            derived_files: 0,
            warnings: 0,
        }
    }
}

impl<W: Write> QuarantineSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.output.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact: &artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.output.frame(&DerivedFileFrame {
            kind: "derived_file",
            input_id: self.input_id,
            path: &file.path,
            relative_path: &file.relative_path,
            name: &file.name,
            relationship: file.relationship,
            mime_type: file.mime_type,
            sensitivity: file.sensitivity,
            parent_container: &file.parent_container,
            size: file.size,
            sha256: &file.sha256,
            source_offset: file.source_offset,
            source_length: file.source_length,
        })?;
        self.derived_files += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&WarningFrame {
            kind: "warning",
            input_id: self.input_id,
            code: &warning.code,
            message: &warning.message,
        })?;
        self.warnings += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.control(&ProgressFrame {
            kind: "progress",
            input_id: self.input_id,
            completed,
            total,
            message,
        })
    }
}
