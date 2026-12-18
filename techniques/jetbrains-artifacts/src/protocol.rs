//! Martyrdom `martyrdom.plugin/v1` JSONL stdin/stdout protocol implementation.

use std::{
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Warning,
    model::{MAX_INBOUND_FRAME_BYTES, MAX_OUTPUT_BYTES, PROTOCOL},
    parse_input,
};

const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities {
    recent_projects_xml: bool,
    recent_solutions_xml: bool,
    data_sources_xml: bool,
    local_history_storage: bool,
}

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
    capabilities: ReadyCapabilities,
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
struct CompleteFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: &'a ParseStats,
}

#[derive(Serialize)]
struct ErrorStats {
    artifacts: u64,
    warnings: u64,
    cancelled: bool,
}

#[derive(Serialize)]
struct CompleteErrorFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: ErrorStats,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    artifact: Artifact,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    code: String,
    message: String,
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
        metadata: Map<String, Value>,
    },
    Cancel,
    Finish,
}

enum Inbound {
    Command(Command),
    Invalid(String),
    End,
}

/// Runs the `martyrdom.plugin/v1` JSONL loop over arbitrary reader/writer streams using the
/// manifest's 32 MiB output ceiling.
pub fn run_protocol<R: Read + Send + 'static, W: Write>(
    reader: R,
    writer: W,
) -> Result<(), PluginError> {
    run_protocol_with_limit(reader, writer, MAX_OUTPUT_BYTES)
}

/// Runs the JSONL protocol loop with a caller-specified output byte limit (never exceeding
/// `MAX_OUTPUT_BYTES`).
pub fn run_protocol_with_limit<R: Read + Send + 'static, W: Write>(
    reader: R,
    writer: W,
    requested_limit: u64,
) -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("jetbrains-protocol-reader".into())
        .spawn(move || read_commands(BufReader::new(reader), sender, reader_cancelled))
        .map_err(PluginError::Io)?;

    let mut output = ProtocolOutput::new(
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, writer),
        requested_limit.min(MAX_OUTPUT_BYTES),
    );
    let mut config = None;

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config: requested,
            }) => {
                if protocol != PROTOCOL {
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
                match ParseConfig::from_json(&requested) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        output.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: ReadyCapabilities {
                                recent_projects_xml: true,
                                recent_solutions_xml: true,
                                data_sources_xml: true,
                                local_history_storage: true,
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
                let Some(active_config) = config.clone() else {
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
                let (result, artifacts, warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result = parse_input(&input, active_config, cancelled.clone(), &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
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
                        output.control(&CompleteErrorFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: ErrorStats {
                                artifacts,
                                warnings,
                                cancelled: matches!(error, PluginError::Cancelled),
                            },
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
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

fn read_commands<R: BufRead>(
    mut reader: R,
    sender: mpsc::Sender<Inbound>,
    cancelled: Arc<AtomicBool>,
) {
    loop {
        let line = match read_bounded_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(message) => {
                let _ = sender.send(Inbound::Invalid(message));
                return;
            }
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<Command>(&line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                if sender.send(Inbound::Command(Command::Cancel)).is_err() {
                    return;
                }
            }
            Ok(command) => {
                let finish = matches!(command, Command::Finish);
                if sender.send(Inbound::Command(command)).is_err() || finish {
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

fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, String> {
    let mut line = Vec::new();
    loop {
        let buffer = reader
            .fill_buf()
            .map_err(|error| format!("stdin read failed: {error}"))?;
        if buffer.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        let take = buffer
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(buffer.len(), |index| index + 1);
        if line.len().saturating_add(take) > MAX_INBOUND_FRAME_BYTES {
            return Err(format!(
                "inbound protocol frame exceeds {MAX_INBOUND_FRAME_BYTES} bytes"
            ));
        }
        let ends_line = buffer[take - 1] == b'\n';
        line.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if ends_line {
            return Ok(Some(line));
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
    warnings: u64,
}

impl<'a, W> ProtocolSink<'a, W> {
    fn new(input_id: &'a str, output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            input_id,
            output,
            artifacts: 0,
            warnings: 0,
        }
    }
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.output.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&WarningFrame {
            kind: "warning",
            input_id: self.input_id,
            code: warning.code,
            message: warning.message,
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
