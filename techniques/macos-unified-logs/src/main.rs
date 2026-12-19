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

use martyrdom_macos_unified_logs::{
    Artifact, ArtifactSink, HARD_MAX_OUTPUT_BYTES, InputMessage, PLUGIN_VERSION, ParseConfig,
    ParseStats, PluginError, Warning, parse_input,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_INBOUND_FRAME_BYTES: usize = 256 * 1024;
const CONTROL_FRAME_RESERVE_BYTES: u64 = 64 * 1024;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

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

#[derive(Serialize)]
struct ReadyCapabilities {
    tracev3_header: bool,
    tracev3_catalog: bool,
    tracev3_simpledump: bool,
    tracev3_firehose: bool,
    tracev3_oversize: bool,
    tracev3_chunkset_lz4: bool,
    timesync_companions: bool,
    uuidtext_companions: bool,
}

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
    capabilities: ReadyCapabilities,
}

#[derive(Serialize)]
struct CompleteFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: &'a ParseStats,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    artifact: &'a Artifact,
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

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-macos-unified-logs: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("tracev3-protocol-reader".into())
        .spawn(move || read_commands(sender, reader_cancelled))
        .map_err(PluginError::Io)?;

    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
        HARD_MAX_OUTPUT_BYTES,
    );
    let mut config: Option<ParseConfig> = None;

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config: requested,
            }) => {
                if protocol != PROTOCOL {
                    output.control(&json!({
                        "type": "error",
                        "code": "PROTOCOL_ERROR",
                        "message": format!("unsupported protocol {protocol:?}"),
                        "recoverable": false
                    }))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match ParseConfig::from_json(&requested) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        output.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: ReadyCapabilities {
                                tracev3_header: true,
                                tracev3_catalog: true,
                                tracev3_simpledump: true,
                                tracev3_firehose: true,
                                tracev3_oversize: true,
                                tracev3_chunkset_lz4: true,
                                timesync_companions: true,
                                uuidtext_companions: true,
                            },
                        })?;
                    }
                    Err(error) => {
                        config = None;
                        output.control(&json!({
                            "type": "error",
                            "code": error.code(),
                            "message": error.to_string(),
                            "recoverable": false
                        }))?;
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
                let Some(active_config) = config else {
                    output.control(&json!({
                        "type": "error",
                        "input_id": input_id,
                        "code": "PROTOCOL_ERROR",
                        "message": "a valid start message must precede input",
                        "recoverable": false
                    }))?;
                    continue;
                };
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let input_budget = output
                    .remaining()
                    .saturating_sub(CONTROL_FRAME_RESERVE_BYTES);
                let (result, artifacts, warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output, input_budget);
                    let result = parse_input(&input, &active_config, &cancelled, &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(PluginError::OutputLimit(limit)) => {
                        output.control(&json!({
                            "type": "warning",
                            "input_id": input_id,
                            "code": "PARTIAL_OUTPUT_LIMIT",
                            "message": format!("macOS unified log output stopped at the effective {limit}-byte budget")
                        }))?;
                        output.control(&json!({
                            "type": "complete",
                            "input_id": input_id,
                            "stats": {
                                "artifacts": artifacts,
                                "warnings": warnings + 1,
                                "truncated": true,
                                "partialReason": "output_limit",
                                "cancelled": false
                            }
                        }))?;
                    }
                    Err(error) => {
                        output.control(&json!({
                            "type": "error",
                            "input_id": input_id,
                            "code": error.code(),
                            "message": error.to_string(),
                            "recoverable": error.recoverable()
                        }))?;
                        output.control(&json!({
                            "type": "complete",
                            "input_id": input_id,
                            "stats": {
                                "artifacts": artifacts,
                                "warnings": warnings,
                                "truncated": artifacts > 0,
                                "cancelled": matches!(error, PluginError::Cancelled)
                            }
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => output.control(&json!({
                "type": "error",
                "code": "PROTOCOL_ERROR",
                "message": message,
                "recoverable": false
            }))?,
        }
    }

    output.flush()
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match read_bounded_line(&mut reader, &mut buf, MAX_INBOUND_FRAME_BYTES) {
            Ok(0) => break,
            Ok(_) => {}
            Err(message) => {
                let _ = sender.send(Inbound::Invalid(message));
                return;
            }
        }
        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(err) => {
                if sender
                    .send(Inbound::Invalid(format!("non-UTF-8 protocol frame: {err}")))
                    .is_err()
                {
                    return;
                }
                continue;
            }
        };
        if line.trim().is_empty() {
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
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, String> {
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .map_err(|err| format!("stdin read failed: {err}"))?;
        if available.is_empty() {
            return Ok(total);
        }
        let (take, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if total.saturating_add(take) > max_bytes {
            return Err(format!(
                "inbound protocol frame exceeds {max_bytes} bytes"
            ));
        }
        out.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if found_newline {
            return Ok(total);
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

    fn encode_into(&mut self, value: &impl Serialize) -> Result<u64, PluginError> {
        if self.encoded.capacity() > 64 * 1024 {
            self.encoded = Vec::with_capacity(4096);
        }
        self.encoded.clear();
        serde_json::to_writer(&mut self.encoded, value)?;
        self.encoded.push(b'\n');
        Ok(self.encoded.len() as u64)
    }

    fn control(&mut self, value: &impl Serialize) -> Result<(), PluginError> {
        let size = self.encode_into(value)?;
        let next = self
            .written
            .checked_add(size)
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(&self.encoded)?;
        self.writer.flush()?;
        self.written = next;
        Ok(())
    }

    fn frame_buffered_within(
        &mut self,
        value: &impl Serialize,
        sink_written: &mut u64,
        sink_limit: u64,
    ) -> Result<(), PluginError> {
        let size = self.encode_into(value)?;
        let next_sink = sink_written
            .checked_add(size)
            .ok_or(PluginError::OutputLimit(sink_limit))?;
        if next_sink > sink_limit {
            return Err(PluginError::OutputLimit(sink_limit));
        }
        let next_global = self
            .written
            .checked_add(size)
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if next_global > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(&self.encoded)?;
        self.written = next_global;
        *sink_written = next_sink;
        Ok(())
    }

    fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.written)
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
    written: u64,
    limit: u64,
}

impl<'a, W> ProtocolSink<'a, W> {
    fn new(input_id: &'a str, output: &'a mut ProtocolOutput<W>, limit: u64) -> Self {
        Self {
            input_id,
            output,
            artifacts: 0,
            warnings: 0,
            written: 0,
            limit,
        }
    }

    fn frame(&mut self, value: &impl Serialize) -> Result<(), PluginError>
    where
        W: Write,
    {
        self.output
            .frame_buffered_within(value, &mut self.written, self.limit)
    }
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact: &artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.frame(&WarningFrame {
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
        self.frame(&ProgressFrame {
            kind: "progress",
            input_id: self.input_id,
            completed,
            total,
            message,
        })
    }
}
