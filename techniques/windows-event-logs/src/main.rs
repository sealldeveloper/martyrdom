use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_windows_event_logs::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, PluginError, Warning,
    parse_input,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const GLOBAL_MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const CONTROL_FRAME_RESERVE_BYTES: u64 = 64 * 1024;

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
        staged_path: std::path::PathBuf,
        #[serde(default)]
        companions: Vec<std::path::PathBuf>,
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
        eprintln!("martyrdom-windows-event-logs: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(sender, reader_cancelled))
        .map_err(PluginError::Io)?;

    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(
        BufWriter::with_capacity(64 * 1024, stdout.lock()),
        GLOBAL_MAX_OUTPUT_BYTES,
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
                    output.frame(&json!({
                        "type":"error",
                        "code":"PROTOCOL_ERROR",
                        "message":format!("unsupported protocol {protocol:?}"),
                        "recoverable":false
                    }))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match ParseConfig::from_json(&requested) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        output.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION}))?;
                    }
                    Err(error) => {
                        config = None;
                        output.frame(&json!({
                            "type":"error",
                            "code":error.code(),
                            "message":error.to_string(),
                            "recoverable":false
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
                    output.frame(&json!({
                        "type":"error",
                        "input_id":input_id,
                        "code":"PROTOCOL_ERROR",
                        "message":"a valid start message must precede input",
                        "recoverable":false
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
                let input_output_budget = active_config.max_output_bytes.min(
                    output
                        .remaining()
                        .saturating_sub(CONTROL_FRAME_RESERVE_BYTES),
                );
                let (result, artifacts, warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output, input_output_budget);
                    let result = parse_input(&input, active_config, cancelled.clone(), &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.frame(&json!({
                        "type":"complete",
                        "input_id":input_id,
                        "stats":stats
                    }))?,
                    Err(PluginError::OutputLimit(limit)) => {
                        output.frame(&json!({
                            "type":"warning",
                            "input_id":input_id,
                            "code":"PARTIAL_OUTPUT_LIMIT",
                            "message":format!("EVTX output stopped at the effective {limit}-byte input/process budget; emitted artifacts are a partial prefix")
                        }))?;
                        output.frame(&json!({
                            "type":"complete",
                            "input_id":input_id,
                            "stats":{
                                "artifacts":artifacts,
                                "warnings":warnings + 1,
                                "partial":true,
                                "partial_reason":"output_limit"
                            }
                        }))?;
                    }
                    Err(error) => {
                        output.frame(&json!({
                            "type":"error",
                            "input_id":input_id,
                            "code":error.code(),
                            "message":error.to_string(),
                            "recoverable":error.recoverable()
                        }))?;
                        output.frame(&json!({
                            "type":"complete",
                            "input_id":input_id,
                            "stats":{
                                "artifacts":artifacts,
                                "warnings":warnings,
                                "cancelled":matches!(error, PluginError::Cancelled),
                                "partial":artifacts > 0
                            }
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => output.frame(&json!({
                "type":"error",
                "code":"PROTOCOL_ERROR",
                "message":message,
                "recoverable":false
            }))?,
        }
    }
    output.flush()
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    for line in BufReader::new(stdin.lock()).lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                let _ = sender.send(Inbound::Invalid(format!("stdin read failed: {error}")));
                return;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Command>(&line) {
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
            encoded: Vec::new(),
            written: 0,
            limit,
        }
    }

    fn encode_into(&mut self, value: &impl Serialize) -> Result<u64, PluginError> {
        if self.encoded.capacity() > 64 * 1024 {
            self.encoded = Vec::new();
        }
        self.encoded.clear();
        serde_json::to_writer(&mut self.encoded, value)?;
        self.encoded.push(b'\n');
        Ok(self.encoded.len() as u64)
    }

    fn frame(&mut self, value: &impl Serialize) -> Result<(), PluginError> {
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

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    artifact: &'a Artifact,
    input_id: &'a str,
    r#type: &'static str,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    code: &'a str,
    input_id: &'a str,
    message: &'a str,
    r#type: &'static str,
}

#[derive(Serialize)]
struct ProgressFrame<'a> {
    completed: u64,
    input_id: &'a str,
    message: &'a str,
    total: Option<u64>,
    r#type: &'static str,
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.frame(&ArtifactFrame {
            artifact: &artifact,
            input_id: self.input_id,
            r#type: "artifact",
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.frame(&WarningFrame {
            code: &warning.code,
            input_id: self.input_id,
            message: &warning.message,
            r#type: "warning",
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
            completed,
            input_id: self.input_id,
            message,
            total,
            r#type: "progress",
        })
    }
}
