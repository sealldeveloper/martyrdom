use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_linux_logs::{
    Artifact, ArtifactSink, InputMessage, LinuxLogsRun, PLUGIN_VERSION, ParseConfig, ParseStats,
    PluginError, Warning,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const OUTPUT_BUFFER_CAPACITY: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_CAPACITY: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    plugin_version: &'a str,
}

#[derive(Serialize)]
struct ErrorFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_id: Option<&'a str>,
    code: &'a str,
    message: &'a str,
    recoverable: bool,
}

#[derive(Serialize)]
struct CompleteFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    stats: &'a ParseStats,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    artifact: &'a Artifact,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
struct ProgressFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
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
        eprintln!("martyrdom-linux-logs: {error}");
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
        BufWriter::with_capacity(OUTPUT_BUFFER_CAPACITY, stdout.lock()),
        MAX_OUTPUT_BYTES,
    );
    let mut run = None::<LinuxLogsRun>;
    let mut failed = BTreeSet::new();

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config,
            }) => {
                if protocol != PROTOCOL {
                    let message = format!("unsupported protocol {protocol:?}");
                    output.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: &message,
                        recoverable: false,
                    })?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match ParseConfig::from_json(&config) {
                    Ok(config) => {
                        run = Some(LinuxLogsRun::new(config, cancelled.clone()));
                        failed.clear();
                        output.control_frame(&ReadyFrame {
                            frame_type: "ready",
                            plugin_version: PLUGIN_VERSION,
                        })?;
                    }
                    Err(error) => {
                        run = None;
                        let message = error.to_string();
                        output.control_frame(&ErrorFrame {
                            frame_type: "error",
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
                let Some(active) = run.as_mut() else {
                    output.control_frame(&ErrorFrame {
                        frame_type: "error",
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
                if let Err(error) = active.ingest(input) {
                    let message = error.to_string();
                    output.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: Some(&input_id),
                        code: error.code(),
                        message: &message,
                        recoverable: error.recoverable(),
                    })?;
                    if !error.recoverable() {
                        return Err(error);
                    }
                    let empty = ParseStats::default();
                    output.control_frame(&CompleteFrame {
                        frame_type: "complete",
                        input_id: &input_id,
                        stats: &empty,
                    })?;
                    failed.insert(input_id);
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) => {
                if let Some(active) = run.as_mut() {
                    let mut sink = ProtocolSink::new(&mut output);
                    match active.finish(&mut sink) {
                        Ok(stats) => {
                            for (input_id, stats) in stats {
                                if !failed.contains(&input_id) {
                                    output.control_frame(&CompleteFrame {
                                        frame_type: "complete",
                                        input_id: &input_id,
                                        stats: &stats,
                                    })?;
                                }
                            }
                        }
                        Err(error) => {
                            let message = error.to_string();
                            output.control_frame(&ErrorFrame {
                                frame_type: "error",
                                input_id: None,
                                code: error.code(),
                                message: &message,
                                recoverable: error.recoverable(),
                            })?;
                            if !error.recoverable() {
                                return Err(error);
                            }
                        }
                    }
                }
                break;
            }
            Inbound::End => break,
            Inbound::Invalid(message) => output.control_frame(&ErrorFrame {
                frame_type: "error",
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
    for line in BufReader::with_capacity(OUTPUT_BUFFER_CAPACITY, stdin.lock()).lines() {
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
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_CAPACITY {
            self.encoded = Vec::with_capacity(MAX_RETAINED_ENCODED_CAPACITY);
        }
        Ok(())
    }

    fn frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, false)
    }

    fn control_frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, true)
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}

struct ProtocolSink<'a, W> {
    output: &'a mut ProtocolOutput<W>,
    artifacts: BTreeMap<String, u64>,
    warnings: BTreeMap<String, u64>,
}

impl<'a, W> ProtocolSink<'a, W> {
    fn new(output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            output,
            artifacts: BTreeMap::new(),
            warnings: BTreeMap::new(),
        }
    }
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.output.frame(&ArtifactFrame {
            frame_type: "artifact",
            input_id,
            artifact: &artifact,
        })?;
        *self.artifacts.entry(input_id.to_owned()).or_default() += 1;
        Ok(())
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&WarningFrame {
            frame_type: "warning",
            input_id,
            code: &warning.code,
            message: &warning.message,
        })?;
        *self.warnings.entry(input_id.to_owned()).or_default() += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        input_id: &str,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.control_frame(&ProgressFrame {
            frame_type: "progress",
            input_id,
            completed,
            total,
            message,
        })
    }
}
