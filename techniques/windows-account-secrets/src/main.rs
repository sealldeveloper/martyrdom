use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_windows_account_secrets::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    SecretRun, Warning,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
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
        eprintln!("martyrdom-windows-account-secrets: {error}");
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
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
        MAX_OUTPUT_BYTES,
    );
    let mut run: Option<SecretRun> = None;
    let mut failed: BTreeMap<String, ParseStats> = BTreeMap::new();

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config,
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
                cancelled.store(false, Ordering::Relaxed);
                match ParseConfig::from_json(&config) {
                    Ok(config) => {
                        run = Some(SecretRun::new(config, cancelled.clone()));
                        failed.clear();
                        output.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                        })?;
                    }
                    Err(error) => {
                        run = None;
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
                let Some(active) = run.as_mut() else {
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
                if let Err(error) = active.ingest(input) {
                    let message = error.to_string();
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: error.code(),
                        message: &message,
                        recoverable: error.recoverable(),
                    })?;
                    let stats = ParseStats {
                        warnings: 1,
                        ..Default::default()
                    };
                    output.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?;
                    failed.insert(input_id, stats);
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) => {
                if let Some(active) = run.as_mut() {
                    let result = {
                        let mut sink = ProtocolSink::new(&mut output);
                        active.finish(&mut sink)
                    };
                    match result {
                        Ok(stats) => {
                            for (input_id, stats) in stats {
                                if !failed.contains_key(&input_id) {
                                    output.control(&CompleteFrame {
                                        kind: "complete",
                                        input_id: &input_id,
                                        stats: &stats,
                                    })?;
                                }
                            }
                        }
                        Err(error) => {
                            let message = error.to_string();
                            output.control(&ErrorFrame {
                                kind: "error",
                                input_id: None,
                                code: error.code(),
                                message: &message,
                                recoverable: error.recoverable(),
                            })?;
                        }
                    }
                }
                break;
            }
            Inbound::Invalid(message) => output.control(&ErrorFrame {
                kind: "error",
                input_id: None,
                code: "PROTOCOL_ERROR",
                message: &message,
                recoverable: false,
            })?,
            Inbound::End => break,
        }
    }
    output.flush()
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    for line in BufReader::new(stdin.lock()).lines() {
        let line = match line {
            Ok(value) => value,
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
            self.shrink_encoded();
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(&self.encoded)?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        self.shrink_encoded();
        Ok(())
    }

    fn shrink_encoded(&mut self) {
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_BYTES {
            self.encoded.clear();
            self.encoded.shrink_to(MAX_RETAINED_ENCODED_BYTES);
        }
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
    output: &'a mut ProtocolOutput<W>,
}

impl<'a, W> ProtocolSink<'a, W> {
    fn new(output: &'a mut ProtocolOutput<W>) -> Self {
        Self { output }
    }
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.output.frame(&ArtifactFrame {
            kind: "artifact",
            input_id,
            artifact,
        })
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&WarningFrame {
            kind: "warning",
            input_id,
            code: warning.code,
            message: warning.message,
        })
    }

    fn progress(
        &mut self,
        input_id: &str,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.control(&ProgressFrame {
            kind: "progress",
            input_id,
            completed,
            total,
            message,
        })
    }
}
