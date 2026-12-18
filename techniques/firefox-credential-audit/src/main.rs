use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_firefox_credential_audit::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, PluginError, Warning,
    audit_input,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const RETAINED_ENCODE_CAPACITY: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame {
    #[serde(rename = "type")]
    frame_type: &'static str,
    plugin_version: &'static str,
    #[serde(rename = "candidateMode")]
    candidate_mode: &'static str,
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
struct CompleteFrame<'a, S: Serialize> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    stats: &'a S,
}

#[derive(Serialize)]
struct FailureStats {
    artifacts: u64,
    warnings: u64,
    cancelled: bool,
    partial: bool,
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
        eprintln!("martyrdom-firefox-credential-audit: {error}");
        std::process::exit(1)
    }
}
fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(tx, reader_cancelled))
        .map_err(PluginError::Io)?;
    let mut output = Output::new(
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, io::stdout().lock()),
        MAX_OUTPUT_BYTES,
    );
    let mut config: Option<ParseConfig> = None;
    while let Ok(message) = rx.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                config: mut requested,
                ..
            }) => {
                if protocol != PROTOCOL {
                    config = None;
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
                match ParseConfig::from_json(&mut requested) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        output.control_frame(&ReadyFrame {
                            frame_type: "ready",
                            plugin_version: PLUGIN_VERSION,
                            candidate_mode: "explicit_in_memory_list_only",
                        })?;
                    }
                    Err(error) => {
                        config = None;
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
                let Some(active) = config.as_ref() else {
                    output.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: Some(&input_id),
                        code: "PROTOCOL_ERROR",
                        message: "a successful start must precede input",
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
                    let mut sink = Sink::new(&input_id, &mut output);
                    let result = audit_input(&input, active, cancelled.as_ref(), &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.control_frame(&CompleteFrame {
                        frame_type: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(error) => {
                        let message = error.to_string();
                        output.control_frame(&ErrorFrame {
                            frame_type: "error",
                            input_id: Some(&input_id),
                            code: error.code(),
                            message: &message,
                            recoverable: error.recoverable(),
                        })?;
                        let failure_stats = FailureStats {
                            artifacts,
                            warnings,
                            cancelled: matches!(error, PluginError::Cancelled),
                            partial: artifacts > 0,
                        };
                        output.control_frame(&CompleteFrame {
                            frame_type: "complete",
                            input_id: &input_id,
                            stats: &failure_stats,
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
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
    for line in BufReader::new(io::stdin().lock()).lines() {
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
struct Output<W> {
    writer: W,
    encoded: Vec<u8>,
    written: u64,
    limit: u64,
}
impl<W: Write> Output<W> {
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
            self.trim_buffer();
            return Err(PluginError::OutputLimit(self.limit));
        }
        let result = self.writer.write_all(&self.encoded);
        self.trim_buffer();
        result?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        Ok(())
    }
    fn control_frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, true)
    }
    fn data_frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, false)
    }
    fn trim_buffer(&mut self) {
        self.encoded.clear();
        if self.encoded.capacity() > RETAINED_ENCODE_CAPACITY {
            self.encoded.shrink_to(RETAINED_ENCODE_CAPACITY);
        }
    }
    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}
struct Sink<'a, W> {
    input_id: &'a str,
    output: &'a mut Output<W>,
    artifacts: u64,
    warnings: u64,
}
impl<'a, W> Sink<'a, W> {
    fn new(input_id: &'a str, output: &'a mut Output<W>) -> Self {
        Self {
            input_id,
            output,
            artifacts: 0,
            warnings: 0,
        }
    }
}
impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.output.data_frame(&ArtifactFrame {
            frame_type: "artifact",
            input_id: self.input_id,
            artifact: &artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.data_frame(&WarningFrame {
            frame_type: "warning",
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
        self.output.control_frame(&ProgressFrame {
            frame_type: "progress",
            input_id: self.input_id,
            completed,
            total,
            message,
        })
    }
}
