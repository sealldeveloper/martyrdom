use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_object_detection::{
    Artifact, DetectionEngine, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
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
    total: u64,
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
        eprintln!("martyrdom-object-detection: {error}");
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
    let mut engine: Option<DetectionEngine> = None;
    let mut pending = Vec::new();

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config,
            }) => {
                if engine.is_some() {
                    output.protocol_error("start may only be sent once")?;
                    continue;
                }
                if protocol != PROTOCOL {
                    output.protocol_error(&format!("unsupported protocol {protocol:?}"))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match ParseConfig::from_json(&config)
                    .and_then(|config| DetectionEngine::new(config, cancelled.clone()))
                {
                    Ok(active) => {
                        engine = Some(active);
                        output.control_frame(&ReadyFrame {
                            frame_type: "ready",
                            plugin_version: PLUGIN_VERSION,
                        })?;
                    }
                    Err(error) => {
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
                let Some(active) = engine.as_mut() else {
                    output.protocol_error_for(
                        &input_id,
                        "a valid explicit start configuration must precede input",
                    )?;
                    continue;
                };
                pending.push(InputMessage {
                    input_id,
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                });
                if pending.len() >= active.batch_size() {
                    flush_pending(active, &mut pending, cancelled.clone(), &mut output)?;
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) => {
                if let Some(active) = engine.as_mut() {
                    flush_pending(active, &mut pending, cancelled.clone(), &mut output)?;
                }
                break;
            }
            Inbound::Invalid(message) => output.protocol_error(&message)?,
            Inbound::End => {
                if let Some(active) = engine.as_mut() {
                    flush_pending(active, &mut pending, cancelled.clone(), &mut output)?;
                }
                break;
            }
        }
    }
    output.flush()?;
    Ok(())
}

fn flush_pending<W: Write>(
    engine: &mut DetectionEngine,
    pending: &mut Vec<InputMessage>,
    cancelled: Arc<AtomicBool>,
    output: &mut ProtocolOutput<W>,
) -> Result<(), PluginError> {
    if pending.is_empty() {
        return Ok(());
    }
    let inputs = std::mem::take(pending);
    let outcomes = engine.process_batch(inputs, cancelled);
    for outcome in outcomes {
        output.control_frame(&ProgressFrame {
            frame_type: "progress",
            input_id: &outcome.input_id,
            completed: outcome.stats.bytes_read,
            total: outcome.stats.bytes_read,
            message: "Local object detection batch completed",
        })?;
        for warning in outcome.warnings {
            output.data_frame(&WarningFrame {
                frame_type: "warning",
                input_id: &outcome.input_id,
                code: &warning.code,
                message: &warning.message,
            })?;
        }
        for artifact in outcome.artifacts {
            output.data_frame(&ArtifactFrame {
                frame_type: "artifact",
                input_id: &outcome.input_id,
                artifact: &artifact,
            })?;
        }
        if let Some(error) = outcome.error {
            output.control_frame(&ErrorFrame {
                frame_type: "error",
                input_id: Some(&outcome.input_id),
                code: &error.code,
                message: &error.message,
                recoverable: error.recoverable,
            })?;
        }
        output.control_frame(&CompleteFrame {
            frame_type: "complete",
            input_id: &outcome.input_id,
            stats: &outcome.stats,
        })?;
    }
    Ok(())
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let reader = BufReader::new(stdin.lock());
    for line in reader.lines() {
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

    fn protocol_error(&mut self, message: &str) -> Result<(), PluginError> {
        self.control_frame(&ErrorFrame {
            frame_type: "error",
            input_id: None,
            code: "PROTOCOL_ERROR",
            message,
            recoverable: false,
        })
    }

    fn protocol_error_for(&mut self, input_id: &str, message: &str) -> Result<(), PluginError> {
        self.control_frame(&ErrorFrame {
            frame_type: "error",
            input_id: Some(input_id),
            code: "PROTOCOL_ERROR",
            message,
            recoverable: false,
        })
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}
