use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use postmortem_object_detection::{
    DetectionEngine, InputMessage, PLUGIN_VERSION, ParseConfig, PluginError,
};
use serde::Deserialize;
use serde_json::{Value, json};

const PROTOCOL: &str = "postmortem.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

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
        eprintln!("postmortem-object-detection: {error}");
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
    let mut output = ProtocolOutput::new(BufWriter::new(stdout.lock()), MAX_OUTPUT_BYTES);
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
                        output.frame(&json!({
                            "type":"ready",
                            "plugin_version":PLUGIN_VERSION
                        }))?;
                    }
                    Err(error) => output.frame(&json!({
                        "type":"error",
                        "code":error.code(),
                        "message":error.to_string(),
                        "recoverable":false
                    }))?,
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
        output.frame(&json!({
            "type":"progress",
            "input_id":outcome.input_id,
            "completed":outcome.stats.bytes_read,
            "total":outcome.stats.bytes_read,
            "message":"Local object detection batch completed"
        }))?;
        for warning in outcome.warnings {
            output.frame(&json!({
                "type":"warning",
                "input_id":outcome.input_id,
                "code":warning.code,
                "message":warning.message
            }))?;
        }
        for artifact in outcome.artifacts {
            output.frame(&json!({
                "type":"artifact",
                "input_id":outcome.input_id,
                "artifact":artifact
            }))?;
        }
        if let Some(error) = outcome.error {
            output.frame(&json!({
                "type":"error",
                "input_id":outcome.input_id,
                "code":error.code,
                "message":error.message,
                "recoverable":error.recoverable
            }))?;
        }
        output.frame(&json!({
            "type":"complete",
            "input_id":outcome.input_id,
            "stats":outcome.stats
        }))?;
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
    written: u64,
    limit: u64,
}

impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W, limit: u64) -> Self {
        Self {
            writer,
            written: 0,
            limit,
        }
    }

    fn frame(&mut self, value: &Value) -> Result<(), PluginError> {
        let mut encoded = serde_json::to_vec(value)?;
        encoded.push(b'\n');
        let next = self
            .written
            .checked_add(encoded.len() as u64)
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(&encoded)?;
        self.writer.flush()?;
        self.written = next;
        Ok(())
    }

    fn protocol_error(&mut self, message: &str) -> Result<(), PluginError> {
        self.frame(&json!({
            "type":"error",
            "code":"PROTOCOL_ERROR",
            "message":message,
            "recoverable":false
        }))
    }

    fn protocol_error_for(&mut self, input_id: &str, message: &str) -> Result<(), PluginError> {
        self.frame(&json!({
            "type":"error",
            "input_id":input_id,
            "code":"PROTOCOL_ERROR",
            "message":message,
            "recoverable":false
        }))
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}
