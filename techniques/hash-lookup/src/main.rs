use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use postmortem_hash_lookup::{
    Artifact, ArtifactSink, HashCatalog, HashLookupConfig, InputMessage, PluginError, Warning,
    analyze_input,
};
use serde::Deserialize;
use serde_json::{Value, json};

const PROTOCOL: &str = "postmortem.plugin/v1";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_OUTPUT_BYTES: u64 = 128 * 1024 * 1024;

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
        eprintln!("postmortem-hash-lookup: {error}");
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
    let mut active: Option<(HashLookupConfig, HashCatalog)> = None;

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
                match HashLookupConfig::from_json(&requested).and_then(|config| {
                    HashCatalog::load(&config, cancelled.clone())
                        .map(|(catalog, warnings)| (config, catalog, warnings))
                }) {
                    Ok((config, catalog, warnings)) => {
                        let summary = catalog.summary().clone();
                        active = Some((config, catalog));
                        output.frame(&json!({
                            "type":"ready",
                            "plugin_version":VERSION,
                            "hash_sets":summary.hash_sets,
                            "hash_entries":summary.hash_entries,
                            "catalog_sha256":summary.catalog_sha256
                        }))?;
                        for warning in warnings {
                            output.frame(&json!({
                                "type":"warning",
                                "code":warning.code,
                                "message":warning.message
                            }))?;
                        }
                    }
                    Err(error) => {
                        active = None;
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
                let Some((config, catalog)) = active.as_ref() else {
                    output.frame(&json!({
                        "type":"error",
                        "input_id":input_id,
                        "code":"PROTOCOL_ERROR",
                        "message":"a successful start must precede input",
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
                let (result, emitted_artifacts, emitted_warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result =
                        analyze_input(&input, config, catalog, cancelled.clone(), &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.frame(&json!({
                        "type":"complete",
                        "input_id":input_id,
                        "stats":stats
                    }))?,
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
                                "artifacts":emitted_artifacts,
                                "warnings":emitted_warnings,
                                "cancelled":matches!(error, PluginError::Cancelled)
                            }
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => {
                output.frame(&json!({
                    "type":"error",
                    "code":"PROTOCOL_ERROR",
                    "message":message,
                    "recoverable":false
                }))?;
            }
        }
    }
    output.flush()?;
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
        self.output.frame(&json!({
            "type":"artifact",
            "input_id":self.input_id,
            "artifact":artifact
        }))?;
        self.artifacts += 1;
        Ok(())
    }

    fn artifact_batch(&mut self, artifacts: Vec<Artifact>) -> Result<(), PluginError> {
        for artifact in artifacts {
            self.artifact(artifact)?;
        }
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&json!({
            "type":"warning",
            "input_id":self.input_id,
            "code":warning.code,
            "message":warning.message
        }))?;
        self.warnings += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.frame(&json!({
            "type":"progress",
            "input_id":self.input_id,
            "completed":completed,
            "total":total,
            "message":message
        }))
    }
}
