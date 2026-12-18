use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_yara_analyzer::{
    Analyzer, Artifact, ArtifactSink, CompileSummary, InputMessage, PLUGIN_VERSION, PluginError,
    RuleDiagnostic, ScanStats, Warning,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
    engine: &'static str,
    engine_version: &'static str,
    network: bool,
    rule_summary: &'a CompileSummary,
}

#[derive(Serialize)]
struct StartErrorFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    code: &'a str,
    message: &'a str,
    recoverable: bool,
    diagnostics: Option<&'a [RuleDiagnostic]>,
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
    stats: &'a ScanStats,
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
        eprintln!("martyrdom-yara-analyzer: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let accepting_inputs = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    let reader_accepting = accepting_inputs.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(sender, reader_cancelled, reader_accepting))
        .map_err(PluginError::Io)?;

    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
        MAX_OUTPUT_BYTES,
    );
    let mut pending = receiver.recv().ok();

    while let Some(message) = pending.take() {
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
                    pending = receiver.recv().ok();
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                accepting_inputs.store(false, Ordering::Relaxed);
                match Analyzer::from_json(&config, cancelled.as_ref()) {
                    Ok(compiled) => {
                        output.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            engine: "YARA-X",
                            engine_version: martyrdom_yara_analyzer::ENGINE_VERSION,
                            network: false,
                            rule_summary: compiled.summary(),
                        })?;
                        accepting_inputs.store(true, Ordering::Relaxed);
                        let mut scanner = compiled.scanner();
                        while let Ok(next) = receiver.recv() {
                            match next {
                                Inbound::Command(Command::Input {
                                    input_id,
                                    object_id,
                                    staged_path,
                                    companions,
                                    metadata,
                                }) => {
                                    let input = InputMessage {
                                        input_id: input_id.clone(),
                                        object_id,
                                        staged_path,
                                        companions,
                                        metadata,
                                    };
                                    let (result, emitted_artifacts, emitted_warnings) = {
                                        let mut sink = ProtocolSink::new(&input_id, &mut output);
                                        let result = compiled.scan_input_with_scanner(
                                            &mut scanner,
                                            &input,
                                            cancelled.as_ref(),
                                            &mut sink,
                                        );
                                        (result, sink.artifacts, sink.warnings)
                                    };
                                    match result {
                                        Ok(mut stats) => {
                                            stats.artifacts = emitted_artifacts;
                                            stats.warnings = emitted_warnings;
                                            output.control(&CompleteFrame {
                                                kind: "complete",
                                                input_id: &input_id,
                                                stats: &stats,
                                            })?;
                                        }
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
                                                    artifacts: emitted_artifacts,
                                                    warnings: emitted_warnings,
                                                    cancelled: matches!(
                                                        error,
                                                        PluginError::Cancelled
                                                    ),
                                                },
                                            })?;
                                        }
                                    }
                                }
                                Inbound::Command(Command::Cancel) => {
                                    cancelled.store(true, Ordering::Relaxed);
                                }
                                Inbound::Invalid(message) => {
                                    output.control(&ErrorFrame {
                                        kind: "error",
                                        input_id: None,
                                        code: "PROTOCOL_ERROR",
                                        message: &message,
                                        recoverable: false,
                                    })?;
                                }
                                other @ (Inbound::Command(Command::Start { .. })
                                | Inbound::Command(Command::Finish)
                                | Inbound::End) => {
                                    pending = Some(other);
                                    break;
                                }
                            }
                        }
                    }
                    Err(error) => {
                        let message = error.to_string();
                        output.control(&StartErrorFrame {
                            kind: "error",
                            code: error.code(),
                            message: &message,
                            recoverable: false,
                            diagnostics: error.diagnostics(),
                        })?;
                        pending = receiver.recv().ok();
                    }
                }
            }
            Inbound::Command(Command::Input { input_id, .. }) => {
                output.control(&ErrorFrame {
                    kind: "error",
                    input_id: Some(&input_id),
                    code: "PROTOCOL_ERROR",
                    message: "a successful start with at least one valid rule must precede input",
                    recoverable: false,
                })?;
                pending = receiver.recv().ok();
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                pending = receiver.recv().ok();
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => {
                output.control(&ErrorFrame {
                    kind: "error",
                    input_id: None,
                    code: "PROTOCOL_ERROR",
                    message: &message,
                    recoverable: false,
                })?;
                pending = receiver.recv().ok();
            }
        }
    }
    output.flush()
}

fn read_commands(
    sender: mpsc::Sender<Inbound>,
    cancelled: Arc<AtomicBool>,
    accepting_inputs: Arc<AtomicBool>,
) {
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
                if accepting_inputs.load(Ordering::Relaxed) {
                    cancelled.store(true, Ordering::Relaxed);
                }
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
