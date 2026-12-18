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

use martyrdom_android_aleapp::{
    AdapterConfig, Artifact, ArtifactSink, BackendInfo, DerivedFile, InputMessage, PLUGIN_VERSION,
    PluginError, RunStats, Warning, analyze_input, probe_backend,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_PROTOCOL_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct Capabilities<'a> {
    backend: &'static str,
    native_available: bool,
    backend_version: Option<&'a str>,
    backend_sha256: Option<&'a str>,
    backend_source: Option<&'static str>,
    input_types: [&'static str; 4],
    html_report: bool,
    tsv_normalization: bool,
    timeline_normalization: bool,
    network: bool,
    requires_network_sandbox: bool,
    decrypts_evidence: bool,
    accepts_passwords: bool,
    writes_evidence: bool,
    external_license: &'static str,
}

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
    capabilities: Capabilities<'a>,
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
    stats: &'a RunStats,
}

#[derive(Serialize)]
struct ErrorStats {
    artifacts: u64,
    derived_files: u64,
    warnings: u64,
    tsv_rows: u64,
    timeline_rows: u64,
    report_bytes: u64,
    report_files: u64,
    backend_exit_code: i32,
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
struct DerivedFileFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    path: PathBuf,
    relative_path: String,
    name: String,
    relationship: String,
    size: u64,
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

struct ActiveRun {
    run_id: String,
    config: AdapterConfig,
    backend: Option<BackendInfo>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-android-aleapp: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(sender, reader_cancelled))?;

    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
        MAX_PROTOCOL_OUTPUT_BYTES,
    );
    let mut active: Option<ActiveRun> = None;

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id,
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
                cancelled.store(false, Ordering::Relaxed);
                match AdapterConfig::from_json(&requested)
                    .and_then(|config| probe_backend(&config).map(|backend| (config, backend)))
                {
                    Ok((config, backend)) => {
                        output.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: Capabilities {
                                backend: "ALEAPP",
                                native_available: backend.is_some(),
                                backend_version: backend
                                    .as_ref()
                                    .map(|value| value.version.as_str()),
                                backend_sha256: backend
                                    .as_ref()
                                    .map(|value| value.sha256.as_str()),
                                backend_source: backend.as_ref().map(|value| value.source),
                                input_types: ["fs", "zip", "tar", "gz"],
                                html_report: true,
                                tsv_normalization: true,
                                timeline_normalization: true,
                                network: false,
                                requires_network_sandbox: true,
                                decrypts_evidence: false,
                                accepts_passwords: false,
                                writes_evidence: false,
                                external_license: "MIT (ALEAPP; supplied separately)",
                            },
                        })?;
                        active = Some(ActiveRun {
                            run_id,
                            config,
                            backend,
                        });
                    }
                    Err(error) => {
                        active = None;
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
                let Some(active) = active.as_ref() else {
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "PROTOCOL_ERROR",
                        message: "a successful start must precede input",
                        recoverable: false,
                    })?;
                    continue;
                };
                let Some(backend) = active.backend.as_ref() else {
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "BACKEND_UNAVAILABLE",
                        message: "ALEAPP was not packaged beside the worker and no absolute backendExecutable or MARTYRDOM_ALEAPP path was configured",
                        recoverable: true,
                    })?;
                    output.control(&CompleteErrorFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: ErrorStats {
                            artifacts: 0,
                            derived_files: 0,
                            warnings: 0,
                            tsv_rows: 0,
                            timeline_rows: 0,
                            report_bytes: 0,
                            report_files: 0,
                            backend_exit_code: -1,
                            cancelled: false,
                        },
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
                let (result, emitted_artifacts, emitted_derived_files, emitted_warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result = analyze_input(
                        &input,
                        &active.config,
                        backend,
                        &active.run_id,
                        &cancelled,
                        &mut sink,
                    );
                    (result, sink.artifacts, sink.derived_files, sink.warnings)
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
                                artifacts: emitted_artifacts,
                                derived_files: emitted_derived_files,
                                warnings: emitted_warnings,
                                tsv_rows: 0,
                                timeline_rows: 0,
                                report_bytes: 0,
                                report_files: 0,
                                backend_exit_code: -1,
                                cancelled: matches!(error, PluginError::Cancelled),
                            },
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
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
    output.flush()?;
    Ok(())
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
            .ok_or(PluginError::ProtocolOutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::ProtocolOutputLimit(self.limit));
        }
        self.writer.write_all(&self.encoded)?;
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_BYTES {
            self.encoded = Vec::with_capacity(4096);
        }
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
    derived_files: u64,
    warnings: u64,
}

impl<'a, W: Write> ProtocolSink<'a, W> {
    fn new(input_id: &'a str, output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            input_id,
            output,
            artifacts: 0,
            derived_files: 0,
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

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.output.frame(&DerivedFileFrame {
            kind: "derived_file",
            input_id: self.input_id,
            path: file.path,
            relative_path: file.relative_path,
            name: file.name,
            relationship: file.relationship,
            size: file.size,
        })?;
        self.derived_files += 1;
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
