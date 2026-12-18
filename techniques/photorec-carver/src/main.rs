use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_photorec_carver::{
    Artifact, ArtifactSink, BackendInfo, CarveStats, CarverConfig, DerivedFile, InputMessage,
    PluginError, Warning, carve_input, probe_backend,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities<'a> {
    backend: &'static str,
    native_available: bool,
    backend_version: Option<&'a str>,
    backend_sha256: Option<&'a str>,
    backend_source: Option<&'static str>,
    external_license: &'static str,
    stable_library_api: bool,
    unallocated_range_only: bool,
    derived_files: bool,
    byte_run_provenance: bool,
    writes_evidence: bool,
}

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
    capabilities: ReadyCapabilities<'a>,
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
    stats: &'a CarveStats,
}

#[derive(Serialize)]
struct ErrorStats {
    artifacts: u64,
    derived_files: u64,
    warnings: u64,
    recovered_bytes: u64,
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
    path: std::path::PathBuf,
    relative_path: String,
    name: String,
    relationship: &'static str,
    size: u64,
    sha256: String,
    source_offset: Option<u64>,
    source_length: Option<u64>,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    code: &'static str,
    message: String,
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

struct ActiveRun {
    run_id: String,
    config: CarverConfig,
    backend: Option<BackendInfo>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-photorec-carver: {error}");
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
                match CarverConfig::from_json(&requested)
                    .and_then(|config| probe_backend(&config).map(|backend| (config, backend)))
                {
                    Ok((config, backend)) => {
                        output.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: VERSION,
                            capabilities: ReadyCapabilities {
                                backend: "photorec-executable",
                                native_available: backend.is_some(),
                                backend_version: backend
                                    .as_ref()
                                    .map(|value| value.version.as_str()),
                                backend_sha256: backend
                                    .as_ref()
                                    .map(|value| value.sha256.as_str()),
                                backend_source: backend.as_ref().map(|value| value.source),
                                external_license: "GPL-2.0-or-later",
                                stable_library_api: false,
                                unallocated_range_only: true,
                                derived_files: true,
                                byte_run_provenance: true,
                                writes_evidence: false,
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
                        message: "PhotoRec was not found; configure an absolute backendExecutable or package PhotoRec beside the worker",
                        recoverable: false,
                    })?;
                    output.control(&CompleteErrorFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: ErrorStats {
                            artifacts: 0,
                            derived_files: 0,
                            warnings: 0,
                            recovered_bytes: 0,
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
                let (result, artifact_count, derived_count, warning_count) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result = carve_input(
                        &input,
                        &active.config,
                        backend,
                        &active.run_id,
                        cancelled.clone(),
                        &mut sink,
                    );
                    (result, sink.artifacts, sink.derived_files, sink.warnings)
                };
                match result {
                    Ok(mut stats) => {
                        stats.warnings = stats.warnings.max(warning_count);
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
                                artifacts: artifact_count,
                                derived_files: derived_count,
                                warnings: warning_count,
                                recovered_bytes: 0,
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
            Inbound::Invalid(message) => {
                output.control(&ErrorFrame {
                    kind: "error",
                    input_id: None,
                    code: "PROTOCOL_ERROR",
                    message: &message,
                    recoverable: false,
                })?;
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
            sha256: file.sha256,
            source_offset: file.source_offset,
            source_length: file.source_length,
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
}
