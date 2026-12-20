#![forbid(unsafe_code)]

use martyrdom_cloud_vault_recovery::{
    Artifact, ArtifactSink, DerivedFile, InputMessage, PLUGIN_VERSION, ParseStats, PluginError,
    RecoveryConfig, Warning, recover_input,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
use zeroize::Zeroize;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_INBOUND_FRAME_BYTES: usize = 1024 * 1024;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities {
    derived_file: bool,
    controlled_output_config: &'static str,
    formats: [&'static str; 2],
    persistent_key_material: bool,
}

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
    capabilities: ReadyCapabilities,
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
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    artifact: &'a Artifact,
}

#[derive(Serialize)]
struct DerivedFileFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    path: &'a Path,
    relative_path: &'a str,
    name: &'a str,
    relationship: &'a str,
    sensitivity: &'a str,
    parent_container: &'a str,
    size: u64,
    sha256: &'a str,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    code: &'a str,
    message: &'a str,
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

#[derive(Serialize)]
struct CompleteFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: &'a ParseStats,
}

#[derive(Deserialize)]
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
    Invalid,
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-cloud-vault-recovery: {error}");
        std::process::exit(1);
    }
}

fn read_commands(tx: mpsc::SyncSender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => {
                line.zeroize();
                let _ = tx.send(Inbound::Invalid);
                return;
            }
        }
        if line.len() > MAX_INBOUND_FRAME_BYTES {
            line.zeroize();
            let _ = tx.send(Inbound::Invalid);
            return;
        }
        if line.trim().is_empty() {
            line.zeroize();
            continue;
        }
        let parsed = serde_json::from_str::<Command>(&line);
        line.zeroize();
        match parsed {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = tx.send(Inbound::Command(Command::Cancel));
            }
            Ok(cmd) => {
                if tx.send(Inbound::Command(cmd)).is_err() {
                    return;
                }
            }
            Err(_) => {
                if tx.send(Inbound::Invalid).is_err() {
                    return;
                }
            }
        }
    }
    let _ = tx.send(Inbound::End);
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(16);
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("vault-protocol-reader".into())
        .spawn(move || read_commands(tx, reader_cancelled))
        .map_err(PluginError::Io)?;

    let stdout = io::stdout();
    let mut out = Output::new(BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()));
    let mut config: Option<RecoveryConfig> = None;

    while let Ok(message) = rx.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                config: raw_config,
                ..
            }) => {
                if protocol != PROTOCOL {
                    config = None;
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "unsupported protocol",
                        recoverable: false,
                    })?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match RecoveryConfig::from_json(&raw_config) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        out.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: ReadyCapabilities {
                                derived_file: true,
                                controlled_output_config: "outputDirectory",
                                formats: ["Cryptomator Format 6/7/8", "EncFS v6"],
                                persistent_key_material: false,
                            },
                        })?;
                    }
                    Err(error) => {
                        config = None;
                        let msg = error.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: None,
                            code: error.code(),
                            message: &msg,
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
                let Some(cfg) = config.as_ref() else {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "INVALID_CONFIG",
                        message: "valid start required before input",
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
                let (result, emitted_artifacts, emitted_derived, emitted_warnings) = {
                    let mut sink = ProtocolSink {
                        input_id: &input_id,
                        out: &mut out,
                        artifacts: 0,
                        derived_files: 0,
                        warnings: 0,
                    };
                    let result = recover_input(&input, cfg, cancelled.clone(), &mut sink);
                    (result, sink.artifacts, sink.derived_files, sink.warnings)
                };
                match result {
                    Ok(stats) => out.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(error) => {
                        let msg = error.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: error.code(),
                            message: &msg,
                            recoverable: error.recoverable(),
                        })?;
                        let stats = ParseStats {
                            artifacts: emitted_artifacts,
                            derived_files: emitted_derived,
                            warnings: emitted_warnings.saturating_add(1),
                            bytes_read: 0,
                            derived_bytes: 0,
                            cancelled: matches!(error, PluginError::Cancelled),
                        };
                        out.control(&CompleteFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: &stats,
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => {
                out.control(&ErrorFrame {
                    kind: "error",
                    input_id: None,
                    code: "PROTOCOL_ERROR",
                    message: "invalid or oversized protocol frame",
                    recoverable: false,
                })?;
            }
        }
    }

    out.flush()
}

struct Output<W> {
    writer: W,
    encoded: Vec<u8>,
    written: u64,
}

impl<W: Write> Output<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            encoded: Vec::with_capacity(4096),
            written: 0,
        }
    }

    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) -> Result<(), PluginError> {
        self.encoded.clear();
        serde_json::to_writer(&mut self.encoded, value)?;
        self.encoded.push(b'\n');
        let next = self
            .written
            .checked_add(self.encoded.len() as u64)
            .ok_or(PluginError::OutputLimit(MAX_OUTPUT_BYTES))?;
        if next > MAX_OUTPUT_BYTES {
            self.encoded.zeroize();
            self.shrink_encoded();
            return Err(PluginError::OutputLimit(MAX_OUTPUT_BYTES));
        }
        let write_result = self.writer.write_all(&self.encoded);
        self.encoded.zeroize();
        write_result?;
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
    input_id: &'a str,
    out: &'a mut Output<W>,
    artifacts: u64,
    derived_files: u64,
    warnings: u64,
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.out.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact: &artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.out.frame(&DerivedFileFrame {
            kind: "derived_file",
            input_id: self.input_id,
            path: &file.path,
            relative_path: &file.relative_path,
            name: &file.name,
            relationship: &file.relationship,
            sensitivity: &file.sensitivity,
            parent_container: &file.parent_container,
            size: file.size,
            sha256: &file.sha256,
        })?;
        self.derived_files += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.out.control(&WarningFrame {
            kind: "warning",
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
        self.out.control(&ProgressFrame {
            kind: "progress",
            input_id: self.input_id,
            completed,
            total,
            message,
        })
    }
}
