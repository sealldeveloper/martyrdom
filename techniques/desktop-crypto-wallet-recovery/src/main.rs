#![forbid(unsafe_code)]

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

use martyrdom_desktop_crypto_wallet_recovery::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseStats, PluginError, RecoveryConfig,
    Warning, recover_input,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_FRAME_BYTES: usize = 64 * 1024;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODE_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities {
    ethereum_keystore_v3: bool,
    electrum_wallet: bool,
    exodus_seco: bool,
    bitcoin_core_wallet: bool,
    offline_only: bool,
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
    artifact: Artifact,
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
        #[serde(default = "empty_object")]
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

fn empty_object() -> Value {
    Value::Object(Map::new())
}

enum Inbound {
    Command(Command),
    Invalid,
    End,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("martyrdom-desktop-crypto-wallet-recovery: {}", err.code());
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(16);
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(tx, reader_cancelled))
        .map_err(PluginError::from)?;

    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
        MAX_OUTPUT_BYTES,
    );
    let mut config: Option<RecoveryConfig> = None;

    while let Ok(message) = rx.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                config: raw_config,
                ..
            }) => {
                config = None;
                if protocol != PROTOCOL {
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "unsupported protocol",
                        recoverable: false,
                    })?;
                    continue;
                }
                match RecoveryConfig::from_json(&raw_config) {
                    Ok(parsed) => {
                        cancelled.store(false, Ordering::Relaxed);
                        config = Some(parsed);
                        output.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: ReadyCapabilities {
                                ethereum_keystore_v3: true,
                                electrum_wallet: true,
                                exodus_seco: true,
                                bitcoin_core_wallet: true,
                                offline_only: true,
                                persistent_key_material: false,
                            },
                        })?;
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        output.control(&ErrorFrame {
                            kind: "error",
                            input_id: None,
                            code: err.code(),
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
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "PROTOCOL_ERROR",
                        message: "start must precede input",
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
                    let mut sink = ProtocolSink {
                        input_id: &input_id,
                        output: &mut output,
                        artifacts: 0,
                        warnings: 0,
                    };
                    let res = recover_input(&input, cfg, cancelled.clone(), &mut sink);
                    (res, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(err) => {
                        let msg = err.to_string();
                        output.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: err.code(),
                            message: &msg,
                            recoverable: err.recoverable(),
                        })?;
                        let failure_stats = ParseStats {
                            artifacts,
                            warnings,
                            bytes_read: 0,
                            records_seen: 0,
                            recovered: 0,
                            cancelled: matches!(err, PluginError::Cancelled),
                        };
                        output.control(&CompleteFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: &failure_stats,
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => {
                output.control(&ErrorFrame {
                    kind: "error",
                    input_id: None,
                    code: "PROTOCOL_ERROR",
                    message: "invalid or oversized protocol frame",
                    recoverable: false,
                })?;
            }
        }
    }

    output.flush()
}

fn read_commands(sender: mpsc::SyncSender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    loop {
        let mut line = Zeroizing::new(String::new());
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => {
                let _ = sender.send(Inbound::Invalid);
                return;
            }
        }
        if line.len() > MAX_FRAME_BYTES {
            let _ = sender.send(Inbound::Invalid);
            return;
        }
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Command>(&line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = sender.send(Inbound::Command(Command::Cancel));
            }
            Ok(cmd) => {
                if sender.send(Inbound::Command(cmd)).is_err() {
                    return;
                }
            }
            Err(_) => {
                if sender.send(Inbound::Invalid).is_err() {
                    return;
                }
            }
        }
    }
    let _ = sender.send(Inbound::End);
}

struct ProtocolOutput<W> {
    writer: W,
    encoded: Zeroizing<Vec<u8>>,
    written: u64,
    limit: u64,
}

impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W, limit: u64) -> Self {
        Self {
            writer,
            encoded: Zeroizing::new(Vec::with_capacity(4096)),
            written: 0,
            limit,
        }
    }

    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) -> Result<(), PluginError> {
        self.encoded.zeroize();
        self.encoded.clear();
        if let Err(err) = serde_json::to_writer(&mut *self.encoded, value) {
            self.reset_buffer();
            return Err(PluginError::Json(err));
        }
        self.encoded.push(b'\n');
        let next = match self.written.checked_add(self.encoded.len() as u64) {
            Some(next) if next <= self.limit => next,
            _ => {
                self.reset_buffer();
                return Err(PluginError::OutputLimit(self.limit));
            }
        };
        let result = self.writer.write_all(&self.encoded);
        self.reset_buffer();
        result?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        Ok(())
    }

    fn control<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, true)
    }

    fn data<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, false)
    }

    fn reset_buffer(&mut self) {
        self.encoded.zeroize();
        self.encoded.clear();
        if self.encoded.capacity() > MAX_RETAINED_ENCODE_BYTES {
            self.encoded.shrink_to(MAX_RETAINED_ENCODE_BYTES);
        }
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::from)
    }
}

struct ProtocolSink<'a, W> {
    input_id: &'a str,
    output: &'a mut ProtocolOutput<W>,
    artifacts: u64,
    warnings: u64,
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.output.data(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.data(&WarningFrame {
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
        self.output.control(&ProgressFrame {
            kind: "progress",
            input_id: self.input_id,
            completed,
            total,
            message,
        })
    }
}
