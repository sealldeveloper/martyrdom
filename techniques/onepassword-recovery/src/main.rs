use martyrdom_onepassword_recovery::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseStats, PluginError, RecoveryConfig,
    recover_input,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
use zeroize::{Zeroize, Zeroizing};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;
const MAX_INBOUND_FRAME: usize = 256 * 1024;
const MAX_OUTBOUND_FRAME: usize = 2 * 1024 * 1024;
const MAX_INPUTS: usize = 10_000;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities {
    authenticated_opvault_decryption: bool,
    onepux_export_parsing: bool,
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
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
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
    Invalid,
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-onepassword-recovery: {}", error.code());
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(16);
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("onepassword-protocol-reader".into())
        .spawn(move || read_commands(BufReader::new(io::stdin().lock()), tx, reader_cancelled))?;

    let stdout = io::stdout();
    let mut out = Output::new(BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()));
    let mut config: Option<RecoveryConfig> = None;
    let mut seen_inputs: HashSet<String> = HashSet::new();

    while let Ok(msg) = rx.recv() {
        match msg {
            Inbound::Command(Command::Start {
                protocol,
                run_id,
                config: raw,
            }) => {
                if config.is_some() || protocol != PROTOCOL || !valid_id(&run_id) {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "unsupported protocol or invalid start command",
                        recoverable: false,
                    })?;
                    continue;
                }
                let raw_cfg = if raw.is_null() {
                    Value::Object(Default::default())
                } else {
                    raw
                };
                match RecoveryConfig::from_json(&raw_cfg) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        out.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: ReadyCapabilities {
                                authenticated_opvault_decryption: true,
                                onepux_export_parsing: true,
                                persistent_key_material: false,
                            },
                        })?;
                    }
                    Err(e) => {
                        config = None;
                        let message = e.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: None,
                            code: e.code(),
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
                let Some(active_cfg) = config.as_ref() else {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "INVALID_CONFIG",
                        message: "valid start required",
                        recoverable: false,
                    })?;
                    continue;
                };
                if !valid_id(&input_id)
                    || seen_inputs.len() >= MAX_INPUTS
                    || !seen_inputs.insert(input_id.clone())
                {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "PROTOCOL_ERROR",
                        message: "invalid or duplicate input_id",
                        recoverable: false,
                    })?;
                    continue;
                }
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let (result, emitted_count) = {
                    let mut sink = Sink {
                        input_id: &input_id,
                        out: &mut out,
                        count: 0,
                    };
                    let res = recover_input(&input, active_cfg, cancelled.clone(), &mut sink);
                    (res, sink.count)
                };
                match result {
                    Ok(stats) => out.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(err) => {
                        let message = err.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: err.code(),
                            message: &message,
                            recoverable: err.recoverable(),
                        })?;
                        let stats = ParseStats {
                            artifacts: emitted_count,
                            warnings: 1,
                            cancelled: matches!(err, PluginError::Cancelled),
                            ..Default::default()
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

fn read_commands<R: BufRead>(
    mut reader: R,
    sender: mpsc::SyncSender<Inbound>,
    cancelled: Arc<AtomicBool>,
) {
    loop {
        let line = match bounded_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(()) => {
                let _ = sender.send(Inbound::Invalid);
                return;
            }
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let parsed = serde_json::from_slice::<Command>(&line);
        drop(line); // Zeroizes inbound frame containing any ephemeral password.
        let inbound = match parsed {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                Inbound::Command(Command::Cancel)
            }
            Ok(cmd) => Inbound::Command(cmd),
            Err(_) => Inbound::Invalid,
        };
        let finish = matches!(inbound, Inbound::Command(Command::Finish));
        if sender.send(inbound).is_err() || finish {
            return;
        }
    }
    let _ = sender.send(Inbound::End);
}

fn bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>, ()> {
    let mut line = Zeroizing::new(Vec::new());
    loop {
        let buffer = reader.fill_buf().map_err(|_| ())?;
        if buffer.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        let take = buffer
            .iter()
            .position(|b| *b == b'\n')
            .map_or(buffer.len(), |i| i + 1);
        if line.len().saturating_add(take) > MAX_INBOUND_FRAME {
            return Err(());
        }
        let done = buffer[take - 1] == b'\n';
        line.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if done {
            return Ok(Some(line));
        }
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 192
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

struct Output<W> {
    writer: W,
    encoded: Zeroizing<Vec<u8>>,
    written: u64,
}

impl<W: Write> Output<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            encoded: Zeroizing::new(Vec::with_capacity(4096)),
            written: 0,
        }
    }

    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) -> Result<(), PluginError> {
        self.encoded.zeroize();
        if let Err(err) = serde_json::to_writer(&mut *self.encoded, value) {
            self.reset_buffer();
            return Err(err.into());
        }
        self.encoded.push(b'\n');
        let len = self.encoded.len();
        let next = match self.written.checked_add(len as u64) {
            Some(next) if next <= MAX_OUTPUT && len <= MAX_OUTBOUND_FRAME => next,
            _ => {
                self.reset_buffer();
                return Err(PluginError::OutputLimit(MAX_OUTPUT));
            }
        };
        let write_result = self.writer.write_all(&self.encoded);
        self.reset_buffer();
        write_result?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        Ok(())
    }

    fn reset_buffer(&mut self) {
        self.encoded.zeroize();
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_BYTES {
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

struct Sink<'a, W> {
    input_id: &'a str,
    out: &'a mut Output<W>,
    count: u64,
}

impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.out.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact,
        })?;
        self.count += 1;
        Ok(())
    }

    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str) -> Result<(), PluginError> {
        self.out.control(&ProgressFrame {
            kind: "progress",
            input_id: self.input_id,
            completed,
            total,
            message,
        })
    }
}
