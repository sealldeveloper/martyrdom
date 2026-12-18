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

use martyrdom_live_chat_caches::{
    Artifact, ArtifactSink, InputMessage, MAX_OUTPUT_BYTES, PLUGIN_VERSION, PROTOCOL, ParseConfig,
    ParseStats, PluginError, parse_input,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const MAX_STDIN_FRAME_BYTES: usize = 1024 * 1024;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities {
    slack_root_state: bool,
    slack_leveldb: bool,
    discord_local_storage: bool,
    discord_sentry_scope: bool,
    discord_settings: bool,
    discord_chromium_cache_gzip: bool,
    element_matrix_leveldb: bool,
    element_config: bool,
    token_redaction: bool,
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
    Invalid,
    End,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("martyrdom-live-chat-caches: {}", err.code());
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
        .map_err(PluginError::Io)?;

    let stdout = io::stdout();
    let mut out = Output::new(BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()));
    let mut config: Option<ParseConfig> = None;

    while let Ok(msg) = rx.recv() {
        match msg {
            Inbound::Command(Command::Start {
                protocol,
                config: raw,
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
                match ParseConfig::from_json(&raw) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        cancelled.store(false, Ordering::Relaxed);
                        out.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: ReadyCapabilities {
                                slack_root_state: true,
                                slack_leveldb: true,
                                discord_local_storage: true,
                                discord_sentry_scope: true,
                                discord_settings: true,
                                discord_chromium_cache_gzip: true,
                                element_matrix_leveldb: true,
                                element_config: true,
                                token_redaction: true,
                            },
                        })?;
                    }
                    Err(err) => {
                        config = None;
                        let message = err.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: None,
                            code: err.code(),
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
                if input_id.is_empty()
                    || input_id.len() > 256
                    || input_id.chars().any(char::is_control)
                {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "invalid input_id",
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
                let (result, count) = {
                    let mut sink = Sink {
                        input_id: &input_id,
                        out: &mut out,
                        count: 0,
                    };
                    let result = parse_input(&input, cfg, cancelled.clone(), &mut sink);
                    (result, sink.count)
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
                            artifacts: count,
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
            Inbound::Invalid => out.control(&ErrorFrame {
                kind: "error",
                input_id: None,
                code: "PROTOCOL_ERROR",
                message: "invalid or oversized protocol frame",
                recoverable: false,
            })?,
        }
    }
    out.flush()
}

fn read_commands(tx: mpsc::SyncSender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    loop {
        let line = match bounded_read_line(&mut reader) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(()) => {
                let _ = tx.send(Inbound::Invalid);
                return;
            }
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<Command>(&line) {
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

fn bounded_read_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, ()> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().map_err(|_| ())?;
        if buf.is_empty() {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }
        let take = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |idx| idx + 1);
        if out.len() + take > MAX_STDIN_FRAME_BYTES {
            return Err(());
        }
        let done = buf[take - 1] == b'\n';
        out.extend_from_slice(&buf[..take]);
        reader.consume(take);
        if done {
            return Ok(Some(out));
        }
    }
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
            encoded: Vec::with_capacity(4_096),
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
            self.shrink_encoded();
            return Err(PluginError::OutputLimit(MAX_OUTPUT_BYTES));
        }
        self.writer.write_all(&self.encoded)?;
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

struct Sink<'a, W> {
    input_id: &'a str,
    out: &'a mut Output<W>,
    count: u64,
}

impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.out.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact: a,
        })?;
        self.count += 1;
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
