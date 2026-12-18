//! Shared bounded protocol engine. Core framing/serialization and fatality are
//! unchanged; opt-in dispatch modes restrict input and output through dispatch.
use crate::{
    AndroidDispatch, Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats,
    PluginError, Warning, parse_dispatch_input,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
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

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    plugin_id: Option<&'a str>,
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
    stats: &'a ParseStats,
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

pub fn run_core_protocol() -> Result<(), PluginError> {
    run(AndroidDispatch::Core)
}
pub fn run_packages_protocol() -> Result<(), PluginError> {
    run(AndroidDispatch::Packages)
}
pub fn run_notification_policy_protocol() -> Result<(), PluginError> {
    run(AndroidDispatch::NotificationPolicy)
}

/// Fatal errors never produce a complete frame. If even this error frame cannot
/// fit/write, propagate that failure and exit nonzero without inventing success.
fn fail<W: Write>(
    output: &mut ProtocolOutput<W>,
    input_id: Option<&str>,
    error: PluginError,
) -> Result<(), PluginError> {
    let code = error.code();
    let frame = ErrorFrame {
        kind: "error",
        input_id,
        code,
        message: code,
        recoverable: false,
    };
    if let Err(write_error) = output.control(&frame) {
        let _ = output.flush();
        return Err(write_error);
    }
    Err(error)
}
fn run(mode: AndroidDispatch) -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::sync_channel(8);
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
    let mut started = false;
    let mut config = ParseConfig::default();
    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                config: requested,
                ..
            }) => {
                if started || protocol != PROTOCOL {
                    return fail(
                        &mut output,
                        None,
                        PluginError::Protocol("invalid start lifecycle/protocol".into()),
                    );
                }
                if let Some(value) = requested.get("maxOutputBytes") {
                    let Some(limit) = value.as_u64().filter(|n| *n > 0 && *n <= MAX_OUTPUT_BYTES)
                    else {
                        return fail(
                            &mut output,
                            None,
                            PluginError::Protocol("invalid output byte limit".into()),
                        );
                    };
                    output.limit = output.limit.min(limit);
                }
                config = ParseConfig::from_json(&requested);
                started = true;
                // Core preserves its exact existing frame. Wrapper transport
                // identity is distinct from delegated payload parser provenance.
                let plugin_id = (mode != AndroidDispatch::Core).then(|| mode.technique_id());
                output.control(&ReadyFrame {
                    kind: "ready",
                    plugin_version: PLUGIN_VERSION,
                    plugin_id,
                })?;
            }
            Inbound::Command(Command::Input {
                input_id,
                object_id,
                staged_path,
                companions,
                metadata,
            }) => {
                if !started {
                    return fail(
                        &mut output,
                        Some(&input_id),
                        PluginError::Protocol("start must precede input".into()),
                    );
                }
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let result = {
                    let mut sink = ProtocolSink {
                        input_id: &input_id,
                        output: &mut output,
                    };
                    parse_dispatch_input(mode, &input, config, cancelled.clone(), &mut sink)
                };
                match result {
                    Ok(stats) => {
                        if let Err(error) = output.control(&CompleteFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: &stats,
                        }) {
                            return fail(&mut output, Some(&input_id), error);
                        }
                    }
                    Err(error) => return fail(&mut output, Some(&input_id), error),
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                return fail(&mut output, None, PluginError::Cancelled);
            }
            Inbound::Command(Command::Finish) | Inbound::End => {
                if !started {
                    return fail(
                        &mut output,
                        None,
                        PluginError::Protocol("missing start".into()),
                    );
                }
                break;
            }
            Inbound::Invalid => {
                return fail(
                    &mut output,
                    None,
                    PluginError::Protocol("invalid or oversized command".into()),
                );
            }
        }
    }
    output.flush()
}

fn command_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    line.clear();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(!line.is_empty());
        }
        let n = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(chunk.len());
        if line.len() + n > 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "protocol frame bound exceeded",
            ));
        }
        line.extend_from_slice(&chunk[..n]);
        reader.consume(n);
        if line.ends_with(b"\n") {
            return Ok(true);
        }
    }
}
fn read_commands(sender: mpsc::SyncSender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::with_capacity(8192, stdin.lock());
    let mut line = Vec::with_capacity(4096);
    loop {
        match command_line(&mut reader, &mut line) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = sender.send(Inbound::Invalid);
                return;
            }
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let message = match serde_json::from_slice::<Command>(&line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                Inbound::Command(Command::Cancel)
            }
            Ok(Command::Finish) => {
                let _ = sender.send(Inbound::Command(Command::Finish));
                return;
            }
            Ok(command) => Inbound::Command(command),
            Err(_) => Inbound::Invalid,
        };
        if sender.send(message).is_err() {
            return;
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
}
impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.output.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact,
        })
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&WarningFrame {
            kind: "warning",
            input_id: self.input_id,
            code: warning.code,
            message: warning.message,
        })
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
