//! Shared bounded protocol engine. Core framing/serialization and fatality are
//! unchanged; opt-in dispatch modes restrict input and output through dispatch.
use crate::{
    AndroidDispatch, Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig,
    PluginError, Warning, parse_dispatch_input,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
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
const MAX_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;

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
    let mut frame =
        json!({"type":"error","code":error.code(),"message":error.code(),"recoverable":false});
    if let Some(id) = input_id {
        frame["input_id"] = json!(id);
    }
    output.frame(&frame)?;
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
    let mut output = ProtocolOutput::new(BufWriter::new(stdout.lock()), MAX_OUTPUT_BYTES);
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
                let mut ready = json!({"type":"ready","plugin_version":PLUGIN_VERSION});
                // Core preserves its exact existing frame. Wrapper transport
                // identity is distinct from delegated payload parser provenance.
                if mode != AndroidDispatch::Core {
                    ready["plugin_id"] = json!(mode.technique_id());
                }
                output.frame(&ready)?;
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
                        if let Err(error) = output
                            .frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))
                        {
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

fn command_line(reader: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::with_capacity(65536);
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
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
            return Ok(Some(line));
        }
    }
}
fn read_commands(sender: mpsc::SyncSender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::with_capacity(8192, stdin.lock());
    loop {
        let line = match command_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = sender.send(Inbound::Invalid);
                return;
            }
        };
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
        let mut bytes = serde_json::to_vec(value)?;
        bytes.push(b'\n');
        let next = self
            .written
            .checked_add(bytes.len() as u64)
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(&bytes)?;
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
}
impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.output
            .frame(&json!({"type":"artifact","input_id":self.input_id,"artifact":artifact}))
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&json!({"type":"warning","input_id":self.input_id,"code":warning.code,"message":warning.message}))
    }
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.frame(&json!({"type":"progress","input_id":self.input_id,"completed":completed,"total":total,"message":message}))
    }
}
