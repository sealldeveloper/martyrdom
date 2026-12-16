//! Shared JSONL wrapper used by the executable and synthetic integration tests.
//! Input frames, pending frames and serialized output all have hard ceilings.
use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{MAX_FRAME_BYTES, MAX_OUTPUT_BYTES, PLUGIN_VERSION, PROTOCOL},
    parse_input,
};

const MAX_INPUTS: usize = 10_000;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    Start {
        protocol: String,
        run_id: String,
        #[serde(default = "empty_config")]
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

fn empty_config() -> Value {
    json!({})
}

enum Inbound {
    Command(Command),
    Invalid,
    End,
}

pub fn run_protocol<R: Read + Send + 'static, W: Write>(
    reader: R,
    writer: W,
) -> Result<(), PluginError> {
    run_protocol_with_limit(reader, writer, MAX_OUTPUT_BYTES)
}

/// Lower output ceilings are useful to coordinators/tests; never raises the
/// worker's hard 16 MiB ceiling.
pub fn run_protocol_with_limit<R: Read + Send + 'static, W: Write>(
    reader: R,
    writer: W,
    requested_limit: u64,
) -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::sync_channel(8);
    let reader_cancelled = cancelled.clone();
    let mut output = ProtocolOutput {
        writer,
        written: 0,
        limit: requested_limit.min(MAX_OUTPUT_BYTES),
    };
    if let Err(error) = thread::Builder::new()
        .name("vault-protocol-reader".into())
        .spawn(move || {
            read_commands(BufReader::new(reader), sender, reader_cancelled);
        })
    {
        return output.fail(None, PluginError::Io(error));
    }
    let mut config = None;
    let mut started = false;
    let mut input_ids = HashSet::new();
    loop {
        let inbound = match receiver.recv() {
            Ok(inbound) => inbound,
            Err(_) => return output.fail(None, PluginError::Protocol),
        };
        match inbound {
            Inbound::Command(Command::Start {
                protocol,
                run_id,
                config: requested,
            }) => {
                if started || protocol != PROTOCOL || !valid_id(&run_id) {
                    return output.fail(None, PluginError::Protocol);
                }
                started = true;
                match ParseConfig::from_json(&requested) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        // Do not clear cancellation here: the bounded reader
                        // may already have seen cancel after this start frame.
                        if let Err(error) =
                            output.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION}))
                        {
                            return output.fail(None, error);
                        }
                    }
                    Err(error) => return output.fail(None, error),
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                object_id,
                staged_path,
                companions,
                metadata,
            }) => {
                if !valid_id(&input_id) {
                    return output.fail(None, PluginError::Protocol);
                }
                let Some(active) = config.as_ref() else {
                    return output.fail(Some(&input_id), PluginError::Protocol);
                };
                // IDs are run-scoped: a replayed ID must never be parsed or
                // emitted a second time. The run ceiling also bounds this set.
                if input_ids.len() >= MAX_INPUTS || !input_ids.insert(input_id.clone()) {
                    return output.fail(Some(&input_id), PluginError::Protocol);
                }
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let mut sink = ProtocolSink {
                    input_id: &input_id,
                    output: &mut output,
                };
                match parse_input(&input, active, cancelled.clone(), &mut sink) {
                    Ok(stats) => {
                        if cancelled.load(Ordering::Relaxed) {
                            return output.fail(Some(&input_id), PluginError::Cancelled);
                        }
                        if let Err(error) = output.complete(&input_id, &stats) {
                            return output.fail(Some(&input_id), error);
                        }
                    }
                    Err(error) => return output.fail(Some(&input_id), error),
                }
            }
            Inbound::Command(Command::Cancel) => return output.fail(None, PluginError::Cancelled),
            Inbound::Command(Command::Finish) | Inbound::End => {
                if !started {
                    return output.fail(None, PluginError::Protocol);
                }
                break;
            }
            Inbound::Invalid => return output.fail(None, PluginError::Protocol),
        }
    }
    if let Err(error) = output.writer.flush() {
        return output.fail(None, PluginError::Io(error));
    }
    Ok(())
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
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
            Err(_) => {
                let _ = sender.send(Inbound::Invalid);
                return;
            }
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let inbound = match serde_json::from_slice::<Command>(&line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                Inbound::Command(Command::Cancel)
            }
            Ok(command) => Inbound::Command(command),
            Err(_) => Inbound::Invalid, // never echo untrusted JSON/error context
        };
        let finish = matches!(inbound, Inbound::Command(Command::Finish));
        if sender.send(inbound).is_err() || finish {
            return;
        }
    }
    let _ = sender.send(Inbound::End);
}

fn bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, PluginError> {
    let mut line = Vec::new();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        let take = buffer
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(buffer.len(), |index| index + 1);
        if line.len().saturating_add(take) > MAX_FRAME_BYTES {
            return Err(PluginError::Protocol);
        }
        let ends_line = buffer[take - 1] == b'\n';
        line.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if ends_line {
            return Ok(Some(line));
        }
    }
}

struct ProtocolOutput<W> {
    writer: W,
    written: u64,
    limit: u64,
}

impl<W: Write> ProtocolOutput<W> {
    fn frame(&mut self, value: &Value) -> Result<(), PluginError> {
        let mut encoded = serde_json::to_vec(value)?;
        encoded.push(b'\n');
        let next = self
            .written
            .checked_add(encoded.len() as u64)
            .ok_or(PluginError::OutputLimit)?;
        if next > self.limit || encoded.len() > 32 * 1024 {
            return Err(PluginError::OutputLimit);
        }
        self.writer.write_all(&encoded)?;
        self.writer.flush()?;
        self.written = next;
        Ok(())
    }

    /// Every failure terminates the invocation. If the remaining budget or I/O
    /// cannot carry its diagnostic, the original error still reaches main and
    /// produces a nonzero exit; never synthesize a completion or failure stats.
    fn fail(&mut self, input_id: Option<&str>, error: PluginError) -> Result<(), PluginError> {
        let _ = self.error(input_id, &error);
        Err(error)
    }

    fn error(&mut self, input_id: Option<&str>, error: &PluginError) -> Result<(), PluginError> {
        let mut frame = json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":error.recoverable()});
        if let Some(input_id) = input_id {
            frame["input_id"] = json!(input_id);
        }
        self.frame(&frame)
    }

    fn complete(&mut self, input_id: &str, stats: &ParseStats) -> Result<(), PluginError> {
        self.frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))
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
}
