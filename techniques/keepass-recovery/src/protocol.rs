use crate::{
    Artifact, ArtifactSink, InputMessage, PluginError, RecoveryConfig, RecoveryStats,
    model::{MAX_FRAME_BYTES, MAX_OUTPUT_BYTES, PLUGIN_VERSION, PROTOCOL},
    recover_input,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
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
use zeroize::{Zeroize, Zeroizing};

const MAX_INPUTS: usize = 10_000;
const RETAINED_ENCODE_CAPACITY: usize = 64 * 1024;
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    Start {
        protocol: String,
        run_id: String,
        #[serde(default)]
        config: RecoveryConfig,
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

pub fn run_protocol<R: Read + Send + 'static, W: Write>(
    reader: R,
    writer: W,
) -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::sync_channel(8);
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("keepass-protocol-reader".into())
        .spawn(move || read_commands(BufReader::new(reader), sender, reader_cancelled))?;
    let mut output = Output::new(writer);
    let mut config = None;
    let mut ids = HashSet::new();
    let mut started = false;
    loop {
        match receiver.recv().map_err(|_| PluginError::Protocol)? {
            Inbound::Command(Command::Start {
                protocol,
                run_id,
                config: requested,
            }) => {
                if started || protocol != PROTOCOL || !valid_id(&run_id) {
                    return output.fail(None, PluginError::Protocol);
                }
                if let Err(error) = requested.validate() {
                    return output.fail(None, error);
                }
                started = true;
                config = Some(requested);
                output.control_frame(&Ready {
                    frame_type: "ready",
                    plugin_version: PLUGIN_VERSION,
                })?;
            }
            Inbound::Command(Command::Input {
                input_id,
                object_id,
                staged_path,
                companions,
                metadata,
            }) => {
                let Some(active) = config.as_ref() else {
                    return output.fail(Some(&input_id), PluginError::Protocol);
                };
                if !valid_id(&input_id) || ids.len() >= MAX_INPUTS || !ids.insert(input_id.clone())
                {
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
                    output: &mut output,
                };
                match recover_input(&input, active, &cancelled, &mut sink) {
                    Ok(stats) => output.control_frame(&Complete {
                        frame_type: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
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
    output.writer.flush()?;
    Ok(())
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
            Err(_) => Inbound::Invalid,
        };
        let finish = matches!(inbound, Inbound::Command(Command::Finish));
        if sender.send(inbound).is_err() || finish {
            return;
        }
    }
    let _ = sender.send(Inbound::End);
}
fn bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>, PluginError> {
    let mut line = Zeroizing::new(Vec::new());
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        let take = buffer
            .iter()
            .position(|b| *b == b'\n')
            .map_or(buffer.len(), |i| i + 1);
        if line.len().saturating_add(take) > MAX_FRAME_BYTES {
            return Err(PluginError::Protocol);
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
    // Coordinator input IDs append a bounded batch/index suffix to a ULID.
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
        if let Err(error) = serde_json::to_writer(&mut *self.encoded, value) {
            self.reset_buffer();
            return Err(error.into());
        }
        self.encoded.push(b'\n');
        let len = self.encoded.len();
        let next = match self.written.checked_add(len as u64) {
            Some(next) if next <= MAX_OUTPUT_BYTES && len <= MAX_FRAME_BYTES => next,
            _ => {
                self.reset_buffer();
                return Err(PluginError::OutputLimit);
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
    fn control_frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, true)
    }
    fn data_frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, false)
    }
    fn reset_buffer(&mut self) {
        self.encoded.zeroize();
        if self.encoded.capacity() > RETAINED_ENCODE_CAPACITY {
            self.encoded.shrink_to(RETAINED_ENCODE_CAPACITY);
        }
    }
    fn fail(&mut self, input_id: Option<&str>, error: PluginError) -> Result<(), PluginError> {
        let _ = self.control_frame(&ErrorFrame {
            frame_type: "error",
            input_id,
            code: error.code(),
            message: error.to_string(),
            recoverable: false,
        });
        Err(error)
    }
}
struct ProtocolSink<'a, W> {
    output: &'a mut Output<W>,
}
impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.output.data_frame(&ArtifactFrame {
            frame_type: "artifact",
            input_id,
            artifact: &artifact,
        })
    }
}
#[derive(Serialize)]
struct Ready<'a> {
    #[serde(rename = "type")]
    frame_type: &'a str,
    plugin_version: &'a str,
}
#[derive(Serialize)]
struct Complete<'a> {
    #[serde(rename = "type")]
    frame_type: &'a str,
    input_id: &'a str,
    stats: &'a RecoveryStats,
}
#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'a str,
    input_id: &'a str,
    artifact: &'a Artifact,
}
#[derive(Serialize)]
struct ErrorFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_id: Option<&'a str>,
    code: &'a str,
    message: String,
    recoverable: bool,
}
