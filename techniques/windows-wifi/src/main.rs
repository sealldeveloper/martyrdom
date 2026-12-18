use martyrdom_windows_wifi::{MAX_BYTES, audit_file_limited};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

const OUTPUT_LIMIT: usize = (isize::MAX - 1) as usize;
const FRAME_LIMIT: u64 = 64 * 1024;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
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
    artifact: Value,
}

#[derive(Serialize)]
struct OkStats {
    artifacts: u64,
}

#[derive(Serialize)]
struct ErrStats {
    artifacts: u64,
    cancelled: bool,
}

#[derive(Serialize)]
struct CompleteFrame<'a, S: Serialize> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: S,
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
        staged_path: PathBuf,
        #[serde(default)]
        object_id: Option<Value>,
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

struct Output<W> {
    writer: W,
    encoded: Vec<u8>,
    written: usize,
}
impl<W: Write> Output<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            encoded: Vec::with_capacity(4096),
            written: 0,
        }
    }

    fn write_frame<T: Serialize>(
        &mut self,
        value: &T,
        flush: bool,
        reserve_after: usize,
    ) -> io::Result<bool> {
        self.encoded.clear();
        serde_json::to_writer(&mut self.encoded, value)?;
        self.encoded.push(b'\n');
        let len = self.encoded.len();
        if len
            .checked_add(reserve_after)
            .is_none_or(|needed| needed > OUTPUT_LIMIT.saturating_sub(self.written))
        {
            self.shrink_encoded();
            return Ok(false);
        }
        self.writer.write_all(&self.encoded)?;
        if flush {
            self.writer.flush()?;
        }
        self.written += len;
        self.shrink_encoded();
        Ok(true)
    }

    fn shrink_encoded(&mut self) {
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_BYTES {
            self.encoded.clear();
            self.encoded.shrink_to(MAX_RETAINED_ENCODED_BYTES);
        }
    }

    fn control<T: Serialize>(&mut self, value: &T) -> io::Result<()> {
        if !self.write_frame(value, true, 0)? {
            return Err(io::Error::other("protocol output limit exceeded"));
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

fn config_limit(config: &Value) -> Option<usize> {
    if config.is_null() {
        return Some(MAX_BYTES);
    }
    let map = config.as_object()?;
    if map.keys().any(|key| key != "maxInputBytes") {
        return None;
    }
    let limit = match map.get("maxInputBytes") {
        None => MAX_BYTES,
        Some(value) => usize::try_from(value.as_u64()?).ok()?,
    };
    (1..=MAX_BYTES).contains(&limit).then_some(limit)
}

fn main() {
    if run().is_err() {
        eprintln!("martyrdom-windows-wifi: bounded worker failed");
        std::process::exit(1);
    }
}
fn run() -> io::Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let reader_cancelled = cancelled.clone();
    let (sender, receiver) = mpsc::sync_channel(16);
    thread::Builder::new()
        .name("wlan-protocol-reader".into())
        .spawn(move || {
            let stdin = io::stdin();
            let mut reader = BufReader::new(stdin.lock());
            let mut line = Vec::with_capacity(1024);
            loop {
                line.clear();
                match reader
                    .by_ref()
                    .take(FRAME_LIMIT + 1)
                    .read_until(b'\n', &mut line)
                {
                    Ok(0) => break,
                    Ok(_) if line.len() as u64 <= FRAME_LIMIT => {}
                    _ => {
                        let _ = sender.send(Inbound::Invalid);
                        break;
                    }
                }
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let inbound = match serde_json::from_slice::<Command>(&line) {
                    Ok(command) => {
                        if matches!(command, Command::Cancel) {
                            reader_cancelled.store(true, Ordering::Relaxed);
                        }
                        Inbound::Command(command)
                    }
                    Err(_) => Inbound::Invalid,
                };
                if sender.send(inbound).is_err() {
                    return;
                }
            }
            let _ = sender.send(Inbound::End);
        })?;
    let stdout = io::stdout();
    let mut output = Output::new(BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()));
    let mut started = false;
    let mut input_limit = MAX_BYTES;
    while let Ok(inbound) = receiver.recv() {
        match inbound {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config,
            }) => {
                let limit = config_limit(&config);
                started = protocol == "martyrdom.plugin/v1" && limit.is_some();
                if started {
                    input_limit = limit.expect("validated input limit");
                    // Cancellation can arrive on the reader thread before start
                    // is consumed. Never clear that signal here.
                    output.control(&ReadyFrame {
                        kind: "ready",
                        plugin_version: env!("CARGO_PKG_VERSION"),
                    })?;
                } else {
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "INVALID_START",
                        message: "unsupported protocol or configuration",
                        recoverable: false,
                    })?;
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                staged_path,
                object_id,
                metadata,
            }) => {
                if !started || input_id.len() > 256 || input_id.chars().any(char::is_control) {
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "invalid input or missing start",
                        recoverable: false,
                    })?;
                    continue;
                }
                let source = metadata
                    .get("source_path")
                    .or_else(|| metadata.get("sourcePath"))
                    .and_then(Value::as_str);
                let result = source
                    .ok_or("canonical source provenance is required")
                    .and_then(|source| {
                        audit_file_limited(
                            &staged_path,
                            source,
                            object_id.as_ref(),
                            &cancelled,
                            input_limit,
                        )
                    });
                match result {
                    Ok(artifact) => {
                        let frame = ArtifactFrame {
                            kind: "artifact",
                            input_id: &input_id,
                            artifact,
                        };
                        if !output.write_frame(&frame, false, 64 * 1024)? {
                            output.control(&ErrorFrame {
                                kind: "error",
                                input_id: None,
                                code: "OUTPUT_LIMIT",
                                message: "run output budget exhausted",
                                recoverable: false,
                            })?;
                            return Err(io::Error::other("output budget exhausted"));
                        }
                        output.control(&CompleteFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: OkStats { artifacts: 1 },
                        })?;
                    }
                    Err(message) => {
                        output.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: "WLAN_INPUT_REJECTED",
                            message,
                            recoverable: true,
                        })?;
                        output.control(&CompleteFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: ErrStats {
                                artifacts: 0,
                                cancelled: cancelled.load(Ordering::Relaxed),
                            },
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => {
                started = false;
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
