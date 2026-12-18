use martyrdom_openwrt_config::{MAX_BYTES, audit_file_limited};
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
const FRAME_LIMIT: u64 = 64 * 1024;
const OUTPUT_LIMIT: usize = (isize::MAX - 1) as usize;
const OUTPUT_BUFFER_CAPACITY: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_CAPACITY: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    plugin_version: &'a str,
}

#[derive(Serialize)]
struct ErrorFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_id: Option<&'a str>,
    code: &'a str,
    message: &'a str,
    recoverable: bool,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    artifact: &'a Value,
}

#[derive(Serialize)]
struct OkStats {
    artifacts: usize,
    warnings: u64,
}

#[derive(Serialize)]
struct RejectedStats {
    artifacts: usize,
    cancelled: bool,
}

#[derive(Serialize)]
struct CompleteFrame<'a, S: Serialize> {
    #[serde(rename = "type")]
    frame_type: &'static str,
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
        companions: Vec<PathBuf>,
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
    bytes: usize,
}
impl<W: Write> Output<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            encoded: Vec::with_capacity(4096),
            bytes: 0,
        }
    }
    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) -> io::Result<()> {
        self.encoded.clear();
        serde_json::to_writer(&mut self.encoded, value)?;
        self.encoded.push(b'\n');
        if self.encoded.len() > OUTPUT_LIMIT.saturating_sub(self.bytes) {
            return Err(io::Error::other("output limit"));
        }
        self.writer.write_all(&self.encoded)?;
        if flush {
            self.writer.flush()?;
        }
        self.bytes += self.encoded.len();
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_CAPACITY {
            self.encoded = Vec::with_capacity(MAX_RETAINED_ENCODED_CAPACITY);
        }
        Ok(())
    }
    fn control_frame<T: Serialize>(&mut self, value: &T) -> io::Result<()> {
        self.write_frame(value, true)
    }
    fn write_preencoded(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > OUTPUT_LIMIT.saturating_sub(self.bytes) {
            return Err(io::Error::other("output limit"));
        }
        self.writer.write_all(bytes)?;
        self.bytes += bytes.len();
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}
fn config_limit(value: &Value) -> Option<usize> {
    if value.is_null() {
        return Some(MAX_BYTES);
    }
    let map = value.as_object()?;
    if map.keys().any(|k| k != "maxInputBytes") {
        return None;
    }
    let limit = match map.get("maxInputBytes") {
        None => MAX_BYTES,
        Some(v) => usize::try_from(v.as_u64()?).ok()?,
    };
    (1..=MAX_BYTES).contains(&limit).then_some(limit)
}
fn main() {
    if run().is_err() {
        eprintln!("martyrdom-openwrt-config: bounded worker failed");
        std::process::exit(1);
    }
}
fn run() -> io::Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let reader_cancel = cancelled.clone();
    let (sender, receiver) = mpsc::sync_channel(16);
    thread::Builder::new()
        .name("openwrt-control".into())
        .spawn(move || {
            let stdin = io::stdin();
            let mut reader = BufReader::with_capacity(OUTPUT_BUFFER_CAPACITY, stdin.lock());
            let mut line = Vec::with_capacity(4096);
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
                let incoming = match serde_json::from_slice::<Command>(&line) {
                    Ok(c) => {
                        if matches!(c, Command::Cancel) {
                            reader_cancel.store(true, Ordering::Relaxed);
                        }
                        Inbound::Command(c)
                    }
                    Err(_) => Inbound::Invalid,
                };
                if sender.send(incoming).is_err() {
                    return;
                }
            }
            let _ = sender.send(Inbound::End);
        })?;
    let stdout = io::stdout();
    let mut out = Output::new(BufWriter::with_capacity(
        OUTPUT_BUFFER_CAPACITY,
        stdout.lock(),
    ));
    let mut batch = Vec::new();
    let mut active = None;
    while let Ok(inbound) = receiver.recv() {
        match inbound {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config,
            }) => {
                active = if protocol == "martyrdom.plugin/v1" {
                    config_limit(&config)
                } else {
                    None
                };
                if active.is_some() {
                    out.control_frame(&ReadyFrame {
                        frame_type: "ready",
                        plugin_version: env!("CARGO_PKG_VERSION"),
                    })?;
                } else {
                    out.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: None,
                        code: "INVALID_CONFIG",
                        message: "unsupported protocol or maxInputBytes",
                        recoverable: false,
                    })?;
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                staged_path,
                object_id,
                companions,
                metadata,
            }) => {
                let Some(limit) = active else {
                    out.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "start required",
                        recoverable: false,
                    })?;
                    continue;
                };
                if input_id.len() > 256 || input_id.chars().any(char::is_control) {
                    return Err(io::Error::other("invalid input ID"));
                }
                let source = metadata
                    .get("source_path")
                    .or_else(|| metadata.get("sourcePath"))
                    .and_then(Value::as_str);
                let result = source
                    .ok_or("canonical source provenance required")
                    .and_then(|source| {
                        audit_file_limited(
                            &staged_path,
                            source,
                            object_id.as_ref(),
                            &cancelled,
                            limit,
                            &companions,
                        )
                    });
                match result {
                    Ok(artifacts) => {
                        let count = artifacts.len();
                        let remaining = OUTPUT_LIMIT.saturating_sub(out.bytes);
                        batch.clear();
                        let mut exceeded = 64 * 1024 > remaining;
                        if !exceeded {
                            for artifact in &artifacts {
                                serde_json::to_writer(
                                    &mut batch,
                                    &ArtifactFrame {
                                        frame_type: "artifact",
                                        input_id: &input_id,
                                        artifact,
                                    },
                                )?;
                                batch.push(b'\n');
                                if batch.len().saturating_add(64 * 1024) > remaining {
                                    exceeded = true;
                                    break;
                                }
                            }
                        }
                        if exceeded {
                            out.control_frame(&ErrorFrame {
                                frame_type: "error",
                                input_id: None,
                                code: "OUTPUT_LIMIT",
                                message: "run output budget exhausted",
                                recoverable: false,
                            })?;
                            return Err(io::Error::other("output budget"));
                        }
                        out.write_preencoded(&batch)?;
                        batch.clear();
                        if batch.capacity() > MAX_RETAINED_ENCODED_CAPACITY {
                            batch = Vec::with_capacity(MAX_RETAINED_ENCODED_CAPACITY);
                        }
                        out.control_frame(&CompleteFrame {
                            frame_type: "complete",
                            input_id: &input_id,
                            stats: OkStats {
                                artifacts: count,
                                warnings: 0,
                            },
                        })?;
                    }
                    Err(message) => {
                        out.control_frame(&ErrorFrame {
                            frame_type: "error",
                            input_id: Some(&input_id),
                            code: "OPENWRT_INPUT_REJECTED",
                            message,
                            recoverable: true,
                        })?;
                        out.control_frame(&CompleteFrame {
                            frame_type: "complete",
                            input_id: &input_id,
                            stats: RejectedStats {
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
                active = None;
                out.control_frame(&ErrorFrame {
                    frame_type: "error",
                    input_id: None,
                    code: "PROTOCOL_ERROR",
                    message: "invalid or oversized frame",
                    recoverable: false,
                })?;
            }
        }
    }
    out.flush()
}
