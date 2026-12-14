use martyrdom_openwrt_config::{MAX_BYTES, audit_file_limited};
use serde::Deserialize;
use serde_json::{Value, json};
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
const OUTPUT_LIMIT: usize = 32 * 1024 * 1024;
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
    bytes: usize,
}
impl<W: Write> Output<W> {
    fn frame(&mut self, value: Value) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.push(b'\n');
        if bytes.len() > OUTPUT_LIMIT.saturating_sub(self.bytes) {
            return Err(io::Error::other("output limit"));
        }
        self.writer.write_all(&bytes)?;
        self.writer.flush()?;
        self.bytes += bytes.len();
        Ok(())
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
            let mut reader = BufReader::new(stdin.lock());
            loop {
                let mut line = Vec::new();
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
    let mut out = Output {
        writer: BufWriter::new(stdout.lock()),
        bytes: 0,
    };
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
                    out.frame(json!({"type":"ready","plugin_version":env!("CARGO_PKG_VERSION")}))?;
                } else {
                    out.frame(json!({"type":"error","code":"INVALID_CONFIG","message":"unsupported protocol or maxInputBytes","recoverable":false}))?;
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
                    out.frame(json!({"type":"error","code":"PROTOCOL_ERROR","message":"start required","recoverable":false}))?;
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
                        let required = artifacts
                            .iter()
                            .map(|a| {
                                serde_json::to_vec(
                                    &json!({"type":"artifact","input_id":input_id,"artifact":a}),
                                )
                                .map(|b| b.len() + 1)
                            })
                            .collect::<std::result::Result<Vec<_>, _>>()?
                            .iter()
                            .sum::<usize>();
                        if required + 64 * 1024 > OUTPUT_LIMIT.saturating_sub(out.bytes) {
                            out.frame(json!({"type":"error","code":"OUTPUT_LIMIT","message":"run output budget exhausted","recoverable":false}))?;
                            return Err(io::Error::other("output budget"));
                        }
                        for artifact in artifacts {
                            out.frame(
                                json!({"type":"artifact","input_id":input_id,"artifact":artifact}),
                            )?;
                        }
                        out.frame(json!({"type":"complete","input_id":input_id,"stats":{"artifacts":count,"warnings":0}}))?;
                    }
                    Err(message) => {
                        out.frame(json!({"type":"error","input_id":input_id,"code":"OPENWRT_INPUT_REJECTED","message":message,"recoverable":true}))?;
                        out.frame(json!({"type":"complete","input_id":input_id,"stats":{"artifacts":0,"cancelled":cancelled.load(Ordering::Relaxed)}}))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => {
                active = None;
                out.frame(json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid or oversized frame","recoverable":false}))?;
            }
        }
    }
    Ok(())
}
