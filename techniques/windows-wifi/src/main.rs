use martyrdom_windows_wifi::{MAX_BYTES, audit_file_limited};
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

const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
const FRAME_LIMIT: u64 = 64 * 1024;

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
    written: usize,
}
impl<W: Write> Output<W> {
    fn frame(&mut self, value: Value) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.push(b'\n');
        if bytes.len() > OUTPUT_LIMIT.saturating_sub(self.written) {
            return Err(io::Error::other("protocol output limit exceeded"));
        }
        self.writer.write_all(&bytes)?;
        self.writer.flush()?;
        self.written += bytes.len();
        Ok(())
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
    let mut output = Output {
        writer: BufWriter::new(stdout.lock()),
        written: 0,
    };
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
                    output.frame(
                        json!({"type":"ready", "plugin_version":env!("CARGO_PKG_VERSION")}),
                    )?;
                } else {
                    output.frame(json!({"type":"error", "code":"INVALID_START", "message":"unsupported protocol or configuration", "recoverable":false}))?;
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                staged_path,
                object_id,
                metadata,
            }) => {
                if !started || input_id.len() > 256 || input_id.chars().any(char::is_control) {
                    output.frame(json!({"type":"error", "code":"PROTOCOL_ERROR", "message":"invalid input or missing start", "recoverable":false}))?;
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
                        let frame =
                            json!({"type":"artifact", "input_id":input_id, "artifact":artifact});
                        let encoded_len = serde_json::to_vec(&frame)?.len() + 1;
                        if encoded_len + 64 * 1024 > OUTPUT_LIMIT.saturating_sub(output.written) {
                            output.frame(json!({"type":"error", "code":"OUTPUT_LIMIT", "message":"run output budget exhausted", "recoverable":false}))?;
                            return Err(io::Error::other("output budget exhausted"));
                        }
                        output.frame(frame)?;
                        output.frame(json!({"type":"complete", "input_id":input_id, "stats":{"artifacts":1}}))?;
                    }
                    Err(message) => {
                        output.frame(json!({"type":"error", "input_id":input_id, "code":"WLAN_INPUT_REJECTED", "message":message, "recoverable":true}))?;
                        output.frame(json!({"type":"complete", "input_id":input_id, "stats":{"artifacts":0, "cancelled":cancelled.load(Ordering::Relaxed)}}))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => {
                started = false;
                output.frame(json!({"type":"error", "code":"PROTOCOL_ERROR", "message":"invalid or oversized protocol frame", "recoverable":false}))?;
            }
        }
    }
    Ok(())
}
