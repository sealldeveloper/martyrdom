use std::{
    io::{self, BufReader, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::sync_channel,
    },
    thread,
};

use martyrdom_windows_iis::{Config, Input, MAX_OUTPUT, Result, VERSION, bounded_line, parse};
use serde_json::{Value, json};

fn main() {
    if let Err(code) = run() {
        eprintln!("martyrdom-windows-iis: {code}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = sync_channel::<std::result::Result<Value, &'static str>>(8);
    let reader_cancelled = cancelled.clone();
    thread::spawn(move || {
        let mut reader = BufReader::with_capacity(8192, io::stdin().lock());
        let never = AtomicBool::new(false);
        loop {
            let line = match bounded_line(&mut reader, 65536, &never) {
                Ok(line) if line.is_empty() => break,
                Ok(line) => line,
                Err(code) => {
                    reader_cancelled.store(true, Ordering::Relaxed);
                    let _ = tx.send(Err(code));
                    break;
                }
            };
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let command = serde_json::from_slice::<Value>(&line).map_err(|_| "PROTOCOL_ERROR");
            if command
                .as_ref()
                .ok()
                .and_then(|v| v.get("type"))
                .and_then(Value::as_str)
                == Some("cancel")
            {
                reader_cancelled.store(true, Ordering::Relaxed);
                continue;
            }
            // Bounded backpressure, not rejection: the coordinator writes eager
            // batches while concurrently consuming stdout. A cancel cannot be
            // observed until preceding stdin frames have passed this boundary.
            if tx.send(command).is_err() {
                break;
            }
        }
    });

    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut written = 0u64;
    let mut active = None;
    let mut started = false;
    let mut frame = |value: Value| -> Result<()> {
        let mut bytes = serde_json::to_vec(&value).map_err(|_| "JSON_ERROR")?;
        bytes.push(b'\n');
        if written + bytes.len() as u64 > MAX_OUTPUT {
            return Err("OUTPUT_LIMIT");
        }
        out.write_all(&bytes).map_err(|_| "OUTPUT_IO_ERROR")?;
        out.flush().map_err(|_| "OUTPUT_IO_ERROR")?;
        written += bytes.len() as u64;
        Ok(())
    };
    let mut artifact_bytes = 0u64;
    for command in rx {
        let command = match command {
            Ok(command) => command,
            Err(code) => {
                frame(json!({"type":"error","code":code,"message":code,"recoverable":false}))?;
                break;
            }
        };
        match command.get("type").and_then(Value::as_str) {
            Some("start") if !started => {
                started = true;
                if command.get("protocol").and_then(Value::as_str) != Some("martyrdom.plugin/v1")
                    || !command.get("run_id").is_some_and(Value::is_string)
                {
                    frame(
                        json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid start","recoverable":false}),
                    )?;
                    continue;
                }
                match Config::from_json(command.get("config").unwrap_or(&Value::Null)) {
                    Ok(config) => {
                        active = Some(config);
                        frame(json!({"type":"ready","plugin_version":VERSION}))?;
                    }
                    Err(code) => frame(
                        json!({"type":"error","code":code,"message":code,"recoverable":false}),
                    )?,
                }
            }
            Some("input") => {
                let input = match serde_json::from_value::<Input>(command) {
                    Ok(input) => input,
                    Err(_) => {
                        frame(
                            json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid input","recoverable":false}),
                        )?;
                        continue;
                    }
                };
                if input.input_id.len() > 256 {
                    return Err("PROTOCOL_ERROR");
                }
                let mut count = 0u64;
                let result = match active {
                    None => Err("PROTOCOL_ERROR"),
                    Some(config) => parse(&input, config, &cancelled, |artifact| {
                        let value = json!({"type":"artifact","input_id":input.input_id,"artifact":artifact});
                        let size =
                            serde_json::to_vec(&value).map_err(|_| "JSON_ERROR")?.len() as u64 + 1;
                        if artifact_bytes + size > MAX_OUTPUT - 65536 {
                            return Err("OUTPUT_LIMIT");
                        }
                        artifact_bytes += size;
                        frame(value)?;
                        count += 1;
                        Ok(())
                    }),
                };
                match result {
                    Ok(stats) => {
                        frame(json!({"type":"complete","input_id":input.input_id,"stats":stats}))?
                    }
                    Err(code) => {
                        frame(
                            json!({"type":"error","input_id":input.input_id,"code":code,"message":code,"recoverable":code!="PROTOCOL_ERROR"}),
                        )?;
                        frame(
                            json!({"type":"complete","input_id":input.input_id,"stats":{"artifacts":count,"partial":true,"partialReason":code,"cancelled":code=="CANCELLED"}}),
                        )?;
                    }
                }
            }
            Some("finish") => break,
            _ => frame(
                json!({"type":"error","code":"PROTOCOL_ERROR","message":"unexpected command","recoverable":false}),
            )?,
        }
    }
    Ok(())
}
