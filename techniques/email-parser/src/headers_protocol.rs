//! Dedicated header-only dispatch; never invokes the full MIME parser.
use crate::{
    HEADER_PROTOCOL_OUTPUT_BYTES, HeaderConfig, HeaderError, InputMessage, parse_headers_input,
};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, BufReader, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::sync_channel,
    },
    thread,
};

fn command_line(reader: &mut impl BufRead) -> Result<Vec<u8>, HeaderError> {
    let mut bytes = Vec::with_capacity(65536);
    loop {
        let chunk = reader.fill_buf().map_err(|_| HeaderError::Io)?;
        if chunk.is_empty() {
            return Ok(bytes);
        }
        let count = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map(|n| n + 1)
            .unwrap_or(chunk.len());
        if bytes.len() + count > 65536 {
            return Err(HeaderError::Protocol);
        }
        bytes.extend_from_slice(&chunk[..count]);
        reader.consume(count);
        if bytes.ends_with(b"\n") {
            return Ok(bytes);
        }
    }
}

pub fn run_headers_protocol() -> Result<(), HeaderError> {
    let cancel = Arc::new(AtomicBool::new(false));
    let reader_cancel = cancel.clone();
    let (sender, receiver) = sync_channel::<Result<Value, HeaderError>>(8);
    thread::Builder::new()
        .name("header-protocol-reader".into())
        .spawn(move || {
            let mut reader = BufReader::with_capacity(8192, io::stdin().lock());
            loop {
                let bytes = match command_line(&mut reader) {
                    Ok(bytes) if bytes.is_empty() => break,
                    Ok(bytes) => bytes,
                    Err(error) => {
                        reader_cancel.store(true, Ordering::Relaxed);
                        let _ = sender.send(Err(error));
                        break;
                    }
                };
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let command =
                    serde_json::from_slice::<Value>(&bytes).map_err(|_| HeaderError::Protocol);
                if command
                    .as_ref()
                    .ok()
                    .and_then(|v| v.get("type"))
                    .and_then(Value::as_str)
                    == Some("cancel")
                {
                    reader_cancel.store(true, Ordering::Relaxed);
                    continue;
                }
                // Bounded backpressure. Cancellation behind an unread pipeline is
                // observed only after earlier commands cross this boundary.
                if sender.send(command).is_err() {
                    break;
                }
            }
        })
        .map_err(|_| HeaderError::Io)?;

    let mut output = io::BufWriter::new(io::stdout().lock());
    let mut written = 0u64;
    let mut artifact_bytes = 0u64;
    let mut frame = |value: Value| -> Result<(), HeaderError> {
        let mut bytes = serde_json::to_vec(&value).map_err(|_| HeaderError::Protocol)?;
        bytes.push(b'\n');
        if written + bytes.len() as u64 > HEADER_PROTOCOL_OUTPUT_BYTES {
            return Err(HeaderError::OutputLimit);
        }
        output.write_all(&bytes).map_err(|_| HeaderError::Io)?;
        output.flush().map_err(|_| HeaderError::Io)?;
        written += bytes.len() as u64;
        Ok(())
    };
    let mut started = false;
    let mut active = None;
    for command in receiver {
        let command = match command {
            Ok(command) => command,
            Err(error) => {
                frame(
                    json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":false}),
                )?;
                break;
            }
        };
        match command.get("type").and_then(Value::as_str) {
            Some("start") if !started => {
                started = true;
                if command.get("protocol").and_then(Value::as_str) != Some("martyrdom.plugin/v1")
                    || !command
                        .get("run_id")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.len() <= 256)
                {
                    frame(
                        json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid start","recoverable":false}),
                    )?;
                    continue;
                }
                match HeaderConfig::from_json(command.get("config").unwrap_or(&Value::Null)) {
                    Ok(config) => {
                        active = Some(config);
                        frame(json!({"type":"ready","plugin_version":env!("CARGO_PKG_VERSION")}))?;
                    }
                    Err(error) => frame(
                        json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":false}),
                    )?,
                }
            }
            Some("input") => {
                let input = match serde_json::from_value::<InputMessage>(command) {
                    Ok(input) if input.input_id.len() <= 256 => input,
                    _ => {
                        frame(
                            json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid input","recoverable":false}),
                        )?;
                        continue;
                    }
                };
                let mut emitted = 0;
                let result = match active {
                    None => Err(HeaderError::Protocol),
                    Some(config) => {
                        parse_headers_input(&input, config, cancel.clone(), |artifact| {
                            let value = json!({"type":"artifact","input_id":input.input_id,"artifact":artifact});
                            let size = serde_json::to_vec(&value)
                                .map_err(|_| HeaderError::Protocol)?
                                .len() as u64
                                + 1;
                            if artifact_bytes + size > HEADER_PROTOCOL_OUTPUT_BYTES - 65536 {
                                return Err(HeaderError::OutputLimit);
                            }
                            frame(value)?;
                            artifact_bytes += size;
                            emitted += 1;
                            Ok(())
                        })
                    }
                };
                match result {
                    Ok(stats) => {
                        frame(json!({"type":"complete","input_id":input.input_id,"stats":stats}))?
                    }
                    Err(error) => {
                        frame(
                            json!({"type":"error","input_id":input.input_id,"code":error.code(),"message":error.to_string(),"recoverable":error!=HeaderError::Protocol}),
                        )?;
                        frame(
                            json!({"type":"complete","input_id":input.input_id,"stats":{"artifacts":emitted,"header_records":emitted,"messages":0,"attachments":0,"partial":true,"partial_reason":error.code(),"cancelled":error==HeaderError::Cancelled}}),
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
