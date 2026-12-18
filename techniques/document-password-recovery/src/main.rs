use martyrdom_document_password_recovery::{Config, Input, recover};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    Start {
        protocol: String,
        run_id: String,
        config: Value,
    },
    Input {
        input_id: String,
        staged_path: std::path::PathBuf,
        #[serde(default)]
        companions: Vec<std::path::PathBuf>,
        #[serde(default)]
        metadata: serde_json::Map<String, Value>,
        #[serde(default)]
        object_id: Option<Value>,
    },
    Cancel,
    Finish,
}

enum Message {
    Command(Command),
    Invalid,
    End,
}

fn main() {
    if run().is_err() {
        eprintln!("document recovery protocol failed");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let flag = cancelled.clone();
    thread::Builder::new()
        .name("document-protocol-reader".into())
        .spawn(move || {
            let mut reader = io::stdin().lock();
            loop {
                let mut line = Zeroizing::new(String::new());
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Message::End);
                        return;
                    }
                    Ok(n) if n <= 2 * 1024 * 1024 => {}
                    _ => {
                        let _ = tx.send(Message::Invalid);
                        return;
                    }
                }
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<Command>(&line) {
                    Ok(Command::Cancel) => {
                        flag.store(true, Ordering::Relaxed);
                        let _ = tx.send(Message::Command(Command::Cancel));
                    }
                    Ok(command) => {
                        if tx.send(Message::Command(command)).is_err() {
                            return;
                        }
                    }
                    Err(_) => {
                        if tx.send(Message::Invalid).is_err() {
                            return;
                        }
                    }
                }
            }
        })?;
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    let mut config = None;
    let mut total = 0u64;
    while let Ok(message) = rx.recv() {
        match message {
            Message::Command(Command::Start {
                protocol,
                run_id,
                config: raw,
            }) => {
                if protocol != "martyrdom.plugin/v1" || run_id.len() > 256 || run_id.is_empty() {
                    emit(
                        &mut stdout,
                        &mut total,
                        &json!({
                            "type": "error",
                            "code": "PROTOCOL_ERROR",
                            "message": "invalid start frame",
                            "recoverable": false
                        }),
                    )?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match Config::from_json(raw) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "ready",
                                "plugin_version": env!("CARGO_PKG_VERSION"),
                                "capabilities": {
                                    "derived_file": true,
                                    "controlled_output_config": "outputDirectory",
                                    "formats": ["authenticated ECMA-376 Agile OOXML"],
                                    "pdf": false
                                }
                            }),
                        )?;
                    }
                    Err(reason) => {
                        config = None;
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "error",
                                "code": "INVALID_CONFIG",
                                "message": reason,
                                "recoverable": false
                            }),
                        )?;
                    }
                }
            }
            Message::Command(Command::Input {
                input_id,
                staged_path,
                companions,
                metadata,
                object_id,
            }) => {
                let Some(config) = config.as_ref() else {
                    emit(
                        &mut stdout,
                        &mut total,
                        &json!({
                            "type": "error",
                            "input_id": input_id,
                            "code": "INVALID_CONFIG",
                            "message": "start frame required",
                            "recoverable": false
                        }),
                    )?;
                    continue;
                };
                let input = Input {
                    input_id: input_id.clone(),
                    staged_path,
                    companions,
                    metadata,
                    object_id,
                };
                match recover(&input, config, &cancelled) {
                    Ok(result) => {
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({"type": "artifact", "input_id": input_id, "artifact": result.artifact}),
                        )?;
                        emit(&mut stdout, &mut total, &result.frame)?;
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "complete",
                                "input_id": input_id,
                                "stats": {
                                    "artifacts": 1,
                                    "derived_files": 1,
                                    "warnings": 0,
                                    "input_bytes": result.input_bytes,
                                    "output_bytes": result.size,
                                    "cancelled": false
                                }
                            }),
                        )?;
                    }
                    Err(reason) => {
                        let cancelled = reason == "cancelled";
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "error",
                                "input_id": input_id,
                                "code": if cancelled { "CANCELLED" } else { "RECOVERY_FAILED" },
                                "message": reason,
                                "recoverable": true
                            }),
                        )?;
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "complete",
                                "input_id": input_id,
                                "stats": {
                                    "artifacts": 0,
                                    "derived_files": 0,
                                    "warnings": 0,
                                    "input_bytes": 0,
                                    "output_bytes": 0,
                                    "cancelled": cancelled
                                }
                            }),
                        )?;
                    }
                }
            }
            Message::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Message::Command(Command::Finish) | Message::End => break,
            Message::Invalid => emit(
                &mut stdout,
                &mut total,
                &json!({
                    "type": "error",
                    "code": "PROTOCOL_ERROR",
                    "message": "invalid protocol message",
                    "recoverable": false
                }),
            )?,
        }
    }
    Ok(())
}

fn emit(out: &mut impl Write, total: &mut u64, value: &Value) -> io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    *total = total
        .checked_add(line.len() as u64)
        .ok_or_else(|| io::Error::other("protocol output exceeded limit"))?;
    if *total > 64 * 1024 * 1024 {
        return Err(io::Error::other("protocol output exceeded limit"));
    }
    out.write_all(&line)?;
    out.flush()
}
