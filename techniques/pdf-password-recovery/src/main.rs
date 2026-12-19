use martyrdom_pdf_password_recovery::{Config, Input, MAX_PROTOCOL_OUTPUT, recover};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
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
        #[serde(default = "empty_object")]
        config: Value,
    },
    Input {
        input_id: String,
        staged_path: PathBuf,
        #[serde(default)]
        companions: Vec<PathBuf>,
        #[serde(default)]
        metadata: serde_json::Map<String, Value>,
        #[serde(default)]
        object_id: Option<Value>,
    },
    Cancel,
    Finish,
}

fn empty_object() -> Value {
    json!({})
}

enum Message {
    Command(Command),
    Invalid,
    End,
}

fn main() {
    if run().is_err() {
        eprintln!("PDF password recovery protocol failed");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let flag = cancelled.clone();
    thread::Builder::new()
        .name("pdf-protocol-reader".into())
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
                                    "formats": [
                                        "PDF Standard Security Handler R2 (RC4-40)",
                                        "PDF Standard Security Handler R3 (RC4-128)",
                                        "PDF Standard Security Handler R4 (AES-128-CBC/RC4-128)",
                                        "PDF Standard Security Handler R5 (AES-256-CBC)",
                                        "PDF Standard Security Handler R6 (AES-256-CBC)"
                                    ],
                                    "empty_user_password_unlock": true,
                                    "pdf": true
                                }
                            }),
                        )?;
                    }
                    Err(err) => {
                        config = None;
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "error",
                                "code": err.code(),
                                "message": err.message(),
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
                    Ok(outcome) => {
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "artifact",
                                "input_id": input_id,
                                "artifact": outcome.artifact
                            }),
                        )?;
                        let derived_files = if let Some(frame) = outcome.derived_file {
                            emit(&mut stdout, &mut total, &frame)?;
                            1u64
                        } else {
                            0u64
                        };
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "complete",
                                "input_id": input_id,
                                "stats": {
                                    "artifacts": 1,
                                    "derived_files": derived_files,
                                    "warnings": 0,
                                    "input_bytes": outcome.input_bytes,
                                    "output_bytes": outcome.output_bytes,
                                    "cancelled": false
                                }
                            }),
                        )?;
                    }
                    Err(err) => {
                        emit(
                            &mut stdout,
                            &mut total,
                            &json!({
                                "type": "error",
                                "input_id": input_id,
                                "code": err.code(),
                                "message": err.message(),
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
                                    "cancelled": err.is_cancelled()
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
    if *total > MAX_PROTOCOL_OUTPUT {
        return Err(io::Error::other("protocol output exceeded limit"));
    }
    out.write_all(&line)?;
    out.flush()
}
