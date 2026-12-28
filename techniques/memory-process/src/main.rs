mod analyzer;

use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        #[serde(rename = "run_id")]
        _run_id: String,
    },
    Input {
        input_id: String,
        staged_path: PathBuf,
        #[serde(default)]
        metadata: Value,
    },
    Cancel,
    Finish,
}

fn commands(tx: mpsc::SyncSender<(Option<Command>, Arc<AtomicBool>)>) -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut cancelled = Arc::new(AtomicBool::new(false));
    loop {
        let mut line = String::new();
        let n = stdin.by_ref().take(65537).read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }
        if n > 65536 {
            let _ = tx.send((None, cancelled));
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        let command = serde_json::from_str(&line).ok();
        match command {
            Some(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Some(Command::Start { .. }) => cancelled = Arc::new(AtomicBool::new(false)),
            _ => (),
        }
        if tx.send((command, cancelled.clone())).is_err() {
            return Ok(());
        }
    }
}

fn main() -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel(4);
    thread::spawn(move || commands(tx));
    let mut out = io::stdout().lock();
    let mut send = |frame: Value| -> io::Result<()> {
        writeln!(out, "{frame}")?;
        out.flush()
    };
    let mut ready = false;
    for (cmd, cancelled) in rx {
        match cmd {
            Some(Command::Start { protocol, .. }) if protocol == "martyrdom.plugin/v1" => {
                ready = true;
                send(json!({
                    "type": "ready",
                    "plugin_version": env!("CARGO_PKG_VERSION"),
                    "capability": {
                        "backend": "native",
                        "available": true,
                        "offline_enforced": true
                    }
                }))?;
            }
            Some(Command::Input {
                input_id,
                staged_path,
                metadata,
            }) if ready => {
                let wrong_source = metadata
                    .get("source_kind")
                    .is_some_and(|kind| kind != "memory-dump");
                let result = if wrong_source || cancelled.load(Ordering::Relaxed) {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid source or cancelled",
                    ))
                } else {
                    analyzer::analyze(&staged_path, &cancelled)
                };
                let stopped = cancelled.load(Ordering::Relaxed);
                let mut count = 0u64;
                match result {
                    Ok(artifacts) if !stopped => {
                        for item in artifacts {
                            send(json!({
                                "type": "artifact",
                                "input_id": input_id,
                                "artifact": {
                                    "type": item.artifact_type,
                                    "category": "data",
                                    "sensitivity": "private",
                                    "attributes": item.attributes,
                                    "provenance": {
                                        "technique": "org.martyrdom.memory-process",
                                        "source_kind": "memory-dump"
                                    }
                                }
                            }))?;
                            count += 1;
                        }
                    }
                    _ => {
                        let (code, message) = if stopped {
                            ("CANCELLED", "Run cancelled")
                        } else if wrong_source {
                            ("INPUT_ERROR", "Expected memory-dump source")
                        } else {
                            ("INPUT_ERROR", "Cannot read regular dump file")
                        };
                        send(json!({
                            "type": "error",
                            "input_id": input_id,
                            "code": code,
                            "message": message,
                            "recoverable": true
                        }))?;
                    }
                }
                send(json!({
                    "type": "complete",
                    "input_id": input_id,
                    "stats": {"artifacts": count, "warnings": 0, "cancelled": stopped}
                }))?;
            }
            Some(Command::Finish) => break,
            Some(Command::Cancel) => (),
            _ => {
                ready = false;
                send(json!({
                    "type": "error",
                    "code": "PROTOCOL_ERROR",
                    "message": "Invalid command or missing compatible start",
                    "recoverable": false
                }))?;
            }
        }
    }
    Ok(())
}
