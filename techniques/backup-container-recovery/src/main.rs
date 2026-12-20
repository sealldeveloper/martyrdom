use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use martyrdom_backup_container_recovery::{Config, Error, Input, recover};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_FRAME: usize = 2 * 1024 * 1024;
const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        #[allow(dead_code)]
        run_id: String,
        #[serde(default = "default_config")]
        config: Value,
    },
    Input {
        #[serde(flatten)]
        input: Input,
    },
    Cancel,
    Finish,
}

fn default_config() -> Value {
    json!({})
}

enum Message {
    Command(Command),
    Invalid,
    End,
}

fn main() {
    if run().is_err() {
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let reader_cancelled = cancelled.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(io::stdin().lock()).lines() {
            let Ok(line) = line else {
                let _ = tx.send(Message::Invalid);
                break;
            };
            let line = Zeroizing::new(line);
            if line.trim().is_empty() {
                continue;
            }
            if line.len() > MAX_FRAME {
                let _ = tx.send(Message::Invalid);
                continue;
            }
            let parsed = serde_json::from_str::<Command>(&line);
            if matches!(&parsed, Ok(Command::Cancel)) {
                reader_cancelled.store(true, Ordering::Relaxed);
                let _ = tx.send(Message::Command(Command::Cancel));
                continue;
            }
            let message = match parsed {
                Ok(value) => Message::Command(value),
                Err(_) => Message::Invalid,
            };
            if tx.send(message).is_err() {
                return;
            }
        }
        let _ = tx.send(Message::End);
    });

    let mut writer = BufWriter::new(io::stdout().lock());
    let mut written = 0u64;
    let mut emit = |value: Value| -> io::Result<()> {
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.push(b'\n');
        written = written
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("output limit"))?;
        if written > MAX_OUTPUT {
            return Err(io::Error::other("output limit"));
        }
        writer.write_all(&bytes)?;
        writer.flush()
    };

    let mut config: Option<Config> = None;
    for message in rx {
        match message {
            Message::Command(Command::Start {
                protocol,
                config: requested,
                ..
            }) => {
                if protocol != PROTOCOL {
                    emit(json!({
                        "type": "error",
                        "code": "PROTOCOL_ERROR",
                        "message": "unsupported protocol",
                        "recoverable": false
                    }))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match Config::from_json(requested) {
                    Ok(next) => {
                        config = Some(next);
                        emit(json!({
                            "type": "ready",
                            "plugin_version": env!("CARGO_PKG_VERSION"),
                            "capabilities": {
                                "derived_file": true,
                                "controlled_output_config": "outputDirectory",
                                "formats": ["rar5", "age", "aescrypt_v2", "restic_key", "borg_key"],
                                "emits_raw_key_material": false
                            }
                        }))?;
                    }
                    Err(error) => {
                        config = None;
                        emit(json!({
                            "type": "error",
                            "code": error.code(),
                            "message": error.message(),
                            "recoverable": false
                        }))?;
                    }
                }
            }
            Message::Command(Command::Input { input }) => {
                let Some(config) = &config else {
                    emit(json!({
                        "type": "error",
                        "input_id": input.input_id,
                        "code": "INVALID_CONFIG",
                        "message": "valid start required",
                        "recoverable": false
                    }))?;
                    continue;
                };
                let id = input.input_id.clone();
                match recover(&input, config, &cancelled) {
                    Ok(outcome) => {
                        for artifact in outcome.artifacts {
                            emit(json!({
                                "type": "artifact",
                                "input_id": id,
                                "artifact": artifact
                            }))?;
                        }
                        for derived in outcome.derived_files {
                            emit(json!({
                                "type": "derived_file",
                                "input_id": id,
                                "path": derived.path,
                                "relative_path": derived.relative_path,
                                "name": derived.name,
                                "relationship": derived.relationship,
                                "parent_container": derived.parent_container,
                                "size": derived.size,
                                "sha256": derived.sha256
                            }))?;
                        }
                        emit(json!({
                            "type": "complete",
                            "input_id": id,
                            "stats": outcome.stats
                        }))?;
                    }
                    Err(error) => {
                        emit(json!({
                            "type": "error",
                            "input_id": id,
                            "code": error.code(),
                            "message": error.message(),
                            "recoverable": true
                        }))?;
                        emit(json!({
                            "type": "complete",
                            "input_id": id,
                            "stats": {
                                "artifacts": 0,
                                "derived_files": 0,
                                "warnings": 0,
                                "bytes_extracted": 0,
                                "cancelled": matches!(error, Error::Cancelled)
                            }
                        }))?;
                    }
                }
            }
            Message::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Message::Command(Command::Finish) | Message::End => break,
            Message::Invalid => {
                emit(json!({
                    "type": "error",
                    "code": "PROTOCOL_ERROR",
                    "message": "invalid protocol frame",
                    "recoverable": false
                }))?;
            }
        }
    }
    Ok(())
}
