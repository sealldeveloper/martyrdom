use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_whatsapp_crypt_recovery::{
    Config, Failure, ID, Input, Stats, VERSION, process, validate_config,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_FRAME: usize = 2 * 1024 * 1024;
const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        run_id: String,
        #[serde(default)]
        config: Config,
    },
    Input {
        input_id: String,
        #[serde(default)]
        object_id: Option<Value>,
        staged_path: PathBuf,
        #[serde(default)]
        companions: Vec<PathBuf>,
        #[serde(default)]
        metadata: Map<String, Value>,
    },
    Cancel,
    Finish,
}

enum Inbound {
    Command(Command),
    Invalid,
    End,
}

fn read_commands(tx: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let mut stdin = BufReader::new(io::stdin());
    loop {
        let mut line = Zeroizing::new(String::new());
        if stdin.read_line(&mut line).is_err() {
            let _ = tx.send(Inbound::Invalid);
            return;
        }
        if line.is_empty() {
            break;
        }
        if line.len() > MAX_FRAME {
            let _ = tx.send(Inbound::Invalid);
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Command>(&line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = tx.send(Inbound::Command(Command::Cancel));
            }
            Ok(cmd) => {
                if tx.send(Inbound::Command(cmd)).is_err() {
                    return;
                }
            }
            Err(_) => {
                let _ = tx.send(Inbound::Invalid);
            }
        }
    }
    let _ = tx.send(Inbound::End);
}

fn frame(w: &mut impl Write, used: &mut u64, v: Value) -> io::Result<()> {
    let mut encoded = Zeroizing::new(serde_json::to_vec(&v)?);
    encoded.push(b'\n');
    *used = used
        .checked_add(encoded.len() as u64)
        .filter(|value| *value <= MAX_OUTPUT)
        .ok_or_else(|| io::Error::other("protocol output budget exceeded"))?;
    w.write_all(&encoded)?;
    w.flush()
}

fn run() -> io::Result<()> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let reader_cancel = cancelled.clone();
    thread::Builder::new()
        .name("whatsapp-protocol-reader".into())
        .spawn(move || read_commands(tx, reader_cancel))?;

    let mut out = BufWriter::new(io::stdout().lock());
    let mut used = 0u64;
    let mut config: Option<Config> = None;

    while let Ok(event) = rx.recv() {
        match event {
            Inbound::Command(Command::Start {
                protocol,
                run_id,
                config: requested,
            }) => {
                let _ = run_id;
                config = None;
                if protocol != PROTOCOL || validate_config(&requested).is_err() {
                    frame(
                        &mut out,
                        &mut used,
                        json!({
                            "type": "error",
                            "code": "INVALID_CONFIG",
                            "message": "Unsupported protocol or WhatsApp recovery configuration",
                            "recoverable": false,
                        }),
                    )?;
                    continue;
                }
                config = Some(requested);
                cancelled.store(false, Ordering::Relaxed);
                frame(
                    &mut out,
                    &mut used,
                    json!({"type": "ready", "plugin_version": VERSION}),
                )?;
            }
            Inbound::Command(Command::Input {
                input_id,
                object_id,
                staged_path,
                companions,
                metadata,
            }) => {
                if let Some(cfg) = config.as_ref() {
                    let input = Input {
                        input_id: input_id.clone(),
                        object_id,
                        staged_path,
                        companions,
                        metadata,
                    };
                    match process(&input, cfg, &cancelled) {
                        Ok(result) => {
                            frame(
                                &mut out,
                                &mut used,
                                json!({
                                    "type": "artifact",
                                    "input_id": input_id,
                                    "artifact": result.artifact,
                                }),
                            )?;
                            if let Some(derived) = result.derived {
                                frame(
                                    &mut out,
                                    &mut used,
                                    json!({
                                        "type": "derived_file",
                                        "input_id": input_id,
                                        "path": derived.path,
                                        "relative_path": derived.relative_path,
                                        "name": derived.name,
                                        "relationship": derived.relationship,
                                        "sensitivity": derived.sensitivity,
                                        "mime_type": derived.mime_type,
                                        "parent_container": derived.parent_container,
                                        "size": derived.size,
                                        "sha256": derived.sha256,
                                    }),
                                )?;
                            }
                            frame(
                                &mut out,
                                &mut used,
                                json!({
                                    "type": "complete",
                                    "input_id": input_id,
                                    "stats": result.stats,
                                }),
                            )?;
                        }
                        Err(reason) => {
                            // State-only failure: never emit keys, ciphertext, source paths,
                            // keyfile contents, zlib errors, or SQLite error messages.
                            let state = reason.code().to_ascii_lowercase();
                            frame(
                                &mut out,
                                &mut used,
                                json!({
                                    "type": "artifact",
                                    "input_id": input_id,
                                    "artifact": {
                                        "type": "file.decrypted",
                                        "category": "file",
                                        "attributes": {
                                            "application": "WhatsApp",
                                            "decryption_state": state,
                                            "state": state,
                                            "materialized": false,
                                        },
                                        "provenance": {
                                            "parser": ID,
                                            "parserVersion": VERSION,
                                            "locator": "whatsapp_encrypted_backup_database",
                                        },
                                        "sensitivity": "restricted",
                                    },
                                }),
                            )?;
                            frame(
                                &mut out,
                                &mut used,
                                json!({
                                    "type": "complete",
                                    "input_id": input_id,
                                    "stats": Stats {
                                        artifacts: 1,
                                        cancelled: reason == Failure::Cancelled,
                                        ..Stats::default()
                                    },
                                }),
                            )?;
                        }
                    }
                } else {
                    frame(
                        &mut out,
                        &mut used,
                        json!({
                            "type": "error",
                            "input_id": input_id,
                            "code": "PROTOCOL_ERROR",
                            "message": "start must precede input",
                            "recoverable": false,
                        }),
                    )?;
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => {
                frame(
                    &mut out,
                    &mut used,
                    json!({
                        "type": "error",
                        "code": "PROTOCOL_ERROR",
                        "message": "Malformed command",
                        "recoverable": false,
                    }),
                )?;
            }
        }
    }
    out.flush()
}

fn main() {
    if run().is_err() {
        eprintln!("martyrdom-whatsapp-crypt-recovery: protocol I/O failure");
        std::process::exit(1);
    }
}
