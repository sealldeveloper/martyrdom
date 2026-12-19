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

use martyrdom_mail_client_credentials_recovery::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseStats, PluginError, RecoveryConfig,
    recover_input,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_FRAME: usize = 128 * 1024;
const MAX_OUTPUT: usize = 32 * 1024 * 1024;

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
        #[allow(dead_code)]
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

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-mail-client-credentials-recovery: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(16);
    let reader_cancelled = cancelled.clone();

    thread::spawn(move || {
        let mut reader = BufReader::new(io::stdin().lock());
        let mut raw_line = Zeroizing::new(Vec::new());
        loop {
            raw_line.clear();
            let read_res = reader.read_until(b'\n', &mut raw_line);
            match read_res {
                Ok(0) => {
                    let _ = tx.send(Inbound::End);
                    return;
                }
                Ok(_) => {
                    if raw_line.len() > MAX_FRAME {
                        let _ = tx.send(Inbound::Invalid);
                        return;
                    }
                    let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                        let _ = tx.send(Inbound::Invalid);
                        continue;
                    };
                    if line_str.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Command>(line_str) {
                        Ok(Command::Cancel) => {
                            reader_cancelled.store(true, Ordering::Relaxed);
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
                Err(_) => {
                    let _ = tx.send(Inbound::Invalid);
                    return;
                }
            }
        }
    });

    let mut out = Output {
        writer: BufWriter::new(io::stdout().lock()),
        written: 0,
    };
    let mut config: Option<RecoveryConfig> = None;

    while let Ok(message) = rx.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                config: value,
                ..
            }) => {
                if protocol != PROTOCOL {
                    out.frame(&json!({
                        "type": "error",
                        "code": "PROTOCOL_ERROR",
                        "message": "unsupported protocol",
                        "recoverable": false
                    }))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match RecoveryConfig::from_json(&value) {
                    Ok(cfg) => {
                        config = Some(cfg);
                        out.frame(&json!({
                            "type": "ready",
                            "plugin_version": PLUGIN_VERSION,
                            "capabilities": {
                                "thunderbird_seamonkey_nss": true,
                                "outlook_ntuser_dpapi": true,
                                "emclient_accounts_dpapi": true,
                                "authenticated_recovery": true,
                                "persistent_masterkey_bytes": false
                            }
                        }))?;
                    }
                    Err(error) => {
                        config = None;
                        out.frame(&json!({
                            "type": "error",
                            "code": error.code(),
                            "message": error.to_string(),
                            "recoverable": false
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                staged_path,
                companions,
                metadata,
                ..
            }) => {
                let Some(cfg) = config.as_ref() else {
                    out.frame(&json!({
                        "type": "error",
                        "input_id": input_id,
                        "code": "INVALID_CONFIG",
                        "message": "valid start required",
                        "recoverable": false
                    }))?;
                    continue;
                };
                let input = InputMessage {
                    input_id: input_id.clone(),
                    staged_path,
                    companions,
                    metadata,
                };
                let (result, emitted) = {
                    let mut sink = Sink {
                        input_id: &input_id,
                        out: &mut out,
                        emitted: 0,
                    };
                    let res = recover_input(&input, cfg, &cancelled, &mut sink);
                    (res, sink.emitted)
                };
                match result {
                    Ok(stats) => out.frame(&json!({
                        "type": "complete",
                        "input_id": input_id,
                        "stats": stats
                    }))?,
                    Err(error) => {
                        out.frame(&json!({
                            "type": "error",
                            "input_id": input_id,
                            "code": error.code(),
                            "message": error.to_string(),
                            "recoverable": error.recoverable()
                        }))?;
                        out.frame(&json!({
                            "type": "complete",
                            "input_id": input_id,
                            "stats": ParseStats {
                                artifacts: emitted,
                                warnings: 1,
                                cancelled: matches!(error, PluginError::Cancelled),
                                ..Default::default()
                            }
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => {
                out.frame(&json!({
                    "type": "error",
                    "code": "PROTOCOL_ERROR",
                    "message": "invalid or oversized protocol frame",
                    "recoverable": false
                }))?;
            }
        }
    }

    Ok(())
}

struct Output<W> {
    writer: W,
    written: usize,
}

impl<W: Write> Output<W> {
    fn frame(&mut self, frame: &Value) -> Result<(), PluginError> {
        let mut bytes = Zeroizing::new(serde_json::to_vec(frame)?);
        bytes.push(b'\n');
        self.written = self
            .written
            .checked_add(bytes.len())
            .ok_or(PluginError::OutputLimit)?;
        if self.written > MAX_OUTPUT {
            return Err(PluginError::OutputLimit);
        }
        self.writer.write_all(&bytes)?;
        self.writer.flush()?;
        Ok(())
    }
}

struct Sink<'a, W> {
    input_id: &'a str,
    out: &'a mut Output<W>,
    emitted: u64,
}

impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.out.frame(&json!({
            "type": "artifact",
            "input_id": self.input_id,
            "artifact": artifact
        }))?;
        self.emitted += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.out.frame(&json!({
            "type": "progress",
            "input_id": self.input_id,
            "completed": completed,
            "total": total,
            "message": message
        }))
    }
}
