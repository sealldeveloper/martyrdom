use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_windows_efs_recovery::{
    Artifact, ArtifactSink, DerivedFile, InputMessage, PluginError, RecoveryConfig, Warning,
    recover_input,
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_PROTOCOL_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;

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
        #[serde(default)]
        object_id: Option<Value>,
        staged_path: std::path::PathBuf,
        #[serde(default)]
        companions: Vec<std::path::PathBuf>,
        #[serde(default)]
        metadata: serde_json::Map<String, Value>,
    },
    Cancel,
    Finish,
}

enum Inbound {
    Command(Command),
    Invalid(String),
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-windows-efs-recovery: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(sender, reader_cancelled))
        .map_err(PluginError::Io)?;

    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(BufWriter::new(stdout.lock()), MAX_PROTOCOL_OUTPUT_BYTES);
    let mut config: Option<RecoveryConfig> = None;

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config: requested,
            }) => {
                if protocol != PROTOCOL {
                    output.frame(&json!({
                        "type":"error","code":"PROTOCOL_ERROR",
                        "message":format!("unsupported protocol {protocol:?}"),"recoverable":false
                    }))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match RecoveryConfig::from_json(&requested) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        output.frame(&json!({
                            "type":"ready","plugin_version":VERSION,
                            "capabilities":{
                                "derived_file":true,
                                "controlled_output_config":"outputDirectory",
                                "algorithms":["Windows EFS CALG_AES_256"],
                                "key_wrap":"CAPI little-endian RSA PKCS1v1.5",
                                "private_key":"PKCS8 PEM/DER, encrypted PKCS8 PEM, or authenticated PFX",
                                "metadata":"strict V1/version-2 certificate DDF",
                                "legacy_desx":false
                            }
                        }))?;
                    }
                    Err(error) => {
                        config = None;
                        output.frame(&json!({
                            "type":"error","code":error.code(),
                            "message":error.to_string(),"recoverable":false
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                object_id,
                staged_path,
                companions,
                metadata,
            }) => {
                let Some(config) = config.as_ref() else {
                    output.frame(&json!({
                        "type":"error","input_id":input_id,"code":"INVALID_CONFIG",
                        "message":"a valid start configuration must precede input",
                        "recoverable":false
                    }))?;
                    continue;
                };
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let (result, artifact_count, derived_count, warning_count) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result = recover_input(&input, config, cancelled.clone(), &mut sink);
                    (result, sink.artifacts, sink.derived_files, sink.warnings)
                };
                match result {
                    Ok(stats) => output.frame(&json!({
                        "type":"complete","input_id":input_id,"stats":stats
                    }))?,
                    Err(error) => {
                        output.frame(&json!({
                            "type":"error","input_id":input_id,"code":error.code(),
                            "message":error.to_string(),"recoverable":error.recoverable()
                        }))?;
                        output.frame(&json!({
                            "type":"complete","input_id":input_id,
                            "stats":{
                                "artifacts":artifact_count,"derived_files":derived_count,
                                "warnings":warning_count,
                                "ciphertext_bytes":0,"plaintext_bytes":0,
                                "cancelled":matches!(error,PluginError::Cancelled)
                            }
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => {
                output.frame(&json!({
                    "type":"error","code":"PROTOCOL_ERROR","message":message,
                    "recoverable":false
                }))?;
            }
        }
    }
    output.flush()?;
    Ok(())
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let reader = BufReader::new(stdin.lock());
    for line in reader.lines() {
        let line = match line {
            Ok(line) => Zeroizing::new(line),
            Err(_) => {
                let _ = sender.send(Inbound::Invalid("stdin read failed".into()));
                return;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Command>(&line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = sender.send(Inbound::Command(Command::Cancel));
            }
            Ok(command) => {
                if sender.send(Inbound::Command(command)).is_err() {
                    return;
                }
            }
            Err(_) => {
                if sender
                    .send(Inbound::Invalid("invalid protocol frame".into()))
                    .is_err()
                {
                    return;
                }
            }
        }
    }
    let _ = sender.send(Inbound::End);
}

struct ProtocolOutput<W> {
    writer: W,
    written: u64,
    limit: u64,
}

impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W, limit: u64) -> Self {
        Self {
            writer,
            written: 0,
            limit,
        }
    }

    fn frame(&mut self, value: &Value) -> Result<(), PluginError> {
        let mut encoded = serde_json::to_vec(value)?;
        encoded.push(b'\n');
        let next = self
            .written
            .checked_add(encoded.len() as u64)
            .ok_or(PluginError::ProtocolOutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::ProtocolOutputLimit(self.limit));
        }
        self.writer.write_all(&encoded)?;
        self.writer.flush()?;
        self.written = next;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}

struct ProtocolSink<'a, W> {
    input_id: &'a str,
    output: &'a mut ProtocolOutput<W>,
    artifacts: u64,
    derived_files: u64,
    warnings: u64,
}

impl<'a, W: Write> ProtocolSink<'a, W> {
    fn new(input_id: &'a str, output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            input_id,
            output,
            artifacts: 0,
            derived_files: 0,
            warnings: 0,
        }
    }
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.output.frame(&json!({
            "type":"artifact","input_id":self.input_id,"artifact":artifact
        }))?;
        self.artifacts += 1;
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.output.frame(&json!({
            "type":"derived_file","input_id":self.input_id,
            "path":file.path,"relative_path":file.relative_path,"name":file.name,
            "relationship":file.relationship,"parent_container":file.parent_container,
            "size":file.size,"sha256":file.sha256
        }))?;
        self.derived_files += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&json!({
            "type":"warning","input_id":self.input_id,
            "code":warning.code,"message":warning.message
        }))?;
        self.warnings += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.frame(&json!({
            "type":"progress","input_id":self.input_id,
            "completed":completed,"total":total,"message":message
        }))
    }
}
