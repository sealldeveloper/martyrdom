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

use postmortem_android_aleapp::{
    AdapterConfig, Artifact, ArtifactSink, BackendInfo, DerivedFile, InputMessage, PLUGIN_VERSION,
    PluginError, Warning, analyze_input, probe_backend,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

const PROTOCOL: &str = "postmortem.plugin/v1";
const MAX_PROTOCOL_OUTPUT_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        run_id: String,
        #[serde(default)]
        config: Value,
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
    Invalid(String),
    End,
}

struct ActiveRun {
    run_id: String,
    config: AdapterConfig,
    backend: Option<BackendInfo>,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("postmortem-android-aleapp: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(sender, reader_cancelled))?;

    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(BufWriter::new(stdout.lock()), MAX_PROTOCOL_OUTPUT_BYTES);
    let mut active: Option<ActiveRun> = None;

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id,
                config: requested,
            }) => {
                if protocol != PROTOCOL {
                    output.frame(&json!({
                        "type":"error","code":"PROTOCOL_ERROR",
                        "message":format!("unsupported protocol {protocol:?}"),
                        "recoverable":false
                    }))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match AdapterConfig::from_json(&requested)
                    .and_then(|config| probe_backend(&config).map(|backend| (config, backend)))
                {
                    Ok((config, backend)) => {
                        output.frame(&json!({
                            "type":"ready",
                            "plugin_version":PLUGIN_VERSION,
                            "capabilities":{
                                "backend":"ALEAPP",
                                "native_available":backend.is_some(),
                                "backend_version":backend.as_ref().map(|value| &value.version),
                                "backend_sha256":backend.as_ref().map(|value| &value.sha256),
                                "backend_source":backend.as_ref().map(|value| value.source),
                                "input_types":["fs","zip","tar","gz"],
                                "html_report":true,
                                "tsv_normalization":true,
                                "timeline_normalization":true,
                                "network":false,
                                "requires_network_sandbox":true,
                                "decrypts_evidence":false,
                                "accepts_passwords":false,
                                "writes_evidence":false,
                                "external_license":"MIT (ALEAPP; supplied separately)"
                            }
                        }))?;
                        active = Some(ActiveRun {
                            run_id,
                            config,
                            backend,
                        });
                    }
                    Err(error) => {
                        active = None;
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
                let Some(active) = active.as_ref() else {
                    output.frame(&json!({
                        "type":"error","input_id":input_id,"code":"PROTOCOL_ERROR",
                        "message":"a successful start must precede input","recoverable":false
                    }))?;
                    continue;
                };
                let Some(backend) = active.backend.as_ref() else {
                    output.frame(&json!({
                        "type":"error","input_id":input_id,"code":"BACKEND_UNAVAILABLE",
                        "message":"ALEAPP was not packaged beside the worker and no absolute backendExecutable or POSTMORTEM_ALEAPP path was configured",
                        "recoverable":true
                    }))?;
                    output.frame(&json!({
                        "type":"complete","input_id":input_id,
                        "stats":{"artifacts":0,"derived_files":0,"warnings":0,
                                 "tsv_rows":0,"timeline_rows":0,"report_bytes":0,
                                 "report_files":0,"backend_exit_code":-1,"cancelled":false}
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
                let (result, emitted_artifacts, emitted_derived_files, emitted_warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result = analyze_input(
                        &input,
                        &active.config,
                        backend,
                        &active.run_id,
                        &cancelled,
                        &mut sink,
                    );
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
                            "stats":{"artifacts":emitted_artifacts,
                                     "derived_files":emitted_derived_files,
                                     "warnings":emitted_warnings,
                                     "tsv_rows":0,"timeline_rows":0,"report_bytes":0,
                                     "report_files":0,"backend_exit_code":-1,
                                     "cancelled":matches!(error,PluginError::Cancelled)}
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => output.frame(&json!({
                "type":"error","code":"PROTOCOL_ERROR","message":message,
                "recoverable":false
            }))?,
        }
    }
    output.flush()?;
    Ok(())
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    for line in BufReader::new(stdin.lock()).lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                let _ = sender.send(Inbound::Invalid(format!("stdin read failed: {error}")));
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
            Err(error) => {
                if sender.send(Inbound::Invalid(error.to_string())).is_err() {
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
            "relationship":file.relationship,"size":file.size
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
