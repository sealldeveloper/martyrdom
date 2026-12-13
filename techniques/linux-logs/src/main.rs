use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use postmortem_linux_logs::{
    Artifact, ArtifactSink, InputMessage, LinuxLogsRun, PLUGIN_VERSION, ParseConfig, ParseStats,
    PluginError, Warning,
};
use serde::Deserialize;
use serde_json::{Value, json};

const PROTOCOL: &str = "postmortem.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Deserialize)]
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
        eprintln!("postmortem-linux-logs: {error}");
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
    let mut output = ProtocolOutput::new(BufWriter::new(stdout.lock()), MAX_OUTPUT_BYTES);
    let mut run = None::<LinuxLogsRun>;
    let mut failed = BTreeSet::new();

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start { protocol, run_id: _, config }) => {
                if protocol != PROTOCOL {
                    output.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":format!("unsupported protocol {protocol:?}"),"recoverable":false}))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match ParseConfig::from_json(&config) {
                    Ok(config) => {
                        run = Some(LinuxLogsRun::new(config, cancelled.clone()));
                        failed.clear();
                        output.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION}))?;
                    }
                    Err(error) => {
                        run = None;
                        output.frame(&json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":false}))?;
                    }
                }
            }
            Inbound::Command(Command::Input { input_id, object_id, staged_path, companions, metadata }) => {
                let Some(active) = run.as_mut() else {
                    output.frame(&json!({"type":"error","input_id":input_id,"code":"PROTOCOL_ERROR","message":"a valid start message must precede input","recoverable":false}))?;
                    continue;
                };
                let input = InputMessage { input_id: input_id.clone(), object_id, staged_path, companions, metadata };
                if let Err(error) = active.ingest(input) {
                    output.frame(&json!({"type":"error","input_id":input_id,"code":error.code(),"message":error.to_string(),"recoverable":error.recoverable()}))?;
                    if !error.recoverable() { return Err(error); }
                    output.frame(&json!({"type":"complete","input_id":input_id,"stats":ParseStats::default()}))?;
                    failed.insert(input_id);
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) => {
                if let Some(active) = run.as_mut() {
                    let mut sink = ProtocolSink::new(&mut output);
                    match active.finish(&mut sink) {
                        Ok(stats) => {
                            for (input_id, stats) in stats {
                                if !failed.contains(&input_id) {
                                    output.frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))?;
                                }
                            }
                        }
                        Err(error) => {
                            output.frame(&json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":error.recoverable()}))?;
                            if !error.recoverable() { return Err(error); }
                        }
                    }
                }
                break;
            }
            Inbound::End => break,
            Inbound::Invalid(message) => output.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":message,"recoverable":false}))?,
        }
    }
    output.flush()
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
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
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
    output: &'a mut ProtocolOutput<W>,
    artifacts: BTreeMap<String, u64>,
    warnings: BTreeMap<String, u64>,
}

impl<'a, W> ProtocolSink<'a, W> {
    fn new(output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            output,
            artifacts: BTreeMap::new(),
            warnings: BTreeMap::new(),
        }
    }
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.output
            .frame(&json!({"type":"artifact","input_id":input_id,"artifact":artifact}))?;
        *self.artifacts.entry(input_id.to_owned()).or_default() += 1;
        Ok(())
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&json!({"type":"warning","input_id":input_id,"code":warning.code,"message":warning.message}))?;
        *self.warnings.entry(input_id.to_owned()).or_default() += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        input_id: &str,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.frame(&json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}))
    }
}
