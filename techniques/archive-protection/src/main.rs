use martyrdom_archive_protection::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, PluginError, Warning,
    analyze_input,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;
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
    if let Err(e) = run() {
        eprintln!("martyrdom-archive-protection: {e}");
        std::process::exit(1)
    }
}
fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let rc = cancelled.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(tx, rc))
        .map_err(PluginError::Io)?;
    let mut out = Output::new(BufWriter::new(io::stdout().lock()), MAX_OUTPUT);
    let mut config = None;
    while let Ok(msg) = rx.recv() {
        match msg {
            Inbound::Command(Command::Start {
                protocol,
                config: requested,
                ..
            }) => {
                if protocol != PROTOCOL {
                    config = None;
                    out.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":format!("unsupported protocol {protocol:?}"),"recoverable":false}))?
                } else {
                    cancelled.store(false, Ordering::Relaxed);
                    match ParseConfig::from_json(&requested) {
                        Ok(c) => {
                            config = Some(c);
                            out.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION,"formats":["zip","zip64","rar4","rar5","7z"]}))?
                        }
                        Err(e) => {
                            config = None;
                            out.frame(&json!({"type":"error","code":e.code(),"message":e.to_string(),"recoverable":false}))?
                        }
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
                let Some(c) = config.as_ref() else {
                    out.frame(&json!({"type":"error","input_id":input_id,"code":"PROTOCOL_ERROR","message":"a successful start must precede input","recoverable":false}))?;
                    continue;
                };
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let (result, a, w) = {
                    let mut sink = Sink::new(&input_id, &mut out);
                    let result = analyze_input(&input, c, cancelled.as_ref(), &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => {
                        out.frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))?
                    }
                    Err(e) => {
                        out.frame(&json!({"type":"error","input_id":input_id,"code":e.code(),"message":e.to_string(),"recoverable":e.recoverable()}))?;
                        out.frame(&json!({"type":"complete","input_id":input_id,"stats":{"artifacts":a,"warnings":w,"cancelled":matches!(e,PluginError::Cancelled)}}))?
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(m) => out.frame(
                &json!({"type":"error","code":"PROTOCOL_ERROR","message":m,"recoverable":false}),
            )?,
        }
    }
    out.flush()
}
fn read_commands(tx: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    for line in BufReader::new(io::stdin().lock()).lines() {
        let line = match line {
            Ok(v) => v,
            Err(e) => {
                let _ = tx.send(Inbound::Invalid(format!("stdin read failed: {e}")));
                return;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Command>(&line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = tx.send(Inbound::Command(Command::Cancel));
            }
            Ok(c) => {
                if tx.send(Inbound::Command(c)).is_err() {
                    return;
                }
            }
            Err(e) => {
                if tx.send(Inbound::Invalid(e.to_string())).is_err() {
                    return;
                }
            }
        }
    }
    let _ = tx.send(Inbound::End);
}
struct Output<W> {
    writer: W,
    written: u64,
    limit: u64,
}
impl<W: Write> Output<W> {
    fn new(writer: W, limit: u64) -> Self {
        Self {
            writer,
            written: 0,
            limit,
        }
    }
    fn frame(&mut self, v: &Value) -> Result<(), PluginError> {
        let mut b = serde_json::to_vec(v)?;
        b.push(b'\n');
        let n = self
            .written
            .checked_add(b.len() as u64)
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if n > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(&b)?;
        self.writer.flush()?;
        self.written = n;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}
struct Sink<'a, W> {
    input_id: &'a str,
    out: &'a mut Output<W>,
    artifacts: u64,
    warnings: u64,
}
impl<'a, W> Sink<'a, W> {
    fn new(input_id: &'a str, out: &'a mut Output<W>) -> Self {
        Self {
            input_id,
            out,
            artifacts: 0,
            warnings: 0,
        }
    }
}
impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.out
            .frame(&json!({"type":"artifact","input_id":self.input_id,"artifact":a}))?;
        self.artifacts += 1;
        Ok(())
    }
    fn warning(&mut self, w: Warning) -> Result<(), PluginError> {
        self.out.frame(
            &json!({"type":"warning","input_id":self.input_id,"code":w.code,"message":w.message}),
        )?;
        self.warnings += 1;
        Ok(())
    }
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.out.frame(&json!({"type":"progress","input_id":self.input_id,"completed":completed,"total":total,"message":message}))
    }
}
