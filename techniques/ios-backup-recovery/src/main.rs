use martyrdom_ios_backup_recovery::{
    Artifact, ArtifactSink, DerivedFile, InputMessage, PluginError, RecoveryConfig, Warning,
    recover_input,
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
const MAX_PROTOCOL_BYTES: u64 = (i64::MAX - 1) as u64;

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
    Invalid,
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-ios-backup-recovery: {error}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let reader_cancelled = cancelled.clone();
    thread::Builder::new()
        .name("protocol-reader".into())
        .spawn(move || read_commands(tx, reader_cancelled))
        .map_err(PluginError::Io)?;
    let mut output = ProtocolOutput::new(BufWriter::new(io::stdout().lock()));
    let mut config = None;
    while let Ok(inbound) = rx.recv() {
        match inbound {
        Inbound::Command(Command::Start{protocol,config:requested,..}) => {
            if protocol!=PROTOCOL { output.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":"unsupported protocol","recoverable":false}))?; continue; }
            cancelled.store(false,Ordering::Relaxed);
            match RecoveryConfig::from_json(&requested) { Ok(value)=>{config=Some(value);output.frame(&json!({"type":"ready","plugin_version":env!("CARGO_PKG_VERSION"),"capabilities":{"derived_file":true,"controlled_output_config":"outputDirectory","formats":["Manifest.db-era iTunes/Finder ZIP"],"encryption":["software backup keybag","AES-256-CBC","RFC3394"],"output":["logical TAR"]}}))?}, Err(error)=>{config=None;output.frame(&json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":false}))?} }
        }
        Inbound::Command(Command::Input{input_id,object_id,staged_path,companions,metadata}) => {
            let Some(config)=config.as_ref() else { output.frame(&json!({"type":"error","input_id":input_id,"code":"INVALID_CONFIG","message":"a valid start configuration must precede input","recoverable":false}))?; continue; };
            let input=InputMessage{input_id:input_id.clone(),object_id,staged_path,companions,metadata};
            let (result,a,d,w)={let mut sink=ProtocolSink::new(&input_id,&mut output);let r=recover_input(&input,config,cancelled.clone(),&mut sink);(r,sink.artifacts,sink.derived,sink.warnings)};
            match result { Ok(stats)=>output.frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))?, Err(error)=>{output.frame(&json!({"type":"error","input_id":input_id,"code":error.code(),"message":error.to_string(),"recoverable":error.recoverable()}))?;output.frame(&json!({"type":"complete","input_id":input_id,"stats":{"artifacts":a,"derived_files":d,"warnings":w,"input_bytes":0,"output_bytes":0,"cancelled":matches!(error,PluginError::Cancelled)}}))?;} }
        }
        Inbound::Command(Command::Cancel)=>cancelled.store(true,Ordering::Relaxed),
        Inbound::Command(Command::Finish)|Inbound::End=>break,
        Inbound::Invalid=>output.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid protocol message","recoverable":false}))?,
    }
    }
    output.flush()
}
fn read_commands(tx: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    for line in BufReader::new(io::stdin().lock()).lines() {
        let Ok(line) = line else {
            let _ = tx.send(Inbound::Invalid);
            return;
        };
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Command>(&line) {
            Ok(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
                let _ = tx.send(Inbound::Command(Command::Cancel));
            }
            Ok(value) => {
                if tx.send(Inbound::Command(value)).is_err() {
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
struct ProtocolOutput<W> {
    writer: W,
    written: u64,
}
impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W) -> Self {
        Self { writer, written: 0 }
    }
    fn frame(&mut self, value: &Value) -> Result<(), PluginError> {
        let mut bytes = serde_json::to_vec(value)?;
        bytes.push(b'\n');
        self.written = self
            .written
            .checked_add(bytes.len() as u64)
            .ok_or(PluginError::ProtocolOutputLimit)?;
        if self.written > MAX_PROTOCOL_BYTES {
            return Err(PluginError::ProtocolOutputLimit);
        }
        self.writer.write_all(&bytes)?;
        self.writer.flush()?;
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
    derived: u64,
    warnings: u64,
}
impl<'a, W: Write> ProtocolSink<'a, W> {
    fn new(input_id: &'a str, output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            input_id,
            output,
            artifacts: 0,
            derived: 0,
            warnings: 0,
        }
    }
}
impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.output
            .frame(&json!({"type":"artifact","input_id":self.input_id,"artifact":a}))?;
        self.artifacts += 1;
        Ok(())
    }
    fn derived_file(&mut self, f: DerivedFile) -> Result<(), PluginError> {
        self.output.frame(&json!({"type":"derived_file","input_id":self.input_id,"path":f.path,"relative_path":f.relative_path,"name":f.name,"relationship":f.relationship,"parent_container":f.parent_container,"size":f.size,"sha256":f.sha256}))?;
        self.derived += 1;
        Ok(())
    }
    fn warning(&mut self, w: Warning) -> Result<(), PluginError> {
        self.output.frame(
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
        self.output.frame(&json!({"type":"progress","input_id":self.input_id,"completed":completed,"total":total,"message":message}))
    }
}
