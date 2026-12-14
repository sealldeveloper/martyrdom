use martyrdom_windows_credential_recovery::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseStats, PluginError, RecoveryConfig,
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
const MAX_OUTPUT: u64 = 8 * 1024 * 1024;
const MAX_FRAME: usize = 64 * 1024;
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
    if let Err(e) = run() {
        eprintln!("martyrdom-windows-credential-recovery: {e}");
        std::process::exit(1)
    }
}
fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (rc, rx) = mpsc::sync_channel(16);
    let reader_cancelled = cancelled.clone();
    thread::spawn(move || {
        for line in BufReader::new(io::stdin().lock()).lines() {
            let Ok(line) = line else {
                let _ = rc.send(Inbound::Invalid);
                return;
            };
            if line.len() > MAX_FRAME {
                let _ = rc.send(Inbound::Invalid);
                return;
            }
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Command>(&line) {
                Ok(Command::Cancel) => {
                    reader_cancelled.store(true, Ordering::Relaxed);
                    let _ = rc.send(Inbound::Command(Command::Cancel));
                }
                Ok(c) => {
                    if rc.send(Inbound::Command(c)).is_err() {
                        return;
                    }
                }
                Err(_) => {
                    let _ = rc.send(Inbound::Invalid);
                }
            }
        }
        let _ = rc.send(Inbound::End);
    });
    let mut out = Output {
        writer: BufWriter::new(io::stdout().lock()),
        written: 0,
    };
    let mut config = None;
    while let Ok(m) = rx.recv() {
        match m{Inbound::Command(Command::Start{protocol,config:raw,..})=>{if protocol!=PROTOCOL{out.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":"unsupported protocol","recoverable":false}))?;continue}match RecoveryConfig::from_json(&raw){Ok(c)=>{config=Some(c);out.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION,"capabilities":{"authenticated_recovery":true,"persistent_masterkey_bytes":false}}))?},Err(e)=>{config=None;out.frame(&json!({"type":"error","code":e.code(),"message":e.to_string(),"recoverable":false}))?}}},Inbound::Command(Command::Input{input_id,object_id,staged_path,companions,metadata})=>{let Some(c)=config.as_ref()else{out.frame(&json!({"type":"error","input_id":input_id,"code":"INVALID_CONFIG","message":"valid start required","recoverable":false}))?;continue};let input=InputMessage{input_id:input_id.clone(),object_id,staged_path,companions,metadata};let(result,count)={let mut sink=Sink{input_id:&input_id,out:&mut out,count:0};let result=recover_input(&input,c,cancelled.clone(),&mut sink);(result,sink.count)};match result{Ok(s)=>out.frame(&json!({"type":"complete","input_id":input_id,"stats":s}))?,Err(e)=>{out.frame(&json!({"type":"error","input_id":input_id,"code":e.code(),"message":e.to_string(),"recoverable":e.recoverable()}))?;out.frame(&json!({"type":"complete","input_id":input_id,"stats":ParseStats{artifacts:count,warnings:1,cancelled:matches!(e,PluginError::Cancelled),..Default::default()}}))?}}},Inbound::Command(Command::Cancel)=>cancelled.store(true,Ordering::Relaxed),Inbound::Command(Command::Finish)|Inbound::End=>break,Inbound::Invalid=>out.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid or oversized protocol frame","recoverable":false}))?}
    }
    Ok(())
}
struct Output<W> {
    writer: W,
    written: u64,
}
impl<W: Write> Output<W> {
    fn frame(&mut self, v: &Value) -> Result<(), PluginError> {
        let mut b = serde_json::to_vec(v)?;
        b.push(b'\n');
        self.written = self
            .written
            .checked_add(b.len() as u64)
            .ok_or(PluginError::OutputLimit(MAX_OUTPUT))?;
        if self.written > MAX_OUTPUT {
            return Err(PluginError::OutputLimit(MAX_OUTPUT));
        }
        self.writer.write_all(&b)?;
        self.writer.flush()?;
        Ok(())
    }
}
struct Sink<'a, W> {
    input_id: &'a str,
    out: &'a mut Output<W>,
    count: u64,
}
impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.out
            .frame(&json!({"type":"artifact","input_id":self.input_id,"artifact":a}))?;
        self.count += 1;
        Ok(())
    }
    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError> {
        self.out.frame(&json!({"type":"progress","input_id":self.input_id,"completed":c,"total":t,"message":m}))
    }
}
