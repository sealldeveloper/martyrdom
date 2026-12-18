use martyrdom_windows_powershell_credential_recovery::{Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseStats, PluginError, RecoveryConfig, recover_input};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{io::{self, BufRead, BufReader, BufWriter, Write}, path::PathBuf, sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc}, thread};
use zeroize::Zeroizing;
const MAX_FRAME: usize = 64 * 1024;
const MAX_OUTPUT: usize = 8 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(tag="type", rename_all="lowercase")]
enum Command {
    Start { protocol: String, #[allow(dead_code)] run_id: String, #[serde(default)] config: Value },
    Input { input_id: String, staged_path: PathBuf, #[serde(default)] companions: Vec<PathBuf>, #[serde(default)] metadata: Map<String, Value> },
    Cancel, Finish,
}
enum Inbound { Command(Command), Invalid, End }
fn main() { if let Err(error) = run() { eprintln!("powershell credential recovery: {error}"); std::process::exit(1); } }
fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(16);
    let reader_cancelled = cancelled.clone();
    thread::spawn(move || {
        for line in BufReader::new(io::stdin().lock()).lines() {
            let Ok(line) = line else { let _ = tx.send(Inbound::Invalid); return; };
            let line = Zeroizing::new(line);
            if line.len() > MAX_FRAME { let _ = tx.send(Inbound::Invalid); return; }
            if line.trim().is_empty() { continue; }
            match serde_json::from_str::<Command>(&line) {
                Ok(Command::Cancel) => { reader_cancelled.store(true, Ordering::Relaxed); let _ = tx.send(Inbound::Command(Command::Cancel)); },
                Ok(command) => { if tx.send(Inbound::Command(command)).is_err() { return; } },
                Err(_) => { let _ = tx.send(Inbound::Invalid); },
            }
        }
        let _ = tx.send(Inbound::End);
    });
    let mut out = Output { writer: BufWriter::new(io::stdout().lock()), written: 0 };
    let mut config = None;
    while let Ok(message) = rx.recv() {
        match message {
            Inbound::Command(Command::Start { protocol, config: value, .. }) => {
                if protocol != "martyrdom.plugin/v1" { out.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":"unsupported protocol","recoverable":false}))?; continue; }
                cancelled.store(false, Ordering::Relaxed);
                match RecoveryConfig::from_json(&value) {
                    Ok(value) => { config = Some(value); out.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION,"capabilities":{"authenticated_recovery":true,"persistent_masterkey_bytes":false}}))?; },
                    Err(error) => { config = None; out.frame(&json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":false}))?; },
                }
            },
            Inbound::Command(Command::Input { input_id, staged_path, companions, metadata }) => {
                let Some(config) = config.as_ref() else { out.frame(&json!({"type":"error","input_id":input_id,"code":"INVALID_CONFIG","message":"valid start required","recoverable":false}))?; continue; };
                let input = InputMessage { input_id: input_id.clone(), staged_path, companions, metadata };
                let (result, emitted) = { let mut sink = Sink { input_id: &input_id, out: &mut out, emitted: 0 }; let result = recover_input(&input, config, &cancelled, &mut sink); (result, sink.emitted) };
                match result {
                    Ok(stats) => out.frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))?,
                    Err(error) => { out.frame(&json!({"type":"error","input_id":input_id,"code":error.code(),"message":error.to_string(),"recoverable":error.recoverable()}))?; out.frame(&json!({"type":"complete","input_id":input_id,"stats":ParseStats { artifacts: emitted, warnings: 1, cancelled: matches!(error, PluginError::Cancelled), ..Default::default() }}))?; },
                }
            },
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => out.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":"invalid or oversized protocol frame","recoverable":false}))?,
        }
    }
    Ok(())
}
struct Output<W> { writer: W, written: usize }
impl<W: Write> Output<W> {
    fn frame(&mut self, frame: &Value) -> Result<(), PluginError> {
        let mut bytes = serde_json::to_vec(frame)?;
        bytes.push(b'\n');
        self.written = self.written.checked_add(bytes.len()).ok_or(PluginError::OutputLimit)?;
        if self.written > MAX_OUTPUT { return Err(PluginError::OutputLimit); }
        self.writer.write_all(&bytes)?;
        self.writer.flush()?;
        Ok(())
    }
}
struct Sink<'a, W> { input_id: &'a str, out: &'a mut Output<W>, emitted: u64 }
impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> { self.out.frame(&json!({"type":"artifact","input_id":self.input_id,"artifact":artifact}))?; self.emitted += 1; Ok(()) }
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str) -> Result<(), PluginError> { self.out.frame(&json!({"type":"progress","input_id":self.input_id,"completed":completed,"total":total,"message":message})) }
}
