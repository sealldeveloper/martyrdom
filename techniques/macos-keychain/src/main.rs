use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_macos_keychain::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, PluginError, RecoveryConfig,
    Warning, parse_input_with_recovery,
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;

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

struct RunSecrets {
    password: Zeroizing<String>,
    master_key: Zeroizing<Vec<u8>>,
}
impl RunSecrets {
    fn from_json(value: &Value) -> Result<Self, PluginError> {
        let password = value
            .get("keychainPassword")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let master_hex = value
            .get("keychainMasterKeyHex")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !password.is_empty() && !master_hex.is_empty() {
            return Err(PluginError::InvalidConfig(
                "supply either keychainPassword or keychainMasterKeyHex, not both".into(),
            ));
        }
        if password.len() > 1024 || password.as_bytes().contains(&0) {
            return Err(PluginError::InvalidConfig(
                "keychainPassword must be at most 1024 bytes and contain no NUL".into(),
            ));
        }
        let master_key = if master_hex.is_empty() {
            Vec::new()
        } else {
            decode_master_key(master_hex)?
        };
        Ok(Self {
            password: Zeroizing::new(password.to_owned()),
            master_key: Zeroizing::new(master_key),
        })
    }
    fn password(&self) -> Option<&str> {
        (!self.password.is_empty()).then_some(self.password.as_str())
    }
    fn master_key(&self) -> Option<&[u8]> {
        (!self.master_key.is_empty()).then_some(self.master_key.as_slice())
    }
}
fn decode_master_key(value: &str) -> Result<Vec<u8>, PluginError> {
    if value.len() != 48 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig(
            "keychainMasterKeyHex must contain exactly 24 hexadecimal bytes".into(),
        ));
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            Ok((digit(pair[0]).unwrap() << 4) | digit(pair[1]).unwrap())
        })
        .collect()
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-macos-keychain: {error}");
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
    let mut config: Option<(ParseConfig, RunSecrets)> = None;
    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start { protocol, run_id: _, config: requested }) => {
                if protocol != PROTOCOL { output.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":format!("unsupported protocol {protocol:?}"),"recoverable":false}))?; continue; }
                cancelled.store(false, Ordering::Relaxed);
                match RunSecrets::from_json(&requested).and_then(|secrets| ParseConfig::from_json(&requested).map(|parsed| (parsed, secrets))) {
                    Ok(parsed) => { config = Some(parsed); output.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION}))?; }
                    Err(error) => { config = None; output.frame(&json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":false}))?; }
                }
            }
            Inbound::Command(Command::Input { input_id, object_id, staged_path, companions, metadata }) => {
                let Some((active_config, secrets)) = config.as_ref() else { output.frame(&json!({"type":"error","input_id":input_id,"code":"PROTOCOL_ERROR","message":"a valid start message must precede input","recoverable":false}))?; continue; };
                let input = InputMessage { input_id: input_id.clone(), object_id, staged_path, companions, metadata };
                let recovery = RecoveryConfig { password: secrets.password(), master_key: secrets.master_key() };
                let (result, artifacts, warnings) = { let mut sink = ProtocolSink::new(&input_id, &mut output); let result = parse_input_with_recovery(&input, *active_config, recovery, cancelled.clone(), &mut sink); (result, sink.artifacts, sink.warnings) };
                match result {
                    Ok(stats) => output.frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))?,
                    Err(error) => { output.frame(&json!({"type":"error","input_id":input_id,"code":error.code(),"message":error.to_string(),"recoverable":error.recoverable()}))?; output.frame(&json!({"type":"complete","input_id":input_id,"stats":{"artifacts":artifacts,"warnings":warnings,"cancelled":matches!(error, PluginError::Cancelled)}}))?; }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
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
    input_id: &'a str,
    output: &'a mut ProtocolOutput<W>,
    artifacts: u64,
    warnings: u64,
}
impl<'a, W> ProtocolSink<'a, W> {
    fn new(input_id: &'a str, output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            input_id,
            output,
            artifacts: 0,
            warnings: 0,
        }
    }
}
impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.output
            .frame(&json!({"type":"artifact","input_id":self.input_id,"artifact":artifact}))?;
        self.artifacts += 1;
        Ok(())
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&json!({"type":"warning","input_id":self.input_id,"code":warning.code,"message":warning.message}))?;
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
