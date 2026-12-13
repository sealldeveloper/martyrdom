use std::io::{self, BufRead, Write};

use postmortem_deleted_file_recovery::TECHNIQUE_VERSION;
use serde::Deserialize;
use serde_json::{Value, json};

const PROTOCOL: &str = "postmortem.plugin/v1";
const OUTPUT_LIMIT: u64 = 64 * 1024 * 1024;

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
        #[allow(dead_code)]
        staged_path: std::path::PathBuf,
    },
    Cancel,
    Finish,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("postmortem-deleted-file-recovery: {error}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(stdout.lock());
    let mut started = false;
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let command = match serde_json::from_str::<Command>(&line) {
            Ok(command) => command,
            Err(error) => {
                output.frame(&json!({
                    "type":"error","code":"PROTOCOL_ERROR",
                    "message":error.to_string(),"recoverable":false
                }))?;
                continue;
            }
        };
        match command {
            Command::Start {
                protocol, config, ..
            } => {
                if protocol != PROTOCOL {
                    started = false;
                    output.frame(&json!({
                        "type":"error","code":"PROTOCOL_ERROR",
                        "message":format!("unsupported protocol {protocol:?}"),
                        "recoverable":false
                    }))?;
                    continue;
                }
                started = true;
                output.frame(&json!({
                    "type":"ready",
                    "plugin_version":TECHNIQUE_VERSION,
                    "capabilities":{
                        "coordinator_materialization_required":true,
                        "direct_evidence_access":false,
                        "writes_evidence":false,
                        "relationship":"recovered_deleted_file",
                        "contract":"postmortem.deleted-file-recovery-plan/v1",
                        "requested_config_present":!config.is_null()
                    }
                }))?;
            }
            Command::Input { input_id, .. } => {
                let message = if started {
                    "the coordinator must select a deleted catalog record, materialize its exact stream through a capability-safe image reader, then call the library claim validator; direct image recovery is intentionally unavailable"
                } else {
                    "a successful start must precede input"
                };
                output.frame(&json!({
                    "type":"error","input_id":input_id,
                    "code":if started {"COORDINATOR_MATERIALIZATION_REQUIRED"} else {"PROTOCOL_ERROR"},
                    "message":message,"recoverable":false
                }))?;
                output.frame(&json!({
                    "type":"complete","input_id":input_id,
                    "stats":{"artifacts":0,"derived_files":0,"warnings":0,"cancelled":false}
                }))?;
            }
            Command::Cancel => {}
            Command::Finish => break,
        }
    }
    output.writer.flush()
}

struct ProtocolOutput<W> {
    writer: W,
    written: u64,
}

impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W) -> Self {
        Self { writer, written: 0 }
    }

    fn frame(&mut self, value: &Value) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(value)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        bytes.push(b'\n');
        self.written = self
            .written
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("protocol output limit exceeded"))?;
        if self.written > OUTPUT_LIMIT {
            return Err(io::Error::other("protocol output limit exceeded"));
        }
        self.writer.write_all(&bytes)?;
        self.writer.flush()
    }
}
