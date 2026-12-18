use std::io::{self, BufRead, BufReader, BufWriter, Write};

use martyrdom_deleted_file_recovery::TECHNIQUE_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const OUTPUT_LIMIT: u64 = (i64::MAX - 1) as u64;
const OUTPUT_BUFFER_CAPACITY: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_CAPACITY: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities {
    coordinator_materialization_required: bool,
    direct_evidence_access: bool,
    writes_evidence: bool,
    relationship: &'static str,
    contract: &'static str,
    requested_config_present: bool,
}

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    plugin_version: &'a str,
    capabilities: ReadyCapabilities,
}

#[derive(Serialize)]
struct ErrorFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_id: Option<&'a str>,
    code: &'a str,
    message: &'a str,
    recoverable: bool,
}

#[derive(Serialize)]
struct EmptyStats {
    artifacts: u64,
    derived_files: u64,
    warnings: u64,
    cancelled: bool,
}

#[derive(Serialize)]
struct CompleteFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    stats: EmptyStats,
}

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
        eprintln!("martyrdom-deleted-file-recovery: {error}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut output = ProtocolOutput::new(BufWriter::with_capacity(
        OUTPUT_BUFFER_CAPACITY,
        stdout.lock(),
    ));
    let mut started = false;
    for line in BufReader::with_capacity(OUTPUT_BUFFER_CAPACITY, stdin.lock()).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let command = match serde_json::from_str::<Command>(&line) {
            Ok(command) => command,
            Err(error) => {
                let message = error.to_string();
                output.control_frame(&ErrorFrame {
                    frame_type: "error",
                    input_id: None,
                    code: "PROTOCOL_ERROR",
                    message: &message,
                    recoverable: false,
                })?;
                continue;
            }
        };
        match command {
            Command::Start {
                protocol, config, ..
            } => {
                if protocol != PROTOCOL {
                    started = false;
                    let message = format!("unsupported protocol {protocol:?}");
                    output.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: &message,
                        recoverable: false,
                    })?;
                    continue;
                }
                started = true;
                output.control_frame(&ReadyFrame {
                    frame_type: "ready",
                    plugin_version: TECHNIQUE_VERSION,
                    capabilities: ReadyCapabilities {
                        coordinator_materialization_required: true,
                        direct_evidence_access: false,
                        writes_evidence: false,
                        relationship: "recovered_deleted_file",
                        contract: "martyrdom.deleted-file-recovery-plan/v1",
                        requested_config_present: !config.is_null(),
                    },
                })?;
            }
            Command::Input { input_id, .. } => {
                let message = if started {
                    "the coordinator must select a deleted catalog record, materialize its exact stream through a capability-safe image reader, then call the library claim validator; direct image recovery is intentionally unavailable"
                } else {
                    "a successful start must precede input"
                };
                output.control_frame(&ErrorFrame {
                    frame_type: "error",
                    input_id: Some(&input_id),
                    code: if started {
                        "COORDINATOR_MATERIALIZATION_REQUIRED"
                    } else {
                        "PROTOCOL_ERROR"
                    },
                    message,
                    recoverable: false,
                })?;
                output.control_frame(&CompleteFrame {
                    frame_type: "complete",
                    input_id: &input_id,
                    stats: EmptyStats {
                        artifacts: 0,
                        derived_files: 0,
                        warnings: 0,
                        cancelled: false,
                    },
                })?;
            }
            Command::Cancel => {}
            Command::Finish => break,
        }
    }
    output.flush()
}

struct ProtocolOutput<W> {
    writer: W,
    encoded: Vec<u8>,
    written: u64,
}

impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            encoded: Vec::with_capacity(4096),
            written: 0,
        }
    }

    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) -> io::Result<()> {
        self.encoded.clear();
        serde_json::to_writer(&mut self.encoded, value)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        self.encoded.push(b'\n');
        let next = self
            .written
            .checked_add(self.encoded.len() as u64)
            .ok_or_else(|| io::Error::other("protocol output limit exceeded"))?;
        if next > OUTPUT_LIMIT {
            return Err(io::Error::other("protocol output limit exceeded"));
        }
        self.writer.write_all(&self.encoded)?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_CAPACITY {
            self.encoded = Vec::with_capacity(MAX_RETAINED_ENCODED_CAPACITY);
        }
        Ok(())
    }

    fn control_frame<T: Serialize>(&mut self, value: &T) -> io::Result<()> {
        self.write_frame(value, true)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}
