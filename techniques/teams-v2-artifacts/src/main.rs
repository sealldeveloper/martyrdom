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

use martyrdom_teams_v2_artifacts::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, PROTOCOL, ParseConfig, PluginError,
    Warning,
    model::{
        HARD_MAX_ARTIFACTS, HARD_MAX_INPUT_BYTES, HARD_MAX_OUTPUT_BYTES, HARD_MAX_RECORDS,
        HARD_MAX_TOTAL_BYTES,
    },
    parse_input,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_STDIN_FRAME_BYTES: usize = 1024 * 1024;
const RETAINED_ENCODE_CAPACITY: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame {
    #[serde(rename = "type")]
    frame_type: &'static str,
    plugin_version: &'static str,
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
struct CompleteFrame<'a, S: Serialize> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    stats: &'a S,
}

#[derive(Serialize)]
struct FailureStats {
    artifacts: u64,
    warnings: u64,
    cancelled: bool,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    artifact: &'a Artifact,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    code: &'a str,
    message: &'a str,
}

#[derive(Serialize)]
struct ProgressFrame<'a> {
    #[serde(rename = "type")]
    frame_type: &'static str,
    input_id: &'a str,
    completed: u64,
    total: Option<u64>,
    message: &'a str,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        #[allow(dead_code)]
        run_id: String,
        #[serde(default)]
        config: WorkerConfig,
    },
    Input {
        input_id: String,
        #[serde(default)]
        object_id: Option<Value>,
        staged_path: PathBuf,
        #[serde(default)]
        companions: Vec<PathBuf>,
        #[serde(default)]
        metadata: serde_json::Map<String, Value>,
    },
    Cancel,
    Finish,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkerConfig {
    max_input_bytes: Option<u64>,
    max_total_bytes: Option<u64>,
    max_records: Option<u64>,
    max_artifacts: Option<u64>,
    max_output_bytes: Option<u64>,
    progress_interval: Option<u64>,
}

enum Inbound {
    Command(Command),
    Invalid(String),
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-teams-v2-artifacts: {}", error.code());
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
    let mut output = ProtocolOutput::new(
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
        HARD_MAX_OUTPUT_BYTES,
    );

    let mut started = false;
    let mut config = ParseConfig::default();

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                config: requested,
                ..
            }) => {
                started = false;
                if protocol != PROTOCOL {
                    output.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "unsupported protocol",
                        recoverable: false,
                    })?;
                    continue;
                }
                match parse_config(requested) {
                    Ok(parsed) => {
                        config = parsed;
                        output.limit = config.max_output_bytes;
                        cancelled.store(false, Ordering::Relaxed);
                        started = true;
                        output.control_frame(&ReadyFrame {
                            frame_type: "ready",
                            plugin_version: PLUGIN_VERSION,
                        })?;
                    }
                    Err(message) => output.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: None,
                        code: "INVALID_CONFIG",
                        message,
                        recoverable: false,
                    })?,
                }
            }
            Inbound::Command(Command::Input {
                input_id,
                object_id,
                staged_path,
                companions,
                metadata,
            }) => {
                if !started {
                    output.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: Some(&input_id),
                        code: "PROTOCOL_ERROR",
                        message: "start must precede input",
                        recoverable: false,
                    })?;
                    continue;
                }
                if input_id.is_empty()
                    || input_id.len() > 256
                    || input_id.chars().any(char::is_control)
                {
                    output.control_frame(&ErrorFrame {
                        frame_type: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "invalid input_id",
                        recoverable: false,
                    })?;
                    continue;
                }
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let (result, artifacts, warnings) = {
                    let mut sink = ProtocolSink::new(&mut output);
                    let result = parse_input(&input, config, &cancelled, &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.control_frame(&CompleteFrame {
                        frame_type: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(error) => {
                        let message = error.to_string();
                        output.control_frame(&ErrorFrame {
                            frame_type: "error",
                            input_id: Some(&input_id),
                            code: error.code(),
                            message: &message,
                            recoverable: error.recoverable(),
                        })?;
                        let failure_stats = FailureStats {
                            artifacts,
                            warnings,
                            cancelled: matches!(error, PluginError::Cancelled),
                        };
                        output.control_frame(&CompleteFrame {
                            frame_type: "complete",
                            input_id: &input_id,
                            stats: &failure_stats,
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => output.control_frame(&ErrorFrame {
                frame_type: "error",
                input_id: None,
                code: "PROTOCOL_ERROR",
                message: &message,
                recoverable: false,
            })?,
        }
    }
    output.flush()
}

fn parse_config(config: WorkerConfig) -> Result<ParseConfig, &'static str> {
    let mut parsed = ParseConfig::default();
    if let Some(value) = config.max_input_bytes {
        if value == 0 {
            return Err("maxInputBytes must be positive");
        }
        parsed.max_input_bytes = value.min(HARD_MAX_INPUT_BYTES);
    }
    if let Some(value) = config.max_total_bytes {
        if value == 0 {
            return Err("maxTotalBytes must be positive");
        }
        parsed.max_total_bytes = value.min(HARD_MAX_TOTAL_BYTES);
    }
    if parsed.max_input_bytes > parsed.max_total_bytes {
        parsed.max_input_bytes = parsed.max_total_bytes;
    }
    if let Some(value) = config.max_records {
        if value == 0 {
            return Err("maxRecords must be positive");
        }
        parsed.max_records = value.min(HARD_MAX_RECORDS);
    }
    if let Some(value) = config.max_artifacts {
        if value == 0 {
            return Err("maxArtifacts must be positive");
        }
        parsed.max_artifacts = value.min(HARD_MAX_ARTIFACTS);
    }
    if let Some(value) = config.max_output_bytes {
        if value == 0 {
            return Err("maxOutputBytes must be positive");
        }
        parsed.max_output_bytes = value.min(HARD_MAX_OUTPUT_BYTES);
    }
    if let Some(value) = config.progress_interval {
        parsed.progress_interval = value.clamp(1, 100_000);
    }
    Ok(parsed)
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    loop {
        let line = match bounded_read_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(message) => {
                let _ = sender.send(Inbound::Invalid(message));
                return;
            }
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<Command>(&line) {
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
                    .send(Inbound::Invalid("malformed JSON command".into()))
                    .is_err()
                {
                    return;
                }
            }
        }
    }
    let _ = sender.send(Inbound::End);
}

fn bounded_read_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    loop {
        let buf = reader
            .fill_buf()
            .map_err(|_| "stdin read failed".to_owned())?;
        if buf.is_empty() {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }
        let take = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |idx| idx + 1);
        if out.len() + take > MAX_STDIN_FRAME_BYTES {
            return Err("protocol command frame exceeded size limit".to_owned());
        }
        let done = buf[take - 1] == b'\n';
        out.extend_from_slice(&buf[..take]);
        reader.consume(take);
        if done {
            return Ok(Some(out));
        }
    }
}

struct ProtocolOutput<W> {
    writer: W,
    encoded: Vec<u8>,
    written: u64,
    limit: u64,
}

impl<W: Write> ProtocolOutput<W> {
    fn new(writer: W, limit: u64) -> Self {
        Self {
            writer,
            encoded: Vec::with_capacity(4096),
            written: 0,
            limit,
        }
    }

    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) -> Result<(), PluginError> {
        self.encoded.clear();
        if serde_json::to_writer(&mut self.encoded, value).is_err() {
            self.reset_buffer();
            return Err(PluginError::Protocol("output serialization failed".into()));
        }
        self.encoded.push(b'\n');
        let next = match self.written.checked_add(self.encoded.len() as u64) {
            Some(next) if next <= self.limit => next,
            _ => {
                self.reset_buffer();
                return Err(PluginError::OutputLimit(self.limit));
            }
        };
        let result = self.writer.write_all(&self.encoded);
        self.reset_buffer();
        result?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        Ok(())
    }

    fn control_frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, true)
    }

    fn data_frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, false)
    }

    fn reset_buffer(&mut self) {
        self.encoded.clear();
        if self.encoded.capacity() > RETAINED_ENCODE_CAPACITY {
            self.encoded.shrink_to(RETAINED_ENCODE_CAPACITY);
        }
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}

struct ProtocolSink<'a, W> {
    output: &'a mut ProtocolOutput<W>,
    artifacts: u64,
    warnings: u64,
}

impl<'a, W: Write> ProtocolSink<'a, W> {
    fn new(output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            output,
            artifacts: 0,
            warnings: 0,
        }
    }
}

impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.output.data_frame(&ArtifactFrame {
            frame_type: "artifact",
            input_id,
            artifact: &artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.output.data_frame(&WarningFrame {
            frame_type: "warning",
            input_id,
            code: &warning.code,
            message: &warning.message,
        })?;
        self.warnings += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        input_id: &str,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.control_frame(&ProgressFrame {
            frame_type: "progress",
            input_id,
            completed,
            total,
            message,
        })
    }
}
