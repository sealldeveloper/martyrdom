use std::{
    collections::HashSet,
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_apple_dmg_recovery::{
    AnalysisConfig, Artifact, ArtifactSink, DerivedFile, InputMessage, PLUGIN_VERSION, ParseStats,
    PluginError, analyze_input,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_INBOUND_FRAME_BYTES: usize = 64 * 1024;
const MAX_OUTBOUND_FRAME_BYTES: usize = 2 * 1024 * 1024;
const MAX_INPUTS: usize = 10_000;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities {
    apple_dmg_v2_encrcdsa: bool,
    apple_dmg_v1_cdsaencr: bool,
    passphrase_verification: bool,
    derived_file: bool,
    controlled_output_config: &'static str,
    bounded_header_io: bool,
    persistent_key_material: bool,
}

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
    capabilities: ReadyCapabilities,
}

#[derive(Serialize)]
struct ErrorFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_id: Option<&'a str>,
    code: &'a str,
    message: &'a str,
    recoverable: bool,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    artifact: Artifact,
}

#[derive(Serialize)]
struct DerivedFileFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    path: &'a Path,
    relative_path: &'a str,
    name: &'a str,
    relationship: &'a str,
    parent_container: &'a str,
    size: u64,
    sha256: &'a str,
}

#[derive(Serialize)]
struct ProgressFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    completed: u64,
    total: Option<u64>,
    message: &'a str,
}

#[derive(Serialize)]
struct CompleteFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: &'a ParseStats,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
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
    Invalid,
    End,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("martyrdom-apple-dmg-recovery: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(16);
    let reader_cancelled = cancelled.clone();

    thread::Builder::new()
        .name("apple-dmg-protocol-reader".into())
        .spawn(move || {
            let mut reader = BufReader::new(io::stdin().lock());
            loop {
                let line = match read_bounded_line(&mut reader) {
                    Ok(Some(line)) => line,
                    Ok(None) => break,
                    Err(()) => {
                        let _ = tx.send(Inbound::Invalid);
                        return;
                    }
                };
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let parsed = serde_json::from_slice::<Command>(&line);
                drop(line);
                match parsed {
                    Ok(Command::Cancel) => {
                        reader_cancelled.store(true, Ordering::Relaxed);
                        if tx.send(Inbound::Command(Command::Cancel)).is_err() {
                            return;
                        }
                    }
                    Ok(Command::Finish) => {
                        let _ = tx.send(Inbound::Command(Command::Finish));
                        return;
                    }
                    Ok(cmd) => {
                        if tx.send(Inbound::Command(cmd)).is_err() {
                            return;
                        }
                    }
                    Err(_) => {
                        if tx.send(Inbound::Invalid).is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = tx.send(Inbound::End);
        })?;

    let stdout = io::stdout();
    let mut out = Output::new(BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()));
    let mut config: Option<AnalysisConfig> = None;
    let mut seen_ids = HashSet::new();

    while let Ok(msg) = rx.recv() {
        match msg {
            Inbound::Command(Command::Start {
                protocol,
                run_id,
                config: raw,
            }) => {
                if config.is_some() || protocol != PROTOCOL || !valid_id(&run_id) {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "invalid or duplicate start command",
                        recoverable: false,
                    })?;
                    continue;
                }
                match AnalysisConfig::from_json(&raw) {
                    Ok(cfg) => {
                        config = Some(cfg);
                        out.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: ReadyCapabilities {
                                apple_dmg_v2_encrcdsa: true,
                                apple_dmg_v1_cdsaencr: true,
                                passphrase_verification: true,
                                derived_file: true,
                                controlled_output_config: "outputDirectory",
                                bounded_header_io: true,
                                persistent_key_material: false,
                            },
                        })?;
                    }
                    Err(err) => {
                        config = None;
                        let message = err.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: None,
                            code: err.code(),
                            message: &message,
                            recoverable: false,
                        })?;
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
                let Some(active) = config.as_ref() else {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "INVALID_CONFIG",
                        message: "valid start required",
                        recoverable: false,
                    })?;
                    continue;
                };
                if !valid_id(&input_id)
                    || seen_ids.len() >= MAX_INPUTS
                    || !seen_ids.insert(input_id.clone())
                {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "PROTOCOL_ERROR",
                        message: "invalid or duplicate input_id",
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
                let (result, artifacts_emitted, derived_emitted) = {
                    let mut sink = Sink {
                        input_id: &input_id,
                        out: &mut out,
                        artifacts: 0,
                        derived_files: 0,
                    };
                    let res = analyze_input(&input, active, cancelled.clone(), &mut sink);
                    (res, sink.artifacts, sink.derived_files)
                };
                match result {
                    Ok(stats) => out.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(err) => {
                        let message = err.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: err.code(),
                            message: &message,
                            recoverable: err.recoverable(),
                        })?;
                        let stats = ParseStats {
                            artifacts: artifacts_emitted,
                            derived_files: derived_emitted,
                            warnings: 1,
                            cancelled: matches!(err, PluginError::Cancelled),
                            ..Default::default()
                        };
                        out.control(&CompleteFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: &stats,
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid => out.control(&ErrorFrame {
                kind: "error",
                input_id: None,
                code: "PROTOCOL_ERROR",
                message: "invalid or oversized protocol frame",
                recoverable: false,
            })?,
        }
    }

    out.flush()
}

fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>, ()> {
    let mut line = Zeroizing::new(Vec::new());
    loop {
        let buf = reader.fill_buf().map_err(|_| ())?;
        if buf.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        let take = buf
            .iter()
            .position(|b| *b == b'\n')
            .map_or(buf.len(), |i| i + 1);
        if line.len().saturating_add(take) > MAX_INBOUND_FRAME_BYTES {
            return Err(());
        }
        let done = buf[take - 1] == b'\n';
        line.extend_from_slice(&buf[..take]);
        reader.consume(take);
        if done {
            return Ok(Some(line));
        }
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 192
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

struct Output<W> {
    writer: W,
    encoded: Zeroizing<Vec<u8>>,
    written: u64,
}

impl<W: Write> Output<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            encoded: Zeroizing::new(Vec::with_capacity(4096)),
            written: 0,
        }
    }

    fn write_frame<T: Serialize>(&mut self, value: &T, flush: bool) -> Result<(), PluginError> {
        self.encoded.zeroize();
        if let Err(err) = serde_json::to_writer(&mut *self.encoded, value) {
            self.reset_encoded();
            return Err(err.into());
        }
        self.encoded.push(b'\n');
        let frame_len = self.encoded.len();
        let next = self
            .written
            .checked_add(frame_len as u64)
            .ok_or(PluginError::OutputLimit(MAX_OUTPUT_BYTES))?;
        if frame_len > MAX_OUTBOUND_FRAME_BYTES || next > MAX_OUTPUT_BYTES {
            self.reset_encoded();
            return Err(PluginError::OutputLimit(MAX_OUTPUT_BYTES));
        }
        let write_result = self.writer.write_all(&self.encoded);
        self.reset_encoded();
        write_result?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        Ok(())
    }

    fn reset_encoded(&mut self) {
        self.encoded.zeroize();
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_BYTES {
            self.encoded.shrink_to(MAX_RETAINED_ENCODED_BYTES);
        }
    }

    fn frame<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, false)
    }

    fn control<T: Serialize>(&mut self, value: &T) -> Result<(), PluginError> {
        self.write_frame(value, true)
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}

struct Sink<'a, W> {
    input_id: &'a str,
    out: &'a mut Output<W>,
    artifacts: u64,
    derived_files: u64,
}

impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.out.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.out.control(&DerivedFileFrame {
            kind: "derived_file",
            input_id: self.input_id,
            path: &file.path,
            relative_path: &file.relative_path,
            name: &file.name,
            relationship: &file.relationship,
            parent_container: &file.parent_container,
            size: file.size,
            sha256: &file.sha256,
        })?;
        self.derived_files += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.out.control(&ProgressFrame {
            kind: "progress",
            input_id: self.input_id,
            completed,
            total,
            message,
        })
    }
}
