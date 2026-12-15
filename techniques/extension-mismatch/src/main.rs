use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_extension_mismatch::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, PluginError, Warning,
    analyze_input,
};
use serde::Deserialize;
use serde_json::{Value, json};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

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
        eprintln!("martyrdom-extension-mismatch: {error}");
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
    let mut config: Option<ParseConfig> = None;

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config: requested,
            }) => {
                if protocol != PROTOCOL {
                    config = None;
                    output.frame(&json!({
                        "type":"error",
                        "code":"PROTOCOL_ERROR",
                        "message":format!("unsupported protocol {protocol:?}"),
                        "recoverable":false
                    }))?;
                    continue;
                }
                cancelled.store(false, Ordering::Relaxed);
                match ParseConfig::from_json(&requested) {
                    Ok(parsed) => {
                        config = Some(parsed);
                        output.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION}))?;
                    }
                    Err(error) => {
                        config = None;
                        output.frame(&json!({
                            "type":"error",
                            "code":error.code(),
                            "message":error.to_string(),
                            "recoverable":false
                        }))?;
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
                let Some(active_config) = config.as_ref() else {
                    output.frame(&json!({
                        "type":"error",
                        "input_id":input_id,
                        "code":"PROTOCOL_ERROR",
                        "message":"a valid start message must precede input",
                        "recoverable":false
                    }))?;
                    continue;
                };
                let input = InputMessage {
                    input_id,
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let input_id = input.input_id.as_str();
                let (result, emitted_artifacts, emitted_warnings) = {
                    let mut sink = ProtocolSink::new(input_id, &mut output);
                    let result = analyze_input(&input, active_config, cancelled.clone(), &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.frame(&Complete {
                        input_id,
                        stats: stats.into(),
                        r#type: "complete",
                    })?,
                    Err(error) => {
                        output.frame(&json!({
                            "type":"error",
                            "input_id":input_id,
                            "code":error.code(),
                            "message":error.to_string(),
                            "recoverable":error.recoverable()
                        }))?;
                        output.frame(&json!({
                            "type":"complete",
                            "input_id":input_id,
                            "stats":{
                                "artifacts":emitted_artifacts,
                                "warnings":emitted_warnings,
                                "cancelled":matches!(error, PluginError::Cancelled)
                            }
                        }))?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => {
                output.frame(&json!({
                    "type":"error",
                    "code":"PROTOCOL_ERROR",
                    "message":message,
                    "recoverable":false
                }))?;
            }
        }
    }
    output.flush()?;
    Ok(())
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let reader = BufReader::new(stdin.lock());
    for line in reader.lines() {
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

// Match json!'s sorted wire keys without building a JSON tree for every input.
#[derive(serde::Serialize)]
struct Complete<'a> {
    input_id: &'a str,
    stats: WireStats,
    r#type: &'static str,
}

#[derive(serde::Serialize)]
struct WireStats {
    artifacts: u64,
    bytes_read: u64,
    checked: u64,
    detected_types: std::collections::BTreeMap<String, u64>,
    matched: u64,
    mismatched: u64,
    skipped_ambiguous: u64,
    skipped_deleted: u64,
    skipped_extensionless: u64,
    skipped_known: u64,
    skipped_low_confidence: u64,
    skipped_scope: u64,
    skipped_unsupported_mime: u64,
    warnings: u64,
}

impl From<martyrdom_extension_mismatch::ParseStats> for WireStats {
    fn from(stats: martyrdom_extension_mismatch::ParseStats) -> Self {
        let martyrdom_extension_mismatch::ParseStats {
            artifacts,
            bytes_read,
            checked,
            detected_types,
            matched,
            mismatched,
            skipped_ambiguous,
            skipped_deleted,
            skipped_extensionless,
            skipped_known,
            skipped_low_confidence,
            skipped_scope,
            skipped_unsupported_mime,
            warnings,
        } = stats;
        Self {
            artifacts,
            bytes_read,
            checked,
            detected_types,
            matched,
            mismatched,
            skipped_ambiguous,
            skipped_deleted,
            skipped_extensionless,
            skipped_known,
            skipped_low_confidence,
            skipped_scope,
            skipped_unsupported_mime,
            warnings,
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
            encoded: Vec::new(),
            written: 0,
            limit,
        }
    }

    fn frame(&mut self, value: &impl serde::Serialize) -> Result<(), PluginError> {
        // Reuse ordinary frame storage, but don't pin an oversized message.
        let encoded = &mut self.encoded;
        if encoded.capacity() > 64 * 1024 {
            *encoded = Vec::new();
        }
        encoded.clear();
        serde_json::to_writer(&mut *encoded, value)?;
        encoded.push(b'\n');
        let next = self
            .written
            .checked_add(encoded.len() as u64)
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(encoded)?;
        self.writer.flush()?;
        self.written = next;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}

#[test]
fn completion_matches_sorted_json_and_exact_output_limit() {
    let input_id = "文\n\"";
    let stats = martyrdom_extension_mismatch::ParseStats {
        artifacts: 1,
        bytes_read: u64::MAX,
        checked: 3,
        detected_types: [("text/plain".into(), 4), ("application/pdf".into(), 5)].into(),
        matched: 6,
        mismatched: 7,
        skipped_ambiguous: 8,
        skipped_deleted: 9,
        skipped_extensionless: 10,
        skipped_known: 11,
        skipped_low_confidence: 12,
        skipped_scope: 13,
        skipped_unsupported_mime: 14,
        warnings: 15,
    };
    let expected = format!(
        "{}\n",
        json!({"type":"complete", "input_id":input_id, "stats":stats})
    );
    let frame = Complete {
        input_id,
        stats: stats.into(),
        r#type: "complete",
    };
    let limit = expected.len() as u64;
    let mut output = ProtocolOutput::new(Vec::new(), limit);
    output.frame(&frame).unwrap();
    assert_eq!(output.writer, expected.as_bytes());
    let mut short = ProtocolOutput::new(Vec::new(), limit - 1);
    assert!(matches!(
        short.frame(&frame),
        Err(PluginError::OutputLimit(_))
    ));
    assert!(short.writer.is_empty());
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
    fn artifact(&mut self, mut artifact: Artifact) -> Result<(), PluginError> {
        // Move the existing attributes without rebuilding a second JSON map.
        let attributes = std::mem::take(&mut artifact.attributes);
        let mut frame = json!({
            "type":"artifact",
            "input_id":self.input_id,
            "artifact":artifact
        });
        frame["artifact"]["attributes"] = Value::Object(attributes);
        self.output.frame(&frame)?;
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&json!({
            "type":"warning",
            "input_id":self.input_id,
            "code":warning.code,
            "message":warning.message
        }))?;
        self.warnings += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.frame(&json!({
            "type":"progress",
            "input_id":self.input_id,
            "completed":completed,
            "total":total,
            "message":message
        }))
    }
}
