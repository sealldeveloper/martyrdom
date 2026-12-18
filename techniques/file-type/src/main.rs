use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_file_type::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, PluginError, Warning,
    parse_input_with_buffer,
};
use serde::Deserialize;
use serde_json::{Value, json};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;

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
        eprintln!("martyrdom-file-type: {error}");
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
        BufWriter::with_capacity(64 * 1024, stdout.lock()),
        MAX_OUTPUT_BYTES,
    );
    let mut config: Option<ParseConfig> = None;
    let mut read_buf = Vec::new();

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config: requested,
            }) => {
                if protocol != PROTOCOL {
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
                    let result = parse_input_with_buffer(
                        &input,
                        active_config,
                        &cancelled,
                        &mut sink,
                        &mut read_buf,
                    );
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => {
                        // Preserve json! key order without constructing temporary maps.
                        #[derive(serde::Serialize)]
                        struct Complete<'a> {
                            input_id: &'a str,
                            stats: Stats,
                            r#type: &'static str,
                        }
                        #[derive(serde::Serialize)]
                        struct Stats {
                            artifacts: u64,
                            bytes_read: u64,
                            detected_types: std::collections::BTreeMap<String, u64>,
                            warnings: u64,
                        }
                        let martyrdom_file_type::ParseStats {
                            artifacts,
                            bytes_read,
                            detected_types,
                            warnings,
                        } = stats;
                        output.frame(&Complete {
                            input_id,
                            stats: Stats {
                                artifacts,
                                bytes_read,
                                detected_types,
                                warnings,
                            },
                            r#type: "complete",
                        })?;
                    }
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
        self.write_frame(value, true)
    }

    fn frame_buffered(&mut self, value: &impl serde::Serialize) -> Result<(), PluginError> {
        self.write_frame(value, false)
    }

    fn write_frame(
        &mut self,
        value: &impl serde::Serialize,
        flush: bool,
    ) -> Result<(), PluginError> {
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
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}

#[test]
fn frame_reuse_preserves_bytes_and_limit() {
    let large = json!({"message": "λ\n".repeat(40000)});
    let small = json!({"type": "ready"});
    let expected = format!("{large}\n{small}\n");
    let mut out = ProtocolOutput::new(Vec::new(), expected.len() as u64);
    out.frame(&large).unwrap();
    out.frame(&small).unwrap();
    assert!(out.encoded.capacity() <= 64 * 1024);
    assert!(matches!(
        out.frame(&small),
        Err(PluginError::OutputLimit(_))
    ));
    assert_eq!(out.writer, expected.as_bytes());
    assert_eq!(out.written, expected.len() as u64);
}

#[test]
fn progress_preserves_null_totals_escaping_and_frame_limits() {
    let input_id = "λ\n\"";
    let message = "line\r\n山\\";
    for total in [None, Some(u64::MAX)] {
        let frame = json!({"type":"progress", "input_id":input_id, "completed":u64::MAX,
                           "total":total, "message":message});
        let expected = format!("{frame}\n");
        let mut out = ProtocolOutput::new(Vec::new(), expected.len() as u64);
        let mut sink = ProtocolSink::new(input_id, &mut out);
        sink.progress(u64::MAX, total, message).unwrap();
        assert!(matches!(
            sink.progress(0, None, ""),
            Err(PluginError::OutputLimit(_))
        ));
        assert_eq!(out.writer, expected.as_bytes());
    }
}

#[test]
fn artifact_frames_match_sorted_json_and_enforce_exact_limits() {
    use martyrdom_file_type::{ByteRange, Provenance};
    let input_id = "λ\n\"";
    for signature_id in [None, Some("fixture".to_owned())] {
        for count in [0, 1, 3] {
            let artifact = Artifact {
                artifact_type: "file_type".into(),
                category: "fixture".into(),
                attributes: [("nested".into(), json!({"z": [null, true], "a": u64::MAX}))]
                    .into_iter()
                    .collect(),
                sensitivity: "normal".into(),
                provenance: Provenance {
                    source: "a\\b".into(),
                    parser: "test".into(),
                    parser_version: "1".into(),
                    signature_database: "db".into(),
                    signature_database_version: "2".into(),
                    signature_id: signature_id.clone(),
                    byte_ranges: (0..count)
                        .map(|offset| ByteRange { offset, length: 42 })
                        .collect(),
                },
            };
            let frame = json!({"type":"artifact", "input_id":input_id, "artifact":artifact});
            let expected = format!("{frame}\n");
            let mut out = ProtocolOutput::new(Vec::new(), expected.len() as u64);
            let mut sink = ProtocolSink::new(input_id, &mut out);
            sink.artifact(artifact.clone()).unwrap();
            assert!(matches!(
                sink.artifact(artifact),
                Err(PluginError::OutputLimit(_))
            ));
            assert_eq!(sink.artifacts, 1);
            assert_eq!(out.writer, expected.as_bytes());
        }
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
        // Match the sorted keys of json! without constructing intermediate maps.
        // Destructure exhaustively so additions to the model require a wire review.
        use martyrdom_file_type::{ByteRange, Provenance};
        #[derive(serde::Serialize)]
        struct Frame<'a> {
            artifact: Body,
            input_id: &'a str,
            r#type: &'static str,
        }
        #[derive(serde::Serialize)]
        struct Body {
            attributes: serde_json::Map<String, Value>,
            category: String,
            provenance: Origin,
            sensitivity: String,
            r#type: String,
        }
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Origin {
            #[serde(skip_serializing_if = "Vec::is_empty")]
            byte_ranges: Vec<Range>,
            parser: String,
            parser_version: String,
            signature_database: String,
            signature_database_version: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            signature_id: Option<String>,
            source: String,
        }
        #[derive(serde::Serialize)]
        struct Range {
            length: u64,
            offset: u64,
        }
        let Artifact {
            artifact_type,
            category,
            attributes,
            provenance,
            sensitivity,
        } = artifact;
        let Provenance {
            byte_ranges,
            parser,
            parser_version,
            signature_database,
            signature_database_version,
            signature_id,
            source,
        } = provenance;
        let byte_ranges = byte_ranges
            .into_iter()
            .map(|ByteRange { length, offset }| Range { length, offset })
            .collect();
        let provenance = Origin {
            byte_ranges,
            parser,
            parser_version,
            signature_database,
            signature_database_version,
            signature_id,
            source,
        };
        self.output.frame_buffered(&Frame {
            artifact: Body {
                attributes,
                category,
                provenance,
                sensitivity,
                r#type: artifact_type,
            },
            input_id: self.input_id,
            r#type: "artifact",
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame_buffered(&json!({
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
        #[derive(serde::Serialize)]
        struct Progress<'a> {
            completed: u64,
            input_id: &'a str,
            message: &'a str,
            total: Option<u64>,
            r#type: &'static str,
        }
        self.output.frame_buffered(&Progress {
            completed,
            input_id: self.input_id,
            message,
            total,
            r#type: "progress",
        })
    }
}
