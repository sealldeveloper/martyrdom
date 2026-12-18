use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_interesting_files::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseConfig, PluginError, Warning,
    analyze_input,
};
use serde::Deserialize;
use serde_json::{Value, json};

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_PROTOCOL_LINE_BYTES: usize = 8 * 1024 * 1024;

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

enum BoundedLine {
    Line(Vec<u8>),
    TooLong,
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-interesting-files: {error}");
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
                        let rule_sets = parsed.rule_set_count();
                        let rules = parsed.rule_count();
                        config = Some(parsed);
                        output.frame(&json!({
                            "type":"ready",
                            "plugin_version":PLUGIN_VERSION,
                            "rule_sets":rule_sets,
                            "rules":rules
                        }))?;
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
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let (result, emitted_artifacts, emitted_warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result = analyze_input(&input, active_config, cancelled.clone(), &mut sink);
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.frame(&json!({
                        "type":"complete",
                        "input_id":input_id,
                        "stats":stats
                    }))?,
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
    let mut reader = BufReader::new(stdin.lock());
    loop {
        let line = match read_bounded_line(&mut reader, MAX_PROTOCOL_LINE_BYTES) {
            Ok(BoundedLine::Line(line)) => line,
            Ok(BoundedLine::TooLong) => {
                if sender
                    .send(Inbound::Invalid(format!(
                        "protocol line exceeds {MAX_PROTOCOL_LINE_BYTES} bytes"
                    )))
                    .is_err()
                {
                    return;
                }
                continue;
            }
            Ok(BoundedLine::End) => break,
            Err(error) => {
                let _ = sender.send(Inbound::Invalid(format!("stdin read failed: {error}")));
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
            Err(error) => {
                if sender.send(Inbound::Invalid(error.to_string())).is_err() {
                    return;
                }
            }
        }
    }
    let _ = sender.send(Inbound::End);
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<BoundedLine> {
    let mut output = Vec::new();
    let mut too_long = false;
    let mut saw_bytes = false;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            if !saw_bytes {
                return Ok(BoundedLine::End);
            }
            return Ok(if too_long {
                BoundedLine::TooLong
            } else {
                BoundedLine::Line(output)
            });
        }
        saw_bytes = true;
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let take = newline.map(|position| position + 1).unwrap_or(buffer.len());
        if !too_long {
            if output.len().saturating_add(take) > limit {
                output.clear();
                too_long = true;
            } else {
                output.extend_from_slice(&buffer[..take]);
            }
        }
        reader.consume(take);
        if newline.is_some() {
            if too_long {
                return Ok(BoundedLine::TooLong);
            }
            if output.last() == Some(&b'\n') {
                output.pop();
            }
            if output.last() == Some(&b'\r') {
                output.pop();
            }
            return Ok(BoundedLine::Line(output));
        }
    }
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
        self.output.frame(&json!({
            "type":"artifact",
            "input_id":self.input_id,
            "artifact":artifact
        }))?;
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

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn bounded_reader_discards_oversized_line_and_recovers() {
        let bytes = format!("{}\n{{\"type\":\"finish\"}}\n", "x".repeat(32));
        let mut reader = Cursor::new(bytes.into_bytes());
        assert!(matches!(
            read_bounded_line(&mut reader, 16).unwrap(),
            BoundedLine::TooLong
        ));
        let BoundedLine::Line(line) = read_bounded_line(&mut reader, 16 * 2).unwrap() else {
            panic!("expected second line");
        };
        assert_eq!(line, br#"{"type":"finish"}"#);
    }
}
