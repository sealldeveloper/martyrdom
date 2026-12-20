//! Bounded JSONL protocol; reject duplicate JSON keys even within metadata.
use std::{collections::HashSet, io::{BufRead, BufReader, Read, Write}, sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc}, thread};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use crate::{Error, Input, Observation, Stats, parse_json_unique, parse_with_limit, source_profile_name};
const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_FRAME: usize = 64 * 1024;
const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;
const MAX_INPUT: u64 = 1024 * 1024;
const MAX_INPUTS: usize = 10_000;

#[derive(Debug, Deserialize)]
#[serde(tag="type", rename_all="lowercase", deny_unknown_fields)]
enum Command {
    Start { protocol: String, run_id: String, #[serde(default="config_default")] config: Value },
    Input { input_id: String, staged_path: std::path::PathBuf,
        #[serde(default)] object_id: Option<Value>,
        #[serde(default)] companions: Vec<std::path::PathBuf>,
        #[serde(default)] metadata: Map<String, Value> },
    Cancel,
    Finish,
}
fn config_default() -> Value { json!({}) }
enum Inbound { Command(Command), Invalid, End }

pub fn run_protocol<R: Read + Send + 'static, W: Write>(reader: R, writer: W) -> Result<(), Error> {
    run_protocol_with_limit(reader, writer, MAX_OUTPUT)
}
pub fn run_protocol_with_limit<R: Read + Send + 'static, W: Write>(reader: R, writer: W, requested_limit: u64) -> Result<(), Error> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::sync_channel(8);
    let reader_cancelled = Arc::clone(&cancelled);
    let mut output = Output { writer, written: 0, limit: requested_limit.min(MAX_OUTPUT) };
    if thread::Builder::new().name("rclone-protocol-reader".into()).spawn(move || read_commands(BufReader::new(reader), sender, reader_cancelled)).is_err() {
        return output.fail(None, Error::Protocol);
    }
    let mut started = false;
    let mut configured_limit = MAX_INPUT;
    let mut inputs = HashSet::new();
    loop {
        let inbound = receiver.recv().map_err(|_| Error::Protocol)?;
        match inbound {
            Inbound::Command(Command::Start { protocol, run_id, config }) => {
                if started || protocol != PROTOCOL || !valid_id(&run_id) { return output.fail(None, Error::Protocol); }
                let Some(fields) = config.as_object() else { return output.fail(None, Error::Metadata); };
                if fields.keys().any(|k| k != "maxInputBytes") { return output.fail(None, Error::Metadata); }
                if let Some(value) = fields.get("maxInputBytes") {
                    let Some(n) = value.as_u64().filter(|n| (1..=MAX_INPUT).contains(n)) else {
                        return output.fail(None, Error::Metadata);
                    };
                    configured_limit = n;
                }
                started = true;
                if let Err(e) = output.frame(&json!({"type":"ready","plugin_version":env!("CARGO_PKG_VERSION")})) {
                    return output.fail(None, e);
                }
            }
            Inbound::Command(Command::Input { input_id, staged_path, object_id, companions, metadata }) => {
                if metadata.get("source_path").and_then(Value::as_str).and_then(source_profile_name)
                    .is_some_and(|name| name.len() >= 3 && input_id.to_ascii_lowercase().contains(&name.to_ascii_lowercase())) {
                    return output.fail(None, Error::Unsupported);
                }
                if !started || !valid_id(&input_id) || inputs.len() >= MAX_INPUTS || !inputs.insert(input_id.clone()) {
                    return output.fail(None, Error::Protocol);
                }
                let input = Input { input_id: input_id.clone(), staged_path, object_id, companions, metadata };
                match parse_with_limit(&input, &cancelled, configured_limit) {
                    Ok((stats, observations)) => {
                        if cancelled.load(Ordering::Relaxed) { return output.fail(None, Error::Cancelled); }
                        for item in observations {
                            let frame = match item {
                                Observation::Warning(code, message) => json!({"type":"warning","input_id":input_id,"code":code,"message":message}),
                                Observation::Artifact(artifact) => json!({"type":"artifact","input_id":input_id,"artifact":artifact}),
                            };
                            if let Err(e) = output.frame(&frame) { return output.fail(None, e); }
                        }
                        if let Err(e) = output.complete(&input_id, &stats) { return output.fail(None, e); }
                    }
                    Err(e) => return output.fail(None, e),
                }
            }
            Inbound::Command(Command::Cancel) => return output.fail(None, Error::Cancelled),
            Inbound::Command(Command::Finish) | Inbound::End => {
                if !started { return output.fail(None, Error::Protocol); }
                break;
            }
            Inbound::Invalid => return output.fail(None, Error::Protocol),
        }
    }
    output.writer.flush().map_err(Error::Io)
}
fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn read_commands<R: BufRead>(mut reader: R, sender: mpsc::SyncSender<Inbound>, cancelled: Arc<AtomicBool>) {
    loop {
        let line = match bounded_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => { let _ = sender.send(Inbound::Invalid); return; }
        };
        if line.iter().all(u8::is_ascii_whitespace) { continue; }
        let inbound = match parse_json_unique(&line).ok().and_then(|value| serde_json::from_value::<Command>(value).ok()) {
            Some(Command::Cancel) => { cancelled.store(true, Ordering::Relaxed); Inbound::Command(Command::Cancel) }
            Some(command) => Inbound::Command(command),
            None => Inbound::Invalid,
        };
        let finish = matches!(inbound, Inbound::Command(Command::Finish));
        if sender.send(inbound).is_err() || finish { return; }
    }
    let _ = sender.send(Inbound::End);
}
fn bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, Error> {
    let mut line = Vec::new();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() { return Ok(if line.is_empty() { None } else { Some(line) }); }
        let take = buffer.iter().position(|b| *b == b'\n').map_or(buffer.len(), |p| p + 1);
        if line.len().saturating_add(take) > MAX_FRAME { return Err(Error::Protocol); }
        let end = buffer[take - 1] == b'\n';
        line.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if end { return Ok(Some(line)); }
    }
}
struct Output<W> { writer: W, written: u64, limit: u64 }
impl<W: Write> Output<W> {
    fn frame(&mut self, value: &Value) -> Result<(), Error> {
        let mut bytes = serde_json::to_vec(value).map_err(|_| Error::Protocol)?;
        bytes.push(b'\n');
        let next = self.written.checked_add(bytes.len() as u64).ok_or(Error::OutputLimit)?;
        if next > self.limit || bytes.len() > MAX_FRAME { return Err(Error::OutputLimit); }
        self.writer.write_all(&bytes)?;
        self.writer.flush()?;
        self.written = next;
        Ok(())
    }
    fn fail(&mut self, error_id: Option<&str>, error: Error) -> Result<(), Error> {
        let mut frame = json!({"type":"error","code":error.code(),"message":error.to_string(),"recoverable":false});
        if let Some(id) = error_id { frame["input_id"] = json!(id); }
        let _ = self.frame(&frame);
        Err(error)
    }
    fn complete(&mut self, id: &str, stats: &Stats) -> Result<(), Error> {
        self.frame(&json!({"type":"complete","input_id":id,"stats":stats}))
    }
}
