use crate::{
    model::{MAX_OUTPUT, PROTOCOL},
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread,
};
const MAX_FRAME: usize = 256 * 1024;
const QUEUE: usize = 32;
const ERROR_RESERVE: u64 = 2048;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        run_id: String,
        #[serde(default = "empty_config")]
        config: Value,
    },
    Input {
        input_id: String,
        staged_path: std::path::PathBuf,
        #[serde(default)]
        object_id: Option<Value>,
        #[serde(default)]
        companions: Vec<std::path::PathBuf>,
        #[serde(default)]
        metadata: serde_json::Map<String, Value>,
    },
    Cancel,
    Finish,
}
fn empty_config() -> Value {
    json!({})
}
enum Inbound {
    Command(Command),
    Fault(Error),
    End,
}

/// Called by each thin wrapper with a compile-time identity; no executable-name
/// inference, environment routing, network capability or secret configuration.
pub fn run(service: Service) -> Result<(), Error> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let overflow = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(QUEUE);
    let reader_cancelled = cancelled.clone();
    let reader_overflow = overflow.clone();
    thread::Builder::new()
        .name("chat-protocol-reader".into())
        .spawn(move || read_commands(tx, reader_cancelled, reader_overflow))?;
    let stdout = io::stdout();
    let mut out = Output {
        writer: BufWriter::new(stdout.lock()),
        written: 0,
        limit: MAX_OUTPUT - ERROR_RESERVE,
    };
    let result = (|| -> Result<(), Error> {
        let mut config: Option<Config> = None;
        let mut total_bytes = 0u64;
        let mut total_records = 0u64;
        let mut inputs = 0u64;
        let mut input_ids = HashSet::new();
        loop {
            if overflow.load(Ordering::Relaxed) {
                return Err(Error::Queue);
            }
            if cancelled.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let incoming = rx.recv().map_err(|_| {
                if overflow.load(Ordering::Relaxed) {
                    Error::Queue
                } else {
                    Error::Protocol("unexpected reader termination")
                }
            })?;
            if overflow.load(Ordering::Relaxed) {
                return Err(Error::Queue);
            }
            match incoming {
                Inbound::Command(Command::Start {
                    protocol,
                    run_id,
                    config: requested,
                }) => {
                    if config.is_some()
                        || protocol != PROTOCOL
                        || run_id.is_empty()
                        || run_id.len() > 1024
                    {
                        return Err(Error::Protocol("invalid or duplicate start"));
                    }
                    let c = Config::from_json(&requested)?;
                    out.limit = c.max_output_bytes.min(MAX_OUTPUT - ERROR_RESERVE);
                    config = Some(c);
                    out.frame(&json!({"type":"ready","plugin_version":VERSION}))?;
                }
                Inbound::Command(Command::Input {
                    input_id,
                    staged_path,
                    object_id,
                    companions,
                    metadata,
                }) => {
                    let mut c = config.ok_or(Error::Protocol("input before start"))?;
                    if input_id.is_empty()
                        || input_id.len() > 256
                        || input_id.chars().any(char::is_control)
                    {
                        return Err(Error::Protocol("invalid input identity"));
                    }
                    if !input_ids.insert(input_id.clone()) {
                        let error = Error::Protocol("duplicate input identity");
                        out.error(Some(&input_id), &error)?;
                        return Err(error);
                    }
                    inputs += 1;
                    if inputs > 128 {
                        return Err(Error::Limit("run input count"));
                    }
                    if total_bytes >= c.max_total_input_bytes || total_records >= c.max_records {
                        return Err(Error::Limit("aggregate input/record budget"));
                    }
                    c.max_input_bytes =
                        c.max_input_bytes.min(c.max_total_input_bytes - total_bytes);
                    c.max_records -= total_records;
                    let input = Input {
                        input_id: input_id.clone(),
                        staged_path,
                        object_id,
                        companions,
                        metadata,
                    };
                    let mut sink = ProtocolSink {
                        input_id: &input_id,
                        out: &mut out,
                        cancelled: cancelled.clone(),
                        overflow: overflow.clone(),
                    };
                    let stats = match parse_input(
                        service,
                        &input,
                        c,
                        Guard::new(cancelled.clone(), c.deadline_ms),
                        &mut sink,
                    ) {
                        Ok(stats) => stats,
                        Err(e) => {
                            out.error(Some(&input_id), &e)?;
                            return Err(e);
                        }
                    };
                    total_bytes += stats.bytes_read;
                    total_records += stats.records_seen;
                    if overflow.load(Ordering::Relaxed) {
                        return Err(Error::Queue);
                    }
                    if cancelled.load(Ordering::Relaxed) {
                        return Err(Error::Cancelled);
                    }
                    out.frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))?;
                }
                Inbound::Command(Command::Cancel) => return Err(Error::Cancelled),
                Inbound::Command(Command::Finish) | Inbound::End => {
                    if config.is_none() {
                        return Err(Error::Protocol("finish/EOF before start"));
                    }
                    break;
                }
                Inbound::Fault(e) => return Err(e),
            }
        }
        Ok(())
    })();
    if let Err(ref e) = result {
        if !out.error_emitted() {
            out.error(None, e)?;
        }
    }
    out.writer.flush()?;
    result
}

fn read_commands(tx: SyncSender<Inbound>, cancelled: Arc<AtomicBool>, overflow: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    loop {
        let line = match bounded_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => {
                send(&tx, Inbound::End, &overflow);
                return;
            }
            Err(e) => {
                send(&tx, Inbound::Fault(e), &overflow);
                return;
            }
        };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let command: Command = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(_) => {
                send(
                    &tx,
                    Inbound::Fault(Error::Protocol("invalid command JSON")),
                    &overflow,
                );
                return;
            }
        };
        if matches!(command, Command::Cancel) {
            cancelled.store(true, Ordering::Relaxed);
            send(&tx, Inbound::Command(Command::Cancel), &overflow);
            return;
        }
        let finish = matches!(command, Command::Finish);
        if !send(&tx, Inbound::Command(command), &overflow) || finish {
            return;
        }
    }
}
fn send(tx: &SyncSender<Inbound>, item: Inbound, overflow: &AtomicBool) -> bool {
    match tx.try_send(item) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            overflow.store(true, Ordering::Relaxed);
            false
        }
        Err(TrySendError::Disconnected(_)) => false,
    }
}
fn bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, Error> {
    let mut out = Vec::new();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }
        let len = buffer
            .iter()
            .position(|b| *b == b'\n')
            .map_or(buffer.len(), |p| p + 1);
        if out.len() + len > MAX_FRAME {
            return Err(Error::Limit("protocol frame bytes"));
        }
        let done = buffer[len - 1] == b'\n';
        out.extend_from_slice(&buffer[..len]);
        reader.consume(len);
        if done {
            return Ok(Some(out));
        }
    }
}
struct Output<W> {
    writer: W,
    written: u64,
    limit: u64,
}
impl<W: Write> Output<W> {
    fn frame(&mut self, v: &Value) -> Result<(), Error> {
        let mut encoded = serde_json::to_vec(v).map_err(|_| Error::Protocol("output encoding"))?;
        encoded.push(b'\n');
        if self.written + encoded.len() as u64 > self.limit {
            return Err(Error::Limit("output bytes"));
        }
        self.writer.write_all(&encoded)?;
        self.writer.flush()?;
        self.written += encoded.len() as u64;
        Ok(())
    }
    fn error(&mut self, input_id: Option<&str>, e: &Error) -> Result<(), Error> {
        if self.error_emitted() {
            return Ok(());
        }
        // Fixed controlled error strings; evidence values and SQLite errors are not echoed.
        let mut v =
            json!({"type":"error","code":e.code(),"message":e.to_string(),"recoverable":false});
        if let Some(id) = input_id {
            v["input_id"] = json!(id);
        }
        let mut encoded = serde_json::to_vec(&v).map_err(|_| Error::Protocol("error encoding"))?;
        encoded.push(b'\n');
        if encoded.len() as u64 > ERROR_RESERVE {
            return Err(Error::Limit("error frame reserve"));
        }
        self.writer.write_all(&encoded)?;
        self.writer.flush()?;
        // High-bit marker is internal only; avoids a second error frame while
        // propagating the fatal result to the wrapper's nonzero exit status.
        self.written |= 1u64 << 63;
        Ok(())
    }
    fn error_emitted(&self) -> bool {
        self.written & (1u64 << 63) != 0
    }
}
struct ProtocolSink<'a, W> {
    input_id: &'a str,
    out: &'a mut Output<W>,
    cancelled: Arc<AtomicBool>,
    overflow: Arc<AtomicBool>,
}
impl<W: Write> Sink for ProtocolSink<'_, W> {
    fn artifact(&mut self, a: Artifact) -> Result<(), Error> {
        if self.overflow.load(Ordering::Relaxed) {
            return Err(Error::Queue);
        }
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        self.out
            .frame(&json!({"type":"artifact","input_id":self.input_id,"artifact":a}))
    }
    fn warning(&mut self, code: &str, message: &str) -> Result<(), Error> {
        self.out.frame(
            &json!({"type":"warning","input_id":self.input_id,"code":code,"message":message}),
        )
    }
}
