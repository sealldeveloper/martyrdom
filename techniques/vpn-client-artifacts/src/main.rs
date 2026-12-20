use martyrdom_vpn_client_artifacts::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_VERSION, ParseStats, ParserConfig, PluginError,
    parse_input,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
use zeroize::Zeroizing;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;
const MAX_FRAME: usize = 64 * 1024;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RETAINED_ENCODED_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyCapabilities {
    tailscale_state_parsing: bool,
    tailscale_log_parsing: bool,
    openvpn_config_parsing: bool,
    openvpn_log_parsing: bool,
    mullvad_settings_parsing: bool,
    mullvad_log_parsing: bool,
    protonvpn_config_parsing: bool,
    protonvpn_log_parsing: bool,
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
    Invalid,
    End,
}

fn main() {
    if let Err(e) = run() {
        eprintln!("martyrdom-vpn-client-artifacts: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), PluginError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(16);
    let reader_cancelled = cancelled.clone();
    thread::spawn(move || {
        let mut reader = BufReader::new(io::stdin().lock());
        let mut line = Zeroizing::new(String::new());
        loop {
            line.clear();
            let Ok(read) = reader.read_line(&mut line) else {
                let _ = tx.send(Inbound::Invalid);
                return;
            };
            if read == 0 {
                break;
            }
            if line.len() > MAX_FRAME {
                let _ = tx.send(Inbound::Invalid);
                return;
            }
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Command>(&line) {
                Ok(Command::Cancel) => {
                    reader_cancelled.store(true, Ordering::Relaxed);
                    let _ = tx.send(Inbound::Command(Command::Cancel));
                }
                Ok(cmd) => {
                    if tx.send(Inbound::Command(cmd)).is_err() {
                        return;
                    }
                }
                Err(_) => {
                    let _ = tx.send(Inbound::Invalid);
                }
            }
        }
        let _ = tx.send(Inbound::End);
    });

    let stdout = io::stdout();
    let mut out = Output::new(BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()));
    let mut config: Option<ParserConfig> = None;

    while let Ok(msg) = rx.recv() {
        match msg {
            Inbound::Command(Command::Start {
                protocol,
                config: raw,
                ..
            }) => {
                if protocol != PROTOCOL {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: "unsupported protocol",
                        recoverable: false,
                    })?;
                    continue;
                }
                let parsed = ParserConfig::from_json(&raw);
                drop(raw);
                match parsed {
                    Ok(c) => {
                        config = Some(c);
                        out.control(&ReadyFrame {
                            kind: "ready",
                            plugin_version: PLUGIN_VERSION,
                            capabilities: ReadyCapabilities {
                                tailscale_state_parsing: true,
                                tailscale_log_parsing: true,
                                openvpn_config_parsing: true,
                                openvpn_log_parsing: true,
                                mullvad_settings_parsing: true,
                                mullvad_log_parsing: true,
                                protonvpn_config_parsing: true,
                                protonvpn_log_parsing: true,
                            },
                        })?;
                    }
                    Err(e) => {
                        config = None;
                        let message = e.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: None,
                            code: e.code(),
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
                let Some(cfg) = config.as_ref() else {
                    out.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "INVALID_CONFIG",
                        message: "valid start required",
                        recoverable: false,
                    })?;
                    continue;
                };
                let input = InputMessage {
                    input_id: input_id.clone(),
                    object_id,
                    staged_path,
                    companions,
                    metadata,
                };
                let (result, count) = {
                    let mut sink = Sink {
                        input_id: &input_id,
                        out: &mut out,
                        count: 0,
                    };
                    let res = parse_input(&input, cfg, cancelled.clone(), &mut sink);
                    (res, sink.count)
                };
                match result {
                    Ok(stats) => out.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(e) => {
                        let message = e.to_string();
                        out.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: e.code(),
                            message: &message,
                            recoverable: e.recoverable(),
                        })?;
                        let stats = ParseStats {
                            artifacts: count,
                            warnings: 1,
                            cancelled: matches!(e, PluginError::Cancelled),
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
            Inbound::Command(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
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

struct Output<W> {
    writer: W,
    encoded: Vec<u8>,
    written: u64,
}

impl<W: Write> Output<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            encoded: Vec::with_capacity(4096),
            written: 0,
        }
    }

    fn write_frame<T: Serialize>(&mut self, v: &T, flush: bool) -> Result<(), PluginError> {
        self.encoded.clear();
        serde_json::to_writer(&mut self.encoded, v)?;
        self.encoded.push(b'\n');
        let next = self
            .written
            .checked_add(self.encoded.len() as u64)
            .ok_or(PluginError::OutputLimit(MAX_OUTPUT))?;
        if next > MAX_OUTPUT {
            self.shrink_encoded();
            return Err(PluginError::OutputLimit(MAX_OUTPUT));
        }
        self.writer.write_all(&self.encoded)?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        self.shrink_encoded();
        Ok(())
    }

    fn shrink_encoded(&mut self) {
        if self.encoded.capacity() > MAX_RETAINED_ENCODED_BYTES {
            self.encoded.clear();
            self.encoded.shrink_to(MAX_RETAINED_ENCODED_BYTES);
        }
    }

    fn frame<T: Serialize>(&mut self, v: &T) -> Result<(), PluginError> {
        self.write_frame(v, false)
    }

    fn control<T: Serialize>(&mut self, v: &T) -> Result<(), PluginError> {
        self.write_frame(v, true)
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        self.writer.flush().map_err(PluginError::Io)
    }
}

struct Sink<'a, W> {
    input_id: &'a str,
    out: &'a mut Output<W>,
    count: u64,
}

impl<W: Write> ArtifactSink for Sink<'_, W> {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.out.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact: a,
        })?;
        self.count += 1;
        Ok(())
    }

    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError> {
        self.out.control(&ProgressFrame {
            kind: "progress",
            input_id: self.input_id,
            completed: c,
            total: t,
            message: m,
        })
    }
}
