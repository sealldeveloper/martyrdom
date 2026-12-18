use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_browser_chromium::{
    Artifact, ArtifactSink, ChromiumDecryptConfig, ChromiumPlatform, InputMessage, ParseConfig,
    ParseStats, PluginError, Warning, parse_input_with_decryption,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ReadyFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    plugin_version: &'a str,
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
struct CompleteFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: &'a ParseStats,
}

#[derive(Serialize)]
struct ErrorStats {
    artifacts: u64,
    warnings: u64,
    cancelled: bool,
}

#[derive(Serialize)]
struct CompleteErrorFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    stats: ErrorStats,
}

#[derive(Serialize)]
struct ArtifactFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    artifact: Artifact,
}

#[derive(Serialize)]
struct WarningFrame<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    input_id: &'a str,
    code: String,
    message: String,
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
        staged_path: std::path::PathBuf,
        #[serde(default)]
        companions: Vec<std::path::PathBuf>,
        #[serde(default)]
        metadata: serde_json::Map<String, Value>,
    },
    Cancel,
    Finish,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerConfig {
    max_artifacts: Option<u64>,
    max_input_bytes: Option<u64>,
    progress_interval: Option<u64>,
    chromium_decrypt_secrets: Option<bool>,
    chromium_platform: Option<ChromiumPlatform>,
    chromium_safe_storage_password: Option<String>,
    chromium_master_key_hex: Option<String>,
    chromium_v20_master_key_hex: Option<String>,
    chromium_abe_key_hex: Option<String>,
    linux_keyring_password: Option<String>,
    dpapi_password: Option<String>,
    dpapi_nt_hash_hex: Option<String>,
    dpapi_prekey_hex: Option<String>,
    dpapi_system_machine_key_hex: Option<String>,
    dpapi_system_user_key_hex: Option<String>,
}

enum Inbound {
    Command(Command),
    Invalid(String),
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-browser-chromium: {error}");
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
        MAX_OUTPUT_BYTES,
    );
    let mut started = false;
    let mut config = ParseConfig::default();
    let mut secrets = StartSecrets::default();

    while let Ok(message) = receiver.recv() {
        match message {
            Inbound::Command(Command::Start {
                protocol,
                run_id: _,
                config: requested,
            }) => {
                started = false;
                secrets = StartSecrets::default();
                if protocol != PROTOCOL {
                    let message = format!("unsupported protocol {protocol:?}");
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: None,
                        code: "PROTOCOL_ERROR",
                        message: &message,
                        recoverable: false,
                    })?;
                    continue;
                }
                let (parsed_config, parsed_secrets) = match StartSecrets::from_worker(requested) {
                    Ok(values) => values,
                    Err(message) => {
                        started = false;
                        output.control(&ErrorFrame {
                            kind: "error",
                            input_id: None,
                            code: "PROTOCOL_ERROR",
                            message,
                            recoverable: false,
                        })?;
                        continue;
                    }
                };
                cancelled.store(false, Ordering::Relaxed);
                config = parsed_config;
                secrets = parsed_secrets;
                started = true;
                output.control(&ReadyFrame {
                    kind: "ready",
                    plugin_version: VERSION,
                })?;
            }
            Inbound::Command(Command::Input {
                input_id,
                object_id,
                staged_path,
                companions,
                metadata,
            }) => {
                if !started {
                    output.control(&ErrorFrame {
                        kind: "error",
                        input_id: Some(&input_id),
                        code: "PROTOCOL_ERROR",
                        message: "start must precede input",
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
                let (result, emitted_artifacts, emitted_warnings) = {
                    let mut sink = ProtocolSink::new(&input_id, &mut output);
                    let result = parse_input_with_decryption(
                        &input,
                        config,
                        secrets.config(),
                        cancelled.clone(),
                        &mut sink,
                    );
                    (result, sink.artifacts, sink.warnings)
                };
                match result {
                    Ok(stats) => output.control(&CompleteFrame {
                        kind: "complete",
                        input_id: &input_id,
                        stats: &stats,
                    })?,
                    Err(error) => {
                        let message = error.to_string();
                        output.control(&ErrorFrame {
                            kind: "error",
                            input_id: Some(&input_id),
                            code: error.code(),
                            message: &message,
                            recoverable: error.recoverable(),
                        })?;
                        output.control(&CompleteErrorFrame {
                            kind: "complete",
                            input_id: &input_id,
                            stats: ErrorStats {
                                artifacts: emitted_artifacts,
                                warnings: emitted_warnings,
                                cancelled: matches!(error, PluginError::Cancelled),
                            },
                        })?;
                    }
                }
            }
            Inbound::Command(Command::Cancel) => {
                cancelled.store(true, Ordering::Relaxed);
            }
            Inbound::Command(Command::Finish) | Inbound::End => break,
            Inbound::Invalid(message) => {
                output.control(&ErrorFrame {
                    kind: "error",
                    input_id: None,
                    code: "PROTOCOL_ERROR",
                    message: &message,
                    recoverable: false,
                })?;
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
        let mut line = Zeroizing::new(String::new());
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                let _ = sender.send(Inbound::Invalid(format!("stdin read failed: {error}")));
                return;
            }
        }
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

struct StartSecrets {
    decrypt: bool,
    platform: ChromiumPlatform,
    safe_storage_password: Zeroizing<String>,
    master_key: Zeroizing<Vec<u8>>,
    v20_master_key: Zeroizing<Vec<u8>>,
    abe_key: Zeroizing<Vec<u8>>,
    linux_keyring_password: Zeroizing<String>,
    dpapi_password: Zeroizing<String>,
    dpapi_nt_hash: Zeroizing<Vec<u8>>,
    dpapi_prekey: Zeroizing<Vec<u8>>,
    dpapi_system_machine_key: Zeroizing<Vec<u8>>,
    dpapi_system_user_key: Zeroizing<Vec<u8>>,
}

impl Default for StartSecrets {
    fn default() -> Self {
        Self {
            decrypt: false,
            platform: ChromiumPlatform::Auto,
            safe_storage_password: Zeroizing::new(String::new()),
            master_key: Zeroizing::new(Vec::new()),
            v20_master_key: Zeroizing::new(Vec::new()),
            abe_key: Zeroizing::new(Vec::new()),
            linux_keyring_password: Zeroizing::new(String::new()),
            dpapi_password: Zeroizing::new(String::new()),
            dpapi_nt_hash: Zeroizing::new(Vec::new()),
            dpapi_prekey: Zeroizing::new(Vec::new()),
            dpapi_system_machine_key: Zeroizing::new(Vec::new()),
            dpapi_system_user_key: Zeroizing::new(Vec::new()),
        }
    }
}

impl StartSecrets {
    fn from_worker(config: WorkerConfig) -> Result<(ParseConfig, Self), &'static str> {
        let mut public = serde_json::Map::new();
        if let Some(value) = config.max_artifacts {
            public.insert("maxArtifacts".into(), Value::from(value));
        }
        if let Some(value) = config.max_input_bytes {
            public.insert("maxInputBytes".into(), Value::from(value));
        }
        if let Some(value) = config.progress_interval {
            public.insert("progressInterval".into(), Value::from(value));
        }
        let password = Zeroizing::new(config.chromium_safe_storage_password.unwrap_or_default());
        if password.len() > 1_024 || password.contains('\0') {
            return Err(
                "chromiumSafeStoragePassword must contain at most 1024 bytes and no NUL characters",
            );
        }
        let master_key_hex = Zeroizing::new(config.chromium_master_key_hex.unwrap_or_default());
        let master_key = if master_key_hex.is_empty() {
            Vec::new()
        } else {
            decode_master_key(master_key_hex.as_str())?
        };
        let v20_master_key = decode_optional_fixed(
            config.chromium_v20_master_key_hex,
            32,
            "chromiumV20MasterKeyHex must be exactly 64 hexadecimal characters",
        )?;
        let abe_key = decode_optional_fixed(
            config.chromium_abe_key_hex,
            32,
            "chromiumAbeKeyHex must be exactly 64 hexadecimal characters",
        )?;
        let linux_keyring_password =
            Zeroizing::new(config.linux_keyring_password.unwrap_or_default());
        if linux_keyring_password.len() > 1_024 || linux_keyring_password.contains('\0') {
            return Err(
                "linuxKeyringPassword must contain at most 1024 bytes and no NUL characters",
            );
        }
        let dpapi_password = Zeroizing::new(config.dpapi_password.unwrap_or_default());
        if dpapi_password.len() > 1_024 || dpapi_password.contains('\0') {
            return Err("dpapiPassword must contain at most 1024 bytes and no NUL characters");
        }
        let dpapi_nt_hash = decode_optional_fixed(
            config.dpapi_nt_hash_hex,
            16,
            "dpapiNtHashHex must be exactly 32 hexadecimal characters",
        )?;
        let dpapi_prekey = decode_optional_fixed(
            config.dpapi_prekey_hex,
            20,
            "dpapiPrekeyHex must be exactly 40 hexadecimal characters",
        )?;
        let dpapi_system_machine_key = decode_optional_fixed(
            config.dpapi_system_machine_key_hex,
            20,
            "dpapiSystemMachineKeyHex must be exactly 40 hexadecimal characters",
        )?;
        let dpapi_system_user_key = decode_optional_fixed(
            config.dpapi_system_user_key_hex,
            20,
            "dpapiSystemUserKeyHex must be exactly 40 hexadecimal characters",
        )?;
        let has_dpapi = !dpapi_password.is_empty()
            || !dpapi_nt_hash.is_empty()
            || !dpapi_prekey.is_empty()
            || !dpapi_system_machine_key.is_empty()
            || !dpapi_system_user_key.is_empty();
        let decrypt = config.chromium_decrypt_secrets.unwrap_or(false);
        if !password.is_empty() && !linux_keyring_password.is_empty() {
            return Err(
                "supply either chromiumSafeStoragePassword or linuxKeyringPassword, not both",
            );
        }
        if !decrypt
            && (!password.is_empty()
                || !linux_keyring_password.is_empty()
                || !master_key.is_empty()
                || !v20_master_key.is_empty()
                || !abe_key.is_empty()
                || has_dpapi)
        {
            return Err("Chromium decryption secrets require chromiumDecryptSecrets=true");
        }
        let platform = config.chromium_platform.unwrap_or_default();
        if !linux_keyring_password.is_empty()
            && matches!(
                platform,
                ChromiumPlatform::Windows | ChromiumPlatform::Macos
            )
        {
            return Err(
                "linuxKeyringPassword is only valid for the Linux Chromium platform or auto detection",
            );
        }
        if !password.is_empty() && platform == ChromiumPlatform::Windows {
            return Err(
                "chromiumSafeStoragePassword is not valid for the Windows Chromium platform",
            );
        }
        if (!master_key.is_empty()
            || !v20_master_key.is_empty()
            || !abe_key.is_empty()
            || has_dpapi)
            && matches!(platform, ChromiumPlatform::Linux | ChromiumPlatform::Macos)
        {
            return Err(
                "Windows key material is only valid for the Windows Chromium platform or auto detection",
            );
        }
        Ok((
            ParseConfig::from_json(&Value::Object(public)),
            Self {
                decrypt,
                platform,
                safe_storage_password: password,
                master_key: Zeroizing::new(master_key),
                v20_master_key: Zeroizing::new(v20_master_key),
                abe_key: Zeroizing::new(abe_key),
                linux_keyring_password,
                dpapi_password,
                dpapi_nt_hash: Zeroizing::new(dpapi_nt_hash),
                dpapi_prekey: Zeroizing::new(dpapi_prekey),
                dpapi_system_machine_key: Zeroizing::new(dpapi_system_machine_key),
                dpapi_system_user_key: Zeroizing::new(dpapi_system_user_key),
            },
        ))
    }

    fn config(&self) -> ChromiumDecryptConfig<'_> {
        ChromiumDecryptConfig {
            enabled: self.decrypt,
            platform: self.platform,
            safe_storage_password: (!self.safe_storage_password.is_empty())
                .then_some(self.safe_storage_password.as_str()),
            master_key: (!self.master_key.is_empty()).then_some(self.master_key.as_slice()),
            v20_master_key: (!self.v20_master_key.is_empty())
                .then_some(self.v20_master_key.as_slice()),
            abe_key: fixed_slice(&self.abe_key),
            dpapi: martyrdom_browser_chromium::ChromiumDpapiConfig {
                password: (!self.dpapi_password.is_empty()).then_some(self.dpapi_password.as_str()),
                nt_hash: fixed_slice(&self.dpapi_nt_hash),
                prekey: fixed_slice(&self.dpapi_prekey),
                system_machine_key: fixed_slice(&self.dpapi_system_machine_key),
                system_user_key: fixed_slice(&self.dpapi_system_user_key),
            },
            linux_keyring: martyrdom_browser_chromium::ChromiumLinuxKeyringConfig {
                password: (!self.linux_keyring_password.is_empty())
                    .then_some(self.linux_keyring_password.as_str()),
            },
        }
    }
}

fn decode_master_key(value: &str) -> Result<Vec<u8>, &'static str> {
    decode_fixed_hex(
        value,
        32,
        "chromiumMasterKeyHex must be exactly 64 hexadecimal characters",
    )
}

fn decode_optional_fixed(
    value: Option<String>,
    bytes: usize,
    message: &'static str,
) -> Result<Vec<u8>, &'static str> {
    let value = Zeroizing::new(value.unwrap_or_default());
    if value.is_empty() {
        Ok(Vec::new())
    } else {
        decode_fixed_hex(&value, bytes, message)
    }
}

fn decode_fixed_hex(
    value: &str,
    bytes: usize,
    message: &'static str,
) -> Result<Vec<u8>, &'static str> {
    if value.len() != bytes * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(message);
    }
    Ok(value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]))
        .collect())
}

fn fixed_slice<const N: usize>(value: &[u8]) -> Option<&[u8; N]> {
    (!value.is_empty()).then(|| value.try_into().expect("validated fixed-size secret"))
}

fn hex_nibble(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        b'A'..=b'F' => value - b'A' + 10,
        _ => unreachable!("validated hexadecimal input"),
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
        serde_json::to_writer(&mut self.encoded, value)?;
        self.encoded.push(b'\n');
        let next = self
            .written
            .checked_add(self.encoded.len() as u64)
            .ok_or(PluginError::OutputLimit(self.limit))?;
        if next > self.limit {
            return Err(PluginError::OutputLimit(self.limit));
        }
        self.writer.write_all(&self.encoded)?;
        if flush {
            self.writer.flush()?;
        }
        self.written = next;
        Ok(())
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

struct ProtocolSink<'a, W> {
    input_id: &'a str,
    output: &'a mut ProtocolOutput<W>,
    artifacts: u64,
    warnings: u64,
}

impl<'a, W: Write> ProtocolSink<'a, W> {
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
        self.output.frame(&ArtifactFrame {
            kind: "artifact",
            input_id: self.input_id,
            artifact,
        })?;
        self.artifacts += 1;
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&WarningFrame {
            kind: "warning",
            input_id: self.input_id,
            code: warning.code,
            message: warning.message,
        })?;
        self.warnings += 1;
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.output.control(&ProgressFrame {
            kind: "progress",
            input_id: self.input_id,
            completed,
            total,
            message,
        })
    }
}
