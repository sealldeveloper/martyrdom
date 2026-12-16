use std::{
    fs,
    io::{self, BufRead, BufReader, BufWriter, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use martyrdom_electron_chat_secrets::{
    Artifact, ArtifactSink, DerivedFile, ElectronPlatform, InputMessage, PLUGIN_VERSION,
    ParseConfig, PluginError, RunSecrets, Warning, parse_input,
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const PROTOCOL: &str = "martyrdom.plugin/v1";
const MAX_OUTPUT_BYTES: u64 = 128 * 1024 * 1024;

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
    max_input_bytes: Option<u64>,
    max_total_bytes: Option<u64>,
    max_artifacts: Option<u64>,
    max_records: Option<u64>,
    max_secret_bytes: Option<usize>,
    progress_interval: Option<u64>,
    electron_decrypt_secrets: Option<bool>,
    electron_platform: Option<ElectronPlatform>,
    electron_safe_storage_password: Option<String>,
    linux_keyring_password: Option<String>,
    electron_master_key_hex: Option<String>,
    dpapi_password: Option<String>,
    dpapi_nt_hash_hex: Option<String>,
    dpapi_prekey_hex: Option<String>,
    dpapi_system_machine_key_hex: Option<String>,
    dpapi_system_user_key_hex: Option<String>,
    output_directory: Option<std::path::PathBuf>,
}

enum Inbound {
    Command(Command),
    Invalid(String),
    End,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("martyrdom-electron-chat-secrets: {}", error.code());
        std::process::exit(1)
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
    let mut started = false;
    let mut config = ParseConfig::default();
    let mut secrets = RunSecrets::default();
    while let Ok(message) = receiver.recv() {
        match message{
        Inbound::Command(Command::Start{protocol,config:requested,..})=>{
            started=false; secrets=RunSecrets::default();
            if protocol!=PROTOCOL{output.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":"unsupported protocol","recoverable":false}))?;continue;}
            match parse_config(requested){Ok((parsed,parsed_secrets))=>{config=parsed;secrets=parsed_secrets;cancelled.store(false,Ordering::Relaxed);started=true;output.frame(&json!({"type":"ready","plugin_version":PLUGIN_VERSION}))?;},Err(message)=>output.frame(&json!({"type":"error","code":"INVALID_CONFIG","message":message,"recoverable":false}))?,}
        }
        Inbound::Command(Command::Input{input_id,object_id,staged_path,companions,metadata})=>{
            if !started{output.frame(&json!({"type":"error","input_id":input_id,"code":"PROTOCOL_ERROR","message":"start must precede input","recoverable":false}))?;continue;}
            let input=InputMessage{input_id:input_id.clone(),object_id,staged_path,companions,metadata};
            let (result,artifacts,derived_files,warnings)={let mut sink=ProtocolSink::new(&mut output);let result=parse_input(&input,config,&secrets,&cancelled,&mut sink);(result,sink.artifacts,sink.derived_files,sink.warnings)};
            match result{Ok(stats)=>output.frame(&json!({"type":"complete","input_id":input_id,"stats":stats}))?,Err(error)=>{output.frame(&json!({"type":"error","input_id":input_id,"code":error.code(),"message":error.to_string(),"recoverable":error.recoverable()}))?;output.frame(&json!({"type":"complete","input_id":input_id,"stats":{"artifacts":artifacts,"derived_files":derived_files,"warnings":warnings,"cancelled":matches!(error,PluginError::Cancelled)}}))?;}}
        }
        Inbound::Command(Command::Cancel)=>cancelled.store(true,Ordering::Relaxed),
        Inbound::Command(Command::Finish)|Inbound::End=>break,
        Inbound::Invalid(message)=>output.frame(&json!({"type":"error","code":"PROTOCOL_ERROR","message":message,"recoverable":false}))?,
    }
    }
    output.flush()
}

fn parse_config(config: WorkerConfig) -> Result<(ParseConfig, RunSecrets), &'static str> {
    let mut parsed = ParseConfig::default();
    if let Some(value) = config.max_input_bytes {
        parsed.max_input_bytes = value.clamp(
            1,
            martyrdom_electron_chat_secrets::model_limits::HARD_MAX_INPUT_BYTES,
        );
    }
    if let Some(value) = config.max_total_bytes {
        parsed.max_total_bytes = value.clamp(
            1,
            martyrdom_electron_chat_secrets::model_limits::HARD_MAX_TOTAL_BYTES,
        );
    }
    if let Some(value) = config.max_artifacts {
        parsed.max_artifacts = value.clamp(
            1,
            martyrdom_electron_chat_secrets::model_limits::HARD_MAX_ARTIFACTS,
        );
    }
    if let Some(value) = config.max_records {
        parsed.max_records = value.clamp(
            1,
            martyrdom_electron_chat_secrets::model_limits::HARD_MAX_RECORDS,
        );
    }
    if let Some(value) = config.max_secret_bytes {
        parsed.max_secret_bytes = value.clamp(
            1,
            martyrdom_electron_chat_secrets::model_limits::HARD_MAX_SECRET_BYTES,
        );
        parsed.max_value_bytes = parsed.max_secret_bytes;
    }
    if let Some(value) = config.progress_interval {
        parsed.progress_interval = value.clamp(1, 100_000);
    }
    let password = Zeroizing::new(config.electron_safe_storage_password.unwrap_or_default());
    if password.len() > 1024 || password.contains('\0') {
        return Err(
            "electronSafeStoragePassword must contain at most 1024 bytes and no NUL characters",
        );
    }
    let linux_keyring_password = Zeroizing::new(config.linux_keyring_password.unwrap_or_default());
    if linux_keyring_password.len() > 1024 || linux_keyring_password.contains('\0') {
        return Err("linuxKeyringPassword must contain at most 1024 bytes and no NUL characters");
    }
    if !password.is_empty() && !linux_keyring_password.is_empty() {
        return Err("supply either electronSafeStoragePassword or linuxKeyringPassword, not both");
    }
    let encoded = Zeroizing::new(config.electron_master_key_hex.unwrap_or_default());
    let master_key = if encoded.is_empty() {
        Vec::new()
    } else {
        decode_key(&encoded)?
    };
    let dpapi_password = Zeroizing::new(config.dpapi_password.unwrap_or_default());
    if dpapi_password.len() > 1024 || dpapi_password.contains('\0') {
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
    let decrypt = config.electron_decrypt_secrets.unwrap_or(false);
    if !decrypt
        && (!password.is_empty()
            || !linux_keyring_password.is_empty()
            || !master_key.is_empty()
            || has_dpapi)
    {
        return Err("Electron decryption secrets require electronDecryptSecrets=true");
    }
    let platform = config.electron_platform.unwrap_or_default();
    if !password.is_empty() && platform == ElectronPlatform::Windows {
        return Err("electronSafeStoragePassword is not valid for the Windows Electron platform");
    }
    if !linux_keyring_password.is_empty()
        && !matches!(platform, ElectronPlatform::Auto | ElectronPlatform::Linux)
    {
        return Err("linuxKeyringPassword requires electronPlatform auto or linux");
    }
    if has_dpapi && !matches!(platform, ElectronPlatform::Auto | ElectronPlatform::Windows) {
        return Err("DPAPI recovery values require electronPlatform auto or windows");
    }
    // Discord's dQ envelope and Signal on newer Electron builds can use the
    // unwrapped profile key even when the evidence host is Linux/macOS, so the
    // master key is intentionally accepted for every explicit platform.
    let output_directory = if let Some(path) = config.output_directory {
        if !path.is_absolute() {
            return Err("outputDirectory must be an absolute coordinator-controlled directory");
        }
        let metadata = fs::symlink_metadata(&path)
            .map_err(|_| "outputDirectory must be an existing coordinator-controlled directory")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("outputDirectory must be a real directory");
        }
        Some(path)
    } else {
        None
    };
    Ok((
        parsed,
        RunSecrets {
            decrypt,
            platform,
            safe_storage_password: password,
            linux_keyring_password,
            master_key: Zeroizing::new(master_key),
            dpapi_password,
            dpapi_nt_hash: Zeroizing::new(dpapi_nt_hash),
            dpapi_prekey: Zeroizing::new(dpapi_prekey),
            dpapi_system_machine_key: Zeroizing::new(dpapi_system_machine_key),
            dpapi_system_user_key: Zeroizing::new(dpapi_system_user_key),
            output_directory,
        },
    ))
}

fn decode_key(value: &str) -> Result<Vec<u8>, &'static str> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("electronMasterKeyHex must be exactly 64 hexadecimal characters");
    }
    hex::decode(value).map_err(|_| "electronMasterKeyHex must be exactly 64 hexadecimal characters")
}
fn decode_optional_fixed(
    value: Option<String>,
    bytes: usize,
    message: &'static str,
) -> Result<Vec<u8>, &'static str> {
    let value = Zeroizing::new(value.unwrap_or_default());
    if value.is_empty() {
        return Ok(Vec::new());
    }
    if value.len() != bytes * 2 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(message);
    }
    hex::decode(value.as_str()).map_err(|_| message)
}

fn read_commands(sender: mpsc::Sender<Inbound>, cancelled: Arc<AtomicBool>) {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    loop {
        let mut line = Zeroizing::new(String::new());
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => {
                let _ = sender.send(Inbound::Invalid("stdin read failed".into()));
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
        let mut encoded = Zeroizing::new(
            serde_json::to_vec(value)
                .map_err(|_| PluginError::Protocol("output serialization failed".into()))?,
        );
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
    output: &'a mut ProtocolOutput<W>,
    artifacts: u64,
    derived_files: u64,
    warnings: u64,
}
impl<'a, W: Write> ProtocolSink<'a, W> {
    fn new(output: &'a mut ProtocolOutput<W>) -> Self {
        Self {
            output,
            artifacts: 0,
            derived_files: 0,
            warnings: 0,
        }
    }
}
impl<W: Write> ArtifactSink for ProtocolSink<'_, W> {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.output
            .frame(&json!({"type":"artifact","input_id":input_id,"artifact":artifact}))?;
        self.artifacts += 1;
        Ok(())
    }
    fn derived_file(&mut self, input_id: &str, file: DerivedFile) -> Result<(), PluginError> {
        self.output.frame(&json!({"type":"derived_file","input_id":input_id,"path":file.path,"relative_path":file.relative_path,"name":file.name,"relationship":file.relationship,"parent_container":file.parent_container,"size":file.size,"sha256":file.sha256}))?;
        self.derived_files += 1;
        Ok(())
    }
    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.output.frame(&json!({"type":"warning","input_id":input_id,"code":warning.code,"message":warning.message}))?;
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
        self.output.frame(&json!({"type":"progress","input_id":input_id,"completed":completed,"total":total,"message":message}))
    }
}
