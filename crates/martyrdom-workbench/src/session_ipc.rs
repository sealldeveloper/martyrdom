//! Authenticated loopback-only live-session IPC protocol (zero HTTP).
//!
//! Uses a fresh 256-bit per-session secret token and per-connection mutual
//! SHA-256 challenge-response MACs over `127.0.0.1` so local clients (C ABI,
//! CLI, scripts) can drive a live Martyrdom Desktop session and its in-process
//! `NativeCore` without opening an HTTP server or exposing secrets in logs.

use std::{
    collections::VecDeque,
    env, fmt,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use martyrdom_api::NativeCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{WorkbenchError, WorkbenchErrorKind};

pub const SESSION_PROTOCOL_VERSION: u32 = 1;
pub const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_CONCURRENT_CONNECTIONS: usize = 16;
const SOCKET_POLL_TIMEOUT: Duration = Duration::from_millis(100);
const DIR_CLIENT_TO_SERVER: u8 = 0;
const DIR_SERVER_TO_CLIENT: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiFileSelection {
    pub id: String,
    pub data_source_id: String,
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: Option<u64>,
    pub mime_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiArtifactSelection {
    pub id: String,
    pub data_source_id: String,
    pub artifact_type: String,
    pub title: String,
    pub file_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiStateSnapshot {
    pub online: bool,
    pub case_open: bool,
    pub active_case_id: Option<String>,
    pub active_case_name: Option<String>,
    pub active_source_filter: Option<String>,
    pub view: String,
    pub available_views: Vec<String>,
    pub active_jobs: usize,
    pub sources_verified: bool,
    pub source_count: usize,
    pub refreshing: bool,
    pub selected_file: Option<UiFileSelection>,
    pub selected_artifact: Option<UiArtifactSelection>,
    pub open_tools: Vec<String>,
    pub secrets_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum UiAction {
    Navigate { view: String },
    SelectCase { case_id: String },
    SelectSource { source_id: Option<String> },
    SelectFile { file_id: String },
    SelectArtifact { artifact_id: String },
    OpenTool { tool: String, open: bool },
    Refresh,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSecretEntry {
    pub technique_id: String,
    pub slot: String,
    pub kind: String,
    pub value: String,
}

impl fmt::Debug for SessionSecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSecretEntry")
            .field("technique_id", &self.technique_id)
            .field("slot", &self.slot)
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl Drop for SessionSecretEntry {
    fn drop(&mut self) {
        self.technique_id.zeroize();
        self.slot.zeroize();
        self.kind.zeroize();
        self.value.zeroize();
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSecrets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitlocker_volume_object_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitlocker_recovery_password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analysis_secrets: Vec<SessionSecretEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firefox_primary_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chromium_safe_storage_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chromium_master_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub electron_safe_storage_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub electron_master_key_hex: Option<String>,
}

impl SessionSecrets {
    pub fn is_empty(&self) -> bool {
        self.bitlocker_volume_object_id.is_none()
            && self.bitlocker_recovery_password.is_none()
            && self.analysis_secrets.is_empty()
            && self.firefox_primary_password.is_none()
            && self.chromium_safe_storage_password.is_none()
            && self.chromium_master_key_hex.is_none()
            && self.electron_safe_storage_password.is_none()
            && self.electron_master_key_hex.is_none()
    }
}

impl fmt::Debug for SessionSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSecrets")
            .field(
                "bitlocker_volume_object_id",
                &self.bitlocker_volume_object_id.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "bitlocker_recovery_password",
                &self.bitlocker_recovery_password.as_ref().map(|_| "<redacted>"),
            )
            .field("analysis_secrets_count", &self.analysis_secrets.len())
            .field(
                "firefox_primary_password",
                &self.firefox_primary_password.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "chromium_safe_storage_password",
                &self
                    .chromium_safe_storage_password
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field(
                "chromium_master_key_hex",
                &self.chromium_master_key_hex.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "electron_safe_storage_password",
                &self
                    .electron_safe_storage_password
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field(
                "electron_master_key_hex",
                &self.electron_master_key_hex.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for SessionSecrets {
    fn drop(&mut self) {
        if let Some(s) = &mut self.bitlocker_volume_object_id {
            s.zeroize();
        }
        if let Some(s) = &mut self.bitlocker_recovery_password {
            s.zeroize();
        }
        for entry in &mut self.analysis_secrets {
            entry.technique_id.zeroize();
            entry.slot.zeroize();
            entry.kind.zeroize();
            entry.value.zeroize();
        }
        self.analysis_secrets.clear();
        if let Some(s) = &mut self.firefox_primary_password {
            s.zeroize();
        }
        if let Some(s) = &mut self.chromium_safe_storage_password {
            s.zeroize();
        }
        if let Some(s) = &mut self.chromium_master_key_hex {
            s.zeroize();
        }
        if let Some(s) = &mut self.electron_safe_storage_password {
            s.zeroize();
        }
        if let Some(s) = &mut self.electron_master_key_hex {
            s.zeroize();
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRequest {
    pub protocol: u32,
    pub op: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub secrets: Option<SessionSecrets>,
}

impl fmt::Debug for SessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRequest")
            .field("protocol", &self.protocol)
            .field("op", &self.op)
            .field("params", &self.params)
            .field(
                "secrets",
                &self.secrets.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub ok: bool,
    pub status: String,
    pub data: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_base64: Option<String>,
    #[serde(default)]
    pub is_secret: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl fmt::Debug for SessionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("SessionResponse");
        s.field("ok", &self.ok).field("status", &self.status);
        if self.is_secret {
            s.field("data", &"<redacted>");
            s.field(
                "binary_base64",
                &self.binary_base64.as_ref().map(|_| "<redacted>"),
            );
        } else {
            s.field("data", &self.data);
            s.field(
                "binary_base64",
                &self
                    .binary_base64
                    .as_ref()
                    .map(|b| format!("<{} base64 chars>", b.len())),
            );
        }
        s.field("is_secret", &self.is_secret)
            .field("error", &self.error)
            .finish()
    }
}

impl SessionResponse {
    pub fn ok_json(data: Value) -> Self {
        Self {
            ok: true,
            status: "ok".to_owned(),
            data,
            binary_base64: None,
            is_secret: false,
            error: None,
        }
    }

    pub fn ok_binary(data: Value, bytes: &[u8]) -> Self {
        Self {
            ok: true,
            status: "ok".to_owned(),
            data,
            binary_base64: Some(BASE64.encode(bytes)),
            is_secret: false,
            error: None,
        }
    }

    pub fn ok_secret(data: Value) -> Self {
        Self {
            ok: true,
            status: "ok".to_owned(),
            data,
            binary_base64: None,
            is_secret: true,
            error: None,
        }
    }

    pub fn err(status: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            status: status.into(),
            data: Value::Null,
            binary_base64: None,
            is_secret: false,
            error: Some(msg.into()),
        }
    }

    pub fn decode_binary(&self) -> Result<Vec<u8>, WorkbenchError> {
        let Some(encoded) = self.binary_base64.as_deref() else {
            return Err(WorkbenchError::bad_request(
                "Session response does not carry a binary payload",
            ));
        };
        BASE64
            .decode(encoded)
            .map_err(|err| WorkbenchError::bad_request(format!("Invalid base64 payload: {err}")))
    }
}

fn random_bytes() -> io::Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("OS randomness unavailable"))?;
    Ok(bytes)
}

fn is_valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn proof(
    token: &str,
    dir_byte: u8,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    payload: &[u8],
) -> [u8; 32] {
    let payload_digest = Sha256::digest(payload);
    let mut hash = Sha256::new();
    hash.update([dir_byte]);
    hash.update(server_nonce);
    hash.update(client_nonce);
    hash.update(payload_digest);
    hash.update(token.as_bytes());
    hash.finalize().into()
}

struct BoundedZeroizingWriter {
    buf: Zeroizing<Vec<u8>>,
    cap: usize,
}

impl BoundedZeroizingWriter {
    fn new(cap: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::new()),
            cap,
        }
    }

    fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }
}

impl Write for BoundedZeroizingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.cap.saturating_sub(self.buf.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC payload exceeds frame limit",
            ));
        }
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Exchange<'a> {
    socket: TcpStream,
    deadline: Instant,
    stopped: &'a AtomicBool,
}

impl<'a> Exchange<'a> {
    fn new(socket: TcpStream, stopped: &'a AtomicBool, timeout: Duration) -> io::Result<Self> {
        socket.set_nonblocking(false)?;
        let _ = socket.set_nodelay(true);
        socket.set_read_timeout(Some(SOCKET_POLL_TIMEOUT))?;
        socket.set_write_timeout(Some(SOCKET_POLL_TIMEOUT))?;
        Ok(Self {
            socket,
            deadline: Instant::now() + timeout,
            stopped,
        })
    }

    fn transfer(
        &mut self,
        len: usize,
        mut step: impl FnMut(&mut TcpStream, usize) -> io::Result<usize>,
    ) -> io::Result<()> {
        let mut pos = 0;
        while pos < len {
            if self.stopped.load(Ordering::Acquire) || Instant::now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match step(&mut self.socket, pos) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => pos += n,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.transfer(bytes.len(), |s, i| s.write(&bytes[i..]))
    }

    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        self.transfer(bytes.len(), |s, i| s.read(&mut bytes[i..]))
    }
}

struct ServerState {
    core: Arc<Mutex<Option<NativeCore>>>,
    allow_secrets: Arc<AtomicBool>,
    ui_state: Arc<Mutex<UiStateSnapshot>>,
    ui_actions: Arc<Mutex<VecDeque<UiAction>>>,
    wake: Arc<dyn Fn() + Send + Sync>,
    stopped: AtomicBool,
    active_workers: Mutex<usize>,
    worker_slot_available: Condvar,
}

struct WorkerSlotGuard {
    state: Arc<ServerState>,
}

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        let mut active = self
            .state
            .active_workers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        self.state.worker_slot_available.notify_all();
    }
}

pub struct SessionServer {
    port: u16,
    token: Zeroizing<String>,
    state: Arc<ServerState>,
    acceptor: Option<JoinHandle<()>>,
}

impl fmt::Debug for SessionServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionServer")
            .field("port", &self.port)
            .field("token", &"<redacted>")
            .field("allow_secrets", &self.allow_secrets())
            .finish()
    }
}

impl SessionServer {
    pub fn start(
        core: Arc<Mutex<Option<NativeCore>>>,
        allow_secrets: Arc<AtomicBool>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let secret = Zeroizing::new(random_bytes()?);
        let token = Zeroizing::new(secret.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let initial_ui_state = UiStateSnapshot {
            secrets_allowed: allow_secrets.load(Ordering::Acquire),
            ..UiStateSnapshot::default()
        };
        let state = Arc::new(ServerState {
            core,
            allow_secrets,
            ui_state: Arc::new(Mutex::new(initial_ui_state)),
            ui_actions: Arc::new(Mutex::new(VecDeque::new())),
            wake: Arc::new(wake),
            stopped: AtomicBool::new(false),
            active_workers: Mutex::new(0),
            worker_slot_available: Condvar::new(),
        });

        let accept_state = Arc::clone(&state);
        let accept_token = token.clone();
        let acceptor = thread::Builder::new()
            .name("martyrdom-session-ipc".into())
            .spawn(move || {
                while !accept_state.stopped.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((socket, peer)) if peer.ip().is_loopback() => {
                            if accept_state.stopped.load(Ordering::Acquire) {
                                break;
                            }
                            let Some(guard) = acquire_worker_slot(&accept_state) else {
                                break;
                            };
                            let worker_state = Arc::clone(&accept_state);
                            let worker_token = accept_token.clone();
                            let spawn_result = thread::Builder::new()
                                .name("martyrdom-session-worker".into())
                                .spawn(move || {
                                    let _guard = guard;
                                    let _ = serve_connection(socket, &worker_token, &worker_state);
                                });
                            if spawn_result.is_err() {
                                // Guard drops here, releasing the slot.
                            }
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => thread::park_timeout(Duration::from_millis(25)),
                    }
                }
            })?;

        Ok(Self {
            port,
            token,
            state,
            acceptor: Some(acceptor),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    /// Contains a secret valid only while this session server lives. Never log it.
    pub fn config_json(&self, lib_path: Option<&str>, cli_path: Option<&str>) -> String {
        let mut obj = Map::new();
        obj.insert("port".to_owned(), json!(self.port));
        obj.insert("token".to_owned(), json!(self.token.as_str()));
        obj.insert(
            "env".to_owned(),
            json!({
                "MARTYRDOM_SESSION_PORT": self.port.to_string(),
                "MARTYRDOM_SESSION_TOKEN": self.token.as_str(),
            }),
        );
        if let Some(lib) = lib_path {
            obj.insert("libPath".to_owned(), json!(lib));
        }
        if let Some(cli) = cli_path {
            obj.insert("cliPath".to_owned(), json!(cli));
        }
        Value::Object(obj).to_string()
    }

    pub fn set_allow_secrets(&self, allow: bool) {
        self.state.allow_secrets.store(allow, Ordering::Release);
        if let Ok(mut guard) = self.state.ui_state.lock() {
            guard.secrets_allowed = allow;
        }
    }

    pub fn allow_secrets(&self) -> bool {
        self.state.allow_secrets.load(Ordering::Acquire)
    }

    pub fn update_ui_state(&self, mut snapshot: UiStateSnapshot) {
        snapshot.secrets_allowed = self.allow_secrets();
        let mut guard = self
            .state
            .ui_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = snapshot;
    }

    pub fn drain_ui_actions(&self) -> Vec<UiAction> {
        let mut guard = self
            .state
            .ui_actions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.drain(..).collect()
    }
}

impl Drop for SessionServer {
    fn drop(&mut self) {
        self.state.stopped.store(true, Ordering::Release);
        self.state.worker_slot_available.notify_all();
        let addr: SocketAddr = (Ipv4Addr::LOCALHOST, self.port).into();
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(100));
        if let Some(acceptor) = self.acceptor.take() {
            acceptor.thread().unpark();
            let _ = acceptor.join();
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut active = self
            .state
            .active_workers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while *active > 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (guard, result) = self
                .state
                .worker_slot_available
                .wait_timeout(active, remaining)
                .unwrap_or_else(|e| e.into_inner());
            active = guard;
            if result.timed_out() {
                break;
            }
        }
    }
}

fn acquire_worker_slot(state: &Arc<ServerState>) -> Option<WorkerSlotGuard> {
    let mut active = state
        .active_workers
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    while *active >= MAX_CONCURRENT_CONNECTIONS {
        if state.stopped.load(Ordering::Acquire) {
            return None;
        }
        active = state
            .worker_slot_available
            .wait(active)
            .unwrap_or_else(|e| e.into_inner());
    }
    if state.stopped.load(Ordering::Acquire) {
        return None;
    }
    *active += 1;
    Some(WorkerSlotGuard {
        state: Arc::clone(state),
    })
}

fn encode_response_bounded(response: &SessionResponse) -> Zeroizing<Vec<u8>> {
    let mut writer = BoundedZeroizingWriter::new(MAX_RESPONSE_BYTES);
    match serde_json::to_writer(&mut writer, response) {
        Ok(()) => writer.into_inner(),
        Err(_) => {
            let fallback = SessionResponse::err(
                "payload_too_large",
                format!(
                    "Session response exceeds maximum frame size of {} bytes",
                    MAX_RESPONSE_BYTES
                ),
            );
            let mut fallback_writer = BoundedZeroizingWriter::new(MAX_RESPONSE_BYTES);
            let _ = serde_json::to_writer(&mut fallback_writer, &fallback);
            fallback_writer.into_inner()
        }
    }
}

fn serve_connection(socket: TcpStream, token: &str, state: &ServerState) -> io::Result<()> {
    let mut wire = Exchange::new(socket, &state.stopped, EXCHANGE_TIMEOUT)?;
    let server_nonce = random_bytes()?;
    wire.send(&server_nonce)?;

    let mut client_nonce = [0u8; 32];
    wire.receive(&mut client_nonce)?;

    let mut req_len_buf = [0u8; 4];
    wire.receive(&mut req_len_buf)?;
    let req_len = u32::from_be_bytes(req_len_buf) as usize;
    if req_len == 0 || req_len > MAX_REQUEST_BYTES {
        return Ok(());
    }

    let mut req_bytes = Zeroizing::new(vec![0u8; req_len]);
    wire.receive(&mut req_bytes)?;

    let mut client_mac = [0u8; 32];
    wire.receive(&mut client_mac)?;

    let expected_mac = proof(
        token,
        DIR_CLIENT_TO_SERVER,
        &server_nonce,
        &client_nonce,
        &req_bytes,
    );
    if !constant_time_eq(&client_mac, &expected_mac) || state.stopped.load(Ordering::Acquire) {
        return Ok(());
    }

    let parsed = serde_json::from_slice::<SessionRequest>(&req_bytes);
    drop(req_bytes);

    let response = match parsed {
        Ok(request) => {
            if request.protocol != SESSION_PROTOCOL_VERSION {
                SessionResponse::err(
                    "invalid_argument",
                    format!(
                        "Unsupported session protocol version {} (expected {})",
                        request.protocol, SESSION_PROTOCOL_VERSION
                    ),
                )
            } else {
                match catch_unwind(AssertUnwindSafe(|| {
                    crate::session_dispatch::dispatch(
                        &state.core,
                        &state.ui_state,
                        &state.ui_actions,
                        &state.wake,
                        &state.allow_secrets,
                        request,
                    )
                })) {
                    Ok(resp) => resp,
                    Err(payload) => {
                        let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                            format!("Session operation panicked: {s}")
                        } else if let Some(s) = payload.downcast_ref::<String>() {
                            format!("Session operation panicked: {s}")
                        } else {
                            "Session operation panicked".to_owned()
                        };
                        SessionResponse::err("panic", msg)
                    }
                }
            }
        }
        Err(err) => SessionResponse::err("json", format!("Invalid session request JSON: {err}")),
    };

    if state.stopped.load(Ordering::Acquire) {
        return Ok(());
    }

    let resp_bytes = encode_response_bounded(&response);
    let server_mac = proof(
        token,
        DIR_SERVER_TO_CLIENT,
        &server_nonce,
        &client_nonce,
        &resp_bytes,
    );

    wire.send(&(resp_bytes.len() as u32).to_be_bytes())?;
    wire.send(&resp_bytes)?;
    wire.send(&server_mac)?;
    drop(resp_bytes);
    Ok(())
}

pub struct SessionClient {
    port: u16,
    token: Zeroizing<String>,
}

impl fmt::Debug for SessionClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionClient")
            .field("port", &self.port)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl SessionClient {
    pub fn connect(port: u16, mut token: String) -> Result<Self, WorkbenchError> {
        if port == 0 {
            token.zeroize();
            return Err(WorkbenchError::invalid_arg(
                "Session port must be non-zero",
            ));
        }
        if !is_valid_token(&token) {
            token.zeroize();
            return Err(WorkbenchError::invalid_arg(
                "Session token must be 64 hexadecimal characters",
            ));
        }
        let client = Self {
            port,
            token: Zeroizing::new(token),
        };
        let ping = client.call("session.ping", json!({}), None)?;
        if !ping.ok {
            return Err(WorkbenchError::unavailable(
                ping.error
                    .unwrap_or_else(|| "Session ping rejected by desktop".to_owned()),
            ));
        }
        Ok(client)
    }

    pub fn from_env() -> Result<Self, WorkbenchError> {
        let port = env::var("MARTYRDOM_SESSION_PORT")
            .ok()
            .and_then(|raw| raw.trim().parse::<u16>().ok())
            .filter(|&p| p != 0)
            .ok_or_else(|| {
                WorkbenchError::invalid_arg(
                    "Missing or invalid MARTYRDOM_SESSION_PORT environment variable",
                )
            })?;
        let token = env::var("MARTYRDOM_SESSION_TOKEN").map_err(|_| {
            WorkbenchError::invalid_arg(
                "Missing MARTYRDOM_SESSION_TOKEN environment variable",
            )
        })?;
        Self::connect(port, token)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn call(
        &self,
        op: &str,
        params: Value,
        secrets: Option<SessionSecrets>,
    ) -> Result<SessionResponse, WorkbenchError> {
        let request = SessionRequest {
            protocol: SESSION_PROTOCOL_VERSION,
            op: op.to_owned(),
            params,
            secrets,
        };
        let mut req_writer = BoundedZeroizingWriter::new(MAX_REQUEST_BYTES);
        serde_json::to_writer(&mut req_writer, &request).map_err(|err| {
            if err.is_io() {
                WorkbenchError::payload_too_large(format!(
                    "Session request exceeds maximum frame size of {} bytes",
                    MAX_REQUEST_BYTES
                ))
            } else {
                WorkbenchError::bad_request(format!("Failed to encode session request: {err}"))
            }
        })?;
        let req_bytes = req_writer.into_inner();
        drop(request);

        let addr: SocketAddr = (Ipv4Addr::LOCALHOST, self.port).into();
        let socket = TcpStream::connect_timeout(&addr, EXCHANGE_TIMEOUT).map_err(|err| {
            WorkbenchError::new(
                WorkbenchErrorKind::Unavailable,
                format!("Unable to connect to live session on 127.0.0.1:{}: {err}", self.port),
            )
        })?;
        let stopped = AtomicBool::new(false);
        let mut wire = Exchange::new(socket, &stopped, EXCHANGE_TIMEOUT)
            .map_err(|err| WorkbenchError::io(format!("Failed to initialize session socket: {err}")))?;

        let mut server_nonce = [0u8; 32];
        wire.receive(&mut server_nonce)
            .map_err(|err| map_exchange_error("reading server challenge", err))?;

        let client_nonce = random_bytes()
            .map_err(|err| WorkbenchError::internal(format!("Randomness error: {err}")))?;
        let client_mac = proof(
            &self.token,
            DIR_CLIENT_TO_SERVER,
            &server_nonce,
            &client_nonce,
            &req_bytes,
        );

        wire.send(&client_nonce)
            .map_err(|err| map_exchange_error("sending client nonce", err))?;
        wire.send(&(req_bytes.len() as u32).to_be_bytes())
            .map_err(|err| map_exchange_error("sending request length", err))?;
        wire.send(&req_bytes)
            .map_err(|err| map_exchange_error("sending request payload", err))?;
        wire.send(&client_mac)
            .map_err(|err| map_exchange_error("sending request MAC", err))?;
        drop(req_bytes);

        let mut resp_len_buf = [0u8; 4];
        wire.receive(&mut resp_len_buf).map_err(|err| {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                WorkbenchError::unavailable(
                    "Session server closed connection (invalid token or session ended)",
                )
            } else {
                map_exchange_error("reading response length", err)
            }
        })?;
        let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
        if resp_len == 0 || resp_len > MAX_RESPONSE_BYTES {
            return Err(WorkbenchError::payload_too_large(format!(
                "Invalid session response length: {resp_len}"
            )));
        }

        let mut resp_bytes = Zeroizing::new(vec![0u8; resp_len]);
        wire.receive(&mut resp_bytes)
            .map_err(|err| map_exchange_error("reading response payload", err))?;

        let mut server_mac = [0u8; 32];
        wire.receive(&mut server_mac)
            .map_err(|err| map_exchange_error("reading response MAC", err))?;

        let expected_server_mac = proof(
            &self.token,
            DIR_SERVER_TO_CLIENT,
            &server_nonce,
            &client_nonce,
            &resp_bytes,
        );
        if !constant_time_eq(&server_mac, &expected_server_mac) {
            return Err(WorkbenchError::unavailable(
                "Session server response failed mutual authentication",
            ));
        }

        serde_json::from_slice::<SessionResponse>(&resp_bytes)
            .map_err(|err| WorkbenchError::internal(format!("Invalid session response JSON: {err}")))
    }
}

fn map_exchange_error(stage: &str, err: io::Error) -> WorkbenchError {
    match err.kind() {
        io::ErrorKind::TimedOut => {
            WorkbenchError::unavailable(format!("Session timed out while {stage}"))
        }
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::UnexpectedEof => {
            WorkbenchError::unavailable(format!("Session disconnected while {stage}: {err}"))
        }
        _ => WorkbenchError::io(format!("Session I/O error while {stage}: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn mutual_sha256_auth_rejects_wrong_token_and_accepts_valid_token() {
        let core = Arc::new(Mutex::new(None));
        let allow_secrets = Arc::new(AtomicBool::new(false));
        let server = SessionServer::start(core, allow_secrets, || {}).unwrap();

        // Wrong token fails connect handshake.
        let wrong_token = "0".repeat(64);
        assert_ne!(wrong_token, server.token());
        let err = SessionClient::connect(server.port(), wrong_token).unwrap_err();
        assert_eq!(err.kind, WorkbenchErrorKind::Unavailable);

        // Malformed token fails immediately.
        let bad = SessionClient::connect(server.port(), "not-hex".into()).unwrap_err();
        assert_eq!(bad.kind, WorkbenchErrorKind::InvalidArgument);

        // Valid token succeeds and answers ping.
        let client = SessionClient::connect(server.port(), server.token().to_owned()).unwrap();
        let ping = client.call("session.ping", json!({}), None).unwrap();
        assert!(ping.ok);
        assert_eq!(ping.data["protocol"], SESSION_PROTOCOL_VERSION);
        assert_eq!(ping.data["secretsAllowed"], false);

        // Verify config JSON contains port, token, env, and optional paths.
        let cfg: Value = serde_json::from_str(&server.config_json(
            Some("/opt/libmartyrdom.so"),
            Some("/opt/martyrdom-cli"),
        ))
        .unwrap();
        assert_eq!(cfg["port"], server.port());
        assert_eq!(cfg["token"], server.token());
        assert_eq!(cfg["env"]["MARTYRDOM_SESSION_PORT"], server.port().to_string());
        assert_eq!(cfg["env"]["MARTYRDOM_SESSION_TOKEN"], server.token());
        assert_eq!(cfg["libPath"], "/opt/libmartyrdom.so");
        assert_eq!(cfg["cliPath"], "/opt/martyrdom-cli");

        // Dropping server revokes access immediately.
        drop(server);
        assert!(client.call("session.ping", json!({}), None).is_err());
    }

    #[test]
    fn client_rejects_tampered_server_mac() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = "a".repeat(64);
        let server_token = token.clone();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let server_nonce = [7u8; 32];
            stream.write_all(&server_nonce).unwrap();
            let mut client_nonce = [0u8; 32];
            stream.read_exact(&mut client_nonce).unwrap();
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut req = vec![0u8; len];
            stream.read_exact(&mut req).unwrap();
            let mut cmac = [0u8; 32];
            stream.read_exact(&mut cmac).unwrap();
            assert!(constant_time_eq(
                &cmac,
                &proof(&server_token, DIR_CLIENT_TO_SERVER, &server_nonce, &client_nonce, &req)
            ));
            let body = serde_json::to_vec(&SessionResponse::ok_json(json!({"ok": true}))).unwrap();
            let mut bad_mac =
                proof(&server_token, DIR_SERVER_TO_CLIENT, &server_nonce, &client_nonce, &body);
            bad_mac[0] ^= 0xFF;
            stream.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            stream.write_all(&bad_mac).unwrap();
        });

        let err = SessionClient::connect(port, token).unwrap_err();
        assert_eq!(err.kind, WorkbenchErrorKind::Unavailable);
        assert!(err.message.contains("mutual authentication"));
        handle.join().unwrap();
    }

    #[test]
    fn secrets_and_requests_redact_debug_output() {
        let secrets = SessionSecrets {
            bitlocker_volume_object_id: Some("vol-1".into()),
            bitlocker_recovery_password: Some("111111-222222-333333".into()),
            analysis_secrets: vec![SessionSecretEntry {
                technique_id: "firefox".into(),
                slot: "primary".into(),
                kind: "password".into(),
                value: "super-secret-value".into(),
            }],
            firefox_primary_password: Some("ff-secret".into()),
            chromium_safe_storage_password: Some("ch-secret".into()),
            chromium_master_key_hex: Some("deadbeef".into()),
            electron_safe_storage_password: Some("el-secret".into()),
            electron_master_key_hex: Some("cafebabe".into()),
        };
        let req = SessionRequest {
            protocol: SESSION_PROTOCOL_VERSION,
            op: "core.start_analysis".into(),
            params: json!({"caseId": "c1"}),
            secrets: Some(secrets.clone()),
        };
        let secrets_dbg = format!("{secrets:?}");
        let req_dbg = format!("{req:?}");
        for forbidden in [
            "111111-222222-333333",
            "super-secret-value",
            "ff-secret",
            "ch-secret",
            "deadbeef",
            "el-secret",
            "cafebabe",
        ] {
            assert!(!secrets_dbg.contains(forbidden), "leaked {forbidden}");
            assert!(!req_dbg.contains(forbidden), "leaked {forbidden}");
        }

        let secret_resp = SessionResponse::ok_secret(json!({"plaintext": "top-secret-password"}));
        let resp_dbg = format!("{secret_resp:?}");
        assert!(!resp_dbg.contains("top-secret-password"));
    }

    #[test]
    fn live_ui_state_and_action_queue_roundtrip_and_wake() {
        let core = Arc::new(Mutex::new(None));
        let allow_secrets = Arc::new(AtomicBool::new(false));
        let wakes = Arc::new(AtomicUsize::new(0));
        let wake_counter = Arc::clone(&wakes);
        let server = SessionServer::start(core, allow_secrets, move || {
            wake_counter.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();

        server.update_ui_state(UiStateSnapshot {
            online: true,
            case_open: true,
            active_case_id: Some("case-42".into()),
            active_case_name: Some("Fixture Case".into()),
            active_source_filter: None,
            view: "files".into(),
            available_views: vec!["files".into(), "artifacts".into(), "summary".into()],
            active_jobs: 1,
            sources_verified: true,
            source_count: 2,
            refreshing: false,
            selected_file: Some(UiFileSelection {
                id: "file-7".into(),
                data_source_id: "src-1".into(),
                name: "notes.txt".into(),
                path: "/notes.txt".into(),
                kind: "file".into(),
                size: Some(128),
                mime_type: "text/plain".into(),
            }),
            selected_artifact: None,
            open_tools: vec!["coverage".into()],
            secrets_allowed: false,
        });

        let client = SessionClient::connect(server.port(), server.token().to_owned()).unwrap();

        let state_resp = client.call("ui.state", json!({}), None).unwrap();
        assert!(state_resp.ok);
        let snapshot: UiStateSnapshot = serde_json::from_value(state_resp.data).unwrap();
        assert!(snapshot.online);
        assert_eq!(snapshot.active_case_id.as_deref(), Some("case-42"));
        assert_eq!(snapshot.selected_file.as_ref().unwrap().name, "notes.txt");
        assert!(!snapshot.secrets_allowed);

        // Invalid view rejected without waking.
        let bad_nav = client
            .call("ui.navigate", json!({"view": "nonexistent"}), None)
            .unwrap();
        assert!(!bad_nav.ok);
        assert_eq!(wakes.load(Ordering::SeqCst), 0);

        // Queue valid UI actions.
        assert!(
            client
                .call("ui.navigate", json!({"view": "artifacts"}), None)
                .unwrap()
                .ok
        );
        assert!(
            client
                .call("ui.select_case", json!({"caseId": "case-99"}), None)
                .unwrap()
                .ok
        );
        assert!(
            client
                .call(
                    "ui.open_tool",
                    json!({"tool": "investigation", "open": true}),
                    None
                )
                .unwrap()
                .ok
        );
        assert!(
            client
                .call("ui.select_source", json!({"sourceId": "src-1"}), None)
                .unwrap()
                .ok
        );
        assert!(
            client
                .call("ui.select_file", json!({"fileId": "file-7"}), None)
                .unwrap()
                .ok
        );
        assert!(
            client
                .call("ui.select_artifact", json!({"artifactId": "art-3"}), None)
                .unwrap()
                .ok
        );
        assert!(client.call("ui.refresh", json!({}), None).unwrap().ok);

        assert_eq!(wakes.load(Ordering::SeqCst), 7);
        let actions = server.drain_ui_actions();
        assert_eq!(
            actions,
            vec![
                UiAction::Navigate {
                    view: "artifacts".into()
                },
                UiAction::SelectCase {
                    case_id: "case-99".into()
                },
                UiAction::OpenTool {
                    tool: "investigation".into(),
                    open: true
                },
                UiAction::SelectSource {
                    source_id: Some("src-1".into())
                },
                UiAction::SelectFile {
                    file_id: "file-7".into()
                },
                UiAction::SelectArtifact {
                    artifact_id: "art-3".into()
                },
                UiAction::Refresh,
            ]
        );
        assert!(server.drain_ui_actions().is_empty());
    }
}
