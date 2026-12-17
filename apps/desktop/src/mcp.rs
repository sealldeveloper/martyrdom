//! Opt-in, process-local desktop capability. Only --mcp speaks MCP (on stdio).
//! The private loopback protocol carries one fixed-size command per connection.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    io::{self, BufRead, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const VIEWS: [&str; 5] = ["files", "artifacts", "accounts", "registry", "summary"];
const READS: [(&str, &str); 3] = [
    ("status", "Get active desktop status"),
    ("sources", "List active desktop sources"),
    ("artifact_counts", "Get artifact counts"),
];
const MAX_REQUEST: usize = 64 * 1024;
const MAX_DATA: usize = 512 * 1024;
const TIMEOUT: Duration = Duration::from_secs(2);

struct State {
    snapshot: Mutex<Arc<Value>>,
    navigation: Mutex<Option<String>>,
    stopped: AtomicBool,
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            snapshot: Mutex::default(),
            navigation: Mutex::default(),
            stopped: AtomicBool::new(false),
            wake: None,
        }
    }
}

#[derive(Clone)]
struct Endpoint {
    port: u16,
    token: Zeroizing<String>,
}

pub struct Bridge {
    endpoint: Endpoint,
    state: Arc<State>,
    worker: Option<JoinHandle<()>>,
}

fn random() -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("OS randomness unavailable"))?;
    Ok(bytes)
}

impl Bridge {
    #[cfg(test)]
    pub fn start() -> io::Result<Self> {
        Self::start_internal(None)
    }

    pub fn start_with_wake(wake: impl Fn() + Send + Sync + 'static) -> io::Result<Self> {
        Self::start_internal(Some(Arc::new(wake)))
    }

    fn start_internal(wake: Option<Arc<dyn Fn() + Send + Sync>>) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let secret = Zeroizing::new(random()?);
        let endpoint = Endpoint {
            port: listener.local_addr()?.port(),
            token: Zeroizing::new(secret.iter().map(|b| format!("{b:02x}")).collect()),
        };
        let state = Arc::new(State {
            wake,
            ..State::default()
        });
        let shared = state.clone();
        let token = endpoint.token.clone();
        let worker = thread::Builder::new()
            .name("desktop-mcp".into())
            .spawn(move || {
                while !shared.stopped.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((socket, peer)) if peer.ip().is_loopback() => {
                            if shared.stopped.load(Ordering::Acquire) {
                                break;
                            }
                            // A bad or abandoned connection must not kill the listener.
                            let _ = serve(socket, &token, &shared);
                        }
                        Ok(_) => (),
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => (),
                        Err(_) => thread::park_timeout(Duration::from_millis(25)),
                    }
                }
            })?;
        Ok(Self {
            endpoint,
            state,
            worker: Some(worker),
        })
    }

    /// Contains a secret valid only while this bridge lives. Never log it.
    pub fn config(&self, executable: &str) -> String {
        json!({"mcpServers":{"martyrdom":{
            "command": executable, "args":["--mcp"],
            "env": {
                "MARTYRDOM_MCP_PORT": self.endpoint.port.to_string(),
                "MARTYRDOM_MCP_TOKEN": self.endpoint.token.as_str()
            }
        }}})
        .to_string()
    }

    pub fn update(&self, mut snapshot: Value) {
        if let Some(map) = snapshot.as_object_mut() {
            map.retain(|key, _| READS.iter().any(|(name, _)| *name == key.as_str()));
        }
        *self.state.snapshot.lock().unwrap() = Arc::new(snapshot);
    }

    pub fn take_navigation(&self) -> Option<String> {
        self.state.navigation.lock().unwrap().take()
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.state.stopped.store(true, Ordering::Release);
        let addr = (Ipv4Addr::LOCALHOST, self.endpoint.port).into();
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(100));
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

// Bound the whole exchange, not just individual reads. Check for revocation
// between short socket waits so a stalled peer cannot hold up desktop shutdown.
struct Exchange<'a> {
    socket: TcpStream,
    deadline: Instant,
    stopped: &'a AtomicBool,
}

impl<'a> Exchange<'a> {
    fn new(socket: TcpStream, stopped: &'a AtomicBool) -> io::Result<Self> {
        socket.set_nonblocking(false)?;
        let wait = Some(Duration::from_millis(100));
        socket.set_read_timeout(wait)?;
        socket.set_write_timeout(wait)?;
        Ok(Self {
            socket,
            deadline: Instant::now() + TIMEOUT,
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
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    ()
                }
                Err(e) => return Err(e),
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

// Fixed-length challenge/response. Bind both fresh nonces and the command;
// never send the token to a possibly reused port. Separate reply proof also
// binds a digest of the response, so stale registrations cannot return data.
fn proof(token: &str, server: &[u8; 32], request: &[u8; 33], reply: Option<&[u8]>) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update([u8::from(reply.is_some())]);
    hash.update(server);
    hash.update(request);
    if let Some(data) = reply {
        hash.update(Sha256::digest(data));
    }
    hash.update(token.as_bytes());
    hash.finalize().into()
}

// Apply the cap while serializing too, not after allocating the entire result.
struct Payload(Vec<u8>);

impl Write for Payload {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_DATA - self.0.len() {
            return Err(io::Error::other("Desktop result too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serve(socket: TcpStream, token: &str, state: &State) -> io::Result<()> {
    let mut wire = Exchange::new(socket, &state.stopped)?;
    let challenge = random()?;
    wire.send(&challenge)?;
    let mut request = [0; 33];
    let mut auth = [0; 32];
    wire.receive(&mut request)?;
    wire.receive(&mut auth)?;
    if auth != proof(token, &challenge, &request, None) || state.stopped.load(Ordering::Acquire) {
        return Ok(());
    }

    // Only these eight opcodes exist. No paths, arbitrary keys or JSON-RPC
    // parameters ever reach the desktop process.
    let op = usize::from(request[0]);
    let data = if let Some(&(key, _)) = READS.get(op) {
        let snapshot = state.snapshot.lock().unwrap().clone();
        let mut payload = Payload(Vec::new());
        serde_json::to_writer(&mut payload, &snapshot[key])?;
        payload.0
    } else if let Some(&view) = VIEWS.get(op - READS.len()) {
        let available = state.snapshot.lock().unwrap()["status"]["available_views"]
            .as_array()
            .is_some_and(|views| views.iter().any(|v| v == view));
        if available {
            *state.navigation.lock().unwrap() = Some(view.to_owned());
            if let Some(wake) = &state.wake {
                wake();
            }
            json!({"queued":view}).to_string().into_bytes()
        } else {
            b"View unavailable in the current case or source selection".to_vec()
        }
    } else {
        return Ok(());
    };
    wire.send(&proof(token, &challenge, &request, Some(&data)))?;
    wire.send(&(data.len() as u32).to_be_bytes())?;
    wire.send(&data)
}

impl Endpoint {
    fn from_env() -> io::Result<Self> {
        let invalid = || io::Error::other("Missing or invalid Martyrdom MCP configuration");
        let port = env::var("MARTYRDOM_MCP_PORT")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or_else(invalid)?;
        let token = Zeroizing::new(env::var("MARTYRDOM_MCP_TOKEN").map_err(|_| invalid())?);
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        Ok(Self { port, token })
    }

    fn call(&self, op: u8) -> io::Result<String> {
        let addr = (Ipv4Addr::LOCALHOST, self.port).into();
        let socket = TcpStream::connect_timeout(&addr, TIMEOUT)?;
        let stopped = AtomicBool::new(false);
        let mut wire = Exchange::new(socket, &stopped)?;
        let mut challenge = [0; 32];
        wire.receive(&mut challenge)?;
        let mut request = [0; 33];
        request[0] = op;
        request[1..].copy_from_slice(&random()?);
        wire.send(&request)?;
        wire.send(&proof(&self.token, &challenge, &request, None))?;
        let mut auth = [0; 32];
        let mut len = [0; 4];
        wire.receive(&mut auth)?;
        wire.receive(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > MAX_DATA {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = vec![0; len];
        wire.receive(&mut bytes)?;
        if auth != proof(&self.token, &challenge, &request, Some(&bytes)) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData.into())
    }
}

fn tools() -> Vec<Value> {
    let mut list = Vec::new();
    for (key, description) in READS {
        list.push(json!({
            "name": format!("martyrdom_{key}"), "description":description,
            "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
            "annotations":{"readOnlyHint":true}
        }));
    }
    list.push(json!({
        "name":"martyrdom_navigate", "description":"Queue a view change in the active desktop",
        "inputSchema":{"type":"object", "additionalProperties":false,
            "properties":{"view":{"type":"string", "enum":VIEWS}}, "required":["view"]}
    }));
    list
}

fn command(params: &Value) -> Option<u8> {
    let name = params.get("name")?.as_str()?.strip_prefix("martyrdom_")?;
    let args = params.get("arguments");
    if name == "navigate" {
        let args = args?.as_object()?;
        let view = args.get("view")?.as_str()?;
        let index = VIEWS.iter().position(|&v| v == view)?;
        return (args.len() == 1).then_some((READS.len() + index) as u8);
    }
    if let Some(args) = args
        && !args.as_object()?.is_empty()
    {
        return None;
    }
    READS
        .iter()
        .position(|&(key, _)| key == name)
        .map(|i| i as u8)
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "error":{"code":code,"message":message}})
}

fn dispatch(endpoint: Option<&Endpoint>, line: &[u8], build_version: &str) -> Option<Value> {
    let Ok(req) = serde_json::from_slice::<Value>(line) else {
        return Some(error(&Value::Null, -32700, "Parse error"));
    };
    let invalid = || Some(error(&Value::Null, -32600, "Invalid request"));
    let Some(method) = req["method"].as_str() else {
        return invalid();
    };
    if req["jsonrpc"] != "2.0" {
        return invalid();
    }
    // Notifications have no response and must never dispatch a tool.
    let id = req.get("id")?;
    if !(id.is_string() || id.is_i64() || id.is_u64()) {
        return invalid();
    }
    let params = &req["params"];
    let bad_args = || Some(error(id, -32602, "Invalid parameters"));
    if !params.is_null() && !params.is_object() {
        return bad_args();
    }
    let result = match method {
        "initialize" => {
            let version = match params["protocolVersion"].as_str() {
                Some(v @ ("2024-11-05" | "2025-03-26" | "2025-06-18")) => v,
                _ => "2025-11-25",
            };
            json!({"protocolVersion":version, "capabilities":{"tools":{}},
                "serverInfo":{"name":"martyrdom","version":build_version}})
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools":tools()}),
        "tools/call" => {
            let Some(op) = command(params) else {
                return bad_args();
            };
            match endpoint.and_then(|ep| ep.call(op).ok()) {
                Some(text) => {
                    json!({"isError":usize::from(op) >= READS.len() && !text.starts_with('{'),"content":[{"type":"text","text":text}]})
                }
                None => json!({"isError":true,"content":[{"type":"text",
                    "text":"Desktop unavailable, session expired, or result too large"}]}),
            }
        }
        _ => return Some(error(id, -32601, "Method not found")),
    };
    Some(json!({"jsonrpc":"2.0", "id":id, "result":result}))
}

fn run(
    endpoint: Option<&Endpoint>,
    mut input: impl BufRead,
    mut output: impl Write,
    build_version: &str,
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut input)
            .take(MAX_REQUEST as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if n > MAX_REQUEST {
            return Err(io::Error::other("MCP request too large"));
        }
        if let Some(response) = dispatch(endpoint, &line, build_version) {
            serde_json::to_writer(&mut output, &response)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

pub fn stdio(build_version: &str) -> io::Result<()> {
    // Registration and discovery work offline; only tools require a session.
    let endpoint = Endpoint::from_env().ok();
    run(
        endpoint.as_ref(),
        io::stdin().lock(),
        io::stdout().lock(),
        build_version,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_and_stdio_roundtrip() {
        let bridge = Bridge::start().unwrap();
        let config: Value = serde_json::from_str(&bridge.config("/tmp/app name")).unwrap();
        let server = &config["mcpServers"]["martyrdom"];
        assert_eq!(server["command"], "/tmp/app name");
        assert_eq!(server["args"], json!(["--mcp"]));
        let endpoint = Endpoint {
            port: server["env"]["MARTYRDOM_MCP_PORT"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            token: Zeroizing::new(
                server["env"]["MARTYRDOM_MCP_TOKEN"]
                    .as_str()
                    .unwrap()
                    .into(),
            ),
        };
        assert_eq!(endpoint.token.len(), 64);
        bridge.update(
            json!({"status":"ready", "sources":[1], "artifact_counts":{"a":2}, "extra":"private"}),
        );
        let input = br#"{"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"tools/list","id":2}
{"jsonrpc":"2.0","method":"tools/call","id":"s","params":{"name":"martyrdom_sources"}}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"martyrdom_navigate","arguments":{"view":"files"}}}
"#;
        let mut out = Vec::new();
        run(Some(&endpoint), &input[..], &mut out, "1.2.3").unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains("private"));
        assert!(!out.contains(endpoint.token.as_str()));
        let lines: Vec<Value> = out
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["result"]["serverInfo"]["version"], "1.2.3");
        assert_eq!(lines[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 4);
        assert_eq!(lines[2]["id"], "s");
        assert_eq!(lines[2]["result"]["content"][0]["text"], "[1]");
        assert_eq!(bridge.take_navigation(), None);
        assert_eq!(endpoint.call(0).unwrap(), "\"ready\"");
        assert_eq!(endpoint.call(2).unwrap(), r#"{"a":2}"#);
        bridge.update(json!({}));
        assert_eq!(endpoint.call(0).unwrap(), "null");
    }

    #[test]
    fn closed_command_set_and_revocation() {
        let bridge = Bridge::start().unwrap();
        let client = bridge.endpoint.clone();
        let mut wrong = client.clone();
        wrong.token = Zeroizing::new("x".repeat(64));
        assert!(wrong.call(3).is_err());
        assert!(client.call(255).is_err());
        assert_eq!(bridge.take_navigation(), None);
        assert!(command(&json!({"name":"martyrdom_extra"})).is_none());
        assert!(command(&json!({"name":"martyrdom_status","arguments":{"path":"x"}})).is_none());
        for args in [
            json!({}),
            json!({"view":"other"}),
            json!({"view":"files","path":"x"}),
        ] {
            assert!(command(&json!({"name":"martyrdom_navigate","arguments":args})).is_none());
        }
        let request = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"martyrdom_navigate","arguments":{"view":"summary"}}}"#;
        assert_eq!(
            dispatch(Some(&client), request, "1.2.3").unwrap()["result"]["isError"],
            true
        );
        assert_eq!(bridge.take_navigation(), None);
        bridge.update(json!({"status":{"available_views":VIEWS}}));
        for view in VIEWS {
            let op =
                command(&json!({"name":"martyrdom_navigate","arguments":{"view":view}})).unwrap();
            client.call(op).unwrap();
            assert_eq!(bridge.take_navigation().as_deref(), Some(view));
            assert_eq!(bridge.take_navigation(), None);
        }
        drop(bridge);
        assert!(client.call(0).is_err());
    }

    #[test]
    fn disconnected_tools_report_errors() {
        let request = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"martyrdom_status"}}"#;
        let response = dispatch(None, request, "1.2.3").unwrap();
        assert_eq!(response["result"]["isError"], true);
    }

    #[test]
    fn malformed_and_oversized_frames() {
        let bridge = Bridge::start().unwrap();
        let endpoint = &bridge.endpoint;
        assert_eq!(
            dispatch(None, b"{", "1.2.3").unwrap()["error"]["code"],
            -32700
        );
        let line = vec![b' '; MAX_REQUEST + 1];
        assert!(run(None, line.as_slice(), io::sink(), "1.2.3").is_err());
        bridge.update(json!({"sources":"x".repeat(MAX_DATA)}));
        assert!(endpoint.call(1).is_err());
    }
}
