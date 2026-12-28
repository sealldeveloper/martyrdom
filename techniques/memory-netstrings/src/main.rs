use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

const CHUNK_SIZE: usize = 16 * 1024 * 1024;
const OVERLAP: usize = 4096;
const MAX_NETWORK: usize = 250;
const MAX_INDICATORS: usize = 500;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        #[serde(rename = "run_id")]
        _run_id: String,
    },
    Input {
        input_id: String,
        staged_path: PathBuf,
        #[serde(default)]
        metadata: Value,
    },
    Cancel,
    Finish,
}

fn commands(tx: mpsc::SyncSender<(Option<Command>, Arc<AtomicBool>)>) -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut cancelled = Arc::new(AtomicBool::new(false));
    loop {
        let mut line = String::new();
        let n = stdin.by_ref().take(65537).read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }
        if n > 65536 {
            let _ = tx.send((None, cancelled));
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        let command = serde_json::from_str(&line).ok();
        match command {
            Some(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Some(Command::Start { .. }) => cancelled = Arc::new(AtomicBool::new(false)),
            _ => (),
        }
        if tx.send((command, cancelled.clone())).is_err() {
            return Ok(());
        }
    }
}

#[inline]
fn is_all_zero(slice: &[u8]) -> bool {
    let mut chunks = slice.chunks_exact(8);
    for c in &mut chunks {
        if u64::from_ne_bytes(c.try_into().unwrap()) != 0 {
            return false;
        }
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

fn is_printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn extract_network(raw: &str, lower: &str) -> Option<(&'static str, String)> {
    for (prefix, proto) in [
        ("rdp://", "RDP"),
        ("vnc://", "VNC"),
        ("ssh://", "SSH"),
        ("sftp://", "SFTP"),
        ("smb://", "SMB"),
        ("ftp://", "FTP"),
        ("wss://", "WSS"),
        ("ws://", "WS"),
        ("https://", "HTTPS"),
        ("http://", "HTTP"),
        ("termsrv/", "RDP"),
    ] {
        if let Some(pos) = lower.find(prefix) {
            let tail = &raw[pos..];
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
                .unwrap_or(tail.len());
            let token = &tail[..end];
            let host = &token[prefix.len()..];
            if host.len() >= 4
                && !host.starts_with("schemas.microsoft.com")
                && !host.starts_with("www.w3.org")
                && !host.starts_with("crl.microsoft.com")
                && !host.starts_with("www.microsoft.com/pki")
                && !host.starts_with("ocsp.digicert.com")
                && !host.starts_with("ns.adobe.com")
                && !host.starts_with("purl.org")
                && !host.starts_with("www.gnu.org")
                && !host.starts_with("gnu.org")
                && !host.starts_with("bugs.")
                && !host.starts_with("spdx.org")
            {
                return Some((proto, token.chars().take(180).collect()));
            }
        }
    }
    if let Some(pos) = lower.find("full address:s:") {
        let host = raw[pos + "full address:s:".len()..]
            .split_whitespace()
            .next()
            .unwrap_or("");
        if host.len() >= 4 {
            return Some(("RDP", host.chars().take(128).collect()));
        }
    }
    for env_key in ["ssh_connection=", "ssh_client="] {
        if let Some(pos) = lower.find(env_key) {
            let val = raw[pos + env_key.len()..].trim();
            if val.len() >= 7 && val.as_bytes()[0].is_ascii_digit() {
                return Some(("SSH", val.chars().take(128).collect()));
            }
        }
    }
    None
}

fn classify(
    raw: &str,
    offset: u64,
    encoding: &'static str,
    seen_net: &mut HashSet<String>,
    net: &mut Vec<(&'static str, Value)>,
    seen_ind: &mut HashSet<String>,
    ind: &mut Vec<(&'static str, Value)>,
) {
    let trimmed = raw.trim();
    if trimmed.len() < 8 {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();
    if net.len() < MAX_NETWORK
        && let Some((proto, remote)) = extract_network(trimmed, &lower)
    {
        if seen_net.insert(format!("{proto}:{remote}")) {
            net.push(("memory.network", json!({
                "protocol": proto,
                "local_address": "",
                "remote_address": remote,
                "state": "memory-string",
                "offset": format!("{offset:#x}"),
                "encoding": encoding,
            })));
        }
        return;
    }
    if ind.len() >= MAX_INDICATORS {
        return;
    }
    let category = if lower.contains("termsrv/")
        || lower.contains("mstsc")
        || lower.contains("rdpclip")
        || lower.contains("full address:s:")
        || lower.contains("username:s:")
        || lower.contains("tightvnc")
        || lower.contains("realvnc")
        || lower.contains("anydesk")
        || lower.contains("teamviewer")
        || lower.contains(".rdp")
    {
        Some("remote-desktop")
    } else if trimmed.starts_with(r"\\")
        && trimmed.len() > 6
        && !trimmed.starts_with(r"\\?\")
        && trimmed[2..].contains('\\')
        && !trimmed.contains("GlobalRoot")
        && !trimmed.contains("PIPE\\")
    {
        Some("unc-path")
    } else if (lower.contains(r":\users\")
        || lower.contains(r"\desktop\")
        || lower.contains(r"\documents\")
        || lower.contains(r"\downloads\"))
        && !lower.contains("public\\")
        && !lower.contains("default\\")
    {
        Some("user-path")
    } else if (trimmed.starts_with("/home/")
        || trimmed.starts_with("/root/")
        || trimmed.starts_with("/var/www/")
        || trimmed.starts_with("/etc/shadow")
        || trimmed.starts_with("/etc/sudoers"))
        && trimmed.len() <= 200
    {
        Some("unix-path")
    } else if (lower.starts_with("aws_access_key_id=")
        || lower.starts_with("aws_secret_access_key=")
        || lower.starts_with("github_token=")
        || lower.starts_with("api_key=")
        || lower.starts_with("secret_key=")
        || lower.starts_with("password=")
        || lower.starts_with("passwd=")
        || lower.starts_with("authorization: bearer ")
        || trimmed.contains("BEGIN RSA PRIVATE KEY")
        || trimmed.contains("BEGIN OPENSSH PRIVATE KEY")
        || trimmed.contains("BEGIN PRIVATE KEY"))
        && trimmed.len() <= 220
    {
        Some("credential-or-secret")
    } else if (lower.contains(".exe ")
        || lower.contains("powershell")
        || lower.contains("cmd.exe")
        || lower.starts_with("curl ")
        || lower.starts_with("wget ")
        || lower.starts_with("bash -")
        || lower.starts_with("sh -c ")
        || lower.starts_with("python3 -c ")
        || lower.starts_with("sudo ")
        || lower.starts_with("chmod +x ")
        || lower.starts_with("nc ")
        || lower.starts_with("ncat "))
        && trimmed.len() <= 200
    {
        Some("command-line")
    } else {
        None
    };
    if let Some(kind) = category {
        let clean: String = trimmed.chars().take(200).collect();
        if seen_ind.insert(format!("{kind}:{}", clean.to_ascii_lowercase())) {
            ind.push(("memory.process_indicator", json!({
                "kind": kind,
                "value": clean,
                "encoding": encoding,
                "offset": format!("{offset:#x}"),
                "offset_bytes": offset,
            })));
        }
    }
}

fn scan_strings(path: &Path, cancelled: &AtomicBool) -> io::Result<Vec<(&'static str, Value)>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected regular file"));
    }
    let mut reader = File::open(path)?;
    let size = reader.metadata()?.len();
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    let mut seen_net = HashSet::new();
    let mut seen_ind = HashSet::new();
    let mut net = Vec::new();
    let mut ind = Vec::new();
    let mut file_offset = 0u64;
    let mut carry = 0usize;
    let mut tmp = String::with_capacity(256);

    while file_offset < size && (net.len() < MAX_NETWORK || ind.len() < MAX_INDICATORS) {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let to_read = ((size - file_offset) as usize).min(CHUNK_SIZE);
        reader.seek(SeekFrom::Start(file_offset))?;
        reader.read_exact(&mut buf[carry..carry + to_read])?;
        let valid_len = carry + to_read;
        let window_base = file_offset - carry as u64;
        let slice = &buf[..valid_len];

        let mut page_off = 0usize;
        while page_off < slice.len() && (net.len() < MAX_NETWORK || ind.len() < MAX_INDICATORS) {
            let page_end = (page_off + 4096).min(slice.len());
            let page = &slice[page_off..page_end];
            if is_all_zero(page) {
                page_off = page_end;
                continue;
            }
            let page_base = window_base + page_off as u64;
            let mut i = 0usize;
            while i < page.len() && (net.len() < MAX_NETWORK || ind.len() < MAX_INDICATORS) {
                if is_printable(page[i]) {
                    let start = i;
                    while i < page.len() && i - start < 240 && is_printable(page[i]) {
                        i += 1;
                    }
                    if i - start >= 8 && let Ok(s) = std::str::from_utf8(&page[start..i]) {
                        classify(s, page_base + start as u64, "ascii", &mut seen_net, &mut net, &mut seen_ind, &mut ind);
                    }
                } else {
                    i += 1;
                }
            }
            let mut j = 0usize;
            while j + 16 <= page.len() && (net.len() < MAX_NETWORK || ind.len() < MAX_INDICATORS) {
                if is_printable(page[j]) && page[j + 1] == 0 {
                    let start = j;
                    tmp.clear();
                    while j + 1 < page.len() && tmp.len() < 240 && is_printable(page[j]) && page[j + 1] == 0 {
                        tmp.push(page[j] as char);
                        j += 2;
                    }
                    if tmp.len() >= 8 {
                        classify(&tmp, page_base + start as u64, "utf16le", &mut seen_net, &mut net, &mut seen_ind, &mut ind);
                    }
                } else {
                    j += 2;
                }
            }
            page_off = page_end;
        }

        file_offset += to_read as u64;
        carry = OVERLAP.min(valid_len);
        buf.copy_within(valid_len - carry..valid_len, 0);
    }
    net.extend(ind);
    Ok(net)
}

fn main() -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel(4);
    thread::spawn(move || commands(tx));
    let mut out = io::stdout().lock();
    let mut send = |frame: Value| -> io::Result<()> {
        writeln!(out, "{frame}")?;
        out.flush()
    };
    let mut ready = false;
    for (cmd, cancelled) in rx {
        match cmd {
            Some(Command::Start { protocol, .. }) if protocol == "martyrdom.plugin/v1" => {
                ready = true;
                send(json!({
                    "type": "ready",
                    "plugin_version": env!("CARGO_PKG_VERSION"),
                    "capability": {"backend": "native", "available": true, "offline_enforced": true}
                }))?;
            }
            Some(Command::Input { input_id, staged_path, metadata }) if ready => {
                let wrong_source = metadata.get("source_kind").is_some_and(|k| k != "memory-dump");
                let result = if wrong_source || cancelled.load(Ordering::Relaxed) {
                    Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid source"))
                } else {
                    scan_strings(&staged_path, &cancelled)
                };
                let stopped = cancelled.load(Ordering::Relaxed);
                let mut count = 0u64;
                match result {
                    Ok(items) if !stopped => {
                        for (kind, attributes) in items {
                            send(json!({
                                "type": "artifact",
                                "input_id": input_id,
                                "artifact": {
                                    "type": kind,
                                    "category": "data",
                                    "sensitivity": "private",
                                    "attributes": attributes,
                                    "provenance": {"technique": "org.martyrdom.memory-netstrings", "source_kind": "memory-dump"}
                                }
                            }))?;
                            count += 1;
                        }
                    }
                    _ => {
                        let (code, message) = if stopped { ("CANCELLED", "Run cancelled") }
                            else if wrong_source { ("INPUT_ERROR", "Expected memory-dump source") }
                            else { ("INPUT_ERROR", "Cannot read regular dump file") };
                        send(json!({"type": "error", "input_id": input_id, "code": code, "message": message, "recoverable": true}))?;
                    }
                }
                send(json!({"type": "complete", "input_id": input_id, "stats": {"artifacts": count, "warnings": 0, "cancelled": stopped}}))?;
            }
            Some(Command::Finish) => break,
            Some(Command::Cancel) => (),
            _ => {
                ready = false;
                send(json!({"type": "error", "code": "PROTOCOL_ERROR", "message": "Invalid command or missing compatible start", "recoverable": false}))?;
            }
        }
    }
    Ok(())
}
