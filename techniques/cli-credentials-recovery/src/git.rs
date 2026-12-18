//! Offline bounded parser for Git `~/.git-credentials` files (`git-credential-store`).

use crate::{
    Artifact, ArtifactSink, InputMessage, MAX_ENTRIES_PER_FILE, MAX_GIT_BYTES, ParseStats,
    PluginError, RecoveryConfig, check, decode_text, make_provenance, percent_decode,
    percent_decode_zeroizing, read_bounded, sha256_hex,
};
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

const MAX_LINE_BYTES: usize = (isize::MAX - 1) as usize;

struct ParsedGitCredential {
    scheme: String,
    host: String,
    port: Option<u16>,
    username: Option<String>,
    secret: Option<Zeroizing<String>>,
    path: Option<String>,
    line_number: usize,
}

pub fn recover_git_credentials(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let limit = config.effective_file_limit(MAX_GIT_BYTES);
    let raw = Zeroizing::new(read_bounded(&input.staged_path, limit)?);
    let bytes_read = raw.len() as u64;
    let sha256 = sha256_hex(&raw);

    let text = decode_text(&raw)?;
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    for (idx, line) in text.lines().enumerate() {
        check(cancelled)?;
        if line.len() > MAX_LINE_BYTES {
            return Err(PluginError::Malformed);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(entry) = parse_git_credential_url(trimmed, idx + 1) else {
            stats.warnings += 1;
            continue;
        };
        if stats.artifacts as usize >= MAX_ENTRIES_PER_FILE {
            return Err(PluginError::EntryLimit);
        }

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("git"));
        attrs.insert("credential_kind".into(), json!("git_credential_store"));
        attrs.insert("source_store".into(), json!("git_credentials_file"));
        attrs.insert("scheme".into(), json!(entry.scheme));
        attrs.insert("host".into(), json!(entry.host));
        if let Some(port) = entry.port {
            attrs.insert("port".into(), json!(port));
        }
        if let Some(ref user) = entry.username {
            attrs.insert("username".into(), json!(user));
        }
        if let Some(ref path) = entry.path {
            attrs.insert("path".into(), json!(path));
        }
        attrs.insert("line_number".into(), json!(entry.line_number));
        attrs.insert("decryption_authenticated".into(), json!(false));

        let sensitivity = if let Some(ref sec) = entry.secret {
            attrs.insert("secret".into(), json!(sec.as_str()));
            attrs.insert("secret_fields".into(), json!(["secret"]));
            attrs.insert("decryption_state".into(), json!("plaintext"));
            stats.recovered += 1;
            "secret"
        } else {
            attrs.insert("decryption_state".into(), json!("no_password"));
            "private"
        };

        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: make_provenance(
                source,
                &input.input_id,
                "offline Git credential store recovery",
                &sha256,
            ),
            sensitivity: sensitivity.into(),
        })?;
        stats.artifacts += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "Git credentials recovery complete")?;
    Ok(stats)
}

fn parse_git_credential_url(line: &str, line_number: usize) -> Option<ParsedGitCredential> {
    let (scheme_raw, rest) = line.split_once("://")?;
    if scheme_raw.is_empty()
        || !scheme_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let scheme = scheme_raw.to_ascii_lowercase();

    // Strip any query/fragment after path, and split authority from path.
    let (authority, path) = match rest.find('/') {
        Some(pos) => {
            let raw_path = &rest[pos..];
            let clean_path = raw_path
                .split(['?', '#'])
                .next()
                .unwrap_or(raw_path)
                .to_owned();
            (&rest[..pos], (!clean_path.is_empty()).then_some(clean_path))
        }
        None => (rest, None),
    };

    if authority.is_empty() {
        return None;
    }

    let (userinfo, hostport) = match authority.rfind('@') {
        Some(pos) => (Some(&authority[..pos]), &authority[pos + 1..]),
        None => (None, authority),
    };

    let (host, port) = parse_host_port(hostport)?;
    if host.is_empty() {
        return None;
    }

    let (username, secret) = match userinfo {
        Some(ui) if !ui.is_empty() => match ui.split_once(':') {
            Some((u, p)) => {
                let user = (!u.is_empty()).then(|| percent_decode(u));
                let pass = (!p.is_empty()).then(|| percent_decode_zeroizing(p));
                (user, pass)
            }
            None => (Some(percent_decode(ui)), None),
        },
        _ => (None, None),
    };

    Some(ParsedGitCredential {
        scheme,
        host,
        port,
        username,
        secret,
        path,
        line_number,
    })
}

fn parse_host_port(hostport: &str) -> Option<(String, Option<u16>)> {
    if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        let host = hostport[1..end].to_owned();
        let after = &hostport[end + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p.parse::<u16>().ok()?)
        } else {
            return None;
        };
        return Some((host, port));
    }

    match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            Some((h.to_owned(), Some(p.parse::<u16>().ok()?)))
        }
        _ => Some((hostport.to_owned(), None)),
    }
}
