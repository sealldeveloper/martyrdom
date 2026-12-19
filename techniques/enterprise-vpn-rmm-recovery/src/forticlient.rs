//! FortiClient VPN registry tunnel recovery and `.conf` backup configuration parser.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check,
    crypto::{CryptoError, decrypt_forticlient_enc, is_dpapi_blob_hex},
    opt_str,
    registry::RawFortiTunnel,
};
use roxmltree::{Document, ParsingOptions};
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

/// Build a `network.vpn_config` artifact from a parsed FortiClient tunnel record.
pub fn build_tunnel_artifact(
    rec: &RawFortiTunnel,
    storage_format: &str,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> (Artifact, bool) {
    let mut attrs = Map::new();
    attrs.insert("vpn_client".into(), json!("forticlient"));
    attrs.insert("storage_format".into(), json!(storage_format));
    attrs.insert("tunnel_name".into(), json!(rec.tunnel_name));
    attrs.insert("tunnel_type".into(), json!(rec.tunnel_type));
    attrs.insert("server".into(), opt_str(rec.server.as_deref()));
    if let Some(ref srv) = rec.server {
        attrs.insert("endpoints".into(), json!([srv]));
    }
    if let Some(ref desc) = rec.description {
        attrs.insert("description".into(), json!(desc));
    }
    if let Some(ref cert) = rec.server_cert {
        attrs.insert("server_cert".into(), json!(cert));
    }
    if let Some(ref kp) = rec.registry_key_path {
        attrs.insert("registry_key_path".into(), json!(kp));
    }
    if let Some(sso) = rec.sso_enabled {
        attrs.insert("sso_enabled".into(), json!(sso));
    }
    if let Some(pu) = rec.prompt_username {
        attrs.insert("prompt_username".into(), json!(pu));
    }
    if let Some(pc) = rec.prompt_certificate {
        attrs.insert("prompt_certificate".into(), json!(pc));
    }

    // Resolve username from `User` or `DATA1` (plaintext or `Enc <hex>`).
    let mut resolved_user = rec.user.clone();
    if resolved_user.is_none() {
        if let Some(ref d1) = rec.data1 {
            if let Ok(dec) = decrypt_forticlient_enc(d1.as_str()) {
                resolved_user = Some(dec.plaintext.as_str().to_owned());
            } else if !d1.to_ascii_lowercase().starts_with("enc ")
                && !is_dpapi_blob_hex(d1.as_str())
                && !d1.trim().is_empty()
            {
                resolved_user = Some(d1.trim().to_owned());
            }
        }
    }
    attrs.insert("user_name".into(), opt_str(resolved_user.as_deref()));

    let mut secret_fields: Vec<&'static str> = Vec::new();
    let mut saw_dpapi = false;
    let mut saw_failed = false;
    let mut method_used: Option<&'static str> = None;

    if let Some(ref d2) = rec.data2 {
        match decrypt_forticlient_enc(d2.as_str()) {
            Ok(dec) => {
                attrs.insert("password".into(), json!(dec.plaintext.as_str()));
                secret_fields.push("password");
                method_used = Some(dec.method);
            }
            Err(CryptoError::DpapiProtected) => saw_dpapi = true,
            Err(_) => saw_failed = true,
        }
    }

    if let Some(ref d3) = rec.data3 {
        match decrypt_forticlient_enc(d3.as_str()) {
            Ok(dec) => {
                attrs.insert("preshared_key".into(), json!(dec.plaintext.as_str()));
                secret_fields.push("preshared_key");
                if method_used.is_none() {
                    method_used = Some(dec.method);
                }
            }
            Err(CryptoError::DpapiProtected) => saw_dpapi = true,
            Err(_) => saw_failed = true,
        }
    }

    let recovered = !secret_fields.is_empty();
    let sensitivity = if recovered {
        attrs.insert("decryption_state".into(), json!("recovered"));
        if let Some(m) = method_used {
            attrs.insert("decryption_method".into(), json!(m));
        }
        attrs.insert("decryption_authenticated".into(), json!(false));
        attrs.insert("secret_fields".into(), json!(secret_fields));
        "secret"
    } else if saw_dpapi {
        attrs.insert("decryption_state".into(), json!("dpapi_protected"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        "private"
    } else if saw_failed {
        attrs.insert("decryption_state".into(), json!("decryption_failed"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        "private"
    } else {
        attrs.insert("decryption_state".into(), json!("no_password"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        "private"
    };

    let location = rec
        .registry_key_path
        .clone()
        .unwrap_or_else(|| format!("tunnel:{}", rec.tunnel_name));

    let artifact = Artifact {
        artifact_type: "network.vpn_config".into(),
        category: "network".into(),
        timestamp: rec.timestamp.clone(),
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline FortiClient VPN tunnel recovery",
            sha256,
            Some(location),
        ),
        sensitivity: sensitivity.into(),
    };
    (artifact, recovered)
}

/// Parse a FortiClient `.conf` backup configuration file (XML or INI/key-value format).
#[allow(clippy::too_many_arguments)]
pub fn parse_conf_file(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    max_records: usize,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();

    let tunnels = if trimmed.starts_with('<') {
        parse_forticlient_xml(trimmed, max_records, cancelled)?
    } else {
        parse_forticlient_ini(trimmed, max_records, cancelled)?
    };

    let bytes_read = bytes.len() as u64;
    if tunnels.is_empty() {
        return Err(PluginError::Malformed);
    }

    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };
    let total = tunnels.len() as u64;
    for tunnel in &tunnels {
        check(cancelled)?;
        let (artifact, recovered) =
            build_tunnel_artifact(tunnel, "forticlient_conf", source, input_id, sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if recovered {
            stats.recovered += 1;
        }
    }
    sink.progress(total, Some(total), "FortiClient config parse complete")?;
    Ok(stats)
}

fn parse_forticlient_xml(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<RawFortiTunnel>, PluginError> {
    let opts = ParsingOptions {
        allow_dtd: false,
        ..Default::default()
    };
    let doc = Document::parse_with_options(text, opts).map_err(|_| PluginError::Malformed)?;
    let mut out = Vec::new();

    for node in doc.descendants() {
        check(cancelled)?;
        if !node.is_element() || !node.tag_name().name().eq_ignore_ascii_case("connection") {
            continue;
        }
        if out.len() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }

        let tunnel_type = if node
            .ancestors()
            .any(|a| a.tag_name().name().to_ascii_lowercase().contains("ipsec"))
        {
            "ipsec"
        } else {
            "sslvpn"
        };

        let mut rec = RawFortiTunnel {
            tunnel_type: tunnel_type.to_owned(),
            ..Default::default()
        };

        for child in node.descendants().filter(|n| n.is_element()) {
            let tag = child.tag_name().name().to_ascii_lowercase();
            let Some(val) = child.text().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            match tag.as_str() {
                "name" if rec.tunnel_name.is_empty() => rec.tunnel_name = val.to_owned(),
                "server" | "remote_gateway" | "remotegw" if rec.server.is_none() => {
                    rec.server = Some(val.to_owned())
                }
                "description" if rec.description.is_none() => {
                    rec.description = Some(val.to_owned())
                }
                "username" | "user" if rec.user.is_none() => {
                    if val.len() >= 4 && val[..4].eq_ignore_ascii_case("enc ") {
                        rec.data1 = Some(Zeroizing::new(val.to_owned()));
                    } else {
                        rec.user = Some(val.to_owned());
                    }
                }
                "password" | "data2" if rec.data2.is_none() => {
                    rec.data2 = Some(Zeroizing::new(val.to_owned()));
                }
                "preshared_key" | "psksecret" | "authpasswd" | "data3" if rec.data3.is_none() => {
                    rec.data3 = Some(Zeroizing::new(val.to_owned()));
                }
                "sso_enabled" => rec.sso_enabled = Some(val == "1" || val.eq_ignore_ascii_case("true")),
                "prompt_username" => {
                    rec.prompt_username = Some(val == "1" || val.eq_ignore_ascii_case("true"))
                }
                "prompt_certificate" => {
                    rec.prompt_certificate = Some(val == "1" || val.eq_ignore_ascii_case("true"))
                }
                _ => {}
            }
        }

        if rec.tunnel_name.is_empty() {
            rec.tunnel_name = rec
                .server
                .clone()
                .unwrap_or_else(|| format!("tunnel_{}", out.len() + 1));
        }
        if rec.has_interesting_data() {
            out.push(rec);
        }
    }

    Ok(out)
}

fn parse_forticlient_ini(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<RawFortiTunnel>, PluginError> {
    let mut out = Vec::new();
    let mut current = RawFortiTunnel {
        tunnel_name: "default".to_owned(),
        tunnel_type: "sslvpn".to_owned(),
        ..Default::default()
    };

    for (idx, raw_line) in text.lines().enumerate() {
        if idx % 256 == 0 {
            check(cancelled)?;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            if current.has_interesting_data() {
                if out.len() >= max_records {
                    return Err(PluginError::RecordLimit(max_records));
                }
                out.push(std::mem::take(&mut current));
            }
            let sec = line[1..line.len() - 1].trim();
            current.tunnel_name = sec.to_owned();
            current.tunnel_type = if sec.to_ascii_lowercase().contains("ipsec") {
                "ipsec".to_owned()
            } else {
                "sslvpn".to_owned()
            };
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "server" | "remotegw" => current.server = Some(val.to_owned()),
            "description" => current.description = Some(val.to_owned()),
            "servercert" => current.server_cert = Some(val.to_owned()),
            "user" | "username" => current.user = Some(val.to_owned()),
            "data1" => current.data1 = Some(Zeroizing::new(val.to_owned())),
            "data2" | "password" => current.data2 = Some(Zeroizing::new(val.to_owned())),
            "data3" | "preshared_key" | "psksecret" => {
                current.data3 = Some(Zeroizing::new(val.to_owned()))
            }
            _ => {}
        }
    }

    if current.has_interesting_data() {
        if out.len() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        out.push(current);
    }

    Ok(out)
}
