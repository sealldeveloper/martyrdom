//! Parsers for `.vnc` connection files and `ultravnc.ini` configuration files.

use crate::{
    Artifact, PLUGIN_ID, PLUGIN_VERSION, PluginError, Provenance, check,
    text::{MAX_LINE_BYTES, decode_text, split_host_port},
    vnc_crypto::{decrypt_vnc_password_bytes, decrypt_vnc_password_hex},
};
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VncStorageFormat {
    VncIni,
    UltraVncIni,
    WindowsRegistrySoftware,
    WindowsRegistryNtuser,
}

impl VncStorageFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VncIni => "vnc_ini",
            Self::UltraVncIni => "ultravnc_ini",
            Self::WindowsRegistrySoftware => "windows_registry_software",
            Self::WindowsRegistryNtuser => "windows_registry_ntuser",
        }
    }

    pub fn operation(self) -> &'static str {
        match self {
            Self::VncIni => "offline .vnc session and VNC password recovery",
            Self::UltraVncIni => "offline ultravnc.ini configuration and VNC password recovery",
            Self::WindowsRegistrySoftware => "offline SOFTWARE registry VNC password recovery",
            Self::WindowsRegistryNtuser => "offline NTUSER.DAT registry VNC session and password recovery",
        }
    }
}

pub enum VncPasswordSource {
    Hex(Zeroizing<String>),
    Binary(Zeroizing<Vec<u8>>),
}

#[derive(Default)]
pub struct RawVncSession {
    pub application: String,
    pub session_name: Option<String>,
    pub host_name: Option<String>,
    pub port_number: Option<u16>,
    pub http_port_number: Option<u16>,
    pub user_name: Option<String>,
    pub proxy_server: Option<String>,
    pub registry_key_path: Option<String>,
    pub timestamp: Option<String>,
    pub file_transfer_enabled: Option<bool>,
    pub auth_required: Option<bool>,
    pub password: Option<VncPasswordSource>,
    pub view_only_password: Option<VncPasswordSource>,
    pub control_password: Option<VncPasswordSource>,
}

/// Parse a `.vnc` INI connection file (RealVNC / TightVNC / UltraVNC).
pub fn parse_vnc_file(
    bytes: &[u8],
    source_basename: &str,
    cancelled: &AtomicBool,
) -> Result<Vec<RawVncSession>, PluginError> {
    check(cancelled)?;
    let text = decode_text(bytes);
    let mut session = RawVncSession {
        application: "VNC".to_owned(),
        ..Default::default()
    };
    let mut saw_any_key = false;
    let mut raw_host: Option<String> = None;
    let mut explicit_port: Option<u16> = None;

    for raw_line in text.lines() {
        check(cancelled)?;
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        saw_any_key = true;

        if key.eq_ignore_ascii_case("Host") || key.eq_ignore_ascii_case("Hostname") {
            raw_host = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("Port") || key.eq_ignore_ascii_case("PortNumber") {
            if let Ok(port) = val.parse::<u16>() {
                explicit_port = Some(port);
            }
        } else if key.eq_ignore_ascii_case("UserName") || key.eq_ignore_ascii_case("Username") {
            session.user_name = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("FriendlyName") || key.eq_ignore_ascii_case("Name") {
            session.session_name = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("ProxyServer") {
            session.proxy_server = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("Password") {
            session.password = Some(VncPasswordSource::Hex(Zeroizing::new(val.to_owned())));
        } else if key.eq_ignore_ascii_case("ViewOnlyPassword")
            || key.eq_ignore_ascii_case("PasswordViewOnly")
        {
            session.view_only_password =
                Some(VncPasswordSource::Hex(Zeroizing::new(val.to_owned())));
        } else if key.eq_ignore_ascii_case("Application") && val.to_ascii_lowercase().contains("tight")
        {
            session.application = "TightVNC".to_owned();
        } else if key.eq_ignore_ascii_case("Application") && val.to_ascii_lowercase().contains("real")
        {
            session.application = "RealVNC".to_owned();
        }
    }

    if let Some(host_val) = raw_host {
        let (h, p) = split_host_port(&host_val);
        session.host_name = h;
        session.port_number = explicit_port.or(p);
    } else {
        session.port_number = explicit_port;
    }

    if session.session_name.is_none() {
        session.session_name = Some(
            source_basename
                .strip_suffix(".vnc")
                .or_else(|| source_basename.strip_suffix(".VNC"))
                .unwrap_or(source_basename)
                .to_owned(),
        );
    }

    if !saw_any_key
        || (session.host_name.is_none()
            && session.password.is_none()
            && session.view_only_password.is_none())
    {
        return Ok(Vec::new());
    }

    Ok(vec![session])
}

/// Parse an `ultravnc.ini` server configuration file.
pub fn parse_ultravnc_ini(
    bytes: &[u8],
    cancelled: &AtomicBool,
) -> Result<Vec<RawVncSession>, PluginError> {
    check(cancelled)?;
    let text = decode_text(bytes);
    let mut session = RawVncSession {
        application: "UltraVNC".to_owned(),
        session_name: Some("UltraVNC Server".to_owned()),
        ..Default::default()
    };
    let mut saw_relevant = false;
    let mut section = String::new();

    for raw_line in text.lines() {
        check(cancelled)?;
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }

        if key.eq_ignore_ascii_case("passwd") {
            session.password = Some(VncPasswordSource::Hex(Zeroizing::new(val.to_owned())));
            saw_relevant = true;
        } else if key.eq_ignore_ascii_case("passwd2") {
            session.view_only_password =
                Some(VncPasswordSource::Hex(Zeroizing::new(val.to_owned())));
            saw_relevant = true;
        } else if key.eq_ignore_ascii_case("PortNumber") {
            if let Ok(port) = val.parse::<u16>() {
                session.port_number = Some(port);
                saw_relevant = true;
            }
        } else if key.eq_ignore_ascii_case("HTTPPortNumber") {
            if let Ok(port) = val.parse::<u16>() {
                session.http_port_number = Some(port);
                saw_relevant = true;
            }
        } else if key.eq_ignore_ascii_case("FileTransferEnabled") {
            session.file_transfer_enabled = Some(val == "1" || val.eq_ignore_ascii_case("true"));
            saw_relevant = true;
        } else if key.eq_ignore_ascii_case("AuthRequired") {
            session.auth_required = Some(val == "1" || val.eq_ignore_ascii_case("true"));
            saw_relevant = true;
        } else if key.eq_ignore_ascii_case("service_commandline")
            && section == "ultravnc"
            && !val.is_empty()
        {
            saw_relevant = true;
        }
    }

    if !saw_relevant {
        return Ok(Vec::new());
    }

    Ok(vec![session])
}

/// Convert a `RawVncSession` into a Martyrdom `remote.saved_session` artifact.
///
/// Returns `(artifact, recovered_secret)`.
pub fn build_vnc_session_artifact(
    session: &RawVncSession,
    storage_format: VncStorageFormat,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> (Artifact, bool) {
    let mut attributes = Map::new();
    attributes.insert("client".into(), json!("VNC"));
    attributes.insert(
        "application".into(),
        json!(if session.application.is_empty() {
            "VNC"
        } else {
            &session.application
        }),
    );
    attributes.insert("storage_format".into(), json!(storage_format.as_str()));
    if let Some(ref name) = session.session_name {
        attributes.insert("session_name".into(), json!(name));
    }
    if let Some(ref host) = session.host_name {
        attributes.insert("host_name".into(), json!(host));
    }
    if let Some(port) = session.port_number {
        attributes.insert("port_number".into(), json!(port));
    }
    if let Some(http_port) = session.http_port_number {
        attributes.insert("http_port_number".into(), json!(http_port));
    }
    if let Some(ref user) = session.user_name {
        attributes.insert("user_name".into(), json!(user));
    }
    if let Some(ref proxy) = session.proxy_server {
        attributes.insert("proxy_server".into(), json!(proxy));
    }
    if let Some(ref kp) = session.registry_key_path {
        attributes.insert("registry_key_path".into(), json!(kp));
    }
    if let Some(ft) = session.file_transfer_enabled {
        attributes.insert("file_transfer_enabled".into(), json!(ft));
    }
    if let Some(ar) = session.auth_required {
        attributes.insert("auth_required".into(), json!(ar));
    }

    let mut secret_fields: Vec<&'static str> = Vec::new();
    let mut had_any_password_blob = false;

    if let Some(ref pw_src) = session.password {
        had_any_password_blob = true;
        if let Ok(plain) = decrypt_source(pw_src) {
            attributes.insert("password".into(), json!(plain.as_str()));
            secret_fields.push("password");
            drop(plain);
        }
    }

    if let Some(ref vo_src) = session.view_only_password {
        had_any_password_blob = true;
        if let Ok(plain) = decrypt_source(vo_src) {
            attributes.insert("view_only_password".into(), json!(plain.as_str()));
            secret_fields.push("view_only_password");
            drop(plain);
        }
    }

    if let Some(ref ctrl_src) = session.control_password {
        had_any_password_blob = true;
        if let Ok(plain) = decrypt_source(ctrl_src) {
            attributes.insert("control_password".into(), json!(plain.as_str()));
            secret_fields.push("control_password");
            drop(plain);
        }
    }

    let recovered_any = !secret_fields.is_empty();
    let sensitivity = if recovered_any {
        attributes.insert("decryption_state".into(), json!("recovered"));
        attributes.insert("decryption_method".into(), json!("vnc_fixed_des_ecb"));
        attributes.insert("decryption_authenticated".into(), json!(false));
        attributes.insert("secret_fields".into(), json!(secret_fields));
        "secret"
    } else if had_any_password_blob {
        attributes.insert("decryption_state".into(), json!("decryption_failed"));
        attributes.insert("decryption_method".into(), json!("vnc_fixed_des_ecb"));
        attributes.insert("decryption_authenticated".into(), json!(false));
        "private"
    } else {
        attributes.insert("decryption_state".into(), json!("no_password"));
        attributes.insert("decryption_authenticated".into(), json!(false));
        "private"
    };

    let artifact = Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp: session.timestamp.clone(),
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: storage_format.operation().into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: sensitivity.into(),
    };

    (artifact, recovered_any)
}

fn decrypt_source(src: &VncPasswordSource) -> Result<Zeroizing<String>, crate::vnc_crypto::VncCryptoError> {
    match src {
        VncPasswordSource::Hex(h) => decrypt_vnc_password_hex(h.as_str()),
        VncPasswordSource::Binary(b) => decrypt_vnc_password_bytes(b.as_slice()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vnc_crypto::encrypt_vnc_password_hex;

    #[test]
    fn parses_vnc_ini_and_recovers_password() {
        let ct = encrypt_vnc_password_hex("secret99");
        let content = format!(
            "[Connection]\nHost=10.20.30.40:5902\nFriendlyName=JumpHost\nUserName=admin\nPassword={ct}\n"
        );
        let cancelled = AtomicBool::new(false);
        let sessions = parse_vnc_file(content.as_bytes(), "jumphost.vnc", &cancelled).unwrap();
        assert_eq!(sessions.len(), 1);
        let (art, recovered) = build_vnc_session_artifact(
            &sessions[0],
            VncStorageFormat::VncIni,
            "C:/Users/alice/Desktop/jumphost.vnc",
            "i1",
            "deadbeef",
        );
        assert!(recovered);
        assert_eq!(art.artifact_type, "remote.saved_session");
        assert_eq!(art.category, "remote-access");
        assert_eq!(art.sensitivity, "secret");
        assert_eq!(art.attributes["client"], "VNC");
        assert_eq!(art.attributes["host_name"], "10.20.30.40");
        assert_eq!(art.attributes["port_number"], 5902);
        assert_eq!(art.attributes["password"], "secret99");
        assert_eq!(art.attributes["secret_fields"], json!(["password"]));
        assert_eq!(art.attributes["decryption_method"], "vnc_fixed_des_ecb");
        assert_eq!(art.attributes["decryption_authenticated"], false);
    }

    #[test]
    fn parses_ultravnc_ini_with_primary_and_view_only_passwords() {
        let pw1 = encrypt_vnc_password_hex("UltraPass12345");
        let pw2 = encrypt_vnc_password_hex("viewonly");
        let content = format!(
            "[ultravnc]\npasswd={pw1}\npasswd2={pw2}\n[admin]\nPortNumber=5900\nHTTPPortNumber=5800\nFileTransferEnabled=1\nAuthRequired=1\n"
        );
        let cancelled = AtomicBool::new(false);
        let sessions = parse_ultravnc_ini(content.as_bytes(), &cancelled).unwrap();
        assert_eq!(sessions.len(), 1);
        let (art, recovered) = build_vnc_session_artifact(
            &sessions[0],
            VncStorageFormat::UltraVncIni,
            "C:/Program Files/uvnc bvba/UltraVNC/ultravnc.ini",
            "i2",
            "cafebabe",
        );
        assert!(recovered);
        assert_eq!(art.sensitivity, "secret");
        assert_eq!(art.attributes["client"], "VNC");
        assert_eq!(art.attributes["application"], "UltraVNC");
        assert_eq!(art.attributes["password"], "UltraPass12345");
        assert_eq!(art.attributes["view_only_password"], "viewonly");
        assert_eq!(
            art.attributes["secret_fields"],
            json!(["password", "view_only_password"])
        );
        assert_eq!(art.attributes["port_number"], 5900);
        assert_eq!(art.attributes["file_transfer_enabled"], true);
    }
}
