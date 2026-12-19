//! Cyberduck and Mountain Duck bookmark (`*.duck` XML or binary plist) parser.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check, opt_str,
    time::{unix_millis_to_rfc3339, unix_secs_to_rfc3339},
};
use plist::Value as PlistValue;
use serde_json::{Map, json};
use std::{
    io::Cursor,
    sync::atomic::AtomicBool,
    time::{SystemTime, UNIX_EPOCH},
};

/// Parse a Cyberduck or Mountain Duck `*.duck` plist (XML or binary) into `remote.saved_session`.
#[allow(clippy::too_many_arguments)]
pub fn parse_duck_plist(
    bytes: &[u8],
    basename: &str,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;

    // Reject XML entity declarations (XXE / billion laughs) while allowing standard Apple plist DOCTYPE.
    if !bytes.starts_with(b"bplist") {
        let text = std::str::from_utf8(bytes).map_err(|_| PluginError::Malformed)?;
        if text.to_ascii_uppercase().contains("<!ENTITY") {
            return Err(PluginError::Malformed);
        }
    }

    let root = PlistValue::from_reader(Cursor::new(bytes)).map_err(|_| PluginError::Malformed)?;
    let dict = root.as_dictionary().ok_or(PluginError::Malformed)?;

    let protocol = dict.get("Protocol").and_then(plist_as_string);
    let nickname = dict.get("Nickname").and_then(plist_as_string);
    let hostname = dict.get("Hostname").and_then(plist_as_string);
    let port = dict.get("Port").and_then(plist_as_u16);
    let username = dict.get("Username").and_then(plist_as_string);
    let remote_path = dict.get("Path").and_then(plist_as_string);
    let uuid = dict.get("UUID").and_then(plist_as_string);
    let access_ts = dict.get("Access Timestamp").and_then(plist_as_timestamp);
    let provider = dict.get("Provider").and_then(plist_as_string);
    let region = dict.get("Region").and_then(plist_as_string);
    let web_url = dict.get("Web URL").and_then(plist_as_string);
    let private_key_file = dict.get("Private Key File").and_then(plist_as_string);
    let comment = dict.get("Comment").and_then(plist_as_string);

    if protocol.is_none() && hostname.is_none() && nickname.is_none() && uuid.is_none() {
        return Err(PluginError::Malformed);
    }

    let application = if source.to_ascii_lowercase().contains("mountain duck") {
        "Mountain Duck"
    } else {
        "Cyberduck"
    };

    let session_name = nickname
        .clone()
        .or_else(|| {
            basename
                .strip_suffix(".duck")
                .or_else(|| basename.strip_suffix(".DUCK"))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "bookmark".to_owned());

    let mut attrs = Map::new();
    attrs.insert("application".into(), json!(application));
    attrs.insert("storage_format".into(), json!("duck_plist"));
    attrs.insert("session_name".into(), json!(session_name));
    attrs.insert("protocol".into(), opt_str(protocol.as_deref()));
    attrs.insert("nickname".into(), opt_str(nickname.as_deref()));
    attrs.insert("host_name".into(), opt_str(hostname.as_deref()));
    if let Some(p) = port {
        attrs.insert("port_number".into(), json!(p));
    }
    attrs.insert("user_name".into(), opt_str(username.as_deref()));
    attrs.insert("remote_path".into(), opt_str(remote_path.as_deref()));
    attrs.insert("bookmark_uuid".into(), opt_str(uuid.as_deref()));
    if let Some(ref ts) = access_ts {
        attrs.insert("access_timestamp".into(), json!(ts));
    }
    if let Some(ref p) = provider {
        attrs.insert("provider".into(), json!(p));
    }
    if let Some(ref r) = region {
        attrs.insert("region".into(), json!(r));
    }
    if let Some(ref w) = web_url {
        attrs.insert("web_url".into(), json!(w));
    }
    if let Some(ref pk) = private_key_file {
        attrs.insert("private_key_file".into(), json!(pk));
    }
    if let Some(ref c) = comment {
        attrs.insert("comment".into(), json!(c));
    }

    // Normally Cyberduck stores passwords in OS keychain; gate any unexpected inline Password.
    let mut sensitivity = "private";
    let mut recovered = 0u64;
    if let Some(pw) = dict.get("Password").and_then(plist_as_string) {
        attrs.insert("password".into(), json!(pw));
        attrs.insert("secret_fields".into(), json!(["password"]));
        attrs.insert("decryption_state".into(), json!("recovered"));
        attrs.insert("decryption_method".into(), json!("plaintext"));
        sensitivity = "secret";
        recovered = 1;
    }

    sink.artifact(Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "network".into(),
        timestamp: access_ts,
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline Cyberduck bookmark plist parse",
            sha256,
            Some("plist".to_owned()),
        ),
        sensitivity: sensitivity.into(),
    })?;

    let bytes_read = bytes.len() as u64;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Cyberduck bookmark parse complete",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

fn plist_as_string(v: &PlistValue) -> Option<String> {
    match v {
        PlistValue::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_owned())
            }
        }
        PlistValue::Integer(i) => i.as_signed().map(|n| n.to_string()),
        _ => None,
    }
}

fn plist_as_u16(v: &PlistValue) -> Option<u16> {
    match v {
        PlistValue::Integer(i) => i.as_unsigned().and_then(|n| u16::try_from(n).ok()),
        PlistValue::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn plist_as_timestamp(v: &PlistValue) -> Option<String> {
    match v {
        PlistValue::String(s) => {
            let trimmed = s.trim();
            if let Ok(n) = trimmed.parse::<i64>() {
                if n > 10_000_000_000 {
                    unix_millis_to_rfc3339(n)
                } else {
                    unix_secs_to_rfc3339(n)
                }
            } else {
                crate::time::parse_timestamp_str(trimmed).map(|t| t.rfc3339_utc)
            }
        }
        PlistValue::Integer(i) => {
            let n = i.as_signed()?;
            if n > 10_000_000_000 {
                unix_millis_to_rfc3339(n)
            } else {
                unix_secs_to_rfc3339(n)
            }
        }
        PlistValue::Date(d) => {
            let st: SystemTime = (*d).into();
            let dur = st.duration_since(UNIX_EPOCH).ok()?;
            unix_secs_to_rfc3339(dur.as_secs() as i64)
        }
        _ => None,
    }
}
