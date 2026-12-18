//! Strict XML parser (`allow_dtd: false`) for Cisco AnyConnect / Secure Client
//! `preferences.xml`, `preferences_global.xml`, and `Profile/*.xml`.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check, opt_str, push_unique,
    time::parse_timestamp_str,
};
use roxmltree::{Document, ParsingOptions};
use serde_json::{Map, Value, json};
use std::sync::atomic::AtomicBool;

const MAX_HOST_ENTRIES: usize = 512;

/// Parse a Cisco AnyConnect `preferences.xml`, `preferences_global.xml`, or `Profile/*.xml`
/// strictly rejecting DTD declarations (`allow_dtd: false`).
#[allow(clippy::too_many_arguments)]
pub fn parse_xml(
    bytes: &[u8],
    basename: &str,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let text = std::str::from_utf8(bytes).map_err(|_| PluginError::Malformed)?;
    let trimmed = text.trim_start_matches('\u{feff}');

    // Strict roxmltree parse with DTD disabled (blocks XXE / billion-laughs).
    let opts = ParsingOptions {
        allow_dtd: false,
        ..Default::default()
    };
    let doc = Document::parse_with_options(trimmed, opts).map_err(|_| PluginError::Malformed)?;
    let root = doc.root_element();
    let root_name = root.tag_name().name();

    let mut attrs = Map::new();
    attrs.insert("vpn_client".into(), json!("cisco_anyconnect"));
    attrs.insert("xml_root".into(), json!(root_name));
    attrs.insert("config_file".into(), json!(basename));

    let mut default_host_name: Option<String> = None;
    let mut default_host_address: Option<String> = None;
    let mut default_user: Option<String> = None;
    let mut default_second_user: Option<String> = None;
    let mut default_group: Option<String> = None;
    let mut last_login_raw: Option<String> = None;
    let mut auto_connect: Option<bool> = None;
    let mut start_before_logon: Option<bool> = None;
    let mut local_lan_access: Option<bool> = None;
    let mut controlled_mode: Option<bool> = None;
    let mut endpoints: Vec<String> = Vec::new();
    let mut host_entries: Vec<Value> = Vec::new();

    for node in doc.descendants() {
        check(cancelled)?;
        if !node.is_element() {
            continue;
        }
        let tag = node.tag_name().name();

        if tag.eq_ignore_ascii_case("HostEntry") {
            if host_entries.len() >= MAX_HOST_ENTRIES {
                continue;
            }
            let mut h_name: Option<String> = None;
            let mut h_addr: Option<String> = None;
            let mut u_group: Option<String> = None;
            let mut proto: Option<String> = None;
            let mut backups: Vec<String> = Vec::new();

            for child in node.children().filter(|c| c.is_element()) {
                let cname = child.tag_name().name();
                if cname.eq_ignore_ascii_case("BackupServerList") {
                    for bnode in child.children().filter(|c| c.is_element()) {
                        if bnode.tag_name().name().eq_ignore_ascii_case("HostAddress") {
                            if let Some(addr) = clean_text(bnode.text()) {
                                push_unique(&mut backups, addr.clone());
                                push_unique(&mut endpoints, addr);
                            }
                        }
                    }
                    continue;
                }
                let Some(val) = clean_text(child.text()) else {
                    continue;
                };
                if cname.eq_ignore_ascii_case("HostName") {
                    h_name = Some(val);
                } else if cname.eq_ignore_ascii_case("HostAddress") {
                    push_unique(&mut endpoints, val.clone());
                    h_addr = Some(val);
                } else if cname.eq_ignore_ascii_case("UserGroup") {
                    u_group = Some(val);
                } else if cname.eq_ignore_ascii_case("PrimaryProtocol") {
                    proto = Some(val);
                }
            }

            if h_name.is_some() || h_addr.is_some() {
                if default_host_name.is_none() {
                    default_host_name = h_name.clone();
                }
                if default_host_address.is_none() {
                    default_host_address = h_addr.clone();
                }
                let mut entry = Map::new();
                entry.insert("host_name".into(), opt_str(h_name.as_deref()));
                entry.insert("host_address".into(), opt_str(h_addr.as_deref()));
                if let Some(g) = u_group {
                    entry.insert("user_group".into(), json!(g));
                }
                if let Some(p) = proto {
                    entry.insert("primary_protocol".into(), json!(p));
                }
                if !backups.is_empty() {
                    entry.insert("backup_servers".into(), json!(backups));
                }
                host_entries.push(Value::Object(entry));
            }
            continue;
        }

        let Some(val) = clean_text(node.text()) else {
            continue;
        };
        if tag.eq_ignore_ascii_case("DefaultHostName") {
            default_host_name = Some(val);
        } else if tag.eq_ignore_ascii_case("DefaultHostAddress") {
            push_unique(&mut endpoints, val.clone());
            default_host_address = Some(val);
        } else if tag.eq_ignore_ascii_case("DefaultUser") {
            default_user = Some(val);
        } else if tag.eq_ignore_ascii_case("DefaultSecondUser") {
            default_second_user = Some(val);
        } else if tag.eq_ignore_ascii_case("DefaultGroup") {
            default_group = Some(val);
        } else if tag.eq_ignore_ascii_case("LastLoginTime") {
            last_login_raw = Some(val);
        } else if tag.eq_ignore_ascii_case("AutoConnectOnStart") {
            auto_connect = parse_xml_bool(&val);
        } else if tag.eq_ignore_ascii_case("UseStartBeforeLogon")
            || tag.eq_ignore_ascii_case("StartBeforeLogon")
        {
            start_before_logon = parse_xml_bool(&val);
        } else if tag.eq_ignore_ascii_case("LocalLanAccess") {
            local_lan_access = parse_xml_bool(&val);
        } else if tag.eq_ignore_ascii_case("ControlledMode") {
            controlled_mode = parse_xml_bool(&val);
        }
    }

    let recognized_root = root_name.to_ascii_lowercase().contains("anyconnect");
    if !recognized_root
        && default_host_name.is_none()
        && default_host_address.is_none()
        && default_user.is_none()
        && host_entries.is_empty()
    {
        return Err(PluginError::Malformed);
    }

    let parsed_ts = last_login_raw.as_deref().and_then(parse_timestamp_str);

    attrs.insert(
        "default_host_name".into(),
        opt_str(default_host_name.as_deref()),
    );
    attrs.insert(
        "default_host_address".into(),
        opt_str(default_host_address.as_deref()),
    );
    attrs.insert("default_user".into(), opt_str(default_user.as_deref()));
    if let Some(ref u2) = default_second_user {
        attrs.insert("default_second_user".into(), json!(u2));
    }
    if let Some(ref g) = default_group {
        attrs.insert("default_group".into(), json!(g));
    }
    if let Some(ref raw_ts) = last_login_raw {
        attrs.insert("last_login_time_raw".into(), json!(raw_ts));
    }
    if let Some(ref ts) = parsed_ts {
        attrs.insert("last_login_time".into(), json!(ts.rfc3339_utc));
    }
    if let Some(v) = auto_connect {
        attrs.insert("auto_connect_on_start".into(), json!(v));
    }
    if let Some(v) = start_before_logon {
        attrs.insert("start_before_logon".into(), json!(v));
    }
    if let Some(v) = local_lan_access {
        attrs.insert("local_lan_access".into(), json!(v));
    }
    if let Some(v) = controlled_mode {
        attrs.insert("controlled_mode".into(), json!(v));
    }
    attrs.insert("endpoints".into(), json!(endpoints));
    if !host_entries.is_empty() {
        attrs.insert("host_entries".into(), json!(host_entries));
    }

    sink.artifact(Artifact {
        artifact_type: "network.vpn_config".into(),
        category: "network".into(),
        timestamp: parsed_ts.map(|t| t.rfc3339_utc),
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline Cisco AnyConnect XML configuration parse",
            sha256,
            Some("file".to_owned()),
        ),
        sensitivity: "private".into(),
    })?;

    let bytes_read = bytes.len() as u64;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Cisco AnyConnect XML parse complete",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_read,
        recovered: 0,
        cancelled: false,
    })
}

fn clean_text(raw: Option<&str>) -> Option<String> {
    let t = raw?.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_owned())
    }
}

fn parse_xml_bool(v: &str) -> Option<bool> {
    if v.eq_ignore_ascii_case("true") || v == "1" {
        Some(true)
    } else if v.eq_ignore_ascii_case("false") || v == "0" {
        Some(false)
    } else {
        None
    }
}
