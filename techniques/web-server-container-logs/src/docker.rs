//! Docker `config.v2.json` and `hostconfig.json` parser emitting `server.container_record`.
//!
//! Preserves bounded `Config.Env` `KEY=VALUE` entries verbatim alongside `env_keys`
//! and `has_secret_env_keys`.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check_cancelled, opt_str,
    read_bounded, sanitize_bounded, time,
};
use serde_json::{Map, Value, json};
use std::{
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

const MAX_ENV_KEYS: usize = 512;
const MAX_ENV_ENTRY_BYTES: usize = 4096;
const MAX_MOUNTS: usize = 256;
const MAX_ARGS: usize = 256;
const MAX_CAPS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    source: String,
    destination: String,
    rw: bool,
}

#[derive(Debug, Default)]
struct HostConfigFields {
    privileged: Option<bool>,
    network_mode: Option<String>,
    cap_add: Vec<String>,
    mounts: Vec<MountEntry>,
    port_bindings: Map<String, Value>,
}

/// Parse a Docker `config.v2.json` file (optionally merging a `hostconfig.json` companion).
#[allow(clippy::too_many_arguments)]
pub fn parse_config_v2(
    bytes: &[u8],
    companions: &[PathBuf],
    max_companion_bytes: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    let container_id = str_field(obj, "ID")
        .or_else(|| infer_container_id_from_path(source))
        .map(|s| sanitize_bounded(&s, 128));
    let name = str_field(obj, "Name")
        .map(|s| s.trim_start_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_bounded(&s, 255));

    let created_at = str_field(obj, "Created").and_then(|s| time::parse_rfc3339_utc(&s));

    let state = obj.get("State").and_then(Value::as_object);
    let started_at = state
        .and_then(|st| str_field(st, "StartedAt"))
        .and_then(|s| time::parse_rfc3339_utc(&s));
    let finished_at = state
        .and_then(|st| str_field(st, "FinishedAt"))
        .and_then(|s| time::parse_rfc3339_utc(&s));
    let running = state
        .and_then(|st| st.get("Running"))
        .and_then(Value::as_bool);
    let pid = state.and_then(|st| st.get("Pid")).and_then(Value::as_i64);

    let cfg = obj.get("Config").and_then(Value::as_object);
    let image = cfg
        .and_then(|c| str_field(c, "Image"))
        .or_else(|| str_field(obj, "Image"))
        .map(|s| sanitize_bounded(&s, 512));

    let cmd = cfg
        .and_then(|c| c.get("Cmd"))
        .map(extract_string_array)
        .unwrap_or_default();
    let entrypoint = cfg
        .and_then(|c| c.get("Entrypoint"))
        .map(extract_string_array)
        .unwrap_or_default();
    let working_dir = cfg
        .and_then(|c| str_field(c, "WorkingDir"))
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_bounded(&s, 1024));

    // Preserve bounded environment variable KEY=VALUE entries alongside env_keys.
    let mut env = Vec::new();
    let mut env_keys = Vec::new();
    let mut has_secret_env_keys = false;
    if let Some(env_arr) = cfg.and_then(|c| c.get("Env")).and_then(Value::as_array) {
        for item in env_arr.iter().take(MAX_ENV_KEYS) {
            if let Some(entry) = item.as_str() {
                let clean_entry = sanitize_bounded(entry, MAX_ENV_ENTRY_BYTES);
                if !clean_entry.is_empty() {
                    env.push(clean_entry);
                }
                let key_raw = entry.split('=').next().unwrap_or("").trim();
                if key_raw.is_empty() {
                    continue;
                }
                let key = sanitize_bounded(key_raw, 256);
                if is_secret_env_key(&key) {
                    has_secret_env_keys = true;
                }
                if !env_keys.iter().any(|existing| existing == &key) {
                    env_keys.push(key);
                }
            }
        }
    }

    let mut mounts = extract_mount_points(obj.get("MountPoints"));

    // Start with any embedded HostConfig, then optionally overlay a companion `hostconfig.json`.
    let mut host_fields = obj
        .get("HostConfig")
        .and_then(Value::as_object)
        .map(extract_host_config_fields)
        .unwrap_or_default();

    if let Some(hc_path) = find_hostconfig_companion(companions) {
        if let Ok(hc_bytes) = read_bounded(hc_path, max_companion_bytes) {
            if let Ok(Value::Object(hc_obj)) = serde_json::from_slice::<Value>(&hc_bytes) {
                let companion_fields = extract_host_config_fields(&hc_obj);
                merge_host_config(&mut host_fields, companion_fields);
            }
        }
    }

    // Merge mounts from HostConfig without duplicates.
    for m in host_fields.mounts {
        if mounts.len() >= MAX_MOUNTS {
            break;
        }
        if !mounts
            .iter()
            .any(|existing| existing.source == m.source && existing.destination == m.destination)
        {
            mounts.push(m);
        }
    }

    // Merge NetworkSettings.Ports if HostConfig.PortBindings was empty.
    let mut port_bindings = host_fields.port_bindings;
    if port_bindings.is_empty() {
        if let Some(ports) = obj
            .get("NetworkSettings")
            .and_then(|ns| ns.get("Ports"))
            .and_then(Value::as_object)
        {
            port_bindings = sanitize_port_bindings(ports);
        }
    }

    let artifact_ts = started_at.clone().or_else(|| created_at.clone());

    let mut attrs = Map::new();
    attrs.insert("runtime".into(), json!("docker"));
    attrs.insert("record_type".into(), json!("container"));
    attrs.insert("container_id".into(), opt_str(container_id.as_deref()));
    attrs.insert("name".into(), opt_str(name.as_deref()));
    attrs.insert("image".into(), opt_str(image.as_deref()));
    attrs.insert("created_at".into(), opt_str(created_at.as_deref()));
    attrs.insert("started_at".into(), opt_str(started_at.as_deref()));
    attrs.insert("finished_at".into(), opt_str(finished_at.as_deref()));
    attrs.insert(
        "running".into(),
        running.map_or(Value::Null, Value::Bool),
    );
    attrs.insert("pid".into(), pid.map_or(Value::Null, |p| json!(p)));
    attrs.insert("cmd".into(), json!(cmd));
    attrs.insert("entrypoint".into(), json!(entrypoint));
    attrs.insert("working_dir".into(), opt_str(working_dir.as_deref()));
    attrs.insert(
        "privileged".into(),
        host_fields.privileged.map_or(Value::Null, Value::Bool),
    );
    attrs.insert(
        "network_mode".into(),
        opt_str(host_fields.network_mode.as_deref()),
    );
    attrs.insert("cap_add".into(), json!(host_fields.cap_add));
    attrs.insert("mounts".into(), mounts_to_json(&mounts));
    attrs.insert("port_bindings".into(), Value::Object(port_bindings));
    attrs.insert("env".into(), json!(env));
    attrs.insert("env_keys".into(), json!(env_keys));
    attrs.insert("has_secret_env_keys".into(), json!(has_secret_env_keys));

    let artifact = Artifact {
        artifact_type: "server.container_record".into(),
        category: "system".into(),
        timestamp: artifact_ts,
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "parse_docker_config_v2",
            sha256,
            None,
        ),
        sensitivity: "private".into(),
    };

    sink.artifact(artifact)?;
    Ok(ParseStats {
        artifacts: 1,
        container_records: 1,
        bytes_read: bytes.len() as u64,
        ..Default::default()
    })
}

/// Parse a standalone Docker `hostconfig.json` file.
pub fn parse_hostconfig(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    let container_id = infer_container_id_from_path(source);
    let host_fields = extract_host_config_fields(obj);

    let mut attrs = Map::new();
    attrs.insert("runtime".into(), json!("docker"));
    attrs.insert("record_type".into(), json!("hostconfig"));
    attrs.insert("container_id".into(), opt_str(container_id.as_deref()));
    attrs.insert("name".into(), Value::Null);
    attrs.insert("image".into(), Value::Null);
    attrs.insert("created_at".into(), Value::Null);
    attrs.insert("started_at".into(), Value::Null);
    attrs.insert("finished_at".into(), Value::Null);
    attrs.insert("running".into(), Value::Null);
    attrs.insert("pid".into(), Value::Null);
    attrs.insert("cmd".into(), json!([]));
    attrs.insert("entrypoint".into(), json!([]));
    attrs.insert("working_dir".into(), Value::Null);
    attrs.insert(
        "privileged".into(),
        host_fields.privileged.map_or(Value::Null, Value::Bool),
    );
    attrs.insert(
        "network_mode".into(),
        opt_str(host_fields.network_mode.as_deref()),
    );
    attrs.insert("cap_add".into(), json!(host_fields.cap_add));
    attrs.insert("mounts".into(), mounts_to_json(&host_fields.mounts));
    attrs.insert(
        "port_bindings".into(),
        Value::Object(host_fields.port_bindings),
    );
    attrs.insert("env".into(), json!([]));
    attrs.insert("env_keys".into(), json!([]));
    attrs.insert("has_secret_env_keys".into(), json!(false));

    let artifact = Artifact {
        artifact_type: "server.container_record".into(),
        category: "system".into(),
        timestamp: None,
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "parse_docker_hostconfig",
            sha256,
            None,
        ),
        sensitivity: "private".into(),
    };

    sink.artifact(artifact)?;
    Ok(ParseStats {
        artifacts: 1,
        container_records: 1,
        bytes_read: bytes.len() as u64,
        ..Default::default()
    })
}

fn find_hostconfig_companion(companions: &[PathBuf]) -> Option<&Path> {
    companions.iter().find_map(|p| {
        let name = p.file_name()?.to_str()?;
        if name.eq_ignore_ascii_case("hostconfig.json") {
            Some(p.as_path())
        } else {
            None
        }
    })
}

fn extract_host_config_fields(obj: &Map<String, Value>) -> HostConfigFields {
    let privileged = obj.get("Privileged").and_then(Value::as_bool);
    let network_mode = str_field(obj, "NetworkMode")
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_bounded(&s, 128));
    let cap_add = obj
        .get("CapAdd")
        .map(|v| {
            extract_string_array(v)
                .into_iter()
                .take(MAX_CAPS)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut mounts = Vec::new();
    if let Some(binds) = obj.get("Binds").and_then(Value::as_array) {
        for item in binds.iter().take(MAX_MOUNTS) {
            if let Some(spec) = item.as_str() {
                if let Some(m) = parse_bind_spec(spec) {
                    mounts.push(m);
                }
            }
        }
    }
    if let Some(mount_arr) = obj.get("Mounts").and_then(Value::as_array) {
        for item in mount_arr.iter().take(MAX_MOUNTS) {
            if mounts.len() >= MAX_MOUNTS {
                break;
            }
            if let Some(mobj) = item.as_object() {
                let source = str_field(mobj, "Source").unwrap_or_default();
                let dest = str_field(mobj, "Target")
                    .or_else(|| str_field(mobj, "Destination"))
                    .unwrap_or_default();
                if !source.is_empty() || !dest.is_empty() {
                    let rw = mobj
                        .get("ReadOnly")
                        .and_then(Value::as_bool)
                        .map(|ro| !ro)
                        .unwrap_or(true);
                    mounts.push(MountEntry {
                        source: sanitize_bounded(&source, 1024),
                        destination: sanitize_bounded(&dest, 1024),
                        rw,
                    });
                }
            }
        }
    }

    let port_bindings = obj
        .get("PortBindings")
        .and_then(Value::as_object)
        .map(sanitize_port_bindings)
        .unwrap_or_default();

    HostConfigFields {
        privileged,
        network_mode,
        cap_add,
        mounts,
        port_bindings,
    }
}

fn merge_host_config(base: &mut HostConfigFields, overlay: HostConfigFields) {
    if overlay.privileged.is_some() {
        base.privileged = overlay.privileged;
    }
    if overlay.network_mode.is_some() {
        base.network_mode = overlay.network_mode;
    }
    for cap in overlay.cap_add {
        if base.cap_add.len() >= MAX_CAPS {
            break;
        }
        if !base.cap_add.iter().any(|existing| existing == &cap) {
            base.cap_add.push(cap);
        }
    }
    for m in overlay.mounts {
        if base.mounts.len() >= MAX_MOUNTS {
            break;
        }
        if !base
            .mounts
            .iter()
            .any(|existing| existing.source == m.source && existing.destination == m.destination)
        {
            base.mounts.push(m);
        }
    }
    for (k, v) in overlay.port_bindings {
        base.port_bindings.entry(k).or_insert(v);
    }
}

fn extract_mount_points(val: Option<&Value>) -> Vec<MountEntry> {
    let mut mounts = Vec::new();
    let Some(obj) = val.and_then(Value::as_object) else {
        return mounts;
    };
    for (key_dest, entry) in obj.iter().take(MAX_MOUNTS) {
        let Some(mobj) = entry.as_object() else {
            continue;
        };
        let source = str_field(mobj, "Source")
            .or_else(|| str_field(mobj, "Name"))
            .unwrap_or_default();
        let destination = str_field(mobj, "Destination").unwrap_or_else(|| key_dest.clone());
        let rw = mobj.get("RW").and_then(Value::as_bool).unwrap_or(true);
        mounts.push(MountEntry {
            source: sanitize_bounded(&source, 1024),
            destination: sanitize_bounded(&destination, 1024),
            rw,
        });
    }
    mounts
}

fn parse_bind_spec(spec: &str) -> Option<MountEntry> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() < 2 {
        return None;
    }
    // Handle Windows drive letter like `C:\src:/dst:ro` if present
    let (src, dst, opts) = if parts.len() >= 3 && parts[0].len() == 1 && parts[1].starts_with('\\')
    {
        let win_src = format!("{}:{}", parts[0], parts[1]);
        let dst = parts[2].to_owned();
        let opts = parts.get(3).copied().unwrap_or("");
        (win_src, dst, opts)
    } else {
        (
            parts[0].to_owned(),
            parts[1].to_owned(),
            parts.get(2).copied().unwrap_or(""),
        )
    };
    let rw = !opts.split(',').any(|o| o.eq_ignore_ascii_case("ro"));
    Some(MountEntry {
        source: sanitize_bounded(&src, 1024),
        destination: sanitize_bounded(&dst, 1024),
        rw,
    })
}

fn sanitize_port_bindings(ports: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (port_key, val) in ports.iter().take(128) {
        let clean_key = sanitize_bounded(port_key, 64);
        match val {
            Value::Array(bindings) => {
                let mut arr = Vec::new();
                for b in bindings.iter().take(32) {
                    if let Some(bobj) = b.as_object() {
                        let host_ip = str_field(bobj, "HostIp")
                            .map(|s| sanitize_bounded(&s, 64))
                            .unwrap_or_default();
                        let host_port = str_field(bobj, "HostPort")
                            .map(|s| sanitize_bounded(&s, 32))
                            .unwrap_or_default();
                        arr.push(json!({
                            "host_ip": host_ip,
                            "host_port": host_port
                        }));
                    }
                }
                out.insert(clean_key, Value::Array(arr));
            }
            Value::Null => {
                out.insert(clean_key, Value::Array(Vec::new()));
            }
            _ => {}
        }
    }
    out
}

fn mounts_to_json(mounts: &[MountEntry]) -> Value {
    Value::Array(
        mounts
            .iter()
            .map(|m| {
                json!({
                    "source": m.source,
                    "destination": m.destination,
                    "rw": m.rw
                })
            })
            .collect(),
    )
}

fn extract_string_array(val: &Value) -> Vec<String> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .take(MAX_ARGS)
        .filter_map(Value::as_str)
        .map(|s| sanitize_bounded(s, 512))
        .collect()
}

fn str_field(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Check if an environment variable key name indicates a secret credential.
pub(crate) fn is_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    ["PASS", "SECRET", "TOKEN", "KEY", "AUTH"]
        .iter()
        .any(|needle| upper.contains(needle))
}

/// Infer container ID from a path like `.../containers/<container_id>/config.v2.json`.
pub(crate) fn infer_container_id_from_path(source: &str) -> Option<String> {
    let parts: Vec<&str> = source.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        let parent = parts[parts.len() - 2];
        if parts.len() >= 3 && parts[parts.len() - 3].eq_ignore_ascii_case("containers") {
            return Some(sanitize_bounded(parent, 128));
        }
        if parent.len() >= 12 && parent.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(sanitize_bounded(parent, 128));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CollectingSink;
    use std::sync::Arc;

    #[test]
    fn parses_config_v2_and_preserves_env_entries_verbatim() {
        let cfg = json!({
            "ID": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "Name": "/api-gateway",
            "Created": "2026-12-18T10:00:00Z",
            "State": {
                "Running": true,
                "Pid": 4242,
                "StartedAt": "2026-12-18T10:00:02Z",
                "FinishedAt": "0001-01-01T00:00:00Z"
            },
            "Config": {
                "Image": "ghcr.io/example/gateway:1.4",
                "Cmd": ["--port", "8080"],
                "Entrypoint": ["/usr/local/bin/gateway"],
                "WorkingDir": "/srv/app",
                "Env": [
                    "APP_ENV=production",
                    "DB_PASSWORD=super_secret_db_password_123",
                    "JWT_SECRET_KEY=my_ultra_secret_signing_key",
                    "API_TOKEN=tok_live_never_emit_me"
                ]
            },
            "MountPoints": {
                "/data": {
                    "Source": "/var/lib/gateway",
                    "Destination": "/data",
                    "RW": true
                }
            }
        });

        let bytes = serde_json::to_vec(&cfg).unwrap();
        let mut sink = CollectingSink::default();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stats = parse_config_v2(
            &bytes,
            &[],
            1024 * 1024,
            "/var/lib/docker/containers/abcdef012345/config.v2.json",
            "in-docker-1",
            "deadbeef",
            &cancelled,
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 1);
        let art = &sink.artifacts[0];
        assert_eq!(art.artifact_type, "server.container_record");
        assert_eq!(art.category, "system");
        assert_eq!(art.sensitivity, "private");
        assert_eq!(art.attributes["name"], json!("api-gateway"));
        assert_eq!(art.attributes["running"], json!(true));
        assert_eq!(art.attributes["pid"], json!(4242));
        assert_eq!(art.attributes["finished_at"], Value::Null);
        assert_eq!(art.attributes["has_secret_env_keys"], json!(true));
        assert_eq!(
            art.attributes["env_keys"],
            json!(["APP_ENV", "DB_PASSWORD", "JWT_SECRET_KEY", "API_TOKEN"])
        );
        assert_eq!(
            art.attributes["env"],
            json!([
                "APP_ENV=production",
                "DB_PASSWORD=super_secret_db_password_123",
                "JWT_SECRET_KEY=my_ultra_secret_signing_key",
                "API_TOKEN=tok_live_never_emit_me"
            ])
        );
    }
}
