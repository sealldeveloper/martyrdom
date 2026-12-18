//! Docker `*-json.log` and Kubernetes CRI pod log parsers emitting `server.container_log`.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check_cancelled, opt_str,
    read_bounded_line, sanitize_bounded, time,
};
use serde_json::{Map, Value, json};
use std::{
    fs::File,
    io::BufReader,
    path::Path,
    sync::atomic::AtomicBool,
};

/// UTF-8 safe maximum message size (8 KiB).
pub const MAX_LOG_MESSAGE_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerLogFormat {
    DockerJson,
    KubernetesCri,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PathIdentity {
    pub container_id: Option<String>,
    pub pod_namespace: Option<String>,
    pub pod_name: Option<String>,
    pub container_name: Option<String>,
}

/// Parse a Docker `*-json.log` or Kubernetes CRI pod log file and emit `server.container_log`.
#[allow(clippy::too_many_arguments)]
pub fn parse_container_log_file(
    path: &Path,
    format: ContainerLogFormat,
    max_input_bytes: u64,
    max_line_bytes: usize,
    max_records: usize,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let identity = infer_path_identity(source, format);
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut raw_line = Vec::with_capacity(1024);
    let mut stats = ParseStats::default();
    let mut line_number: u64 = 0;

    while let Some(consumed) = read_bounded_line(&mut reader, &mut raw_line, max_line_bytes)? {
        if line_number.is_multiple_of(256) {
            check_cancelled(cancelled)?;
        }
        line_number += 1;
        stats.bytes_read = stats.bytes_read.saturating_add(consumed as u64);
        if stats.bytes_read > max_input_bytes {
            return Err(PluginError::InputLimit);
        }

        let line = String::from_utf8_lossy(&raw_line);
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            continue;
        }

        let parsed = match format {
            ContainerLogFormat::DockerJson => parse_docker_json_line(trimmed),
            ContainerLogFormat::KubernetesCri => parse_cri_line(trimmed),
        };

        match parsed {
            Some(entry) => {
                if stats.artifacts as usize >= max_records {
                    return Err(PluginError::RecordLimit(max_records));
                }
                let (bounded_msg, truncated) = bound_log_message(&entry.message);
                let mut attrs = Map::new();
                attrs.insert(
                    "log_format".into(),
                    json!(match format {
                        ContainerLogFormat::DockerJson => "docker_json",
                        ContainerLogFormat::KubernetesCri => "kubernetes_cri",
                    }),
                );
                attrs.insert("timestamp".into(), opt_str(entry.timestamp.as_deref()));
                attrs.insert("stream".into(), json!(entry.stream));
                attrs.insert("partial".into(), json!(entry.partial));
                attrs.insert(
                    "container_id".into(),
                    opt_str(identity.container_id.as_deref()),
                );
                attrs.insert(
                    "pod_namespace".into(),
                    opt_str(identity.pod_namespace.as_deref()),
                );
                attrs.insert("pod_name".into(), opt_str(identity.pod_name.as_deref()));
                attrs.insert(
                    "container_name".into(),
                    opt_str(identity.container_name.as_deref()),
                );
                attrs.insert("message".into(), json!(bounded_msg));
                if truncated {
                    attrs.insert("message_truncated".into(), json!(true));
                }
                attrs.insert("line_number".into(), json!(line_number));

                let operation = match format {
                    ContainerLogFormat::DockerJson => "parse_docker_json_log",
                    ContainerLogFormat::KubernetesCri => "parse_kubernetes_cri_log",
                };

                let artifact = Artifact {
                    artifact_type: "server.container_log".into(),
                    category: "system".into(),
                    timestamp: entry.timestamp,
                    attributes: attrs,
                    provenance: build_provenance(
                        source,
                        input_id,
                        operation,
                        sha256,
                        Some(format!("line:{line_number}")),
                    ),
                    sensitivity: "private".into(),
                };
                sink.artifact(artifact)?;
                stats.artifacts += 1;
                stats.container_logs += 1;
            }
            None => {
                stats.warnings += 1;
            }
        }
    }

    Ok(stats)
}

pub(crate) struct ParsedLogEntry {
    timestamp: Option<String>,
    stream: String,
    partial: bool,
    message: String,
}

pub(crate) fn parse_docker_json_line(line: &str) -> Option<ParsedLogEntry> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    let obj = val.as_object()?;
    let log_msg = obj.get("log").and_then(Value::as_str)?;
    let stream_raw = obj.get("stream").and_then(Value::as_str).unwrap_or("stdout");
    let stream = normalize_stream(stream_raw)?;
    let timestamp = obj
        .get("time")
        .and_then(Value::as_str)
        .and_then(time::parse_rfc3339_utc);
    let partial = obj
        .get("partial_message")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let message = log_msg.trim_end_matches(['\r', '\n']).to_owned();
    Some(ParsedLogEntry {
        timestamp,
        stream,
        partial,
        message,
    })
}

/// Parse a Kubernetes CRI pod log line: `<RFC3339> <stdout|stderr> <F|P> <message>`
pub(crate) fn parse_cri_line(line: &str) -> Option<ParsedLogEntry> {
    let mut rest = line;
    let sp1 = rest.find(' ')?;
    let ts_tok = &rest[..sp1];
    let timestamp = time::parse_rfc3339_utc(ts_tok)?;
    rest = &rest[sp1 + 1..];

    let sp2 = rest.find(' ')?;
    let stream_tok = &rest[..sp2];
    let stream = normalize_stream(stream_tok)?;
    rest = &rest[sp2 + 1..];

    let (flag_tok, msg_raw) = match rest.find(' ') {
        Some(sp3) => (&rest[..sp3], &rest[sp3 + 1..]),
        None => (rest, ""),
    };

    let partial = match flag_tok {
        "F" => false,
        "P" => true,
        _ => return None,
    };

    Some(ParsedLogEntry {
        timestamp: Some(timestamp),
        stream,
        partial,
        message: msg_raw.to_owned(),
    })
}

fn normalize_stream(raw: &str) -> Option<String> {
    if raw.eq_ignore_ascii_case("stdout") {
        Some("stdout".into())
    } else if raw.eq_ignore_ascii_case("stderr") {
        Some("stderr".into())
    } else {
        None
    }
}

/// Sanitize control characters and truncate safely on a UTF-8 char boundary to `<= 8 KiB`.
pub(crate) fn bound_log_message(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len().min(MAX_LOG_MESSAGE_BYTES));
    let mut truncated = false;
    for ch in raw.chars() {
        let mapped = if ch.is_control() && ch != '\t' {
            ' '
        } else {
            ch
        };
        if out.len() + mapped.len_utf8() > MAX_LOG_MESSAGE_BYTES {
            truncated = true;
            break;
        }
        out.push(mapped);
    }
    (out, truncated)
}

/// Infer container and Kubernetes pod identity fields from the staged source path.
pub(crate) fn infer_path_identity(source: &str, format: ContainerLogFormat) -> PathIdentity {
    let normalized = source.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    let mut id = PathIdentity::default();

    match format {
        ContainerLogFormat::DockerJson => {
            if let Some(last) = parts.last() {
                if let Some(prefix) = last.strip_suffix("-json.log") {
                    if !prefix.is_empty() {
                        id.container_id = Some(sanitize_bounded(prefix, 128));
                    }
                }
            }
            if id.container_id.is_none() {
                id.container_id = crate::docker::infer_container_id_from_path(&normalized);
            }
        }
        ContainerLogFormat::KubernetesCri => {
            // Check `/var/log/pods/<ns>_<pod>_<uid>/<container>/<restart>.log`
            // or `.../pods/<namespace>/<pod>/<container>.log`
            if let Some(pods_idx) = parts
                .iter()
                .rposition(|p| p.eq_ignore_ascii_case("pods"))
            {
                let after = &parts[pods_idx + 1..];
                if after.len() >= 3 {
                    let seg1 = after[0];
                    let seg2 = after[1];
                    let seg3 = after[2];
                    let under: Vec<&str> = seg1.split('_').collect();
                    if under.len() >= 3 {
                        // `<namespace>_<pod_name>_<pod_uid>/<container_name>/<restart>.log`
                        id.pod_namespace = Some(sanitize_bounded(under[0], 128));
                        let pod = under[1..under.len() - 1].join("_");
                        if !pod.is_empty() {
                            id.pod_name = Some(sanitize_bounded(&pod, 255));
                        }
                        id.container_name = Some(sanitize_bounded(seg2, 128));
                    } else {
                        // `.../pods/<namespace>/<pod_name>/<container_name>.log*`
                        id.pod_namespace = Some(sanitize_bounded(seg1, 128));
                        id.pod_name = Some(sanitize_bounded(seg2, 255));
                        let cname = seg3.split(".log").next().unwrap_or(seg3);
                        if !cname.is_empty() {
                            id.container_name = Some(sanitize_bounded(cname, 128));
                        }
                    }
                    return id;
                }
            }

            // Fallback: `/var/log/containers/<pod>_<ns>_<container>-<cid>.log`
            if let Some(filename) = parts.last() {
                let stem = filename.split(".log").next().unwrap_or(filename);
                let under: Vec<&str> = stem.split('_').collect();
                if under.len() >= 3 {
                    id.pod_name = Some(sanitize_bounded(under[0], 255));
                    id.pod_namespace = Some(sanitize_bounded(under[1], 128));
                    let cpart = under[2..].join("_");
                    if let Some((cname, cid)) = cpart.rsplit_once('-') {
                        if !cname.is_empty() {
                            id.container_name = Some(sanitize_bounded(cname, 128));
                        }
                        if !cid.is_empty() {
                            id.container_id = Some(sanitize_bounded(cid, 128));
                        }
                    } else if !cpart.is_empty() {
                        id.container_name = Some(sanitize_bounded(&cpart, 128));
                    }
                }
            }
        }
    }

    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_kubernetes_pod_and_docker_identities() {
        let id1 = infer_path_identity(
            "/var/log/pods/prod_web-frontend-7c9d_11111111-2222-3333-4444-555555555555/nginx/0.log",
            ContainerLogFormat::KubernetesCri,
        );
        assert_eq!(id1.pod_namespace.as_deref(), Some("prod"));
        assert_eq!(id1.pod_name.as_deref(), Some("web-frontend-7c9d"));
        assert_eq!(id1.container_name.as_deref(), Some("nginx"));

        let id2 = infer_path_identity(
            "/var/log/pods/kube-system/coredns-5d78c/coredns.log",
            ContainerLogFormat::KubernetesCri,
        );
        assert_eq!(id2.pod_namespace.as_deref(), Some("kube-system"));
        assert_eq!(id2.pod_name.as_deref(), Some("coredns-5d78c"));
        assert_eq!(id2.container_name.as_deref(), Some("coredns"));

        let id3 = infer_path_identity(
            "/var/lib/docker/containers/abc123def456/abc123def456-json.log",
            ContainerLogFormat::DockerJson,
        );
        assert_eq!(id3.container_id.as_deref(), Some("abc123def456"));
    }

    #[test]
    fn parses_cri_and_bounds_multibyte_utf8_message() {
        let e1 = parse_cri_line("2026-12-18T12:34:56.123456789Z stderr P partial chunk").unwrap();
        assert_eq!(e1.timestamp.as_deref(), Some("2026-12-18T12:34:56.123456789Z"));
        assert_eq!(e1.stream, "stderr");
        assert!(e1.partial);
        assert_eq!(e1.message, "partial chunk");

        let big_utf8 = "€".repeat(4000); // 12,000 bytes (> 8 KiB)
        let (bounded, truncated) = bound_log_message(&big_utf8);
        assert!(truncated);
        assert!(bounded.len() <= MAX_LOG_MESSAGE_BYTES);
        assert!(std::str::from_utf8(bounded.as_bytes()).is_ok());
    }
}
