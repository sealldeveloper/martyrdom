//! Stored notification/DND configuration, not runtime effectiveness evidence.
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    abx::{self, Attribute, Limits, Node, Value},
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance, source_name,
};
use serde_json::{Map, Value as Json, json};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path, sync::atomic::AtomicBool};

pub(super) const MAX_POLICY_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const ALLOW: &[&str] = &[
    "calls",
    "repeatCallers",
    "messages",
    "reminders",
    "events",
    "callsFrom",
    "messagesFrom",
    "alarms",
    "media",
    "system",
    "convos",
    "convosFrom",
    "priorityChannelsAllowed",
];
const AUTOMATIC: &[&str] = &[
    "enabled",
    "zen",
    "creationTime",
    "icon",
    "state",
    "source",
    "flags",
    "callsFrom",
    "messagesFrom",
    "repeatCallers",
    "convosFrom",
    "alarms",
    "media",
    "system",
    "reminders",
    "events",
    "showFullScreenIntent",
    "showLights",
    "shoePeek",
    "showStatusBarIcons",
    "showBadges",
    "showAmbient",
    "showNotificationList",
    "priorityChannelsAllowed",
    "modified",
    "userInvokable",
    "type",
    "userModifiedFields",
    "policyUserModifiedFields",
    "zdeUserModifiedFields",
];
const PACKAGE: &[&str] = &[
    "show_badge",
    "app_user_locked_fields",
    "sent_invalid_msg",
    "sent_valid_msg",
    "user_demote_msg_app",
    "sent_valid_bubble",
    "uid",
];
const CHANNEL: &[&str] = &[
    "importance",
    "usage",
    "content_type",
    "flags",
    "show_badge",
    "orig_imp",
    "lights",
    "light_color",
    "vibration_enabled",
    "fgservice",
    "blockable_system",
];

fn kind(path: &str) -> Option<&'static str> {
    match path {
        "/notification-policy/zen/allow" => Some("global_allow"),
        "/notification-policy/zen/disallow" => Some("global_disallow"),
        "/notification-policy/zen/state" => Some("dnd_channel_state"),
        "/notification-policy/zen/automatic" => Some("automatic_rule"),
        "/notification-policy/allow-secure-notifications-on-lockscreen" => Some("lockscreen"),
        "/notification-policy/ranking/package" => Some("package"),
        "/notification-policy/ranking/package/channel" => Some("channel"),
        "/notification-policy/ranking/package/channelGroup" => Some("channel_group"),
        _ => None,
    }
}
fn settings(kind: &str) -> &'static [&'static str] {
    match kind {
        "global_allow" => ALLOW,
        "global_disallow" => &["visualEffects"],
        "dnd_channel_state" => &["areChannelsBypassingDnd"],
        "automatic_rule" => AUTOMATIC,
        "lockscreen" => &["value"],
        "package" => PACKAGE,
        "channel" => CHANNEL,
        "channel_group" => &["blocked", "locked"],
        _ => &[],
    }
}
fn selected(path: &str, key: &str) -> bool {
    let Some(k) = kind(path) else {
        return false;
    };
    settings(k).contains(&key)
        || match k {
            "package" => key == "name",
            "channel" => matches!(key, "id" | "group"),
            "channel_group" => key == "id",
            "automatic_rule" => matches!(key, "pkg" | "component" | "ruleId"),
            _ => false,
        }
}
fn malformed() -> PluginError {
    PluginError::MalformedAbx("unsupported type for selected notification-policy attribute".into())
}
fn raw(value: &Attribute) -> Result<Json, PluginError> {
    let (wire_type, value) = match (&value.value, value.kind) {
        (Value::Integer(v), 0x60) => ("int32", json!(v.to_string())),
        (Value::Integer(v), 0x70) => ("int32_hex", json!(v.to_string())),
        (Value::Integer(v), 0x80) => ("int64", json!(v.to_string())),
        (Value::Integer(v), 0x90) => ("int64_hex", json!(v.to_string())),
        (Value::Boolean(v), 0xc0 | 0xd0) => ("boolean", json!(v)),
        _ => return Err(malformed()),
    };
    Ok(json!({"wire_type":wire_type,"value":value}))
}
fn text<'a>(node: &'a Node, key: &str) -> Result<Option<&'a str>, PluginError> {
    node.attr(key)
        .map(|a| match &a.value {
            Value::Text(s) => Ok(s.as_str()),
            _ => Err(malformed()),
        })
        .transpose()
}
fn package_identifier(s: &str) -> bool {
    if s == "android" {
        return true;
    }
    s.len() <= 255
        && s.contains('.')
        && s.split('.').all(|part| {
            let mut b = part.bytes();
            b.next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}
fn component_identifier(s: &str) -> bool {
    if s.len() > 512 {
        return false;
    }
    let Some((package, class)) = s.split_once('/') else {
        return false;
    };
    if !package_identifier(package) || class.contains('/') {
        return false;
    }
    let class = class.strip_prefix('.').unwrap_or(class);
    !class.is_empty()
        && class.split('.').all(|part| {
            let mut b = part.bytes();
            b.next()
                .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'$'))
                && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
        })
}
fn identifier(value: Option<&str>, component: bool) -> (Option<&str>, &'static str) {
    match value {
        None => (None, "absent"),
        Some(s)
            if if component {
                component_identifier(s)
            } else {
                package_identifier(s)
            } =>
        {
            (Some(s), "validated_identifier_retained")
        }
        Some(_) => (None, "invalid_identifier_omitted"),
    }
}
fn hash(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    format!("{:x}", h.finalize())
}
fn record_key(scope: &str, offset: u64) -> String {
    hash(&[
        b"notification-policy-record-v1",
        scope.as_bytes(),
        &offset.to_be_bytes(),
    ])
}
fn opaque_id(
    value: Option<&str>,
    scope: &str,
    package_key: Option<&str>,
    domain: &[u8],
) -> (Option<String>, &'static str) {
    match value {
        Some(s) => (
            Some(hash(&[
                domain,
                scope.as_bytes(),
                package_key.unwrap_or("").as_bytes(),
                s.as_bytes(),
            ])),
            "arbitrary_identifier_hash_only",
        ),
        None => (None, "absent"),
    }
}
fn metadata_bounds(input: &InputMessage) -> Result<(), PluginError> {
    if source_name(input).len() > 4096
        || input.staged_path.as_os_str().as_encoded_bytes().len() > 4096
        || input.input_id.len() > 256
    {
        return Err(PluginError::UnsupportedInput(
            "policy metadata exceeds text bound".into(),
        ));
    }
    if !input.companions.is_empty() {
        return Err(PluginError::UnsupportedInput(
            "notification policy has no companion-file contract".into(),
        ));
    }
    if input.object_id.as_ref().is_some_and(|v| {
        (!v.is_string() && !v.is_null() && !v.is_u64())
            || serde_json::to_vec(v).map_or(true, |b| b.len() > 1024)
    }) {
        return Err(PluginError::UnsupportedInput(
            "unsupported policy source identity".into(),
        ));
    }
    for key in ["android_user_id", "androidUserId", "device_id", "deviceId"] {
        if input.metadata.get(key).is_some_and(|v| {
            !(v.is_i64() || v.is_u64() || v.as_str().is_some_and(|s| s.len() <= 256))
        }) {
            return Err(PluginError::UnsupportedInput(
                "unsupported policy context metadata".into(),
            ));
        }
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn open_source(path: &Path) -> Result<File, PluginError> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
        path::Component,
    };
    let mut dir = File::open(if path.is_absolute() { "/" } else { "." })?;
    let parts: Vec<_> = path
        .components()
        .filter(|c| !matches!(c, Component::RootDir | Component::CurDir))
        .collect();
    if parts.is_empty() {
        return Err(PluginError::UnsupportedInput("empty policy path".into()));
    }
    for (i, c) in parts.iter().enumerate() {
        let Component::Normal(name) = c else {
            return Err(PluginError::UnsupportedInput(
                "unsafe policy path component".into(),
            ));
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| PluginError::UnsupportedInput("invalid policy path".into()))?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if i + 1 == parts.len() {
                libc::O_NOATIME
            } else {
                libc::O_DIRECTORY
            };
        // SAFETY: live directory descriptor and a nul-terminated single component.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(PluginError::UnsupportedInput(
                "mandatory no-atime/non-symlink policy open failed".into(),
            ));
        }
        dir = unsafe { File::from_raw_fd(fd) };
    }
    if !dir.metadata()?.is_file() {
        return Err(PluginError::UnsupportedInput(
            "policy must be a regular file".into(),
        ));
    }
    Ok(dir)
}
#[cfg(not(target_os = "linux"))]
fn open_source(_: &Path) -> Result<File, PluginError> {
    Err(PluginError::UnsupportedInput(
        "no-atime policy access unsupported on this platform".into(),
    ))
}
fn read_source(
    input: &InputMessage,
    config: ParseConfig,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, PluginError> {
    let mut f = open_source(&input.staged_path)?;
    let before = f.metadata()?;
    let limit = config.max_input_bytes.min(MAX_POLICY_BYTES);
    if before.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: before.len(),
            limit,
        });
    }
    let mut out = Vec::with_capacity(before.len() as usize);
    let mut chunk = [0; 8192];
    loop {
        check_cancelled(cancel)?;
        let remaining = (limit + 1 - out.len() as u64).min(chunk.len() as u64) as usize;
        if remaining == 0 {
            return Err(PluginError::InputTooLarge {
                actual: out.len() as u64,
                limit,
            });
        }
        let n = f.read(&mut chunk[..remaining])?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        if out.len() as u64 > limit {
            return Err(PluginError::InputTooLarge {
                actual: out.len() as u64,
                limit,
            });
        }
    }
    let after = f.metadata()?;
    if before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
        || out.len() as u64 != before.len()
    {
        return Err(PluginError::MalformedAbx(
            "policy snapshot changed during read".into(),
        ));
    }
    Ok(out)
}

pub(super) fn parse_policy(
    input: &InputMessage,
    config: ParseConfig,
    cancel: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancel)?;
    metadata_bounds(input)?;
    let bytes = read_source(input, config, cancel)?;
    if !bytes.starts_with(b"ABX") {
        return Err(PluginError::UnsupportedInput(
            "notification_policy.xml supports ABX v0 only; text XML policy is not supported".into(),
        ));
    }
    let nodes = abx::parse(
        &bytes,
        "notification-policy",
        Limits::POLICY,
        cancel,
        |p| kind(p).is_some(),
        selected,
    )?;
    if nodes.len() as u64 > config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let object = serde_json::to_vec(&input.object_id)?;
    let source = source_name(input);
    let scope = hash(&[
        b"notification-policy-input-scope-v1",
        digest.as_bytes(),
        input.input_id.as_bytes(),
        source.as_bytes(),
        &object,
    ]);
    let mut output = Vec::with_capacity(nodes.len());
    let mut output_bytes = 0u64;
    for (index, node) in nodes.iter().enumerate() {
        check_cancelled(cancel)?;
        let k = kind(&node.path).unwrap();
        let package_node = if k == "package" {
            Some(node)
        } else if matches!(k, "channel" | "channel_group") {
            node.parent
                .and_then(|i| nodes.get(i))
                .filter(|n| kind(&n.path) == Some("package"))
        } else {
            None
        };
        let package_value = if let Some(p) = package_node {
            text(p, "name")?
        } else if k == "automatic_rule" {
            text(node, "pkg")?
        } else {
            None
        };
        let (package_name, mut package_status) = identifier(package_value, false);
        if package_node.is_none() && k != "automatic_rule" {
            package_status = "not_applicable";
        }
        let package_key = package_node.map(|p| record_key(&scope, p.offset));
        let package_uid = package_node
            .and_then(|p| p.attr("uid"))
            .map(raw)
            .transpose()?;
        let (component, component_status) = if k == "automatic_rule" {
            identifier(text(node, "component")?, true)
        } else {
            (None, "not_applicable")
        };
        let (channel_id, channel_status) = if k == "channel" {
            opaque_id(
                text(node, "id")?,
                &scope,
                package_key.as_deref(),
                b"notification-channel-id-v1",
            )
        } else {
            (None, "not_applicable")
        };
        let (group_id, group_status) = if k == "channel" {
            opaque_id(
                text(node, "group")?,
                &scope,
                package_key.as_deref(),
                b"notification-channel-group-id-v1",
            )
        } else if k == "channel_group" {
            opaque_id(
                text(node, "id")?,
                &scope,
                package_key.as_deref(),
                b"notification-channel-group-id-v1",
            )
        } else {
            (None, "not_applicable")
        };
        let (rule_id, rule_status) = if k == "automatic_rule" {
            opaque_id(
                text(node, "ruleId")?,
                &scope,
                None,
                b"notification-rule-id-v1",
            )
        } else {
            (None, "not_applicable")
        };
        let mut observed = Map::new();
        for attribute in &node.attributes {
            if settings(k).contains(&attribute.name.as_str()) {
                observed.insert(attribute.name.clone(), raw(attribute)?);
            }
        }
        let mut attrs=json!({
            "schema_version":"1.0.0","platform":"android","record_kind":k,"analysis_basis":"stored_configuration",
            "title":format!("Stored Android notification configuration: {k}"),"value":package_name.unwrap_or(k),
            "source_node_path":node.path,"settings_raw":observed,"package_name":package_name,"package_uid_raw":package_uid,
            "component_class":component,"record_key_sha256":record_key(&scope,node.offset),"package_record_key_sha256":package_key,
            "channel_id_hash_only_sha256":channel_id,"group_id_hash_only_sha256":group_id,"rule_id_hash_only_sha256":rule_id,
            "identifier_handling":{"package_name":package_status,"component_class":component_status,"channel_id":channel_status,"group_id":group_status,"rule_id":rule_status},
            "join_scope":"input_id+source_path+source_object_id+source_sha256+package_node; not cross-source or cross-run identity",
            "selected_attribute_count":node.attributes.len(),"unselected_attribute_count":node.attribute_count-node.attributes.len(),
            "omission_policy":"arbitrary labels, descriptions, rule text, condition/sound URIs, contact-like identifiers, notification text and unknown values omitted; only validated package/component identifiers retained; arbitrary join IDs hash-only",
            "runtime_effectiveness":"not_established","notification_delivery":"not_established","installation_state":"not_established",
            "numeric_semantics":"observed wire-typed decimal strings/booleans; no defaults, enum interpretation, epoch or effectiveness inference"
        }).as_object().unwrap().clone();
        crate::extend_context(&mut attrs, input);
        let mut prov = provenance(
            input,
            Some("notification-policy"),
            Some(((index + 1) as u64).into()),
            None,
            None,
        );
        prov.format = Some("android_abx_v0".into());
        prov.byte_offset = Some(node.offset);
        prov.byte_length = Some(node.length);
        prov.source_sha256 = Some(digest.clone());
        let artifact = Artifact {
            artifact_type: "mobile.notification_policy".into(),
            category: "mobile".into(),
            timestamp: None,
            attributes: attrs,
            provenance: prov,
            sensitivity: "sensitive".into(),
        };
        output_bytes += serde_json::to_vec(&artifact)?.len() as u64;
        if output_bytes > MAX_OUTPUT_BYTES {
            return Err(PluginError::OutputLimit(MAX_OUTPUT_BYTES));
        }
        output.push(artifact);
    }
    let mut stats = ParseStats::default();
    if output.is_empty() {
        emit_warning(
            "PARTIAL_SCHEMA",
            "notification policy contained no supported configuration observation nodes",
            &mut stats,
            sink,
        )?;
    }
    for artifact in output {
        check_cancelled(cancel)?;
        emit_artifact(
            artifact,
            "mobile.notification_policy",
            input,
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validated_android_identifier_syntax_not_arbitrary_labels() {
        for s in ["android", "com.example.app", "org.example_2.App"] {
            assert!(package_identifier(s));
        }
        for s in [
            "a person",
            "contact@example.test",
            "com..bad",
            "com.1bad",
            "com.example/path",
            "",
        ] {
            assert!(!package_identifier(s));
        }
        for s in [
            "android/com.android.server.Provider",
            "com.example/.Provider",
            "com.example/com.example.Outer$Inner",
        ] {
            assert!(component_identifier(s));
        }
        for s in [
            "person name",
            "com.example/",
            "com.example/bad/class",
            "condition://private",
        ] {
            assert!(!component_identifier(s));
        }
    }
}
