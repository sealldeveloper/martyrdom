use std::sync::{Arc, atomic::AtomicBool};

use mail_parser::{Address, HeaderValue, Message, MessageParser, MimeHeaders};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, Provenance,
    Warning,
    model::{PLUGIN_ID, PLUGIN_VERSION},
};

#[derive(Debug, Clone)]
pub(crate) struct NativeMessage<'a> {
    pub bytes: &'a [u8],
    pub message_index: u64,
    pub offset_start: Option<u64>,
    pub offset_end: Option<u64>,
    pub envelope_from: Option<String>,
    pub envelope_date_raw: Option<String>,
}

pub(crate) struct EmitContext<'a> {
    pub input: &'a InputMessage,
    pub source: &'a str,
    pub format: &'static str,
    pub config: ParseConfig,
    pub cancelled: Arc<AtomicBool>,
}

pub(crate) fn emit_native_message(
    native: NativeMessage<'_>,
    context: &EmitContext<'_>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    check_cancel(&context.cancelled)?;
    if native.bytes.len() as u64 > context.config.max_message_bytes {
        return Err(PluginError::MessageTooLarge {
            actual: native.bytes.len() as u64,
            limit: context.config.max_message_bytes,
        });
    }
    let message = MessageParser::default()
        .parse(native.bytes)
        .ok_or_else(|| {
            PluginError::MalformedMessage("RFC 5322/MIME parser rejected input".into())
        })?;
    if message.headers().is_empty() {
        return Err(PluginError::MalformedMessage(
            "message has no RFC 5322 headers".into(),
        ));
    }

    let (part_count, decoded_bytes, deepest) = measure_tree(&message, 0, &context.cancelled)?;
    if part_count > context.config.max_mime_parts {
        return Err(PluginError::MimePartLimit {
            actual: part_count,
            limit: context.config.max_mime_parts,
        });
    }
    if deepest > context.config.max_nested_depth {
        return Err(PluginError::MimePartLimit {
            actual: deepest,
            limit: context.config.max_nested_depth,
        });
    }
    if decoded_bytes > context.config.max_decoded_bytes_per_message {
        return Err(PluginError::DecodedByteLimit {
            actual: decoded_bytes,
            limit: context.config.max_decoded_bytes_per_message,
        });
    }
    let next_total =
        stats
            .decoded_bytes
            .checked_add(decoded_bytes)
            .ok_or(PluginError::DecodedByteLimit {
                actual: u64::MAX,
                limit: context.config.max_decoded_bytes_total,
            })?;
    if next_total > context.config.max_decoded_bytes_total {
        return Err(PluginError::DecodedByteLimit {
            actual: next_total,
            limit: context.config.max_decoded_bytes_total,
        });
    }
    stats.decoded_bytes = next_total;

    let base = MessageProvenance {
        message_index: native.message_index,
        offset_start: native.offset_start,
        offset_end: native.offset_end,
    };
    emit_message_recursive(
        &message,
        &base,
        context,
        sink,
        stats,
        0,
        None,
        native.envelope_from.as_deref(),
        native.envelope_date_raw.as_deref(),
    )
    .map(|_| ())
}

#[derive(Debug)]
struct MessageProvenance {
    message_index: u64,
    offset_start: Option<u64>,
    offset_end: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
fn emit_message_recursive(
    message: &Message<'_>,
    base: &MessageProvenance,
    context: &EmitContext<'_>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    depth: usize,
    mime_part_index: Option<u64>,
    envelope_from: Option<&str>,
    envelope_date_raw: Option<&str>,
) -> Result<String, PluginError> {
    check_cancel(&context.cancelled)?;
    if depth > context.config.max_nested_depth {
        emit_warning(
            sink,
            stats,
            "NESTED_DEPTH_LIMIT",
            format!(
                "message {} exceeded nested-message depth {}",
                base.message_index, context.config.max_nested_depth
            ),
        )?;
        return Ok(String::new());
    }

    let raw = message.raw_message();
    let digest = sha256_hex(raw);
    let key = canonical_message_key(message, &digest);
    let timestamp = message.date().map(|date| date.to_rfc3339());
    let mut attributes = Map::new();
    attributes.insert("message_key".into(), json!(key));
    attributes.insert("message_sha256".into(), json!(digest));
    attributes.insert("message_size".into(), json!(raw.len()));
    attributes.insert("message_index".into(), json!(base.message_index));
    attributes.insert("nested_depth".into(), json!(depth));
    attributes.insert("subject".into(), json!(message.subject()));
    attributes.insert("message_id".into(), json!(message.message_id()));
    attributes.insert("thread_name".into(), json!(message.thread_name()));
    attributes.insert("from".into(), addresses_json(message.from()));
    attributes.insert("to".into(), addresses_json(message.to()));
    attributes.insert("cc".into(), addresses_json(message.cc()));
    attributes.insert("bcc".into(), addresses_json(message.bcc()));
    attributes.insert("reply_to".into(), addresses_json(message.reply_to()));
    attributes.insert("sender".into(), addresses_json(message.sender()));
    attributes.insert("in_reply_to".into(), header_ids_json(message.in_reply_to()));
    attributes.insert("references".into(), header_ids_json(message.references()));
    attributes.insert(
        "date_raw".into(),
        json!(bounded_header(message.header_raw("Date"))),
    );
    attributes.insert("date_normalized".into(), json!(timestamp));
    attributes.insert("header_count".into(), json!(message.headers().len()));
    attributes.insert(
        "received_header_count".into(),
        json!(
            message
                .headers()
                .iter()
                .filter(|header| header.name().eq_ignore_ascii_case("Received"))
                .count()
        ),
    );
    attributes.insert("safe_headers".into(), safe_headers(message));
    attributes.insert("mime_part_count".into(), json!(message.parts.len()));
    attributes.insert("attachment_count".into(), json!(message.attachment_count()));
    attributes.insert("text_body_count".into(), json!(message.text_body_count()));
    attributes.insert("html_body_count".into(), json!(message.html_body_count()));
    if let Some(value) = envelope_from {
        attributes.insert("mbox_envelope_from".into(), json!(value));
    }
    if let Some(value) = envelope_date_raw {
        attributes.insert("mbox_envelope_date_raw".into(), json!(value));
    }
    if let Some(object_id) = &context.input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    attributes.insert(
        "staged_companion_count".into(),
        json!(context.input.companions.len()),
    );

    add_body_attributes(message, context.config, &mut attributes);

    emit_artifact(
        sink,
        stats,
        context.config.max_artifacts,
        Artifact {
            artifact_type: "email.message".into(),
            category: "communications".into(),
            timestamp,
            attributes,
            provenance: provenance(base, context, mime_part_index, digest.clone()),
            sensitivity: "sensitive".into(),
        },
    )?;
    stats.messages += 1;

    for (attachment_index, part) in message.attachments().enumerate() {
        check_cancel(&context.cancelled)?;
        let part_index = message
            .parts
            .iter()
            .position(|candidate| std::ptr::eq(candidate, part))
            .unwrap_or(attachment_index) as u64;
        let contents = part.contents();
        let attachment_digest = sha256_hex(contents);
        let attachment_key = format!("{key}#attachment:{part_index}");
        let mut attachment_attributes = Map::new();
        attachment_attributes.insert("attachment_key".into(), json!(attachment_key));
        attachment_attributes.insert("parent_message_key".into(), json!(key));
        attachment_attributes.insert("name".into(), json!(part.attachment_name()));
        attachment_attributes.insert("content_type".into(), json!(mime_type(part)));
        attachment_attributes.insert("content_id".into(), json!(part.content_id()));
        attachment_attributes.insert(
            "content_description".into(),
            json!(part.content_description()),
        );
        attachment_attributes.insert("decoded_size".into(), json!(part.len()));
        attachment_attributes.insert("sha256".into(), json!(attachment_digest));
        attachment_attributes.insert("mime_part_index".into(), json!(part_index));
        attachment_attributes.insert("is_nested_message".into(), json!(part.is_message()));
        attachment_attributes.insert("encoding_problem".into(), json!(part.is_encoding_problem));
        attachment_attributes.insert("content_emitted".into(), json!(false));
        emit_artifact(
            sink,
            stats,
            context.config.max_artifacts,
            Artifact {
                artifact_type: "email.attachment".into(),
                category: "communications".into(),
                timestamp: None,
                attributes: attachment_attributes,
                provenance: provenance(base, context, Some(part_index), digest.clone()),
                sensitivity: "sensitive".into(),
            },
        )?;
        stats.attachments += 1;

        emit_relationship(
            sink,
            stats,
            context,
            base,
            Some(part_index),
            &digest,
            "has_attachment",
            &key,
            &attachment_key,
        )?;

        if let Some(nested) = part.message() {
            let nested_digest = sha256_hex(nested.raw_message());
            let nested_key = canonical_message_key(nested, &nested_digest);
            emit_relationship(
                sink,
                stats,
                context,
                base,
                Some(part_index),
                &digest,
                "contains_message",
                &key,
                &nested_key,
            )?;
            let _ = emit_message_recursive(
                nested,
                base,
                context,
                sink,
                stats,
                depth + 1,
                Some(part_index),
                None,
                None,
            )?;
        }
    }

    Ok(key)
}

#[allow(clippy::too_many_arguments)]
fn emit_relationship(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    context: &EmitContext<'_>,
    base: &MessageProvenance,
    mime_part_index: Option<u64>,
    message_digest: &str,
    relation: &str,
    source_key: &str,
    target_key: &str,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    attributes.insert("relation".into(), json!(relation));
    attributes.insert("source_key".into(), json!(source_key));
    attributes.insert("target_key".into(), json!(target_key));
    emit_artifact(
        sink,
        stats,
        context.config.max_artifacts,
        Artifact {
            artifact_type: "email.relationship".into(),
            category: "communications".into(),
            timestamp: None,
            attributes,
            provenance: provenance(base, context, mime_part_index, message_digest.to_string()),
            sensitivity: "sensitive".into(),
        },
    )?;
    stats.relationships += 1;
    Ok(())
}

fn add_body_attributes(
    message: &Message<'_>,
    config: ParseConfig,
    attributes: &mut Map<String, Value>,
) {
    let text_parts = message
        .text_bodies()
        .filter_map(|part| part.text_contents())
        .collect::<Vec<_>>();
    let html_parts = message
        .html_bodies()
        .filter_map(|part| part.text_contents())
        .collect::<Vec<_>>();

    let (text_value, text_chars, text_truncated, text_hash) =
        summarize_bodies(&text_parts, config.max_body_chars, config.include_bodies);
    let (html_value, html_chars, html_truncated, html_hash) =
        summarize_bodies(&html_parts, config.max_body_chars, config.include_bodies);
    attributes.insert("body_text".into(), json!(text_value));
    attributes.insert("body_text_chars".into(), json!(text_chars));
    attributes.insert("body_text_truncated".into(), json!(text_truncated));
    attributes.insert("body_text_sha256".into(), json!(text_hash));
    attributes.insert("body_html".into(), json!(html_value));
    attributes.insert("body_html_chars".into(), json!(html_chars));
    attributes.insert("body_html_truncated".into(), json!(html_truncated));
    attributes.insert("body_html_sha256".into(), json!(html_hash));
    attributes.insert("bodies_included".into(), json!(config.include_bodies));
}

fn summarize_bodies(
    parts: &[&str],
    max_chars: usize,
    include: bool,
) -> (Option<String>, usize, bool, Option<String>) {
    if parts.is_empty() {
        return (None, 0, false, None);
    }
    let mut hasher = Sha256::new();
    let mut total_chars = 0usize;
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            hasher.update(b"\0");
            total_chars = total_chars.saturating_add(1);
        }
        hasher.update(part.as_bytes());
        total_chars = total_chars.saturating_add(part.chars().count());
    }
    let digest = format!("{:x}", hasher.finalize());
    if !include {
        return (None, total_chars, false, Some(digest));
    }
    let joined = parts.join("\n\n--- MIME PART ---\n\n");
    let (body, truncated) = truncate_chars(&joined, max_chars);
    (Some(body), total_chars, truncated, Some(digest))
}

fn addresses_json(address: Option<&Address<'_>>) -> Value {
    let Some(address) = address else {
        return Value::Array(Vec::new());
    };
    let mut output = Vec::new();
    match address {
        Address::List(addresses) => {
            for address in addresses {
                output.push(json!({
                    "name": address.name(),
                    "address": address.address(),
                    "address_normalized": address.address().map(|value| value.to_ascii_lowercase()),
                    "group": Value::Null
                }));
            }
        }
        Address::Group(groups) => {
            for group in groups {
                for address in &group.addresses {
                    output.push(json!({
                        "name": address.name(),
                        "address": address.address(),
                        "address_normalized": address.address().map(|value| value.to_ascii_lowercase()),
                        "group": group.name.as_deref()
                    }));
                }
            }
        }
    }
    Value::Array(output)
}

fn header_ids_json(value: &HeaderValue<'_>) -> Value {
    if let Some(values) = value.as_text_list() {
        Value::Array(values.iter().map(|value| json!(value.as_ref())).collect())
    } else if let Some(value) = value.as_text() {
        json!([value])
    } else {
        Value::Array(Vec::new())
    }
}

fn safe_headers(message: &Message<'_>) -> Value {
    const ALLOWED: [&str; 8] = [
        "X-Mailer",
        "User-Agent",
        "Thread-Topic",
        "Thread-Index",
        "List-ID",
        "Importance",
        "Priority",
        "X-Priority",
    ];
    let mut output = Map::new();
    for name in ALLOWED {
        if let Some(value) = bounded_header(message.header_raw(name)) {
            output.insert(name.to_ascii_lowercase(), json!(value));
        }
    }
    Value::Object(output)
}

fn bounded_header(value: Option<&str>) -> Option<String> {
    value.map(|value| truncate_chars(value.trim(), crate::model::HARD_MAX_HEADER_VALUE_CHARS).0)
}

fn mime_type(part: &mail_parser::MessagePart<'_>) -> String {
    part.content_type()
        .map(|content_type| match content_type.c_subtype.as_deref() {
            Some(subtype) => format!("{}/{}", content_type.c_type, subtype),
            None => content_type.c_type.to_string(),
        })
        .unwrap_or_else(|| {
            if part.is_message() {
                "message/rfc822".into()
            } else {
                "application/octet-stream".into()
            }
        })
}

fn canonical_message_key(message: &Message<'_>, digest: &str) -> String {
    message
        .message_id()
        .map(|value| format!("message-id:{}", value.trim().to_ascii_lowercase()))
        .unwrap_or_else(|| format!("message:sha256:{digest}"))
}

fn provenance(
    base: &MessageProvenance,
    context: &EmitContext<'_>,
    mime_part_index: Option<u64>,
    message_sha256: String,
) -> Provenance {
    Provenance {
        source: context.source.to_string(),
        format: context.format.into(),
        message_index: base.message_index,
        container_offset_start: base.offset_start,
        container_offset_end: base.offset_end,
        message_sha256,
        mime_part_index,
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
    }
}

fn emit_artifact(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    max_artifacts: u64,
    artifact: Artifact,
) -> Result<(), PluginError> {
    if stats.artifacts >= max_artifacts {
        return Err(PluginError::ArtifactLimit(max_artifacts));
    }
    sink.artifact(artifact)?;
    stats.artifacts += 1;
    Ok(())
}

pub(crate) fn emit_warning(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: impl Into<String>,
    message: impl Into<String>,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}

fn measure_tree(
    message: &Message<'_>,
    depth: usize,
    cancelled: &Arc<AtomicBool>,
) -> Result<(usize, u64, usize), PluginError> {
    check_cancel(cancelled)?;
    let mut parts = message.parts.len();
    let mut bytes = 0u64;
    let mut deepest = depth;
    for part in &message.parts {
        check_cancel(cancelled)?;
        bytes = bytes.saturating_add(part.len() as u64);
        if let Some(nested) = part.message() {
            let (nested_parts, nested_bytes, nested_depth) =
                measure_tree(nested, depth + 1, cancelled)?;
            parts = parts.saturating_add(nested_parts);
            bytes = bytes.saturating_add(nested_bytes);
            deepest = deepest.max(nested_depth);
        }
    }
    Ok((parts, bytes, deepest))
}

pub(crate) fn check_cancel(cancelled: &Arc<AtomicBool>) -> Result<(), PluginError> {
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn truncate_chars(value: &str, limit: usize) -> (String, bool) {
    let mut chars = value.chars();
    let truncated = chars.clone().nth(limit).is_some();
    let output = chars.by_ref().take(limit).collect::<String>();
    (output, truncated)
}
