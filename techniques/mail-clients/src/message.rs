use std::collections::HashSet;

use mail_parser::{Address, Message, MessageParser, MimeHeaders};
use serde_json::{Map, Value, json};

use crate::{
    Artifact, PluginError,
    context::{Emitter, MailContext, base_attributes},
    model::{provenance, sha256_hex, stable_id},
};

#[derive(Debug, Clone)]
pub struct Occurrence {
    pub locator: String,
    pub byte_offset: Option<u64>,
    pub byte_length: Option<u64>,
    pub message_sha256: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MessageState {
    pub account_id: Option<String>,
    pub folder_id: Option<String>,
    pub folder_name: Option<String>,
    pub thread_id: Option<String>,
    pub read: Option<bool>,
    pub flagged: Option<bool>,
    pub deleted: Option<bool>,
    pub draft: Option<bool>,
    pub raw_state: Map<String, Value>,
}

pub fn message_key_from_bytes(bytes: &[u8]) -> String {
    let digest = sha256_hex(bytes);
    MessageParser::default()
        .parse(bytes)
        .and_then(|message| {
            message
                .message_id()
                .map(|value| value.trim().trim_matches(['<', '>']).to_ascii_lowercase())
        })
        .filter(|value| !value.is_empty())
        .map(|id| format!("message-id:{id}"))
        .unwrap_or_else(|| format!("sha256:{digest}"))
}

pub fn emit_rfc_message(
    bytes: &[u8],
    context: &MailContext,
    format: &str,
    occurrences: &[Occurrence],
    state: MessageState,
    emitter: &mut Emitter<'_>,
) -> Result<String, PluginError> {
    if bytes.len() as u64 > emitter.config.max_message_bytes {
        return Err(PluginError::MessageTooLarge {
            actual: bytes.len() as u64,
            limit: emitter.config.max_message_bytes,
        });
    }
    let message = MessageParser::default().parse(bytes).ok_or_else(|| {
        PluginError::Malformed("RFC 5322/MIME parser rejected the message".into())
    })?;
    if message.headers().is_empty() {
        return Err(PluginError::Malformed(
            "email message has no RFC 5322 headers".into(),
        ));
    }
    if message.parts.len() > emitter.config.max_mime_parts {
        return Err(PluginError::Malformed(format!(
            "message has {} MIME parts, exceeding limit {}",
            message.parts.len(),
            emitter.config.max_mime_parts
        )));
    }

    let digest = sha256_hex(bytes);
    let message_id_normalized = message
        .message_id()
        .map(|value| value.trim().trim_matches(['<', '>']).to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    let dedupe_key = message_id_normalized
        .as_ref()
        .map(|id| format!("message-id:{id}"))
        .unwrap_or_else(|| format!("sha256:{digest}"));
    let entity_id = stable_id("email-message", &[&dedupe_key]);
    let source_path = crate::model::source_path(emitter.input());
    let source_file_entity_id = stable_id("evidence-file", &[&source_path]);
    let occurrence_id = stable_id(
        "email-occurrence",
        &[
            &entity_id,
            &source_path,
            occurrences
                .first()
                .map(|value| value.locator.as_str())
                .unwrap_or("message"),
        ],
    );
    let timestamp = message.date().map(|date| date.to_rfc3339());
    let mut attributes = base_attributes(context);
    attributes.insert("entity_id".into(), json!(entity_id));
    attributes.insert("occurrence_id".into(), json!(occurrence_id));
    attributes.insert("source_file_entity_id".into(), json!(source_file_entity_id));
    attributes.insert("source_object_id".into(), json!(emitter.input().object_id));
    attributes.insert("dedupe_key".into(), json!(dedupe_key));
    attributes.insert("message_sha256".into(), json!(digest));
    attributes.insert("message_size".into(), json!(bytes.len().to_string()));
    attributes.insert("message_id".into(), json!(message.message_id()));
    attributes.insert("message_id_normalized".into(), json!(message_id_normalized));
    attributes.insert("subject".into(), json!(message.subject()));
    attributes.insert("thread_name".into(), json!(message.thread_name()));
    attributes.insert("thread_id".into(), json!(state.thread_id));
    attributes.insert("from".into(), addresses_json(message.from()));
    attributes.insert("to".into(), addresses_json(message.to()));
    attributes.insert("cc".into(), addresses_json(message.cc()));
    attributes.insert("bcc".into(), addresses_json(message.bcc()));
    attributes.insert("reply_to".into(), addresses_json(message.reply_to()));
    attributes.insert("sender".into(), addresses_json(message.sender()));
    attributes.insert(
        "in_reply_to".into(),
        json!(
            message
                .in_reply_to()
                .as_text_list()
                .map(|items| items
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>())
                .unwrap_or_default()
        ),
    );
    attributes.insert(
        "references".into(),
        json!(
            message
                .references()
                .as_text_list()
                .map(|items| items
                    .iter()
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>())
                .unwrap_or_default()
        ),
    );
    attributes.insert(
        "date_raw".into(),
        json!(bounded(
            message.header_raw("Date"),
            emitter.config.max_text_chars
        )),
    );
    attributes.insert("date_normalized".into(), json!(timestamp));
    attributes.insert("account_id".into(), json!(state.account_id));
    attributes.insert("folder_id".into(), json!(state.folder_id));
    attributes.insert("folder_name".into(), json!(state.folder_name));
    attributes.insert("read".into(), json!(state.read));
    attributes.insert("flagged".into(), json!(state.flagged));
    attributes.insert("deleted".into(), json!(state.deleted));
    attributes.insert("draft".into(), json!(state.draft));
    attributes.insert("client_state".into(), Value::Object(state.raw_state));
    attributes.insert(
        "attachment_count".into(),
        json!(message.attachment_count().to_string()),
    );
    attributes.insert(
        "mime_part_count".into(),
        json!(message.parts.len().to_string()),
    );
    attributes.insert(
        "occurrence_count".into(),
        json!(occurrences.len().to_string()),
    );
    attributes.insert("evidence_occurrences".into(), json!(occurrences.iter().map(|item| json!({"locator":item.locator,"byteOffset":item.byte_offset.map(|value|value.to_string()),"byteLength":item.byte_length.map(|value|value.to_string()),"messageSha256":item.message_sha256.as_deref().unwrap_or(&digest)})).collect::<Vec<_>>()));
    add_bodies(&message, emitter, &mut attributes);

    let primary = occurrences.first().cloned().unwrap_or(Occurrence {
        locator: "message".into(),
        byte_offset: None,
        byte_length: None,
        message_sha256: Some(digest.clone()),
    });
    let mut message_provenance = provenance(emitter.input(), format, primary.locator.clone());
    message_provenance.byte_offset = primary.byte_offset.map(|value| value.to_string());
    message_provenance.byte_length = primary.byte_length.map(|value| value.to_string());
    emitter.artifact(Artifact {
        artifact_type: "email.message".into(),
        category: "communications".into(),
        timestamp,
        attributes,
        provenance: message_provenance.clone(),
        sensitivity: "sensitive".into(),
    })?;

    let mut seen_identities = HashSet::new();
    for address in all_addresses(&message) {
        let normalized = address.address.trim().to_ascii_lowercase();
        if !seen_identities.insert(normalized.clone()) {
            continue;
        }
        let identity_id = emitter.identity(
            context,
            state.account_id.as_deref(),
            &address.address,
            address.name.as_deref(),
            format,
            &primary.locator,
        )?;
        if !identity_id.is_empty() {
            emitter.relationship(
                context,
                "message_references_identity",
                &entity_id,
                &identity_id,
                format,
                &primary.locator,
            )?;
        }
    }
    if let Some(folder_id) = state.folder_id.as_deref() {
        emitter.relationship(
            context,
            "folder_contains_message",
            folder_id,
            &entity_id,
            format,
            &primary.locator,
        )?;
    }
    emitter.relationship(
        context,
        "message_observed_in_file",
        &entity_id,
        &source_file_entity_id,
        format,
        &primary.locator,
    )?;

    for (index, part) in message.attachments().enumerate() {
        let part_index = message
            .parts
            .iter()
            .position(|candidate| std::ptr::eq(candidate, part))
            .unwrap_or(index);
        let contents = part.contents();
        let attachment_id = stable_id(
            "email-attachment",
            &[
                &entity_id,
                &part_index.to_string(),
                part.attachment_name().unwrap_or(""),
                &sha256_hex(contents),
            ],
        );
        let mut attributes = base_attributes(context);
        attributes.insert("entity_id".into(), json!(attachment_id));
        attributes.insert("parent_message_id".into(), json!(entity_id));
        attributes.insert("name".into(), json!(part.attachment_name()));
        attributes.insert("content_type".into(), json!(mime_type(part)));
        attributes.insert("content_id".into(), json!(part.content_id()));
        attributes.insert("size".into(), json!(contents.len().to_string()));
        attributes.insert("sha256".into(), json!(sha256_hex(contents)));
        attributes.insert("mime_part_index".into(), json!(part_index.to_string()));
        attributes.insert("content_emitted".into(), json!(false));
        attributes.insert("is_nested_message".into(), json!(part.is_message()));
        emitter.artifact(Artifact {
            artifact_type: "email.attachment".into(),
            category: "communications".into(),
            timestamp: None,
            attributes,
            provenance: message_provenance.clone(),
            sensitivity: "sensitive".into(),
        })?;
        emitter.relationship(
            context,
            "message_has_attachment",
            &entity_id,
            &attachment_id,
            format,
            &primary.locator,
        )?;
    }
    Ok(entity_id)
}

#[derive(Debug)]
struct SimpleAddress {
    name: Option<String>,
    address: String,
}

fn all_addresses(message: &Message<'_>) -> Vec<SimpleAddress> {
    [
        message.from(),
        message.to(),
        message.cc(),
        message.bcc(),
        message.reply_to(),
        message.sender(),
    ]
    .into_iter()
    .flatten()
    .flat_map(address_items)
    .collect()
}

fn address_items(address: &Address<'_>) -> Vec<SimpleAddress> {
    match address {
        Address::List(items) => items
            .iter()
            .filter_map(|item| {
                item.address().map(|address| SimpleAddress {
                    name: item.name().map(ToOwned::to_owned),
                    address: address.to_owned(),
                })
            })
            .collect(),
        Address::Group(groups) => groups
            .iter()
            .flat_map(|group| {
                group.addresses.iter().filter_map(|item| {
                    item.address().map(|address| SimpleAddress {
                        name: item.name().map(ToOwned::to_owned),
                        address: address.to_owned(),
                    })
                })
            })
            .collect(),
    }
}

fn addresses_json(address: Option<&Address<'_>>) -> Value {
    Value::Array(address.map(address_items).unwrap_or_default().into_iter().map(|item| json!({"name":item.name,"address":item.address,"address_normalized":item.address.to_ascii_lowercase()})).collect())
}

fn add_bodies(message: &Message<'_>, emitter: &Emitter<'_>, attributes: &mut Map<String, Value>) {
    let texts = message
        .text_bodies()
        .filter_map(|part| part.text_contents())
        .collect::<Vec<_>>();
    let html = message
        .html_bodies()
        .filter_map(|part| part.text_contents())
        .collect::<Vec<_>>();
    let (text, text_chars, text_truncated, text_sha256) = body_summary(
        &texts,
        emitter.config.max_body_chars,
        emitter.config.include_bodies,
    );
    let (html, html_chars, html_truncated, html_sha256) = body_summary(
        &html,
        emitter.config.max_body_chars,
        emitter.config.include_bodies,
    );
    attributes.insert("body_text".into(), json!(text));
    attributes.insert("body_text_chars".into(), json!(text_chars.to_string()));
    attributes.insert("body_text_truncated".into(), json!(text_truncated));
    attributes.insert("body_text_sha256".into(), json!(text_sha256));
    attributes.insert("body_html".into(), json!(html));
    attributes.insert("body_html_chars".into(), json!(html_chars.to_string()));
    attributes.insert("body_html_truncated".into(), json!(html_truncated));
    attributes.insert("body_html_sha256".into(), json!(html_sha256));
    attributes.insert(
        "bodies_included".into(),
        json!(emitter.config.include_bodies),
    );
}

fn body_summary(
    parts: &[&str],
    limit: usize,
    include: bool,
) -> (Option<String>, usize, bool, Option<String>) {
    if parts.is_empty() {
        return (None, 0, false, None);
    }
    let joined = parts.join("\n\n--- MIME PART ---\n\n");
    let count = joined.chars().count();
    let digest = sha256_hex(joined.as_bytes());
    if !include {
        return (None, count, false, Some(digest));
    }
    let truncated = count > limit;
    (
        Some(joined.chars().take(limit).collect()),
        count,
        truncated,
        Some(digest),
    )
}

fn bounded(value: Option<&str>, limit: usize) -> Option<String> {
    value.map(|value| value.chars().take(limit).collect())
}

fn mime_type(part: &mail_parser::MessagePart<'_>) -> String {
    part.content_type()
        .map(|content_type| match content_type.c_subtype.as_deref() {
            Some(subtype) => format!("{}/{subtype}", content_type.c_type),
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

#[derive(Debug, Clone, Default)]
pub struct IndexedMessage {
    pub dedupe_key: String,
    pub message_id: Option<String>,
    pub subject: Option<String>,
    pub timestamp: Option<String>,
    pub timestamp_evidence: Option<Value>,
    pub sender: Option<String>,
    pub recipients: Vec<String>,
    pub size: Option<String>,
    pub state: MessageState,
    pub occurrence_locators: Vec<String>,
    pub source_attributes: Map<String, Value>,
}

pub fn emit_indexed_message(
    indexed: IndexedMessage,
    context: &MailContext,
    format: &str,
    emitter: &mut Emitter<'_>,
) -> Result<String, PluginError> {
    let entity_id = stable_id("email-message", &[&indexed.dedupe_key]);
    let first_locator = indexed
        .occurrence_locators
        .first()
        .cloned()
        .unwrap_or_else(|| "indexed-message".into());
    let source_path = crate::model::source_path(emitter.input());
    let source_file_entity_id = stable_id("evidence-file", &[&source_path]);
    let occurrence_id = stable_id(
        "email-occurrence",
        &[&entity_id, &source_path, &first_locator],
    );
    let mut attributes = base_attributes(context);
    attributes.insert("entity_id".into(), json!(entity_id));
    attributes.insert("occurrence_id".into(), json!(occurrence_id));
    attributes.insert("source_file_entity_id".into(), json!(source_file_entity_id));
    attributes.insert("source_object_id".into(), json!(emitter.input().object_id));
    attributes.insert("dedupe_key".into(), json!(indexed.dedupe_key));
    attributes.insert("message_id".into(), json!(indexed.message_id));
    attributes.insert("subject".into(), json!(indexed.subject));
    attributes.insert("date_normalized".into(), json!(indexed.timestamp));
    attributes.insert(
        "timestamp_evidence".into(),
        json!(indexed.timestamp_evidence),
    );
    attributes.insert("from".into(), json!(indexed.sender.as_ref().map(|address| vec![json!({"name":Value::Null,"address":address,"address_normalized":address.to_ascii_lowercase()})]).unwrap_or_default()));
    attributes.insert("to".into(), json!(indexed.recipients.iter().map(|address| json!({"name":Value::Null,"address":address,"address_normalized":address.to_ascii_lowercase()})).collect::<Vec<_>>()));
    attributes.insert("message_size".into(), json!(indexed.size));
    attributes.insert("account_id".into(), json!(indexed.state.account_id));
    attributes.insert("folder_id".into(), json!(indexed.state.folder_id));
    attributes.insert("folder_name".into(), json!(indexed.state.folder_name));
    attributes.insert("thread_id".into(), json!(indexed.state.thread_id));
    attributes.insert("read".into(), json!(indexed.state.read));
    attributes.insert("flagged".into(), json!(indexed.state.flagged));
    attributes.insert("deleted".into(), json!(indexed.state.deleted));
    attributes.insert("draft".into(), json!(indexed.state.draft));
    attributes.insert(
        "client_state".into(),
        Value::Object(indexed.state.raw_state),
    );
    attributes.insert(
        "occurrence_count".into(),
        json!(indexed.occurrence_locators.len().to_string()),
    );
    attributes.insert(
        "evidence_occurrences".into(),
        json!(indexed.occurrence_locators),
    );
    attributes.insert("index_metadata_only".into(), json!(true));
    attributes.insert(
        "source_attributes".into(),
        Value::Object(indexed.source_attributes),
    );
    emitter.artifact(Artifact {
        artifact_type: "email.message".into(),
        category: "communications".into(),
        timestamp: indexed.timestamp,
        attributes,
        provenance: provenance(emitter.input(), format, &first_locator),
        sensitivity: "sensitive".into(),
    })?;
    for address in indexed
        .sender
        .into_iter()
        .chain(indexed.recipients.into_iter())
    {
        let identity_id = emitter.identity(
            context,
            indexed.state.account_id.as_deref(),
            &address,
            None,
            format,
            &first_locator,
        )?;
        if !identity_id.is_empty() {
            emitter.relationship(
                context,
                "message_references_identity",
                &entity_id,
                &identity_id,
                format,
                &first_locator,
            )?;
        }
    }
    if let Some(folder_id) = indexed.state.folder_id.as_deref() {
        emitter.relationship(
            context,
            "folder_contains_message",
            folder_id,
            &entity_id,
            format,
            &first_locator,
        )?;
    }
    emitter.relationship(
        context,
        "message_observed_in_file",
        &entity_id,
        &source_file_entity_id,
        format,
        &first_locator,
    )?;
    Ok(entity_id)
}
