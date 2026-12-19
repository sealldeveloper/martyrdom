use serde_json::{Map, Value, json};

use crate::model::{APP_NAME, HARD_MAX_BODY_HTML_BYTES, HARD_MAX_BODY_TEXT_BYTES};

#[derive(Debug, Clone)]
pub struct ExtractedRecord {
    pub artifact_type: &'static str,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub dedup_key: String,
    pub sub_locator: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct RecordContext<'a> {
    pub store_hint: Option<&'a str>,
    pub tombstoned: bool,
    pub tombstone_sequence: Option<u64>,
    pub key_sha256: &'a str,
}

/// Extract normalized Teams v2 chat records (`chat.message`, `chat.conversation`,
/// `chat.contact`, `chat.call`, `chat.attachment`) from a decoded JSON or V8 value.
pub fn extract_records(value: &Value, ctx: RecordContext<'_>) -> Vec<ExtractedRecord> {
    let mut out = Vec::new();
    collect_value(value, None, ctx, 0, &mut out);
    out
}

fn collect_value(
    value: &Value,
    parent_conversation_id: Option<&str>,
    ctx: RecordContext<'_>,
    depth: usize,
    out: &mut Vec<ExtractedRecord>,
) {
    if depth > 4 {
        return;
    }
    match value {
        Value::Array(items) => {
            for item in items.iter().take(4_096) {
                collect_value(item, parent_conversation_id, ctx, depth + 1, out);
            }
        }
        Value::Object(map) => {
            // Handle Teams v2 `replychain` containers holding `messageMap` or `messages`.
            let conv_id = first_str(map, &["conversationId", "conversationid", "id"])
                .or(parent_conversation_id);
            if let Some(message_map) = map.get("messageMap").and_then(Value::as_object) {
                let chain_conv = first_str(map, &["conversationId", "conversationid"])
                    .or(parent_conversation_id);
                for (msg_key, msg_val) in message_map.iter().take(4_096) {
                    if let Some(msg_obj) = msg_val.as_object() {
                        extract_message_or_call(
                            msg_obj,
                            Some(msg_key.as_str()),
                            chain_conv,
                            ctx,
                            out,
                        );
                    }
                }
                return;
            }
            if let Some(messages_val) = map.get("messages") {
                let chain_conv = first_str(map, &["conversationId", "conversationid"])
                    .or(parent_conversation_id);
                match messages_val {
                    Value::Array(items) => {
                        for item in items.iter().take(4_096) {
                            if let Some(msg_obj) = item.as_object() {
                                extract_message_or_call(msg_obj, None, chain_conv, ctx, out);
                            }
                        }
                        // Also check if the parent itself is a conversation record.
                        if is_conversation_object(map, ctx.store_hint) {
                            extract_conversation(map, ctx, out);
                        }
                        return;
                    }
                    Value::Object(msg_map) => {
                        for (msg_key, msg_val) in msg_map.iter().take(4_096) {
                            if let Some(msg_obj) = msg_val.as_object() {
                                extract_message_or_call(
                                    msg_obj,
                                    Some(msg_key.as_str()),
                                    chain_conv,
                                    ctx,
                                    out,
                                );
                            }
                        }
                        return;
                    }
                    _ => {}
                }
            }

            // Classify single object by priority:
            // 1. Call log or Event/Call message
            if is_call_object(map, ctx.store_hint) {
                extract_call(map, parent_conversation_id, ctx, out);
                return;
            }

            // 2. Message
            if is_message_object(map, ctx.store_hint) {
                extract_message_or_call(map, None, conv_id, ctx, out);
                return;
            }

            // 3. Conversation / Thread
            if is_conversation_object(map, ctx.store_hint) {
                extract_conversation(map, ctx, out);
                return;
            }

            // 4. Contact / People
            if is_contact_object(map, ctx.store_hint) {
                extract_contact(map, ctx, out);
                return;
            }

            // 5. Standalone attachment
            if is_attachment_object(map) {
                if let Some(att) = build_attachment(map, None, parent_conversation_id, None, None, None, ctx, 0) {
                    out.push(att);
                }
            }
        }
        _ => {}
    }
}

fn is_call_object(map: &Map<String, Value>, store_hint: Option<&str>) -> bool {
    if let Some(mtype) = first_str(map, &["messagetype", "messageType"])
        && mtype.eq_ignore_ascii_case("Event/Call")
    {
        return true;
    }
    if map.contains_key("callId") || map.contains_key("callDirection") || map.contains_key("callState") {
        return true;
    }
    if store_hint.is_some_and(|s| s.eq_ignore_ascii_case("calls") || s.eq_ignore_ascii_case("calllog"))
        && (map.contains_key("duration") || map.contains_key("startTime") || map.contains_key("participants"))
    {
        return true;
    }
    false
}

fn is_message_object(map: &Map<String, Value>, store_hint: Option<&str>) -> bool {
    if is_call_object(map, store_hint) {
        return false;
    }
    let has_msg_fields = map.contains_key("composetime")
        || map.contains_key("originalarrivaltime")
        || map.contains_key("imdisplayname")
        || map.contains_key("messagetype")
        || map.contains_key("messageType")
        || ((map.contains_key("content") || map.contains_key("body"))
            && (map.contains_key("id")
                || map.contains_key("from")
                || map.contains_key("creator")
                || map.contains_key("conversationId")
                || map.contains_key("conversationid")))
        || ((map.contains_key("isDeleted") || map.contains_key("deletetime"))
            && (map.contains_key("id")
                || map.contains_key("conversationId")
                || map.contains_key("conversationid")));
    if has_msg_fields {
        return true;
    }
    if store_hint.is_some_and(|s| {
        s.eq_ignore_ascii_case("replychain")
            || s.eq_ignore_ascii_case("replychains")
            || s.eq_ignore_ascii_case("messages")
    }) && map.contains_key("id")
    {
        return true;
    }
    false
}

fn is_conversation_object(map: &Map<String, Value>, store_hint: Option<&str>) -> bool {
    if map.contains_key("threadProperties") {
        return true;
    }
    if map.contains_key("id") && map.contains_key("lastMessageTime") {
        return true;
    }
    if map.contains_key("id")
        && map.contains_key("members")
        && (map.contains_key("type") || map.contains_key("topic"))
    {
        return true;
    }
    if store_hint.is_some_and(|s| s.eq_ignore_ascii_case("conversations"))
        && map.contains_key("id")
    {
        return true;
    }
    false
}

fn is_contact_object(map: &Map<String, Value>, store_hint: Option<&str>) -> bool {
    if map.contains_key("mri")
        && (map.contains_key("displayName")
            || map.contains_key("email")
            || map.contains_key("userPrincipalName")
            || map.contains_key("jobTitle")
            || map.contains_key("tenantId"))
    {
        return true;
    }
    if map.contains_key("userPrincipalName")
        && (map.contains_key("displayName")
            || map.contains_key("jobTitle")
            || map.contains_key("tenantId")
            || map.contains_key("email"))
    {
        return true;
    }
    if store_hint.is_some_and(|s| {
        s.eq_ignore_ascii_case("people") || s.eq_ignore_ascii_case("users")
    }) && (map.contains_key("mri")
        || map.contains_key("email")
        || map.contains_key("userPrincipalName")
        || map.contains_key("displayName"))
    {
        return true;
    }
    false
}

fn is_attachment_object(map: &Map<String, Value>) -> bool {
    map.contains_key("fileName")
        && (map.contains_key("objectUrl")
            || map.contains_key("itemId")
            || map.contains_key("fileType")
            || map.contains_key("fileSize"))
}

fn extract_message_or_call(
    map: &Map<String, Value>,
    fallback_id: Option<&str>,
    parent_conversation_id: Option<&str>,
    ctx: RecordContext<'_>,
    out: &mut Vec<ExtractedRecord>,
) {
    if is_call_object(map, ctx.store_hint) {
        extract_call(map, parent_conversation_id, ctx, out);
        return;
    }

    let message_id = first_scalar(map, &["id", "clientmessageid", "clientMessageId"])
        .or_else(|| fallback_id.map(str::to_owned))
        .unwrap_or_else(|| format!("key:{}", &ctx.key_sha256[..16]));

    let conversation_id = first_scalar(map, &["conversationId", "conversationid"])
        .or_else(|| parent_conversation_id.map(str::to_owned));

    let sender_id = first_scalar(map, &["from", "creator", "fromMri", "senderId"]);
    let sender_name = first_scalar(
        map,
        &["imdisplayname", "displayName", "fromDisplayName", "senderName"],
    );
    let message_type = first_scalar(map, &["messagetype", "messageType"]);

    let props = map.get("properties").and_then(Value::as_object);

    // Timestamps: compose/arrival, edit, delete
    let compose_ts = map
        .get("composetime")
        .or_else(|| map.get("composeTime"))
        .and_then(normalize_timestamp);
    let arrival_ts = map
        .get("originalarrivaltime")
        .or_else(|| map.get("originalArrivalTime"))
        .or_else(|| map.get("createdDateTime"))
        .and_then(normalize_timestamp);
    let edit_ts = map
        .get("edittime")
        .or_else(|| map.get("editTime"))
        .or_else(|| props.and_then(|p| p.get("edittime").or_else(|| p.get("editTime"))))
        .and_then(normalize_timestamp);
    let delete_ts = map
        .get("deletetime")
        .or_else(|| map.get("deleteTime"))
        .or_else(|| props.and_then(|p| p.get("deletetime").or_else(|| p.get("deleteTime"))))
        .and_then(normalize_timestamp);

    let is_deleted_flag = map
        .get("isDeleted")
        .or_else(|| map.get("isdeleted"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || props
            .and_then(|p| p.get("isDeleted").or_else(|| p.get("isdeleted")))
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || delete_ts.is_some();

    let primary_ts = compose_ts
        .as_ref()
        .or(arrival_ts.as_ref())
        .or(delete_ts.as_ref())
        .map(|(norm, _)| norm.clone());
    let primary_raw = compose_ts
        .as_ref()
        .or(arrival_ts.as_ref())
        .map(|(_, raw)| raw.clone());

    // Body content: string or nested `{ "content": "..." }`
    let raw_content = extract_body_string(map);
    let (body_text, had_html) = sanitize_html_to_text(&raw_content);
    let (bounded_text, text_truncated) = truncate_utf8(&body_text, HARD_MAX_BODY_TEXT_BYTES);

    // Reactions (`properties.emotions` or `emotions`)
    let reactions_raw = props
        .and_then(|p| p.get("emotions"))
        .or_else(|| map.get("emotions"));
    let (reactions, reaction_count) = extract_reactions(reactions_raw);

    // Attachments (`properties.files` or `files` or `attachments`)
    let files_raw = props
        .and_then(|p| p.get("files"))
        .or_else(|| map.get("files"))
        .or_else(|| map.get("attachments"));
    let files_list = parse_json_array_or_string(files_raw);

    let mut attrs = base_attributes();
    attrs.insert("message_id".into(), Value::String(message_id.clone()));
    if let Some(ref cid) = conversation_id {
        attrs.insert("conversation_id".into(), Value::String(cid.clone()));
    }
    if let Some(ref sid) = sender_id {
        attrs.insert("sender_id".into(), Value::String(sid.clone()));
    }
    if let Some(ref sname) = sender_name {
        attrs.insert("sender_name".into(), Value::String(sname.clone()));
    }
    attrs.insert("body_text".into(), Value::String(bounded_text));
    if text_truncated {
        attrs.insert("body_text_truncated".into(), Value::Bool(true));
    }
    if had_html {
        attrs.insert("content_format".into(), Value::String("html".into()));
        let (bounded_html, html_truncated) = truncate_utf8(&raw_content, HARD_MAX_BODY_HTML_BYTES);
        attrs.insert("body_html".into(), Value::String(bounded_html));
        if html_truncated {
            attrs.insert("body_html_truncated".into(), Value::Bool(true));
        }
    } else {
        attrs.insert("content_format".into(), Value::String("plain_text".into()));
    }
    if let Some(ref mtype) = message_type {
        attrs.insert("message_type".into(), Value::String(mtype.clone()));
    }
    if let Some(raw) = primary_raw {
        attrs.insert("timestamp_raw".into(), Value::String(raw));
    }
    if let Some((norm, _)) = compose_ts {
        attrs.insert("composed_at".into(), Value::String(norm));
    }
    if let Some((norm, _)) = arrival_ts {
        attrs.insert("arrival_at".into(), Value::String(norm));
    }
    if let Some((norm, _)) = edit_ts {
        attrs.insert("edited_at".into(), Value::String(norm));
    }

    let deleted = is_deleted_flag || ctx.tombstoned;
    attrs.insert("deleted".into(), Value::Bool(deleted));
    if deleted {
        let source = match (is_deleted_flag, ctx.tombstoned) {
            (true, true) => "both",
            (true, false) => "teams_metadata",
            (false, true) => "leveldb_tombstone",
            (false, false) => unreachable!(),
        };
        attrs.insert("deletion_source".into(), Value::String(source.into()));
    }
    if let Some((norm, _)) = delete_ts {
        attrs.insert("deleted_at".into(), Value::String(norm));
    }
    if let Some(tomb_seq) = ctx.tombstone_sequence {
        attrs.insert("tombstone_sequence".into(), json!(tomb_seq));
    }

    if let Some(root_id) = first_scalar(map, &["rootMessageId", "replyToId", "parentMessageId"]) {
        attrs.insert("reply_to_message_id".into(), Value::String(root_id));
    }

    if !reactions.is_empty() {
        attrs.insert("reactions".into(), Value::Array(reactions));
        attrs.insert("reaction_count".into(), json!(reaction_count));
    }

    let mut emitted_attachments = 0u64;
    for (idx, file_val) in files_list.iter().enumerate().take(256) {
        if let Some(file_obj) = file_val.as_object()
            && let Some(att) = build_attachment(
                file_obj,
                Some(&message_id),
                conversation_id.as_deref(),
                sender_id.as_deref(),
                sender_name.as_deref(),
                primary_ts.as_deref(),
                ctx,
                idx,
            )
        {
            emitted_attachments += 1;
            out.push(att);
        }
    }
    if emitted_attachments > 0 {
        attrs.insert("attachment_count".into(), json!(emitted_attachments));
    }

    let dedup_key = format!(
        "msg:{}:{}",
        conversation_id.as_deref().unwrap_or(""),
        message_id
    );
    out.push(ExtractedRecord {
        artifact_type: "chat.message",
        timestamp: primary_ts,
        attributes: attrs,
        dedup_key,
        sub_locator: fallback_id.map(|k| format!("messageMap.{k}")),
    });
}

fn extract_conversation(
    map: &Map<String, Value>,
    ctx: RecordContext<'_>,
    out: &mut Vec<ExtractedRecord>,
) {
    let conversation_id = first_scalar(map, &["id", "conversationId", "conversationid"])
        .unwrap_or_else(|| format!("key:{}", &ctx.key_sha256[..16]));
    let thread_props = map.get("threadProperties").and_then(Value::as_object);
    let props = map.get("properties").and_then(Value::as_object);

    let topic = thread_props
        .and_then(|tp| first_scalar(tp, &["topic", "displayName"]))
        .or_else(|| first_scalar(map, &["topic", "displayName"]));
    let conv_type = first_scalar(map, &["type", "conversationType"])
        .or_else(|| thread_props.and_then(|tp| first_scalar(tp, &["threadType", "productThreadType"])));

    let last_msg_ts = map
        .get("lastMessageTime")
        .or_else(|| {
            map.get("lastMessage")
                .and_then(Value::as_object)
                .and_then(|lm| lm.get("composetime").or_else(|| lm.get("originalarrivaltime")))
        })
        .or_else(|| props.and_then(|p| p.get("lastimreceivedtime")))
        .and_then(normalize_timestamp);

    let members = extract_members(map.get("members"));

    let mut attrs = base_attributes();
    attrs.insert(
        "conversation_id".into(),
        Value::String(conversation_id.clone()),
    );
    if let Some(topic) = topic {
        attrs.insert("topic".into(), Value::String(topic));
    }
    if let Some(conv_type) = conv_type {
        attrs.insert("conversation_type".into(), Value::String(conv_type));
    }
    if !members.is_empty() {
        attrs.insert("member_count".into(), json!(members.len()));
        attrs.insert("members".into(), Value::Array(members));
    }
    if let Some((ref norm, ref raw)) = last_msg_ts {
        attrs.insert("last_message_time".into(), Value::String(norm.clone()));
        attrs.insert("last_message_time_raw".into(), Value::String(raw.clone()));
    }
    if ctx.tombstoned {
        attrs.insert("deleted".into(), Value::Bool(true));
        attrs.insert(
            "deletion_source".into(),
            Value::String("leveldb_tombstone".into()),
        );
        if let Some(seq) = ctx.tombstone_sequence {
            attrs.insert("tombstone_sequence".into(), json!(seq));
        }
    }

    out.push(ExtractedRecord {
        artifact_type: "chat.conversation",
        timestamp: last_msg_ts.map(|(norm, _)| norm),
        attributes: attrs,
        dedup_key: format!("conv:{conversation_id}"),
        sub_locator: None,
    });
}

fn extract_contact(
    map: &Map<String, Value>,
    ctx: RecordContext<'_>,
    out: &mut Vec<ExtractedRecord>,
) {
    let mri = first_scalar(map, &["mri"]);
    let email = first_scalar(map, &["email", "mail"]);
    let upn = first_scalar(map, &["userPrincipalName", "upn"]);
    let display_name = first_scalar(map, &["displayName", "name", "imdisplayname"]);
    let job_title = first_scalar(map, &["jobTitle", "title"]);
    let tenant_id = first_scalar(map, &["tenantId", "tenant"]);
    let department = first_scalar(map, &["department"]);

    let contact_id = mri
        .clone()
        .or_else(|| first_scalar(map, &["objectId", "id"]))
        .or_else(|| upn.clone())
        .or_else(|| email.clone())
        .unwrap_or_else(|| format!("key:{}", &ctx.key_sha256[..16]));

    let mut attrs = base_attributes();
    attrs.insert("contact_id".into(), Value::String(contact_id.clone()));
    if let Some(v) = mri {
        attrs.insert("mri".into(), Value::String(v));
    }
    if let Some(v) = display_name {
        attrs.insert("display_name".into(), Value::String(v));
    }
    if let Some(v) = email.or_else(|| upn.clone()) {
        attrs.insert("email".into(), Value::String(v));
    }
    if let Some(v) = upn {
        attrs.insert("user_principal_name".into(), Value::String(v));
    }
    if let Some(v) = job_title {
        attrs.insert("job_title".into(), Value::String(v));
    }
    if let Some(v) = tenant_id {
        attrs.insert("tenant_id".into(), Value::String(v));
    }
    if let Some(v) = department {
        attrs.insert("department".into(), Value::String(v));
    }
    if ctx.tombstoned {
        attrs.insert("deleted".into(), Value::Bool(true));
        attrs.insert(
            "deletion_source".into(),
            Value::String("leveldb_tombstone".into()),
        );
    }

    out.push(ExtractedRecord {
        artifact_type: "chat.contact",
        timestamp: None,
        attributes: attrs,
        dedup_key: format!("contact:{contact_id}"),
        sub_locator: None,
    });
}

fn extract_call(
    map: &Map<String, Value>,
    parent_conversation_id: Option<&str>,
    ctx: RecordContext<'_>,
    out: &mut Vec<ExtractedRecord>,
) {
    let props = map.get("properties").and_then(Value::as_object);
    let raw_content = extract_body_string(map);
    let xml_call = parse_event_call_xml(&raw_content);

    let call_id = first_scalar(map, &["callId", "call_id"])
        .or_else(|| props.and_then(|p| first_scalar(p, &["callId"])))
        .or(xml_call.call_id)
        .or_else(|| first_scalar(map, &["id"]))
        .unwrap_or_else(|| format!("key:{}", &ctx.key_sha256[..16]));

    let conversation_id = first_scalar(map, &["conversationId", "conversationid"])
        .or_else(|| parent_conversation_id.map(str::to_owned));
    let message_id = first_scalar(map, &["id"]).filter(|id| id != &call_id);

    let call_direction = first_scalar(map, &["callDirection", "direction"])
        .or_else(|| props.and_then(|p| first_scalar(p, &["callDirection", "direction"])));
    let call_state = first_scalar(map, &["callState", "state"])
        .or_else(|| props.and_then(|p| first_scalar(p, &["callState", "state"])))
        .or(xml_call.call_state);

    let duration = map
        .get("duration")
        .or_else(|| props.and_then(|p| p.get("duration")))
        .and_then(parse_duration_seconds)
        .or(xml_call.duration_seconds);

    let mut participants = extract_participants(map.get("participants"));
    if participants.is_empty() && !xml_call.participants.is_empty() {
        participants = xml_call.participants;
    }

    let start_ts = map
        .get("startTime")
        .or_else(|| map.get("composetime"))
        .or_else(|| map.get("originalarrivaltime"))
        .or_else(|| props.and_then(|p| p.get("startTime")))
        .and_then(normalize_timestamp);
    let end_ts = map
        .get("endTime")
        .or_else(|| props.and_then(|p| p.get("endTime")))
        .and_then(normalize_timestamp);

    let mut attrs = base_attributes();
    attrs.insert("call_id".into(), Value::String(call_id.clone()));
    if let Some(ref cid) = conversation_id {
        attrs.insert("conversation_id".into(), Value::String(cid.clone()));
    }
    if let Some(ref mid) = message_id {
        attrs.insert("message_id".into(), Value::String(mid.clone()));
    }
    if let Some(dir) = call_direction {
        attrs.insert("call_direction".into(), Value::String(dir));
    }
    if let Some(state) = call_state {
        attrs.insert("call_state".into(), Value::String(state));
    }
    if let Some(dur) = duration {
        attrs.insert("duration_seconds".into(), json!(dur));
    }
    if !participants.is_empty() {
        attrs.insert("participant_count".into(), json!(participants.len()));
        attrs.insert("participants".into(), Value::Array(participants));
    }
    if let Some((ref norm, ref raw)) = start_ts {
        attrs.insert("start_time".into(), Value::String(norm.clone()));
        attrs.insert("start_time_raw".into(), Value::String(raw.clone()));
    }
    if let Some((ref norm, _)) = end_ts {
        attrs.insert("end_time".into(), Value::String(norm.clone()));
    }
    if let Some(mtype) = first_scalar(map, &["messagetype", "messageType"]) {
        attrs.insert("message_type".into(), Value::String(mtype));
    }
    if ctx.tombstoned {
        attrs.insert("deleted".into(), Value::Bool(true));
        attrs.insert(
            "deletion_source".into(),
            Value::String("leveldb_tombstone".into()),
        );
    }

    out.push(ExtractedRecord {
        artifact_type: "chat.call",
        timestamp: start_ts.map(|(norm, _)| norm),
        attributes: attrs,
        dedup_key: format!("call:{call_id}"),
        sub_locator: None,
    });
}

#[allow(clippy::too_many_arguments)]
fn build_attachment(
    file_obj: &Map<String, Value>,
    message_id: Option<&str>,
    conversation_id: Option<&str>,
    sender_id: Option<&str>,
    sender_name: Option<&str>,
    timestamp: Option<&str>,
    ctx: RecordContext<'_>,
    index: usize,
) -> Option<ExtractedRecord> {
    let file_name = first_scalar(file_obj, &["fileName", "title", "name"]);
    let file_type = first_scalar(file_obj, &["fileType", "type", "contentType"]);
    let item_id = first_scalar(file_obj, &["itemId", "id", "itemid"]);
    let file_size = file_obj
        .get("fileSize")
        .or_else(|| file_obj.get("size"))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        });
    let raw_url = first_scalar(file_obj, &["objectUrl", "fileUrl", "contentUrl", "url"]);

    if file_name.is_none() && item_id.is_none() && raw_url.is_none() {
        return None;
    }

    let mut attrs = base_attributes();
    if let Some(ref mid) = message_id {
        attrs.insert("message_id".into(), Value::String((*mid).to_owned()));
    }
    if let Some(ref cid) = conversation_id {
        attrs.insert("conversation_id".into(), Value::String((*cid).to_owned()));
    }
    if let Some(ref sid) = sender_id {
        attrs.insert("sender_id".into(), Value::String((*sid).to_owned()));
    }
    if let Some(ref sname) = sender_name {
        attrs.insert("sender_name".into(), Value::String((*sname).to_owned()));
    }
    if let Some(ref name) = file_name {
        attrs.insert("file_name".into(), Value::String(name.clone()));
    }
    if let Some(ref ftype) = file_type {
        attrs.insert("file_type".into(), Value::String(ftype.clone()));
    }
    if let Some(ref iid) = item_id {
        attrs.insert("item_id".into(), Value::String(iid.clone()));
    }
    if let Some(size) = file_size {
        attrs.insert("file_size".into(), json!(size));
    }
    if let Some(ref url) = raw_url {
        if let Some(safe) = sanitize_url(url) {
            attrs.insert("object_url".into(), Value::String(safe));
        } else {
            attrs.insert("object_url_omitted".into(), Value::Bool(true));
        }
    }
    attrs.insert("recovered".into(), Value::Bool(false));
    if ctx.tombstoned {
        attrs.insert("deleted".into(), Value::Bool(true));
    }

    let dedup_id = item_id
        .as_deref()
        .or(file_name.as_deref())
        .unwrap_or("unnamed");
    let dedup_key = format!(
        "att:{}:{}:{index}",
        message_id.unwrap_or(&ctx.key_sha256[..16]),
        dedup_id
    );
    Some(ExtractedRecord {
        artifact_type: "chat.attachment",
        timestamp: timestamp.map(str::to_owned),
        attributes: attrs,
        dedup_key,
        sub_locator: Some(format!("properties.files[{index}]")),
    })
}

fn base_attributes() -> Map<String, Value> {
    let mut attrs = Map::new();
    attrs.insert("schema_version".into(), Value::String("1".into()));
    attrs.insert("app".into(), Value::String(APP_NAME.into()));
    attrs
}

fn first_str<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = map.get(*key).and_then(Value::as_str)
            && !s.is_empty()
        {
            return Some(s);
        }
    }
    None
}

fn first_scalar(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = map.get(*key) {
            match val {
                Value::String(s) if !s.is_empty() => return Some(s.clone()),
                Value::Number(n) => return Some(n.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn extract_body_string(map: &Map<String, Value>) -> String {
    if let Some(s) = map.get("content").and_then(Value::as_str) {
        return s.to_owned();
    }
    if let Some(body) = map.get("body") {
        if let Some(s) = body.as_str() {
            return s.to_owned();
        }
        if let Some(s) = body.get("content").and_then(Value::as_str) {
            return s.to_owned();
        }
    }
    String::new()
}

fn parse_json_array_or_string(value: Option<&Value>) -> Vec<Value> {
    let Some(val) = value else {
        return Vec::new();
    };
    match val {
        Value::Array(items) => items.clone(),
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.starts_with('[')
                && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed)
            {
                return items;
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn extract_reactions(value: Option<&Value>) -> (Vec<Value>, u64) {
    let raw_items = parse_json_array_or_string(value);
    let mut normalized = Vec::new();
    let mut total_count = 0_u64;
    for item in raw_items.iter().take(128) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(key) = first_scalar(obj, &["key", "reactionType", "emoji"]) else {
            continue;
        };
        let mut users_out = Vec::new();
        if let Some(users) = obj.get("users").and_then(Value::as_array) {
            for user in users.iter().take(256) {
                if let Some(uobj) = user.as_object() {
                    let mut u = Map::new();
                    if let Some(mri) = first_scalar(uobj, &["mri", "id", "userId"]) {
                        u.insert("mri".into(), Value::String(mri));
                    }
                    if let Some((ts, _)) = uobj.get("time").and_then(normalize_timestamp) {
                        u.insert("timestamp".into(), Value::String(ts));
                    }
                    if !u.is_empty() {
                        users_out.push(Value::Object(u));
                    }
                } else if let Some(s) = user.as_str() {
                    users_out.push(Value::String(s.to_owned()));
                }
            }
        }
        let count = obj
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(users_out.len() as u64);
        total_count = total_count.saturating_add(count);
        let mut entry = Map::new();
        entry.insert("key".into(), Value::String(key));
        entry.insert("count".into(), json!(count));
        if !users_out.is_empty() {
            entry.insert("users".into(), Value::Array(users_out));
        }
        normalized.push(Value::Object(entry));
    }
    (normalized, total_count)
}

fn extract_members(value: Option<&Value>) -> Vec<Value> {
    let Some(val) = value else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match val {
        Value::Array(items) => {
            for item in items.iter().take(512) {
                match item {
                    Value::String(s) if !s.is_empty() => out.push(Value::String(s.clone())),
                    Value::Object(obj) => {
                        let mut m = Map::new();
                        if let Some(id) = first_scalar(obj, &["mri", "id", "userId"]) {
                            m.insert("id".into(), Value::String(id));
                        }
                        if let Some(name) =
                            first_scalar(obj, &["displayName", "friendlyName", "name"])
                        {
                            m.insert("display_name".into(), Value::String(name));
                        }
                        if let Some(role) = first_scalar(obj, &["role"]) {
                            m.insert("role".into(), Value::String(role));
                        }
                        if !m.is_empty() {
                            out.push(Value::Object(m));
                        }
                    }
                    _ => {}
                }
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter().take(512) {
                let mut m = Map::new();
                m.insert("id".into(), Value::String(k.clone()));
                if let Some(obj) = v.as_object() {
                    if let Some(name) =
                        first_scalar(obj, &["displayName", "friendlyName", "name"])
                    {
                        m.insert("display_name".into(), Value::String(name));
                    }
                    if let Some(role) = first_scalar(obj, &["role"]) {
                        m.insert("role".into(), Value::String(role));
                    }
                }
                out.push(Value::Object(m));
            }
        }
        _ => {}
    }
    out
}

fn extract_participants(value: Option<&Value>) -> Vec<Value> {
    extract_members(value)
}

fn parse_duration_seconds(val: &Value) -> Option<u64> {
    match val {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f.round() as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

#[derive(Default)]
struct ParsedCallXml {
    call_id: Option<String>,
    call_state: Option<String>,
    duration_seconds: Option<u64>,
    participants: Vec<Value>,
}

/// Parse Teams `Event/Call` XML `<partlist type="..." callId="..."><part identity="..."><name>...</name><duration>...</duration></part></partlist>`.
fn parse_event_call_xml(content: &str) -> ParsedCallXml {
    let mut parsed = ParsedCallXml::default();
    if !content.contains("<partlist") {
        return parsed;
    }
    if let Some(start) = content.find("<partlist")
        && let Some(end) = content[start..].find('>')
    {
        let tag = &content[start..start + end];
        parsed.call_id = extract_xml_attr(tag, "callId")
            .or_else(|| extract_xml_attr(tag, "callid"));
        parsed.call_state = extract_xml_attr(tag, "type");
    }
    let mut cursor = 0usize;
    while let Some(rel) = content[cursor..].find("<part ") {
        let part_start = cursor + rel;
        let Some(tag_end_rel) = content[part_start..].find('>') else {
            break;
        };
        let open_tag = &content[part_start..part_start + tag_end_rel];
        let body_start = part_start + tag_end_rel + 1;
        let part_end = content[body_start..]
            .find("</part>")
            .map(|r| body_start + r)
            .unwrap_or(content.len());
        let part_body = &content[body_start..part_end];

        let mut p = Map::new();
        if let Some(identity) = extract_xml_attr(open_tag, "identity") {
            p.insert("id".into(), Value::String(identity));
        }
        if let Some(name) = extract_xml_element_text(part_body, "name") {
            p.insert("display_name".into(), Value::String(name));
        }
        if let Some(dur_str) = extract_xml_element_text(part_body, "duration")
            && let Ok(dur) = dur_str.trim().parse::<u64>()
        {
            p.insert("duration_seconds".into(), json!(dur));
            parsed.duration_seconds = Some(parsed.duration_seconds.unwrap_or(0).max(dur));
        }
        if !p.is_empty() {
            parsed.participants.push(Value::Object(p));
        }
        cursor = (part_end + 7).min(content.len());
        if parsed.participants.len() >= 256 {
            break;
        }
    }
    parsed
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')? + start;
    let val = decode_html_entities(&tag[start..end]);
    (!val.is_empty()).then_some(val)
}

fn extract_xml_element_text(body: &str, elem: &str) -> Option<String> {
    let open = format!("<{elem}>");
    let close = format!("</{elem}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    let val = decode_html_entities(body[start..end].trim());
    (!val.is_empty()).then_some(val)
}

/// Sanitize and strip HTML markup into clean plain text, dropping `<script>` and `<style>` contents.
pub fn sanitize_html_to_text(raw: &str) -> (String, bool) {
    if !raw.contains('<') && !raw.contains('&') {
        return (raw.trim().to_owned(), false);
    }

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut had_html = false;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some(close_rel) = raw[i..].find('>') {
                let tag_inner = &raw[i + 1..i + close_rel];
                let trimmed = tag_inner.trim();
                let is_tag_like = trimmed
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'/' || b == b'!');
                if is_tag_like {
                    had_html = true;
                    let lower_name = extract_tag_name(trimmed);
                    // Drop <script>...</script> and <style>...</style> completely.
                    if lower_name == "script" || lower_name == "style" {
                        let closing = format!("</{lower_name}");
                        let after_open = i + close_rel + 1;
                        if let Some(end_idx) = find_ascii_case_insensitive(&raw[after_open..], &closing)
                            && let Some(close_gt) = raw[after_open + end_idx..].find('>')
                        {
                            i = after_open + end_idx + close_gt + 1;
                            continue;
                        }
                        break;
                    }
                    if matches!(
                        lower_name.as_str(),
                        "br" | "/p" | "/div" | "/li" | "/tr" | "/h1" | "/h2" | "/h3" | "/h4" | "/h5" | "/h6"
                    ) && !out.ends_with('\n') && !out.is_empty()
                    {
                        out.push('\n');
                    } else if matches!(lower_name.as_str(), "td" | "th" | "li")
                        && !out.ends_with([' ', '\n'])
                        && !out.is_empty()
                    {
                        out.push(' ');
                    }
                    i += close_rel + 1;
                    continue;
                }
            }
        }
        // Append next UTF-8 character.
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    let decoded = decode_html_entities(&out);
    let cleaned = normalize_whitespace(&decoded);
    (cleaned, had_html)
}

fn extract_tag_name(trimmed: &str) -> String {
    let mut name = String::new();
    for ch in trimmed.chars() {
        if ch == '/' && name.is_empty() {
            name.push('/');
            continue;
        }
        if ch.is_ascii_alphanumeric() {
            name.push(ch.to_ascii_lowercase());
        } else {
            break;
        }
    }
    name
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    for i in 0..=h.len() - n.len() {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return Some(i);
        }
    }
    None
}

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi_rel) = input[i..].find(';')
            && semi_rel <= 12
        {
            let entity = &input[i + 1..i + semi_rel];
            if let Some(decoded) = resolve_entity(entity) {
                out.push(decoded);
                i += semi_rel + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn resolve_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "ndash" => Some('-'),
        "mdash" => Some('-'),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

fn normalize_whitespace(input: &str) -> String {
    let mut lines = Vec::new();
    for line in input.lines() {
        let collapsed: String = line
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !collapsed.is_empty() {
            lines.push(collapsed);
        }
    }
    lines.join("\n")
}

fn truncate_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_owned(), true)
}

fn sanitize_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return None;
    }
    let scheme_end = trimmed.find("://")? + 3;
    let rest = &trimmed[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if host.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Normalize an ISO-8601 / RFC 3339 string or Unix epoch (ms or seconds) value
/// into RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS[.mmm]Z`), returning `(normalized, raw)`.
pub fn normalize_timestamp(value: &Value) -> Option<(String, String)> {
    match value {
        Value::Number(n) => {
            let raw = n.to_string();
            let v = n
                .as_i64()
                .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64))?;
            let ms = numeric_to_epoch_ms(v)?;
            let norm = epoch_ms_to_rfc3339(ms)?;
            Some((norm, raw))
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(v) = trimmed.parse::<i64>()
                && let Some(ms) = numeric_to_epoch_ms(v)
                && let Some(norm) = epoch_ms_to_rfc3339(ms)
            {
                return Some((norm, trimmed.to_owned()));
            }
            let norm = parse_iso8601_to_rfc3339_utc(trimmed)?;
            Some((norm, trimmed.to_owned()))
        }
        _ => None,
    }
}

fn numeric_to_epoch_ms(v: i64) -> Option<i64> {
    if (1_000_000_000_000..=9_999_999_999_999).contains(&v) {
        Some(v)
    } else if (1_000_000_000..=9_999_999_999).contains(&v) {
        v.checked_mul(1_000)
    } else {
        None
    }
}

/// Convert Unix epoch milliseconds to RFC 3339 UTC string using Howard Hinnant's
/// proleptic Gregorian calendar algorithm.
pub fn epoch_ms_to_rfc3339(epoch_ms: i64) -> Option<String> {
    // Reject unreasonable years outside [1970, 9999].
    if !(0..=253_402_300_799_999).contains(&epoch_ms) {
        return None;
    }
    let total_secs = epoch_ms.div_euclid(1_000);
    let millis = epoch_ms.rem_euclid(1_000) as u32;
    let days = total_secs.div_euclid(86_400);
    let sec_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    if millis == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
        ))
    }
}

fn parse_iso8601_to_rfc3339_utc(input: &str) -> Option<String> {
    // Expected: YYYY-MM-DD[T|t| ]HH:MM:SS[.fraction][Z|z|+HH:MM|-HH:MM|+HHMM|-HHMM]
    let bytes = input.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = input[0..4].parse().ok()?;
    let month: u32 = input[5..7].parse().ok()?;
    let day: u32 = input[8..10].parse().ok()?;
    let hour: u32 = input[11..13].parse().ok()?;
    let minute: u32 = input[14..16].parse().ok()?;
    let second: u32 = input[17..19].parse().ok()?;

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut rest = &input[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
        let frac_str = &after_dot[..frac_len];
        let padded = format!("{frac_str:0<3}");
        millis = padded[..3].parse().ok()?;
        rest = &after_dot[frac_len..];
    }

    let offset_secs: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.starts_with('+') || rest.starts_with('-') {
        let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
        let tz = &rest[1..];
        let (off_h, off_m): (i64, i64) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
            (tz[0..2].parse().ok()?, tz[3..5].parse().ok()?)
        } else if tz.len() == 4 {
            (tz[0..2].parse().ok()?, tz[2..4].parse().ok()?)
        } else {
            return None;
        };
        if off_h > 23 || off_m > 59 {
            return None;
        }
        sign * (off_h * 3600 + off_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?
        .checked_sub(offset_secs)?;
    let epoch_ms = secs.checked_mul(1_000)?.checked_add(millis)?;
    epoch_ms_to_rfc3339(epoch_ms)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let mp = (if m > 2 { m - 3 } else { m + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_iso8601_and_epoch_timestamps_to_rfc3339_utc() {
        assert_eq!(
            normalize_timestamp(&json!("2026-01-15T12:30:00.250+02:00")).unwrap().0,
            "2026-01-15T10:30:00.250Z"
        );
        assert_eq!(
            normalize_timestamp(&json!(1_768_473_000_000_i64)).unwrap().0,
            "2026-01-15T10:30:00Z"
        );
        assert_eq!(
            normalize_timestamp(&json!("1768473000123")).unwrap().0,
            "2026-01-15T10:30:00.123Z"
        );
    }

    #[test]
    fn strips_html_and_drops_scripts() {
        let html = "<p>Hello <b>Alice</b> &amp; team!<br/>Review Q4&nbsp;report</p><script>evil()</script>";
        let (text, had_html) = sanitize_html_to_text(html);
        assert!(had_html);
        assert_eq!(text, "Hello Alice & team!\nReview Q4 report");
    }

    #[test]
    fn parses_event_call_xml() {
        let xml = r#"<partlist type="ended" callId="call-xml-1"><part identity="8:orgid:u1"><name>Alice</name><duration>94</duration></part></partlist>"#;
        let parsed = parse_event_call_xml(xml);
        assert_eq!(parsed.call_id.as_deref(), Some("call-xml-1"));
        assert_eq!(parsed.call_state.as_deref(), Some("ended"));
        assert_eq!(parsed.duration_seconds, Some(94));
        assert_eq!(parsed.participants.len(), 1);
    }

    #[test]
    fn preserves_valid_http_urls_verbatim() {
        let full = "https://user:pass@contoso.sharepoint.com/sites/sec/report.pdf?token=secret#page=2";
        assert_eq!(sanitize_url(full).as_deref(), Some(full));
        assert_eq!(sanitize_url("  http://example.test/a?b=1#c  ").as_deref(), Some("http://example.test/a?b=1#c"));
        assert_eq!(sanitize_url(""), None);
        assert_eq!(sanitize_url("https://"), None);
        assert_eq!(sanitize_url("javascript:alert(1)"), None);
        assert_eq!(sanitize_url("https://example.test/\nfoo"), None);
        let oversized = format!("https://example.test/{}", "a".repeat(4096));
        assert_eq!(sanitize_url(&oversized), None);
    }
}
