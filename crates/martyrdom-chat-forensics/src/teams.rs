use crate::model::*;
use serde_json::Value;
use std::collections::HashSet;
const FORMAT: &str = "teams-graph-chatmessage-value-json";

pub fn parse(c: &mut Context<'_>, root: &Value) -> Result<(), Error> {
    let context_proof = root
        .get("@odata.context")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            url::Url::parse(s).ok().is_some_and(|u| {
                u.scheme() == "https"
                    && u.host_str() == Some("graph.microsoft.com")
                    && u.path().ends_with("/$metadata")
                    && u.fragment().is_some_and(|f| {
                        f.contains("microsoft.graph.chatMessage")
                            || f.contains("messages")
                                && (f.starts_with("chats")
                                    || f.contains("teams") && f.contains("channels"))
                    })
            })
        });
    let values = root.get("value").and_then(Value::as_array);
    let shape_proof = values.is_some_and(|a| {
        a.iter().any(|r| {
            r.get("id").is_some()
                && r.get("createdDateTime").is_some()
                && r.get("from").is_some()
                && r.get("body").and_then(|b| b.get("content")).is_some()
                && (r.get("chatId").is_some()
                    || r.get("@odata.type").and_then(Value::as_str)
                        == Some("#microsoft.graph.chatMessage"))
        })
    });
    if !context_proof && !shape_proof {
        return c.store("unrecognized",FORMAT,"Not a recognizable Microsoft Graph chatMessage value export; generic JSON is not evidence of Teams messages.");
    }
    let values = values.ok_or(Error::Malformed("Graph value must be an array"))?;
    let mut conversations = HashSet::new();
    let mut contacts = HashSet::new();
    for (i, r) in values.iter().enumerate() {
        c.record()?;
        let id = required(r, "id")?;
        let ts = required(r, "createdDateTime")?;
        let body = r
            .get("body")
            .ok_or(Error::Malformed("Graph body missing"))?;
        let text = body
            .get("content")
            .and_then(Value::as_str)
            .ok_or(Error::Malformed("Graph body content must be text"))?;
        let content_type = body
            .get("contentType")
            .and_then(Value::as_str)
            .ok_or(Error::Malformed("Graph contentType missing"))?;
        let content_format = match content_type {
            "text" => "plain_text",
            "html" => "untrusted_html_text",
            _ => return Err(Error::Malformed("unsupported Graph body contentType")),
        };
        if r.get("from").is_none() {
            return Err(Error::Malformed("Graph from field missing"));
        }
        let from = r
            .get("from")
            .and_then(|v| v.get("user").or_else(|| v.get("application")));
        let (conv, conversation_field) =
            if let Some(value) = r.get("chatId").filter(|v| !v.is_null()) {
                (
                    Some(
                        scalar(Some(value))
                            .filter(|s| !s.is_empty())
                            .ok_or(Error::Malformed(
                                "Graph chatId is not a nonempty identifier",
                            ))?,
                    ),
                    "chatId",
                )
            } else if let Some(value) = r
                .get("channelIdentity")
                .and_then(|v| v.get("channelId"))
                .filter(|v| !v.is_null())
            {
                (
                    Some(
                        scalar(Some(value))
                            .filter(|s| !s.is_empty())
                            .ok_or(Error::Malformed(
                                "Graph channelId is not a nonempty identifier",
                            ))?,
                    ),
                    "channelIdentity.channelId",
                )
            } else {
                (None, "")
            };
        let loc = format!("$.value[{i}]");
        if let Some(cid) = &conv {
            if conversations.insert((conversation_field, cid.clone())) {
                let mut f = obj();
                put(&mut f, "conversation_id", cid);
                put(&mut f, "conversation_type", "graph_chat_or_channel");
                c.emit(
                    "conversation",
                    FORMAT,
                    &format!("{loc}.{conversation_field}"),
                    f,
                )?;
            }
        }
        if let Some(user) = from {
            if let Some(uid) = scalar(user.get("id")) {
                if contacts.insert(uid.clone()) {
                    let mut f = obj();
                    put(&mut f, "contact_id", &uid);
                    copy(&mut f, "display_name", user.get("displayName"));
                    c.emit("contact", FORMAT, &format!("{loc}.from"), f)?;
                }
            }
        }
        let mut f = obj();
        put(&mut f, "message_id", &id);
        put(&mut f, "timestamp_raw", &ts);
        put(&mut f, "timestamp_format", "rfc3339");
        put(&mut f, "body", text);
        put(&mut f, "content_format", content_format);
        if let Some(cid) = &conv {
            put(&mut f, "conversation_id", cid);
        }
        if let Some(user) = from {
            copy(&mut f, "sender_id", user.get("id"));
            copy(&mut f, "sender_name", user.get("displayName"));
        }
        copy(&mut f, "edited_timestamp_raw", r.get("lastEditedDateTime"));
        copy(&mut f, "reply_to_message_id", r.get("replyToId"));
        copy(&mut f, "message_type", r.get("messageType"));
        if r.get("deletedDateTime").is_some_and(|v| !v.is_null()) {
            f.insert("deleted".into(), Value::Bool(true));
            copy(&mut f, "event_timestamp_raw", r.get("deletedDateTime"));
        }
        c.emit("message", FORMAT, &loc, f)?;
        if let Some(a) = r.get("attachments") {
            for (j, a) in array(a)?.iter().enumerate() {
                c.attachment(
                    FORMAT,
                    &format!("{loc}.attachments[{j}]"),
                    Some(&id),
                    conv.as_deref(),
                    a.get("contentUrl").and_then(Value::as_str),
                    a.get("name").and_then(Value::as_str),
                    a.get("contentType").and_then(Value::as_str),
                )?;
            }
        }
    }
    c.warn("EXPORT_ONLY","Graph exports are supplied files only; pagination links, HTML and attachment URLs are never followed or rendered.")?;
    c.store("parsed",FORMAT,"Microsoft Graph chatMessage value dialect only; personal conversation.messageList and native caches are unsupported.")
}
