use crate::model::*;
use serde_json::Value;
const FORMAT: &str = "telegram-desktop-json";

pub fn parse(c: &mut Context<'_>, root: &Value) -> Result<(), Error> {
    if let Some(chats) = root.get("chats").and_then(|v| v.get("list")) {
        for (i, chat) in array(chats)?.iter().enumerate() {
            chat_record(c, chat, &format!("$.chats.list[{i}]"))?;
        }
        if let Some(contacts) = root.get("contacts").and_then(|v| v.get("list")) {
            for (i, r) in array(contacts)?.iter().enumerate() {
                c.record()?;
                let id = scalar(r.get("user_id").or_else(|| r.get("phone_number")))
                    .ok_or(Error::Malformed("Telegram contact has no identifier"))?;
                let mut f = obj();
                put(&mut f, "contact_id", &id);
                let first = r.get("first_name").and_then(Value::as_str).unwrap_or("");
                let last = r.get("last_name").and_then(Value::as_str).unwrap_or("");
                put(&mut f, "name", format!("{first} {last}").trim());
                copy(&mut f, "phone", r.get("phone_number"));
                c.emit("contact", FORMAT, &format!("$.contacts.list[{i}]"), f)?;
            }
        }
    } else if root.get("messages").is_some()
        && root.get("id").is_some()
        && root.get("type").is_some()
        && root.get("name").is_some()
    {
        chat_record(c, root, "$")?;
    } else {
        return Err(Error::Malformed(
            "result.json is not a Telegram Desktop full or single-chat export",
        ));
    }
    c.store(
        "parsed",
        FORMAT,
        "Only supplied Desktop JSON export; tdata and cached message databases are not decoded.",
    )
}
fn chat_record(c: &mut Context<'_>, chat: &Value, loc: &str) -> Result<(), Error> {
    c.record()?;
    let id = required(chat, "id")?;
    let kind = required(chat, "type")?;
    if !matches!(
        kind.as_str(),
        "personal_chat"
            | "private_group"
            | "private_supergroup"
            | "public_supergroup"
            | "public_channel"
            | "private_channel"
            | "saved_messages"
            | "bot_chat"
    ) {
        return Err(Error::Malformed("unrecognized Telegram chat type"));
    }
    let mut f = obj();
    put(&mut f, "conversation_id", &id);
    put(&mut f, "conversation_type", &kind);
    copy(&mut f, "name", chat.get("name"));
    c.emit("conversation", FORMAT, loc, f)?;
    for (i, r) in array(
        chat.get("messages")
            .ok_or(Error::Malformed("Telegram chat messages missing"))?,
    )?
    .iter()
    .enumerate()
    {
        c.record()?;
        let msgid = required(r, "id")?;
        let message_type = required(r, "type")?;
        if !matches!(message_type.as_str(), "message" | "service") {
            return Err(Error::Malformed("unrecognized Telegram message type"));
        }
        let msgloc = format!("{loc}.messages[{i}]");
        let mut f = obj();
        put(&mut f, "message_id", &msgid);
        put(&mut f, "conversation_id", &id);
        put(&mut f, "message_type", &message_type);
        copy(
            &mut f,
            "sender_id",
            r.get("from_id").or_else(|| r.get("actor_id")),
        );
        copy(
            &mut f,
            "sender_name",
            r.get("from").or_else(|| r.get("actor")),
        );
        copy(&mut f, "reply_to_message_id", r.get("reply_to_message_id"));
        copy(&mut f, "edited_timestamp_raw", r.get("edited_unixtime"));
        if let Some(ts) = r.get("date_unixtime") {
            copy(&mut f, "timestamp_raw", Some(ts));
            put(&mut f, "timestamp_format", "unix_seconds");
            copy(&mut f, "timestamp_text", r.get("date"));
        } else {
            copy(&mut f, "timestamp_raw", r.get("date"));
            put(&mut f, "timestamp_format", "export_local_datetime");
        }
        if let Some(text) = r.get("text") {
            put(&mut f, "body", &flatten_text(text, c)?);
        }
        put(&mut f, "content_format", "plain_text");
        c.emit("message", FORMAT, &msgloc, f)?;
        for key in ["file", "photo"] {
            if let Some(reference) = r.get(key) {
                let reference = reference
                    .as_str()
                    .ok_or(Error::Malformed("Telegram file reference must be text"))?;
                // Telegram uses parenthesized diagnostic text for omitted media.
                if reference.starts_with('(') {
                    c.attachment(
                        FORMAT,
                        &format!("{msgloc}.{key}"),
                        Some(&msgid),
                        Some(&id),
                        None,
                        r.get("file_name").and_then(Value::as_str),
                        r.get("mime_type").and_then(Value::as_str),
                    )?;
                } else {
                    c.attachment(
                        FORMAT,
                        &format!("{msgloc}.{key}"),
                        Some(&msgid),
                        Some(&id),
                        Some(reference),
                        r.get("file_name").and_then(Value::as_str),
                        r.get("mime_type").and_then(Value::as_str),
                    )?;
                }
            }
        }
    }
    Ok(())
}
fn flatten_text(text: &Value, c: &mut Context<'_>) -> Result<String, Error> {
    if let Some(s) = text.as_str() {
        return Ok(s.to_owned());
    }
    let mut output = String::new();
    for entity in array(text)? {
        c.record()?;
        let s = entity
            .as_str()
            .or_else(|| entity.get("text").and_then(Value::as_str))
            .ok_or(Error::Malformed(
                "Telegram text entity lacks textual content",
            ))?;
        if output.len() + s.len() > MAX_TEXT {
            return Err(Error::Limit("joined Telegram text bytes"));
        }
        output.push_str(s);
    }
    Ok(output)
}
