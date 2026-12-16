use crate::model::*;
use serde_json::{Value, json};
const FORMAT: &str = "slack-standard-export-json";

pub fn admitted(name: &str) -> bool {
    matches!(
        name,
        "users.json" | "channels.json" | "groups.json" | "dms.json" | "mpims.json"
    ) || dated(name)
}
fn dated(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 15
        && &b[10..] == b".json"
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..10]
            .iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}
pub fn parse(c: &mut Context<'_>, root: &Value, name: &str) -> Result<(), Error> {
    let records = array(root)?;
    match name {
        "users.json" => {
            for (i, r) in records.iter().enumerate() {
                c.record()?;
                let mut f = obj();
                put(&mut f, "contact_id", &required(r, "id")?);
                copy(&mut f, "name", r.get("real_name").or_else(|| r.get("name")));
                if let Some(p) = r.get("profile") {
                    copy(&mut f, "display_name", p.get("display_name"));
                    copy(&mut f, "email", p.get("email"));
                    copy(&mut f, "phone", p.get("phone"));
                }
                c.emit("contact", FORMAT, &format!("$[{i}]"), f)?;
            }
        }
        "channels.json" | "groups.json" | "dms.json" | "mpims.json" => {
            for (i, r) in records.iter().enumerate() {
                c.record()?;
                let mut f = obj();
                put(&mut f, "conversation_id", &required(r, "id")?);
                copy(&mut f, "name", r.get("name"));
                put(&mut f, "conversation_type", name.trim_end_matches(".json"));
                if let Some(m) = r.get("members") {
                    f.insert("member_ids".into(), strings(m)?);
                }
                c.emit("conversation", FORMAT, &format!("$[{i}]"), f)?;
            }
        }
        _ => {
            for (i, r) in records.iter().enumerate() {
                c.record()?;
                if r.get("type").and_then(Value::as_str) != Some("message") {
                    return Err(Error::Malformed(
                        "Slack daily record must have type message",
                    ));
                }
                let loc = format!("$[{i}]");
                let channel = channel(r, None)?;
                match r.get("subtype").and_then(Value::as_str) {
                    Some("message_changed") => {
                        let event = Event::from_envelope(r, "message_changed", false)?;
                        let current = r.get("message").ok_or(Error::Malformed(
                            "Slack changed envelope has no current message",
                        ))?;
                        c.record()?;
                        message(
                            c,
                            current,
                            channel.as_deref(),
                            &format!("{loc}.message"),
                            "export_current_version",
                            &event,
                        )?;
                        if let Some(previous) = r.get("previous_message") {
                            c.record()?;
                            message(
                                c,
                                previous,
                                channel.as_deref(),
                                &format!("{loc}.previous_message"),
                                "export_previous_version",
                                &event,
                            )?;
                        }
                    }
                    Some("message_deleted") => {
                        let event = Event::from_envelope(r, "message_deleted", true)?;
                        let deleted_id = decimal_field(r, "deleted_ts")?;
                        if let Some(previous) = r.get("previous_message") {
                            let previous_id = decimal_field(previous, "ts")?
                                .ok_or(Error::Malformed("Slack previous message ts missing"))?;
                            if deleted_id
                                .as_deref()
                                .is_some_and(|id| id != previous_id.as_str())
                            {
                                return Err(Error::Malformed(
                                    "Slack deleted_ts does not match previous message ts",
                                ));
                            }
                            c.record()?;
                            message(
                                c,
                                previous,
                                channel.as_deref(),
                                &format!("{loc}.previous_message"),
                                "export_deleted_previous_version",
                                &event,
                            )?;
                        } else {
                            let id = deleted_id.ok_or(Error::Malformed(
                                "Slack deletion envelope lacks a known message identifier",
                            ))?;
                            // A deletion reference is not a recovered post: no invented
                            // text, sender, original post timestamp or normalized time.
                            let mut f = obj();
                            put(&mut f, "message_id", &id);
                            if let Some(cid) = &channel {
                                put(&mut f, "conversation_id", cid);
                            }
                            put(&mut f, "content_format", "plain_text");
                            put(&mut f, "message_type", "deletion_reference");
                            event.apply(&mut f);
                            c.emit("message", FORMAT, &format!("{loc}.deleted_ts"), f)?;
                        }
                    }
                    _ => message(c, r, channel.as_deref(), &loc, "message", &Event::default())?,
                }
            }
        }
    }
    c.store("parsed",FORMAT,"Only exported observations are represented; edit/delete envelopes are not posts, and links are not recovered attachment binaries.")
}
fn raw_decimal(s: &str) -> bool {
    let (a, b) = s.split_once('.').unwrap_or((s, ""));
    !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()) && b.bytes().all(|b| b.is_ascii_digit())
}
fn decimal_field(r: &Value, key: &str) -> Result<Option<String>, Error> {
    let Some(v) = r.get(key) else {
        return Ok(None);
    };
    let s = v.as_str().ok_or(Error::Malformed(
        "Slack timestamp must be a raw decimal string",
    ))?;
    if !raw_decimal(s) {
        return Err(Error::Malformed("Slack timestamp is not decimal"));
    }
    Ok(Some(s.to_owned()))
}
fn channel(r: &Value, inherited: Option<&str>) -> Result<Option<String>, Error> {
    match r.get("channel").or_else(|| r.get("channel_id")) {
        Some(v) => Ok(Some(
            v.as_str()
                .filter(|s| !s.is_empty())
                .ok_or(Error::Malformed(
                    "Slack channel identifier must be nonempty text",
                ))?
                .to_owned(),
        )),
        None => Ok(inherited.map(str::to_owned)),
    }
}
#[derive(Default)]
struct Event {
    kind: Option<&'static str>,
    timestamp: Option<String>,
    deleted: bool,
}
impl Event {
    fn from_envelope(r: &Value, kind: &'static str, deleted: bool) -> Result<Self, Error> {
        let event_ts = decimal_field(r, "event_ts")?;
        let envelope_ts = decimal_field(r, "ts")?;
        Ok(Self {
            kind: Some(kind),
            timestamp: event_ts.or(envelope_ts),
            deleted,
        })
    }
    fn apply(&self, f: &mut serde_json::Map<String, Value>) {
        if let Some(kind) = self.kind {
            put(f, "event_type", kind);
        }
        if let Some(ts) = &self.timestamp {
            put(f, "event_timestamp_raw", ts);
            put(f, "event_timestamp_format", "unix_decimal_seconds");
            if self.deleted {
                put(f, "deletion_timestamp_raw", ts);
                put(f, "deletion_timestamp_format", "unix_decimal_seconds");
            }
        }
        if self.deleted {
            f.insert("deleted".into(), json!(true));
        }
    }
}
fn message(
    c: &mut Context<'_>,
    r: &Value,
    inherited_channel: Option<&str>,
    loc: &str,
    observation: &str,
    event: &Event,
) -> Result<(), Error> {
    if !r.is_object() {
        return Err(Error::Malformed("Slack message must be object"));
    }
    let ts =
        decimal_field(r, "ts")?.ok_or(Error::Malformed("Slack message original ts missing"))?;
    let conversation = channel(r, inherited_channel)?;
    let mut f = obj();
    put(&mut f, "message_id", &ts);
    put(&mut f, "timestamp_raw", &ts);
    put(&mut f, "timestamp_format", "unix_decimal_seconds");
    if let Some(id) = &conversation {
        put(&mut f, "conversation_id", id);
    }
    copy(&mut f, "sender_id", r.get("user"));
    if let Some(text) = r.get("text") {
        put(
            &mut f,
            "body",
            text.as_str()
                .ok_or(Error::Malformed("Slack text must be a string"))?,
        );
    }
    put(&mut f, "content_format", "plain_text");
    copy(&mut f, "thread_id", r.get("thread_ts"));
    copy(&mut f, "subtype", r.get("subtype"));
    put(&mut f, "message_type", observation);
    if event.kind.is_none() {
        if let Some(ts) = decimal_field(r, "event_ts")? {
            put(&mut f, "event_timestamp_raw", &ts);
            put(&mut f, "event_timestamp_format", "unix_decimal_seconds");
        }
    }
    event.apply(&mut f);
    if let Some(edited) = r.get("edited") {
        if let Some(ts) = decimal_field(edited, "ts")? {
            put(&mut f, "edited_timestamp_raw", &ts);
        }
    }
    if let Some(reactions) = r.get("reactions") {
        let mut selected = Vec::new();
        for reaction in array(reactions)? {
            c.record()?;
            let mut rx = obj();
            copy(&mut rx, "name", reaction.get("name"));
            if let Some(count) = reaction.get("count") {
                rx.insert(
                    "count".into(),
                    json!(count.as_u64().ok_or(Error::Malformed(
                        "reaction count must be nonnegative integer"
                    ))?),
                );
            }
            if let Some(users) = reaction.get("users") {
                rx.insert("user_ids".into(), strings(users)?);
            }
            selected.push(Value::Object(rx));
        }
        f.insert("reactions".into(), Value::Array(selected));
    }
    c.emit("message", FORMAT, loc, f)?;
    if let Some(files) = r.get("files") {
        for (i, file) in array(files)?.iter().enumerate() {
            let reference = file.get("permalink").or_else(|| file.get("url_private"));
            c.attachment(
                FORMAT,
                &format!("{loc}.files[{i}]"),
                Some(&ts),
                conversation.as_deref(),
                reference.and_then(Value::as_str),
                file.get("name").and_then(Value::as_str),
                file.get("mimetype").and_then(Value::as_str),
            )?;
        }
    }
    if let Some(attachments) = r.get("attachments") {
        for (i, a) in array(attachments)?.iter().enumerate() {
            if let Some(reference) = a
                .get("title_link")
                .or_else(|| a.get("from_url"))
                .and_then(Value::as_str)
            {
                c.attachment(
                    FORMAT,
                    &format!("{loc}.attachments[{i}]"),
                    Some(&ts),
                    conversation.as_deref(),
                    Some(reference),
                    a.get("title").and_then(Value::as_str),
                    None,
                )?;
            }
        }
    }
    Ok(())
}
