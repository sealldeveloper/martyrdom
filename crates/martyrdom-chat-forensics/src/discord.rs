use crate::model::*;
use serde_json::Value;
const FORMAT: &str = "discord-account-data-package";
const SCOPE: &str = "account_owner_sent_messages_only";

fn conversation(c: &Context<'_>) -> Option<String> {
    let directory = c.input.export_directory()?;
    let id = directory.name.strip_prefix('c')?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(id.to_owned())
}
pub fn parse_json(c: &mut Context<'_>, root: &Value, name: &str) -> Result<(), Error> {
    if name == "channel.json" {
        c.record()?;
        let id = required(root, "id")?;
        let kind = required(root, "type")?;
        let mut f = obj();
        put(&mut f, "conversation_id", &id);
        put(&mut f, "conversation_type", &kind);
        copy(&mut f, "name", root.get("name"));
        put(&mut f, "scope", SCOPE);
        c.emit("conversation", FORMAT, "$", f)?;
        if let Some(recipients) = root.get("recipients") {
            for (i, r) in array(recipients)?.iter().enumerate() {
                c.record()?;
                if r.is_string() {
                    c.warn("RECIPIENT_LABEL_ONLY","Discord recipient label has no stable identifier and was not promoted to a contact.")?;
                    continue;
                }
                let mut f = obj();
                put(&mut f, "contact_id", &required(r, "id")?);
                copy(&mut f, "name", r.get("username"));
                copy(&mut f, "display_name", r.get("global_name"));
                c.emit("contact", FORMAT, &format!("$.recipients[{i}]"), f)?;
            }
        }
    } else {
        let Some(rows) = root.as_array() else {
            return c.store(
                "unrecognized",
                "non-discord-json",
                "JSON document is not a Discord account data package messages.json array.",
            );
        };
        let conv = conversation(c);
        for (i, r) in rows.iter().enumerate() {
            c.record()?;
            let id = required(r, "ID")?;
            let timestamp = required(r, "Timestamp")?;
            let body = r
                .get("Contents")
                .and_then(Value::as_str)
                .ok_or(Error::Malformed("Discord Contents must be text"))?;
            let loc = format!("$[{i}]");
            message(c, &id, &timestamp, body, conv.as_deref(), &loc)?;
            if let Some(a) = r.get("Attachments") {
                attachments(c, a, &id, conv.as_deref(), &format!("{loc}.Attachments"))?;
            }
        }
    }
    c.warn("EXPORT_SCOPE","Discord data packages contain the account owner's sent messages, not a full conversation transcript.")?;
    c.store(
        "parsed",
        FORMAT,
        "Only owner-sent export records; no other-party or full-conversation completeness claim.",
    )
}
pub fn parse_csv(c: &mut Context<'_>, bytes: &[u8]) -> Result<(), Error> {
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    validate_csv_quotes(bytes, &c.guard)?;
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(false)
        .from_reader(bytes);
    let headers = reader
        .headers()
        .map_err(|_| Error::Malformed("invalid Discord CSV header"))?;
    if !headers
        .iter()
        .eq(["ID", "Timestamp", "Contents", "Attachments"])
    {
        return Err(Error::Malformed(
            "Discord CSV requires exact ID,Timestamp,Contents,Attachments columns",
        ));
    }
    let conv = conversation(c);
    for (i, row) in reader.records().enumerate() {
        c.record()?;
        let row = row.map_err(|_| Error::Malformed("invalid Discord CSV record or field count"))?;
        if row.len() != 4 || row[0].is_empty() || row[1].is_empty() {
            return Err(Error::Malformed("Discord CSV missing ID/timestamp"));
        }
        if row.iter().any(|s| s.len() > MAX_TEXT) {
            return Err(Error::Limit("CSV field bytes"));
        }
        let loc = format!("csv:record:{}", i + 2);
        message(c, &row[0], &row[1], &row[2], conv.as_deref(), &loc)?;
        attachments(
            c,
            &Value::String(row[3].to_owned()),
            &row[0],
            conv.as_deref(),
            &format!("{loc}:Attachments"),
        )?;
    }
    c.warn("EXPORT_SCOPE","Discord data packages contain the account owner's sent messages, not a full conversation transcript.")?;
    c.store(
        "parsed",
        FORMAT,
        "Historical four-column CSV; RFC-style quoted commas and newlines supported.",
    )
}
// The CSV crate deliberately accepts some malformed quoting. Reject it before
// parsing so a cut-off quoted record is not silently promoted to a full message.
fn validate_csv_quotes(bytes: &[u8], guard: &Guard) -> Result<(), Error> {
    let mut state = 0u8; // 0 field start, 1 unquoted, 2 quoted, 3 closed/escaped quote
    for (i, b) in bytes.iter().copied().enumerate() {
        if i % 4096 == 0 {
            guard.check()?;
        }
        state = match (state, b) {
            (0, b'"') => 2,
            (0, b',' | b'\r' | b'\n') => 0,
            (0, _) => 1,
            (1, b'"') => return Err(Error::Malformed("quote in unquoted CSV field")),
            (1, b',' | b'\r' | b'\n') => 0,
            (1, _) => 1,
            (2, b'"') => 3,
            (2, _) => 2,
            (3, b'"') => 2,
            (3, b',' | b'\r' | b'\n') => 0,
            _ => return Err(Error::Malformed("characters after closing CSV quote")),
        };
    }
    if state == 2 {
        return Err(Error::Malformed("unterminated quoted CSV field"));
    }
    Ok(())
}
fn message(
    c: &mut Context<'_>,
    id: &str,
    ts: &str,
    body: &str,
    conv: Option<&str>,
    loc: &str,
) -> Result<(), Error> {
    let mut f = obj();
    put(&mut f, "message_id", id);
    put(&mut f, "timestamp_raw", ts);
    put(&mut f, "timestamp_format", "export_datetime");
    put(&mut f, "body", body);
    put(&mut f, "content_format", "plain_text");
    put(&mut f, "scope", SCOPE);
    if let Some(id) = conv {
        put(&mut f, "conversation_id", id);
    }
    c.emit("message", FORMAT, loc, f)
}
fn attachments(
    c: &mut Context<'_>,
    a: &Value,
    msg: &str,
    conv: Option<&str>,
    loc: &str,
) -> Result<(), Error> {
    match a {
        Value::Null => (),
        Value::String(s) => {
            for (i, url) in s.split_whitespace().enumerate() {
                c.attachment(
                    FORMAT,
                    &format!("{loc}[{i}]"),
                    Some(msg),
                    conv,
                    Some(url),
                    None,
                    None,
                )?;
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let reference = item
                    .as_str()
                    .or_else(|| item.get("url").and_then(Value::as_str));
                c.attachment(
                    FORMAT,
                    &format!("{loc}[{i}]"),
                    Some(msg),
                    conv,
                    reference,
                    item.get("filename").and_then(Value::as_str),
                    item.get("content_type").and_then(Value::as_str),
                )?;
            }
        }
        _ => return Err(Error::Malformed("invalid Discord attachments field")),
    }
    Ok(())
}
