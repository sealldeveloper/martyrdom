use martyrdom_app_records::*;
use std::fs;
fn message(i: &mut Input, app: &str, m: &Value, session: &Value, time: &Value, p: Value) -> Result {
    let role = m["role"]
        .as_str()
        .or(m["author"]["role"].as_str())
        .or(m["sender"].as_str());
    if !matches!(role, Some("assistant" | "human" | "user")) {
        return Ok(());
    }
    let c = &m["content"];
    let parts = c["parts"].as_array().or(c.as_array());
    let text = if let Some(parts) = parts {
        parts
            .iter()
            .filter_map(|v| v.as_str().or(v["text"].as_str()))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        c.as_str()
            .or(m["text"].as_str())
            .unwrap_or_default()
            .to_owned()
    };
    if text.is_empty() {
        return Ok(());
    }
    let end = text.floor_char_boundary(65536);
    let id = m.get("id").or(m.get("uuid"));
    i.record("ai.message","AI",timestamp(time,"unix"),json!({"application":app,"conversation_id":session,"message_id":id,"role":role,"text":&text[..end],"truncated":end<text.len()}),p)
}
fn main() -> Result {
    run(|i| {
        if i.path.metadata()?.len() > 32 << 20 {
            return Err("Transcript exceeds 32 MiB".into());
        }
        let data = fs::read_to_string(&i.path)?;
        if data.trim_start().starts_with('[') {
            let records: Vec<Value> = serde_json::from_str(&data)?;
            for (n, c) in records.iter().enumerate() {
                i.check()?;
                if let Some(map) = c["mapping"].as_object() {
                    for (key, node) in map {
                        let m = &node["message"];
                        message(
                            i,
                            "ChatGPT",
                            m,
                            c.get("conversation_id").unwrap_or(&c["id"]),
                            &m["create_time"],
                            json!({"conversation_index":n,"node":key}),
                        )?
                    }
                } else if let Some(rows) = c["chat_messages"].as_array() {
                    for (j, m) in rows.iter().enumerate() {
                        message(
                            i,
                            "Claude",
                            m,
                            &c["uuid"],
                            &m["created_at"],
                            json!({"conversation_index":n,"message_index":j}),
                        )?
                    }
                }
            }
            return Ok(());
        }
        let mut session = Value::Null;
        for (n, line) in data.lines().enumerate() {
            i.check()?;
            if line.trim().is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                i.warn("Skipped malformed transcript line");
                continue;
            };
            let p = json!({"line":n+1});
            let payload = &v["payload"];
            match v["type"].as_str() {
                Some("session_meta") => session = payload["id"].clone(),
                Some("response_item") if payload["type"] == "message" => {
                    message(i, "Codex", payload, &session, &v["timestamp"], p)?
                }
                Some("user" | "assistant") => message(
                    i,
                    "Claude Code",
                    &v["message"],
                    &v["sessionId"],
                    &v["timestamp"],
                    p,
                )?,
                _ => (),
            }
        }
        Ok(())
    })
}
