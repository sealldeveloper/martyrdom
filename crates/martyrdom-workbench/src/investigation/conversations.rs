//! Explore message records without inferring participants from display names.

use super::{InvestigationItem, InvestigationSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const MESSAGE_LIMIT: usize = 4096;
pub const ROW_SCAN_LIMIT: usize = 100_000;
pub const THREAD_LIST_LIMIT: usize = 150;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationThreadKey {
    pub source: String,
    pub parser: String,
    pub store: String,
    pub account: Option<String>,
    pub field: String,
    pub value: String,
}

pub fn identifier(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        Value::String(s)
            if s.len() <= 256
                && !s.trim().is_empty()
                && !s.chars().any(char::is_control)
                && !["unknown", "null", "none", "n/a"]
                    .iter()
                    .any(|k| s.trim().eq_ignore_ascii_case(k)) =>
        {
            Some(s.clone())
        }
        _ => None,
    }
}

pub fn thread(
    source: &str,
    parser: &str,
    store: &str,
    attrs: &Value,
) -> Option<ConversationThreadKey> {
    if [source, parser, store]
        .iter()
        .any(|s| s.trim().is_empty() || s.len() > 512)
    {
        return None;
    }
    let account = match attrs.get("account_id") {
        None | Some(Value::Null) => None,
        Some(v) => Some(identifier(v)?),
    };
    for field in ["conversation_id", "thread_id", "chat_id", "channel_id"] {
        if let Some(v) = attrs.get(field).filter(|v| !v.is_null()) {
            return Some(ConversationThreadKey {
                source: source.into(),
                parser: parser.into(),
                store: store.into(),
                account,
                field: field.into(),
                value: identifier(v)?,
            });
        }
    }
    None
}

pub fn is_message(kind: &str) -> bool {
    matches!(
        kind,
        "chat.message"
            | "mobile.message"
            | "communications.message"
            | "macos.message"
            | "macos.mail_message"
            | "email.message"
            | "phone.message"
            | "ai.message"
    )
}

pub fn body(r: &InvestigationItem) -> &str {
    ["body", "text", "content", "snippet", "subject"]
        .iter()
        .find_map(|&k| r.attrs[k].as_str().filter(|s| !s.is_empty()))
        .unwrap_or(if r.text.is_empty() { &r.title } else { &r.text })
}

pub fn timestamp_sort_key(s: &str) -> (bool, Option<chrono::DateTime<chrono::FixedOffset>>) {
    let parsed = chrono::DateTime::parse_from_rfc3339(s).ok();
    (parsed.is_none(), parsed)
}

pub fn preview(s: &str) -> String {
    let cut = s.floor_char_boundary(1024.min(s.len()));
    if cut == s.len() {
        s.to_owned()
    } else {
        format!("{}…", &s[..cut])
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationThreadSummary {
    pub key: ConversationThreadKey,
    pub message_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationMessage {
    pub index: usize,
    pub id: String,
    pub source: String,
    pub parser: String,
    pub kind: String,
    pub time: String,
    pub sender: String,
    pub body_preview: String,
    pub deleted: bool,
    pub thread: Option<ConversationThreadKey>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationsReport {
    pub total_messages: usize,
    pub total_threads: usize,
    pub ungrouped_messages: usize,
    pub page: usize,
    pub page_size: usize,
    pub total_pages: usize,
    pub partial_scan: bool,
    pub partial_snapshot: bool,
    pub threads_truncated: bool,
    pub threads: Vec<ConversationThreadSummary>,
    pub messages: Vec<ConversationMessage>,
}

pub fn list(
    snapshot: &InvestigationSnapshot,
    filter: Option<&str>,
    thread_filter: Option<&ConversationThreadKey>,
    page: usize,
    page_size: usize,
) -> ConversationsReport {
    let page_size = page_size.max(1);
    let needle = filter.unwrap_or_default().trim().to_lowercase();
    let mut groups = BTreeMap::<ConversationThreadKey, usize>::new();
    let mut hits: Vec<(usize, String, Option<ConversationThreadKey>)> = Vec::new();
    let mut count = 0usize;
    let mut ungrouped_messages = 0usize;

    for (i, r) in snapshot
        .rows
        .iter()
        .enumerate()
        .take(ROW_SCAN_LIMIT)
        .filter(|(_, r)| is_message(&r.kind))
    {
        count += 1;
        if count > MESSAGE_LIMIT {
            break;
        }
        let store = if r.file_id.is_empty() {
            &r.path
        } else {
            &r.file_id
        };
        let key = thread(&r.source, &r.parser, store, &r.attrs);
        let sender = ["sender_id", "sender", "from", "role", "address"]
            .iter()
            .find_map(|&k| identifier(&r.attrs[k]).map(|s| format!("{k}: {s}")))
            .unwrap_or_default();
        if !needle.is_empty()
            && ![
                body(r),
                &sender,
                &r.source,
                &r.parser,
                key.as_ref().map_or("", |k| k.value.as_str()),
            ]
            .iter()
            .any(|s| preview(s).to_lowercase().contains(&needle))
        {
            continue;
        }
        let include = thread_filter.is_none() || key.as_ref() == thread_filter;
        if let Some(k) = key.clone() {
            *groups.entry(k).or_default() += 1;
        } else {
            ungrouped_messages += 1;
        }
        if include {
            hits.push((i, sender, key));
        }
    }

    hits.sort_by_cached_key(|(i, _, _)| timestamp_sort_key(&snapshot.rows[*i].time));

    let total_messages = hits.len();
    let last_page = total_messages.saturating_sub(1) / page_size;
    let clamped_page = page.min(last_page);
    let total_pages = last_page + 1;
    let total_threads = groups.len();
    let threads_truncated = total_threads > THREAD_LIST_LIMIT;
    let partial_scan = count > MESSAGE_LIMIT || snapshot.rows.len() > ROW_SCAN_LIMIT;

    let threads = groups
        .into_iter()
        .take(THREAD_LIST_LIMIT)
        .map(|(key, message_count)| ConversationThreadSummary { key, message_count })
        .collect();

    let messages = hits
        .into_iter()
        .skip(clamped_page * page_size)
        .take(page_size)
        .map(|(index, sender, key)| {
            let r = &snapshot.rows[index];
            ConversationMessage {
                index,
                id: r.id.clone(),
                source: r.source.clone(),
                parser: r.parser.clone(),
                kind: r.kind.clone(),
                time: r.time.clone(),
                sender,
                body_preview: preview(body(r)),
                deleted: r.deleted,
                thread: key,
            }
        })
        .collect();

    ConversationsReport {
        total_messages,
        total_threads,
        ungrouped_messages,
        page: clamped_page,
        page_size,
        total_pages,
        partial_scan,
        partial_snapshot: snapshot.partial,
        threads_truncated,
        threads,
        messages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn local_ids_are_scoped() {
        let a = json!({"conversation_id": 7, "thread_id": "reply"});
        let base = thread("s", "p", "db", &a).unwrap();
        assert_eq!(base.value, "7");
        for (s, p, f) in [("b", "p", "db"), ("s", "q", "db"), ("s", "p", "db2")] {
            assert_ne!(thread(s, p, f, &a).unwrap(), base);
        }
        assert!(thread("s", "p", "", &a).is_none());
        assert!(
            thread(
                "s",
                "p",
                "db",
                &json!({"sender": "Alice", "conversation_id": "unknown"})
            )
            .is_none()
        );
    }

    #[test]
    fn dates_use_offsets_and_invalid_dates_sort_last() {
        assert!(
            timestamp_sort_key("2025-01-02T00:00:00+02:00")
                < timestamp_sort_key("2025-01-01T23:00:00Z")
        );
        assert!(timestamp_sort_key("2025-01-01T23:00:00Z") < timestamp_sort_key("invalid"));
    }
}
