//! One-hop evidence graph. A value node represents a recorded field, never a person.

use super::{InvestigationItem, InvestigationSnapshot, conversations::identifier};
use serde::{Deserialize, Serialize};

pub const GRAPH_RECORD_LIMIT: usize = 20_000;

pub const FIELDS: [&str; 10] = [
    "email",
    "device_id",
    "account_id",
    "conversation_id",
    "thread_id",
    "sender_id",
    "recipient_id",
    "message_id",
    "resource_id",
    "phone_number",
];

pub fn digest(s: &str) -> Option<String> {
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0'))
        .then(|| s.to_ascii_lowercase())
}

pub fn field_value(r: &InvestigationItem, key: &str) -> Option<String> {
    match key {
        "digest" => digest(&r.hash),
        "file" => {
            let id = if r.kind == "file" { &r.id } else { &r.file_id };
            (!id.trim().is_empty() && id.len() <= 256 && !r.source.is_empty()).then(|| id.clone())
        }
        "email" => identifier(&r.attrs[key]).filter(|v| {
            v.split_once('@')
                .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
        }),
        _ if r.source.is_empty() || r.parser.is_empty() || r.file_id.is_empty() => None,
        _ => identifier(&r.attrs[key]),
    }
}

pub fn same_scope(key: &str, left: (&str, &str, &str), right: (&str, &str, &str)) -> bool {
    match key {
        "digest" | "email" => true,
        "file" => left.0 == right.0,
        _ => left == right,
    }
}

pub fn scope(r: &InvestigationItem) -> (&str, &str, &str) {
    (&r.source, &r.parser, &r.file_id)
}

pub fn caption(r: &InvestigationItem) -> String {
    format!(
        "{} · {} · {} · {}",
        r.kind,
        r.title.chars().take(100).collect::<String>(),
        r.source,
        r.id
    )
}

pub fn matches_query(r: &InvestigationItem, needle: &str) -> bool {
    let contains = |s: &str| {
        s[..s.floor_char_boundary(s.len().min(512))]
            .to_lowercase()
            .contains(needle)
    };
    needle.is_empty()
        || [&r.id, &r.title, &r.kind, &r.source, &r.hash, &r.file_id]
            .iter()
            .any(|s| contains(s))
        || FIELDS
            .iter()
            .any(|&k| identifier(&r.attrs[k]).is_some_and(|s| contains(&s)))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphNodeSummary {
    pub index: usize,
    pub id: String,
    pub source: String,
    pub kind: String,
    pub title: String,
    pub path: String,
    pub time: String,
    pub parser: String,
    pub file_id: String,
    pub caption: String,
}

impl GraphNodeSummary {
    fn from_item(index: usize, r: &InvestigationItem) -> Self {
        Self {
            index,
            id: r.id.clone(),
            source: r.source.clone(),
            kind: r.kind.clone(),
            title: r.title.clone(),
            path: r.path.clone(),
            time: r.time.clone(),
            parser: r.parser.clone(),
            file_id: r.file_id.clone(),
            caption: caption(r),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphFieldValue {
    pub field: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceGraphReport {
    pub anchor: Option<GraphNodeSummary>,
    pub available_fields: Vec<GraphFieldValue>,
    pub selected_field: Option<String>,
    pub selected_value: Option<String>,
    pub total_neighbors: usize,
    pub page: usize,
    pub page_size: usize,
    pub total_pages: usize,
    pub partial_graph: bool,
    pub partial_snapshot: bool,
    pub neighbors: Vec<GraphNodeSummary>,
}

pub fn search_anchors(
    snapshot: &InvestigationSnapshot,
    query: Option<&str>,
    limit: usize,
) -> Vec<GraphNodeSummary> {
    let rows = &snapshot.rows[..snapshot.rows.len().min(GRAPH_RECORD_LIMIT)];
    let needle = query.unwrap_or_default().trim().to_lowercase();
    rows.iter()
        .enumerate()
        .filter(|(_, r)| matches_query(r, &needle))
        .take(limit)
        .map(|(i, r)| GraphNodeSummary::from_item(i, r))
        .collect()
}

pub fn neighbors(
    snapshot: &InvestigationSnapshot,
    source: &str,
    id: &str,
    field: Option<&str>,
    page: usize,
    page_size: usize,
) -> EvidenceGraphReport {
    let page_size = page_size.max(1);
    let partial_graph = snapshot.rows.len() > GRAPH_RECORD_LIMIT;
    let rows = &snapshot.rows[..snapshot.rows.len().min(GRAPH_RECORD_LIMIT)];

    let Some((idx, r)) = rows
        .iter()
        .enumerate()
        .find(|(_, r)| r.source == source && r.id == id)
    else {
        return EvidenceGraphReport {
            anchor: None,
            available_fields: Vec::new(),
            selected_field: field.map(str::to_owned),
            selected_value: None,
            total_neighbors: 0,
            page: 0,
            page_size,
            total_pages: 1,
            partial_graph,
            partial_snapshot: snapshot.partial,
            neighbors: Vec::new(),
        };
    };

    let keys: Vec<(&str, String)> = ["digest", "file"]
        .into_iter()
        .chain(FIELDS)
        .filter_map(|k| Some((k, field_value(r, k)?)))
        .collect();

    let available_fields = keys
        .iter()
        .map(|(k, v)| GraphFieldValue {
            field: (*k).to_owned(),
            value: v.clone(),
        })
        .collect();

    let selected = field.and_then(|wanted| keys.iter().find(|(k, _)| *k == wanted));
    let Some((key, v)) = selected else {
        return EvidenceGraphReport {
            anchor: Some(GraphNodeSummary::from_item(idx, r)),
            available_fields,
            selected_field: field.map(str::to_owned),
            selected_value: None,
            total_neighbors: 0,
            page: 0,
            page_size,
            total_pages: 1,
            partial_graph,
            partial_snapshot: snapshot.partial,
            neighbors: Vec::new(),
        };
    };
    let key = *key;

    let matches: Vec<(usize, &InvestigationItem)> = rows
        .iter()
        .enumerate()
        .filter(|(i, x)| {
            *i != idx
                && same_scope(key, scope(r), scope(x))
                && field_value(x, key).as_ref() == Some(v)
        })
        .collect();

    let total_neighbors = matches.len();
    let last_page = total_neighbors.saturating_sub(1) / page_size;
    let clamped_page = page.min(last_page);
    let total_pages = last_page + 1;

    let neighbors = matches
        .into_iter()
        .skip(clamped_page * page_size)
        .take(page_size)
        .map(|(i, x)| GraphNodeSummary::from_item(i, x))
        .collect();

    EvidenceGraphReport {
        anchor: Some(GraphNodeSummary::from_item(idx, r)),
        available_fields,
        selected_field: Some(key.to_owned()),
        selected_value: Some(v.clone()),
        total_neighbors,
        page: clamped_page,
        page_size,
        total_pages,
        partial_graph,
        partial_snapshot: snapshot.partial,
        neighbors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_is_field_specific() {
        let a = ("src", "chat", "db");
        let b = ("src", "other", "db");
        let c = ("copy", "chat", "db");
        assert!(!same_scope("sender_id", a, b));
        assert!(!same_scope("conversation_id", a, ("src", "chat", "db2")));
        assert!(same_scope("file", a, b));
        assert!(!same_scope("file", a, c));
        assert!(same_scope("digest", a, c));
    }

    #[test]
    fn digest_excludes_placeholders() {
        assert_eq!(digest(&"AB".repeat(32)), Some("ab".repeat(32)));
        for v in ["0".repeat(64), "g".repeat(64), "ab".repeat(8)] {
            assert!(digest(&v).is_none());
        }
    }
}
