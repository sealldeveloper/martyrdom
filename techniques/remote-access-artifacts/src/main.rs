use chrono::{DateTime, NaiveDateTime};
use martyrdom_recovery::{Result, run};
use serde_json::json;
fn local(s: &str) -> Option<NaiveDateTime> {
    [
        "%d-%m-%Y %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%d.%m.%Y %H:%M:%S",
    ]
    .into_iter()
    .find_map(|fmt| NaiveDateTime::parse_from_str(s.trim(), fmt).ok())
}
fn main() -> Result {
    run(|i| {
        let file = i
            .path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let summary = file == "connections_incoming.txt" || file == "connections.txt";
        let app = if summary || file.starts_with("teamviewer") {
            "TeamViewer"
        } else if file.starts_with("rustdesk") {
            "RustDesk"
        } else {
            "AnyDesk"
        };
        if i.path.metadata()?.len() > 64 << 20 {
            return Err("Log size limit exceeded".into());
        }
        let bytes = std::fs::read(&i.path)?;
        let data = if bytes.starts_with(&[255, 254]) {
            String::from_utf16_lossy(
                &bytes[2..]
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .collect::<Vec<_>>(),
            )
        } else {
            String::from_utf8_lossy(&bytes).into_owned()
        };
        for (n, line) in data.lines().enumerate() {
            i.check()?;
            if line.len() > 16384 {
                i.warn("Skipped oversized log line");
                continue;
            }
            let s = line.trim_start_matches('\u{feff}');
            let lower = s.to_ascii_lowercase();
            let mut attrs = json!({"application":app,"line_text":s});
            let mut time = None;
            if summary {
                let fields = s.split('\t').collect::<Vec<_>>();
                let Some((idx, start, end)) = fields
                    .windows(2)
                    .enumerate()
                    .find_map(|(idx, w)| Some((idx, local(w[0])?, local(w[1])?)))
                else {
                    continue;
                };
                if idx == 0 {
                    continue;
                }
                attrs["partner_id"] = json!(fields[0]);
                attrs["start_local"] = json!(fields[idx]);
                attrs["end_local"] = json!(fields[idx + 1]);
                if end >= start {
                    attrs["duration_seconds"] = json!((end - start).num_seconds())
                }
                attrs["direction"] = json!(if file == "connections.txt" {
                    "outgoing"
                } else {
                    "incoming"
                });
                attrs["event"] = json!("session_record");
            } else {
                let Some(term) = [
                    "file transfer",
                    "file_transfer",
                    "filetransfer",
                    "disconnect",
                    "connected",
                    "connection",
                    "session",
                    "incoming",
                    "outgoing",
                    "accepted",
                    "rejected",
                ]
                .into_iter()
                .find(|term| lower.contains(term)) else {
                    continue;
                };
                attrs["event"] = json!("log_reference");
                attrs["matched_term"] = json!(term);
                for token in s.split_whitespace().take(4) {
                    if let Ok(t) = DateTime::parse_from_rfc3339(token.trim_matches(['[', ']'])) {
                        time = Some(t.to_rfc3339());
                        break;
                    }
                }
            }
            i.record(
                "remote.log_event",
                "Recent Activity",
                time,
                attrs,
                json!({"line":n+1}),
            )?;
        }
        Ok(())
    })
}
