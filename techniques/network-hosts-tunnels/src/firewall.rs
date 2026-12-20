//! W3C Windows Firewall (`pfirewall.log`) space-delimited log parser.

use std::sync::atomic::AtomicBool;

use crate::{PluginError, check_cancelled};

const DEFAULT_FIELDS: &[&str] = &[
    "date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port", "size",
    "tcpflags", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallEvent {
    pub timestamp: Option<String>,
    pub date: Option<String>,
    pub time: Option<String>,
    pub action: Option<String>,
    pub protocol: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub size: Option<u64>,
    pub tcpflags: Option<String>,
    pub info: Option<String>,
    pub path: Option<String>,
    pub pid: Option<u32>,
    pub line_number: u64,
}

#[derive(Debug, Default)]
pub struct FirewallLogResult {
    pub events: Vec<FirewallEvent>,
    pub warnings: u64,
    pub truncated: bool,
}

fn clean_field(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn combine_w3c_timestamp(date: Option<&str>, time: Option<&str>) -> Option<String> {
    let d = date?;
    let t = time?;
    if d.len() == 10
        && d.as_bytes()[4] == b'-'
        && d.as_bytes()[7] == b'-'
        && t.len() >= 8
        && t.as_bytes()[2] == b':'
        && t.as_bytes()[5] == b':'
    {
        Some(format!("{d}T{t}Z"))
    } else {
        None
    }
}

/// Parse Windows Firewall W3C log (`pfirewall.log`), bounded by `max_records`.
pub fn parse_pfirewall_log(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<FirewallLogResult, PluginError> {
    let mut fields: Vec<String> = DEFAULT_FIELDS.iter().map(|s| (*s).to_owned()).collect();
    let mut result = FirewallLogResult::default();
    let mut saw_header_or_event = false;

    for (idx, raw_line) in text.lines().enumerate() {
        check_cancelled(cancelled)?;
        let line_number = (idx as u64) + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('#') {
            saw_header_or_event = true;
            if let Some(field_list) = rest.strip_prefix("Fields:") {
                let parsed: Vec<String> = field_list
                    .split_whitespace()
                    .map(|f| f.to_ascii_lowercase())
                    .collect();
                if !parsed.is_empty() {
                    fields = parsed;
                }
            }
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 6 {
            result.warnings += 1;
            continue;
        }

        if result.events.len() >= max_records {
            result.truncated = true;
            break;
        }

        let mut ev = FirewallEvent {
            timestamp: None,
            date: None,
            time: None,
            action: None,
            protocol: None,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            size: None,
            tcpflags: None,
            info: None,
            path: None,
            pid: None,
            line_number,
        };

        for (i, col_name) in fields.iter().enumerate() {
            let Some(raw_tok) = tokens.get(i).copied() else {
                break;
            };
            let Some(val) = clean_field(raw_tok) else {
                continue;
            };
            match col_name.as_str() {
                "date" => ev.date = Some(val),
                "time" => ev.time = Some(val),
                "action" => ev.action = Some(val),
                "protocol" => ev.protocol = Some(val),
                "src-ip" => ev.src_ip = Some(val),
                "dst-ip" => ev.dst_ip = Some(val),
                "src-port" => ev.src_port = val.parse::<u16>().ok(),
                "dst-port" => ev.dst_port = val.parse::<u16>().ok(),
                "size" => ev.size = val.parse::<u64>().ok(),
                "tcpflags" => ev.tcpflags = Some(val),
                "info" => ev.info = Some(val),
                "path" => ev.path = Some(val),
                "pid" => ev.pid = val.parse::<u32>().ok(),
                _ => {}
            }
        }

        ev.timestamp = combine_w3c_timestamp(ev.date.as_deref(), ev.time.as_deref());
        if ev.action.is_none() && ev.src_ip.is_none() && ev.dst_ip.is_none() {
            result.warnings += 1;
            continue;
        }

        saw_header_or_event = true;
        result.events.push(ev);
    }

    if !saw_header_or_event {
        return Err(PluginError::Malformed(
            "file does not look like a W3C Windows Firewall log",
        ));
    }

    Ok(result)
}
