//! Parsers for Nginx (`nginx.conf`, `sites-enabled/*`, `conf.d/*`) and Apache (`httpd.conf`, `apache2.conf`).

use std::sync::atomic::{AtomicBool, Ordering};

use crate::PluginError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDirectiveRecord {
    pub service: &'static str,
    pub directive: String,
    pub value: String,
    pub block_context: Option<String>,
    pub line_number: u64,
}

#[derive(Debug, Default)]
pub struct WebParseResult {
    pub records: Vec<WebDirectiveRecord>,
    pub warnings: u64,
    pub truncated: bool,
}

const NGINX_DIRECTIVES: &[&str] = &[
    "server_name",
    "listen",
    "root",
    "proxy_pass",
    "alias",
    "ssl_certificate",
    "ssl_certificate_key",
    "access_log",
    "error_log",
    "include",
];

const APACHE_DIRECTIVES: &[&str] = &[
    "servername",
    "serveralias",
    "listen",
    "documentroot",
    "proxypass",
    "proxypassreverse",
    "alias",
    "scriptalias",
    "sslcertificatefile",
    "sslcertificatekeyfile",
    "customlog",
    "errorlog",
    "include",
    "includeoptional",
];

fn strip_hash_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Parse Nginx configuration directives while tracking nested `server` / `location` block context.
pub fn parse_nginx_config(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<WebParseResult, PluginError> {
    let mut result = WebParseResult::default();
    let mut block_stack: Vec<String> = Vec::new();

    for (idx, raw_line) in text.split('\n').enumerate() {
        if idx % 1024 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let line_number = (idx as u64) + 1;
        let line = strip_hash_comment(raw_line.strip_suffix('\r').unwrap_or(raw_line)).trim();
        if line.is_empty() {
            continue;
        }

        // Handle block openings / closings and directives on the same or separate lines.
        let mut remaining = line;
        while !remaining.is_empty() {
            remaining = remaining.trim_start();
            if remaining.is_empty() {
                break;
            }
            if let Some(after_close) = remaining.strip_prefix('}') {
                block_stack.pop();
                remaining = after_close;
                continue;
            }

            // Find next delimiter: `;`, `{`, or `}`
            let next_delim = remaining.find([';', '{', '}']);
            let (segment, delim, rest) = match next_delim {
                Some(pos) => (
                    remaining[..pos].trim(),
                    Some(remaining.as_bytes()[pos] as char),
                    &remaining[pos + 1..],
                ),
                None => (remaining.trim(), None, ""),
            };

            match delim {
                Some('{') => {
                    let label = if segment.is_empty() {
                        "block".to_owned()
                    } else {
                        segment.split_whitespace().collect::<Vec<_>>().join(" ")
                    };
                    if block_stack.len() < 32 {
                        block_stack.push(label);
                    }
                }
                Some(';') | Some('}') | None => {
                    if !segment.is_empty() {
                        let mut parts = segment.splitn(2, char::is_whitespace);
                        if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
                            let key_lower = key.to_ascii_lowercase();
                            let val_trim = val.trim();
                            if NGINX_DIRECTIVES.contains(&key_lower.as_str())
                                && !val_trim.is_empty()
                            {
                                if result.records.len() >= max_records {
                                    result.truncated = true;
                                    return Ok(result);
                                }
                                let ctx = if block_stack.is_empty() {
                                    None
                                } else {
                                    Some(block_stack.join(" > "))
                                };
                                result.records.push(WebDirectiveRecord {
                                    service: "nginx",
                                    directive: key.to_owned(),
                                    value: val_trim.to_owned(),
                                    block_context: ctx,
                                    line_number,
                                });
                            }
                        }
                    }
                    if delim == Some('}') {
                        block_stack.pop();
                    }
                }
                _ => {}
            }
            remaining = rest;
        }
    }

    Ok(result)
}

/// Parse Apache `httpd.conf` / `apache2.conf` directives while tracking `<VirtualHost>`, `<Directory>`, `<Location>` context.
pub fn parse_apache_config(
    text: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<WebParseResult, PluginError> {
    let mut result = WebParseResult::default();
    let mut block_stack: Vec<String> = Vec::new();

    for (idx, raw_line) in text.split('\n').enumerate() {
        if idx % 1024 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let line_number = (idx as u64) + 1;
        let line = strip_hash_comment(raw_line.strip_suffix('\r').unwrap_or(raw_line)).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("</") && line.ends_with('>') {
            block_stack.pop();
            continue;
        }
        if line.starts_with('<') && line.ends_with('>') && !line.starts_with("</") {
            let inner = line[1..line.len() - 1].trim();
            if !inner.is_empty() && block_stack.len() < 32 {
                block_stack.push(inner.to_owned());
            }
            continue;
        }

        let mut parts = line.splitn(2, char::is_whitespace);
        let (Some(key), Some(val)) = (parts.next(), parts.next()) else {
            continue;
        };
        let key_lower = key.to_ascii_lowercase();
        let val_trim = val.trim();
        if !APACHE_DIRECTIVES.contains(&key_lower.as_str()) || val_trim.is_empty() {
            continue;
        }

        if result.records.len() >= max_records {
            result.truncated = true;
            break;
        }

        let ctx = if block_stack.is_empty() {
            None
        } else {
            Some(block_stack.join(" > "))
        };
        result.records.push(WebDirectiveRecord {
            service: "apache",
            directive: key.to_owned(),
            value: val_trim.to_owned(),
            block_context: ctx,
            line_number,
        });
    }

    Ok(result)
}
