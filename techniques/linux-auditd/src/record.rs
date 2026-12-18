//! Single-line Linux auditd record parser with nested `msg='...'` and audit hex decoding.

const MAX_FIELDS_PER_RECORD: usize = 1024;
const MAX_RECORD_TYPE_LEN: usize = 64;
const MAX_NODE_LEN: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldValue {
    pub raw: String,
    pub is_quoted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub node: Option<String>,
    pub record_type: String,
    pub epoch_secs: u64,
    pub millis: u16,
    pub serial: u64,
    pub line_number: u64,
    pub fields: Vec<(String, FieldValue)>,
    pub nested_fields: Vec<(String, FieldValue)>,
    pub avc_verdict: Option<String>,
    pub avc_permissions: Vec<String>,
}

/// Parse a single Linux auditd log line into an [`AuditRecord`].
///
/// Expected format:
/// `[node=<host> ]type=<TYPE> msg=audit(<epoch_sec>.<millis>:<serial>): [body...]`
pub fn parse_record_line(line: &str, line_number: u64) -> Option<AuditRecord> {
    let mut rest = line.trim_matches(|c| c == '\r' || c == '\n' || c == ' ' || c == '\t');
    if rest.is_empty() {
        return None;
    }

    // Optional `node=<host> ` prefix.
    let mut node = None;
    if let Some(after_node) = rest.strip_prefix("node=") {
        let end = after_node
            .find(|c: char| c == ' ' || c == '\t')
            .unwrap_or(after_node.len());
        let raw_node = &after_node[..end];
        if !raw_node.is_empty() && raw_node.len() <= MAX_NODE_LEN && !is_unset_sentinel(raw_node) {
            node = Some(sanitize_text(raw_node));
        }
        rest = after_node[end..].trim_start_matches([' ', '\t']);
    }

    // Required `type=<TYPE>` token.
    let after_type = rest.strip_prefix("type=")?;
    let type_end = after_type.find(|c: char| c == ' ' || c == '\t')?;
    let record_type = &after_type[..type_end];
    if record_type.is_empty() || record_type.len() > MAX_RECORD_TYPE_LEN {
        return None;
    }
    let record_type = record_type.to_owned();
    rest = after_type[type_end..].trim_start_matches([' ', '\t']);

    // Required `msg=audit(<epoch_sec>.<millis>:<serial>):` header.
    let after_audit = rest.strip_prefix("msg=audit(")?;
    let close_paren = after_audit.find(')')?;
    let header_inner = &after_audit[..close_paren];
    let after_paren = &after_audit[close_paren + 1..];
    let body = after_paren.strip_prefix(':')?;

    let (ts_part, serial_str) = header_inner.split_once(':')?;
    let (epoch_str, millis_str) = ts_part.split_once('.')?;
    let epoch_secs = epoch_str.parse::<u64>().ok()?;
    let millis = parse_millis(millis_str)?;
    let serial = serial_str.parse::<u64>().ok()?;

    let mut fields = Vec::new();
    let mut nested_fields = Vec::new();
    let mut avc_verdict = None;
    let mut avc_permissions = Vec::new();

    let body_trimmed = body.trim_start_matches([' ', '\t']);
    let kv_slice = if record_type == "AVC" || record_type == "USER_AVC" {
        if let Some((verdict, perms, remainder)) = parse_avc_prefix(body_trimmed) {
            avc_verdict = Some(verdict);
            avc_permissions = perms;
            remainder
        } else {
            body_trimmed
        }
    } else {
        body_trimmed
    };

    parse_kv_stream(
        kv_slice,
        true,
        &mut fields,
        &mut nested_fields,
        &mut avc_verdict,
        &mut avc_permissions,
    );

    Some(AuditRecord {
        node,
        record_type,
        epoch_secs,
        millis,
        serial,
        line_number,
        fields,
        nested_fields,
        avc_verdict,
        avc_permissions,
    })
}

fn parse_millis(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ms = match s.len() {
        1 => s.parse::<u16>().ok()? * 100,
        2 => s.parse::<u16>().ok()? * 10,
        3 => s.parse::<u16>().ok()?,
        _ => s[..3].parse::<u16>().ok()?,
    };
    if ms <= 999 { Some(ms) } else { None }
}

/// Parse an `avc:  denied  { read open } for  ...` prefix if present.
fn parse_avc_prefix(s: &str) -> Option<(String, Vec<String>, &str)> {
    let rest = s.strip_prefix("avc:")?.trim_start_matches([' ', '\t']);
    let verdict_end = rest
        .find(|c: char| c == ' ' || c == '\t')
        .unwrap_or(rest.len());
    let verdict = &rest[..verdict_end];
    if verdict != "denied" && verdict != "granted" {
        return None;
    }
    let mut rest = rest[verdict_end..].trim_start_matches([' ', '\t']);
    let mut perms = Vec::new();
    if let Some(after_open) = rest.strip_prefix('{') {
        if let Some(close) = after_open.find('}') {
            for perm in after_open[..close].split_whitespace() {
                if !perm.is_empty() && perms.len() < 64 {
                    perms.push(sanitize_text(perm));
                }
            }
            rest = after_open[close + 1..].trim_start_matches([' ', '\t']);
        }
    }
    if let Some(after_for) = rest.strip_prefix("for") {
        if after_for.is_empty() || after_for.starts_with([' ', '\t']) {
            rest = after_for.trim_start_matches([' ', '\t']);
        }
    }
    Some((verdict.to_owned(), perms, rest))
}

fn is_field_delim(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == 0x1d
}

fn parse_kv_stream(
    input: &str,
    allow_nested_msg: bool,
    fields: &mut Vec<(String, FieldValue)>,
    nested_fields: &mut Vec<(String, FieldValue)>,
    avc_verdict: &mut Option<String>,
    avc_permissions: &mut Vec<String>,
) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len && fields.len() < MAX_FIELDS_PER_RECORD {
        while i < len && is_field_delim(bytes[i]) {
            i += 1;
        }
        if i >= len {
            break;
        }

        // Scan token start until '=' or delimiter.
        let tok_start = i;
        while i < len && !is_field_delim(bytes[i]) && bytes[i] != b'=' {
            i += 1;
        }

        if i >= len || bytes[i] != b'=' {
            // Bare token without '='. Inside nested `msg='...'`, unquoted values like
            // `op=adding user` span spaces; append to the previous unquoted value.
            if !allow_nested_msg {
                let word = &input[tok_start..i];
                if !word.is_empty() && word != "for" {
                    if let Some((_, last_val)) = fields.last_mut() {
                        if !last_val.is_quoted && last_val.raw.len() < 1024 {
                            last_val.raw.push(' ');
                            last_val.raw.push_str(word);
                        }
                    }
                }
            }
            continue;
        }

        let key = &input[tok_start..i];
        i += 1; // skip '='

        if key.is_empty() {
            // Skip malformed `=val`.
            while i < len && !is_field_delim(bytes[i]) {
                i += 1;
            }
            continue;
        }

        if i >= len || is_field_delim(bytes[i]) {
            fields.push((
                key.to_owned(),
                FieldValue {
                    raw: String::new(),
                    is_quoted: false,
                },
            ));
            continue;
        }

        if allow_nested_msg && key == "msg" && bytes[i] == b'\'' {
            let content_start = i + 1;
            let end_rel = bytes[content_start..].iter().position(|&b| b == b'\'');
            let content_end = match end_rel {
                Some(rel) => {
                    i = content_start + rel + 1;
                    content_start + rel
                }
                None => {
                    i = len;
                    len
                }
            };
            let inner = input[content_start..content_end].trim_start_matches([' ', '\t']);
            let inner_kv = if avc_verdict.is_none() {
                if let Some((verdict, perms, rem)) = parse_avc_prefix(inner) {
                    *avc_verdict = Some(verdict);
                    *avc_permissions = perms;
                    rem
                } else {
                    inner
                }
            } else {
                inner
            };
            let mut dummy_nested = Vec::new();
            parse_kv_stream(
                inner_kv,
                false,
                nested_fields,
                &mut dummy_nested,
                avc_verdict,
                avc_permissions,
            );
            continue;
        }

        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let content_start = i + 1;
            let end_rel = bytes[content_start..].iter().position(|&b| b == quote);
            let content_end = match end_rel {
                Some(rel) => {
                    i = content_start + rel + 1;
                    content_start + rel
                }
                None => {
                    i = len;
                    len
                }
            };
            fields.push((
                key.to_owned(),
                FieldValue {
                    raw: input[content_start..content_end].to_owned(),
                    is_quoted: true,
                },
            ));
        } else {
            let val_start = i;
            while i < len && !is_field_delim(bytes[i]) {
                i += 1;
            }
            fields.push((
                key.to_owned(),
                FieldValue {
                    raw: input[val_start..i].to_owned(),
                    is_quoted: false,
                },
            ));
        }
    }
}

/// Returns true if `s` is an auditd placeholder indicating an unset/absent value.
pub fn is_unset_sentinel(s: &str) -> bool {
    matches!(s, "" | "?" | "(null)" | "(none)")
}

/// Returns true if `s` is an unquoted auditd uppercase-hex-encoded byte string.
pub fn is_audit_hex(s: &str) -> bool {
    s.len() >= 2
        && s.len() % 2 == 0
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}

/// Decode raw bytes for an auditd field (such as `EXECVE` `a0`, `a0[0]`).
/// Quoted fields are kept verbatim; unquoted uppercase hex strings are hex-decoded.
pub fn decode_audit_bytes(field: &FieldValue) -> Vec<u8> {
    if field.is_quoted {
        return field.raw.as_bytes().to_vec();
    }
    if is_audit_hex(&field.raw) {
        if let Ok(decoded) = hex::decode(&field.raw) {
            return decoded;
        }
    }
    field.raw.as_bytes().to_vec()
}

/// Decode an auditd string field (such as `name`, `cwd`, `cmd`, `exe`, `comm`, `key`).
/// Returns `None` for unset sentinels (`?`, `(null)`, `(none)`).
pub fn decode_audit_string(field: &FieldValue) -> Option<String> {
    if is_unset_sentinel(&field.raw) {
        return None;
    }
    if field.is_quoted {
        return Some(sanitize_text(&field.raw));
    }
    if is_audit_hex(&field.raw) {
        if let Ok(decoded) = hex::decode(&field.raw) {
            let text = String::from_utf8_lossy(&decoded);
            return Some(sanitize_text(&text));
        }
    }
    Some(sanitize_text(&field.raw))
}

/// Decode an auditd `proctitle=...` field where NUL (`0x00`) bytes separate argv entries.
pub fn decode_proctitle(field: &FieldValue) -> Option<String> {
    if is_unset_sentinel(&field.raw) {
        return None;
    }
    if field.is_quoted {
        let cleaned = sanitize_text(&field.raw);
        return if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        };
    }
    if field.raw.len() >= 2
        && field.raw.len() % 2 == 0
        && field.raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if let Ok(mut bytes) = hex::decode(&field.raw) {
            while bytes.last() == Some(&0) {
                bytes.pop();
            }
            for b in &mut bytes {
                if *b == 0 {
                    *b = b' ';
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            let cleaned = sanitize_text(&text);
            return if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            };
        }
    }
    let cleaned = sanitize_text(&field.raw);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Replace ASCII/Unicode control characters with spaces so emitted JSON attributes remain clean.
pub fn sanitize_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_syscall_with_node_and_enriched_separator() {
        let line = "node=srv-01 type=SYSCALL msg=audit(1700000100.123:456): arch=c000003e syscall=59 success=yes exit=0 pid=2002 comm=\"curl\" exe=\"/usr/bin/curl\" key=\"exec_watch\"\x1dARCH=x86_64 SYSCALL=execve";
        let rec = parse_record_line(line, 1).unwrap();
        assert_eq!(rec.node.as_deref(), Some("srv-01"));
        assert_eq!(rec.record_type, "SYSCALL");
        assert_eq!(rec.epoch_secs, 1_700_000_100);
        assert_eq!(rec.millis, 123);
        assert_eq!(rec.serial, 456);
        assert!(
            rec.fields
                .iter()
                .any(|(k, v)| k == "exe" && v.raw == "/usr/bin/curl" && v.is_quoted)
        );
        assert!(
            rec.fields
                .iter()
                .any(|(k, v)| k == "key" && v.raw == "exec_watch" && v.is_quoted)
        );
        assert!(
            rec.fields
                .iter()
                .any(|(k, v)| k == "SYSCALL" && v.raw == "execve")
        );
    }

    #[test]
    fn parses_nested_user_auth_and_hex_cmd() {
        let line = "type=USER_CMD msg=audit(1700000305.250:502): pid=3150 uid=1000 auid=1000 msg='cwd=\"/home/alice\" cmd=636174202F6574632F736861646F77 terminal=pts/1 res=success'";
        let rec = parse_record_line(line, 7).unwrap();
        assert_eq!(rec.record_type, "USER_CMD");
        let cmd = rec
            .nested_fields
            .iter()
            .find(|(k, _)| k == "cmd")
            .map(|(_, v)| v)
            .unwrap();
        assert!(!cmd.is_quoted);
        assert_eq!(
            decode_audit_string(cmd).as_deref(),
            Some("cat /etc/shadow")
        );
    }

    #[test]
    fn parses_avc_prefix_and_eoe() {
        let avc = "type=AVC msg=audit(1700000400.777:600): avc:  denied  { read open } for  pid=4100 comm=\"nginx\" name=\"shadow\" ino=262144 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0";
        let rec = parse_record_line(avc, 10).unwrap();
        assert_eq!(rec.avc_verdict.as_deref(), Some("denied"));
        assert_eq!(rec.avc_permissions, vec!["read", "open"]);
        assert!(rec.fields.iter().any(|(k, v)| k == "pid" && v.raw == "4100"));

        let eoe = "type=EOE msg=audit(1700000400.777:600):";
        let eoe_rec = parse_record_line(eoe, 11).unwrap();
        assert_eq!(eoe_rec.record_type, "EOE");
        assert!(eoe_rec.fields.is_empty());
    }

    #[test]
    fn decodes_proctitle_with_nul_separators() {
        let fv = FieldValue {
            raw: "2F7573722F62696E2F6375726C002D730068747470733A2F2F6578616D706C652E636F6D00"
                .to_owned(),
            is_quoted: false,
        };
        assert_eq!(
            decode_proctitle(&fv).as_deref(),
            Some("/usr/bin/curl -s https://example.com")
        );
    }
}
