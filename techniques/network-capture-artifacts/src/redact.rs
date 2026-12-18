//! Credential, cookie, and sensitive query-parameter redaction utilities.

const REDACTED: &str = "[REDACTED]";
pub const MAX_URL_BYTES: usize = 4096;
pub const MAX_HEADER_VALUE_BYTES: usize = 1024;

/// Returns true if an HTTP header carries authentication material or session cookies
/// whose raw value must never be emitted.
pub fn is_sensitive_auth_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "x-csrf-token"
            | "x-xsrf-token"
    )
}

/// Returns true if a URL query parameter key is likely to carry credentials or secrets.
pub fn is_sensitive_query_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    const EXACT: &[&str] = &[
        "key",
        "pwd",
        "pass",
        "jwt",
        "sid",
        "session",
        "sig",
        "signature",
        "x-amz-security-token",
    ];
    if EXACT.contains(&lower.as_str()) {
        return true;
    }

    const SUBSTRINGS: &[&str] = &[
        "token",
        "password",
        "passwd",
        "secret",
        "auth",
        "credential",
        "apikey",
        "api_key",
        "api-key",
        "access_key",
        "private_key",
        "sessionid",
        "session_id",
        "cookie",
        "bearer",
    ];
    if SUBSTRINGS.iter().any(|needle| lower.contains(needle)) {
        return true;
    }

    lower.ends_with("_key")
        || lower.ends_with("-key")
        || lower.starts_with("key_")
        || lower.starts_with("key-")
}

/// Sanitize a URL and redact inline userinfo credentials as well as sensitive query/fragment values.
pub fn redact_url(raw: &str) -> String {
    let cleaned = sanitize_text(raw, MAX_URL_BYTES);
    let (without_frag, fragment) = match cleaned.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (cleaned.as_str(), None),
    };
    let (base, query) = match without_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_frag, None),
    };

    let mut out = redact_userinfo(base);
    if let Some(q) = query {
        out.push('?');
        out.push_str(&redact_query_pairs(q));
    }
    if let Some(f) = fragment {
        out.push('#');
        if f.contains('=') {
            out.push_str(&redact_query_pairs(f));
        } else {
            out.push_str(f);
        }
    }
    truncate_utf8(&out, MAX_URL_BYTES)
}

fn redact_userinfo(base: &str) -> String {
    let Some(scheme_end) = base.find("://") else {
        return base.to_owned();
    };
    let auth_start = scheme_end + 3;
    let rest = &base[auth_start..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some(at_pos) = authority.rfind('@') {
        let mut rebuilt = String::with_capacity(base.len());
        rebuilt.push_str(&base[..auth_start]);
        rebuilt.push_str(REDACTED);
        rebuilt.push('@');
        rebuilt.push_str(&authority[at_pos + 1..]);
        rebuilt.push_str(&rest[authority_end..]);
        return rebuilt;
    }
    base.to_owned()
}

fn redact_query_pairs(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    for (idx, part) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((key, _val)) = part.split_once('=') {
            if is_sensitive_query_key(key) {
                out.push_str(key);
                out.push('=');
                out.push_str(REDACTED);
            } else {
                out.push_str(part);
            }
        } else {
            out.push_str(part);
        }
    }
    out
}

/// Extract the hostname from an absolute URL or host:port string.
pub fn extract_host_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = if let Some(pos) = trimmed.find("://") {
        &trimmed[pos + 3..]
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    normalize_host(host_port)
}

/// Strip surrounding whitespace and optional `:port` from a Host header or authority.
pub fn normalize_host(host_port: &str) -> Option<String> {
    let h = sanitize_text(host_port, 512);
    if h.is_empty() {
        return None;
    }
    if let Some(rest) = h.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let v6 = &rest[..end];
            if !v6.is_empty() {
                return Some(v6.to_owned());
            }
        }
        return Some(h);
    }
    if let Some((host, port)) = h.rsplit_once(':') {
        if !host.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return Some(host.to_owned());
        }
    }
    Some(h)
}

/// Strip ASCII control characters, trim outer whitespace, and bound length on a UTF-8 boundary.
pub fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.trim().chars() {
        if ch.is_control() {
            if ch == '\t' {
                out.push(' ');
            }
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_query_and_userinfo_values() {
        let url = "https://alice:hunter2@api.example.com/v1/items?page=2&api_key=sk_live_12345&token=eyJhbGci&password=secretpw&auth=xyz&secret=s1&key=k9&sort=asc#access_token=fragtok";
        let redacted = redact_url(url);
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("sk_live_12345"));
        assert!(!redacted.contains("eyJhbGci"));
        assert!(!redacted.contains("secretpw"));
        assert!(!redacted.contains("xyz"));
        assert!(!redacted.contains("s1"));
        assert!(!redacted.contains("k9"));
        assert!(!redacted.contains("fragtok"));
        assert!(redacted.contains("page=2"));
        assert!(redacted.contains("sort=asc"));
        assert!(redacted.contains("api_key=[REDACTED]"));
        assert!(redacted.contains("token=[REDACTED]"));
        assert!(redacted.contains("password=[REDACTED]"));
        assert!(redacted.contains("auth=[REDACTED]"));
        assert!(redacted.contains("secret=[REDACTED]"));
        assert!(redacted.contains("key=[REDACTED]"));
        assert!(redacted.contains("https://[REDACTED]@api.example.com/v1/items"));
    }

    #[test]
    fn detects_sensitive_headers_case_insensitively() {
        assert!(is_sensitive_auth_header("Authorization"));
        assert!(is_sensitive_auth_header("proxy-authorization"));
        assert!(is_sensitive_auth_header("COOKIE"));
        assert!(is_sensitive_auth_header("Set-Cookie"));
        assert!(!is_sensitive_auth_header("User-Agent"));
        assert!(!is_sensitive_auth_header("Content-Type"));
    }

    #[test]
    fn extracts_host_from_ipv4_and_ipv6_urls() {
        assert_eq!(
            extract_host_from_url("https://example.com:8443/path").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            extract_host_from_url("http://[::1]:8080/test").as_deref(),
            Some("::1")
        );
    }
}
