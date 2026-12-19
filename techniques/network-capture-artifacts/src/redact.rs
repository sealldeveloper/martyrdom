//! URL, host, and HTTP header sanitization utilities.

pub const MAX_URL_BYTES: usize = 4096;
pub const MAX_HEADER_VALUE_BYTES: usize = 1024;

/// Returns true if an HTTP header carries authentication material or session cookies.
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

/// Sanitize a URL while preserving userinfo, query parameters, and fragments verbatim
/// within `MAX_URL_BYTES` (stripping ASCII control characters only).
pub fn redact_url(raw: &str) -> String {
    sanitize_text(raw, MAX_URL_BYTES)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_query_fragment_and_userinfo_values_verbatim() {
        let url = "https://alice:hunter2@api.example.com/v1/items?page=2&api_key=sk_live_12345&token=eyJhbGci&password=secretpw&auth=xyz&secret=s1&key=k9&sort=asc#access_token=fragtok";
        let preserved = redact_url(url);
        assert_eq!(preserved, url);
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
