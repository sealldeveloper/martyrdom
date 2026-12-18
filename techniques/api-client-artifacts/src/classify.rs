//! Secret classification, header/URL redaction, Base64 decoding, and UTC timestamp formatting.

use serde_json::Value;
use zeroize::Zeroizing;

/// Classified credential extracted from a header, URL, auth block, or environment variable.
pub struct ClassifiedCredential {
    pub credential_kind: &'static str,
    pub key_name: Option<String>,
    pub username: Option<String>,
    pub secret: Zeroizing<String>,
}

/// Sanitized URL result with extracted hostname and any credentials stripped from userinfo or query.
pub struct SanitizedUrl {
    pub sanitized_url: String,
    pub host: Option<String>,
    pub credentials: Vec<ClassifiedCredential>,
}

/// Returns true if a value is empty or an unresolved template placeholder (e.g. `{{token}}`, `{% ... %}`).
pub fn is_template_placeholder(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("{{") && trimmed.ends_with("}}") && trimmed.len() >= 4 {
        let inner = &trimmed[2..trimmed.len() - 2];
        if !inner.contains("{{") && !inner.contains("}}") {
            return true;
        }
    }
    if trimmed.starts_with("{%") && trimmed.ends_with("%}") && trimmed.len() >= 4 {
        let inner = &trimmed[2..trimmed.len() - 2];
        if !inner.contains("{%") && !inner.contains("%}") {
            return true;
        }
    }
    if trimmed.starts_with("${") && trimmed.ends_with('}') && trimmed.len() >= 4 {
        let inner = &trimmed[2..trimmed.len() - 1];
        if !inner.contains("${") && !inner.contains('}') {
            return true;
        }
    }
    if trimmed == "[REDACTED]" {
        return true;
    }
    false
}

/// Returns true if an environment/variable key name indicates a secret.
pub fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    // Common non-secret metadata keys that may contain "key" or "auth" substrings.
    const ALLOWLIST: &[&str] = &[
        "pubkey",
        "public_key",
        "publickey",
        "key_id",
        "keyid",
        "auth_url",
        "auth_endpoint",
        "auth_host",
        "auth_domain",
        "auth_type",
        "auth_mode",
        "auth_method",
        "token_url",
        "token_endpoint",
        "token_type",
        "token_expiry",
        "token_expires_in",
        "password_url",
        "secret_name",
    ];
    if ALLOWLIST.contains(&lower.as_str()) {
        return false;
    }
    const PATTERNS: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "apikey",
        "api_key",
        "api-key",
        "auth",
        "bearer",
        "credential",
        "cred",
        "cookie",
        "session",
        "private_key",
        "privatekey",
        "privkey",
        "access_key",
        "accesskey",
        "signing_key",
        "client_secret",
        "jwt",
        "pat",
        "passphrase",
        "key",
    ];
    for pat in PATTERNS {
        if *pat == "pat" || *pat == "pwd" || *pat == "jwt" || *pat == "cred" {
            // Require word boundary for short tokens to avoid matching "path", "update", etc.
            if has_word_segment(&lower, pat) {
                return true;
            }
        } else if lower.contains(pat) {
            return true;
        }
    }
    false
}

fn has_word_segment(lower: &str, needle: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| seg == needle)
}

/// Returns true if an HTTP header name commonly carries credentials or sensitive session material.
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-auth-token"
            | "x-access-token"
            | "x-secret-key"
            | "x-client-secret"
            | "x-session-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "cookie"
            | "set-cookie"
            | "x-amz-security-token"
            | "ocp-apim-subscription-key"
            | "private-token"
    ) || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("auth")
        || lower.ends_with("-key")
        || lower.ends_with("_key")
}

/// Returns true if a query parameter name indicates a secret.
pub fn is_sensitive_query_param(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "api_key"
            | "apikey"
            | "api-key"
            | "key"
            | "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "auth"
            | "auth_token"
            | "secret"
            | "client_secret"
            | "password"
            | "passwd"
            | "pwd"
            | "sig"
            | "signature"
            | "session"
            | "session_id"
            | "x-amz-security-token"
            | "x-amz-signature"
            | "x-api-key"
    ) || is_sensitive_key_name(&lower)
}

/// Heuristic check for well-known secret token prefixes / JWT structure in values.
pub fn looks_like_secret_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 12 || is_template_placeholder(trimmed) {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-live-",
        "sk_live_",
        "sk-test-",
        "sk_test_",
        "sk-proj-",
        "sk-ant-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "AKIA",
        "ASIA",
        "AIza",
        "glpat-",
        "npm_",
        "pypi-",
        "SG.",
        "Bearer ",
        "-----BEGIN ",
    ];
    if PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    // Standard JWT: 3 base64url segments starting with eyJ.
    if trimmed.starts_with("eyJ") {
        let mut parts = trimmed.split('.');
        if let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && a.len() >= 10
            && b.len() >= 10
            && c.len() >= 10
            && [a, b, c].iter().all(|p| {
                p.bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_' || ch == b'=')
            })
        {
            return true;
        }
    }
    false
}

/// Classify a single HTTP header `(name, value)`.
/// Returns `(inferred_auth_type, optional_credential)`.
pub fn classify_header(name: &str, value: &str) -> (Option<&'static str>, Option<ClassifiedCredential>) {
    let header_name = name.trim();
    let lower = header_name.to_ascii_lowercase();
    let trimmed_val = value.trim();

    if lower == "authorization" || lower == "proxy-authorization" {
        return classify_authorization_value(header_name, trimmed_val);
    }

    if lower == "cookie" || lower == "set-cookie" {
        if is_template_placeholder(trimmed_val) {
            return (Some("cookie"), None);
        }
        return (
            Some("cookie"),
            Some(ClassifiedCredential {
                credential_kind: "cookie",
                key_name: Some(header_name.to_owned()),
                username: None,
                secret: Zeroizing::new(trimmed_val.to_owned()),
            }),
        );
    }

    if lower == "x-api-key"
        || lower == "api-key"
        || lower == "apikey"
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower == "ocp-apim-subscription-key"
    {
        if is_template_placeholder(trimmed_val) {
            return (Some("apikey"), None);
        }
        return (
            Some("apikey"),
            Some(ClassifiedCredential {
                credential_kind: "api_key",
                key_name: Some(header_name.to_owned()),
                username: None,
                secret: Zeroizing::new(trimmed_val.to_owned()),
            }),
        );
    }

    if is_sensitive_header_name(header_name) {
        if is_template_placeholder(trimmed_val) {
            return (None, None);
        }
        let kind = if lower.contains("token") {
            "bearer_token"
        } else if lower.contains("key") {
            "api_key"
        } else {
            "auth_header"
        };
        return (
            None,
            Some(ClassifiedCredential {
                credential_kind: kind,
                key_name: Some(header_name.to_owned()),
                username: None,
                secret: Zeroizing::new(trimmed_val.to_owned()),
            }),
        );
    }

    // Even if header name wasn't flagged, inspect for obvious secret token values (e.g. JWT / sk-live).
    if looks_like_secret_value(trimmed_val) {
        return (
            None,
            Some(ClassifiedCredential {
                credential_kind: "auth_header",
                key_name: Some(header_name.to_owned()),
                username: None,
                secret: Zeroizing::new(trimmed_val.to_owned()),
            }),
        );
    }

    (None, None)
}

fn classify_authorization_value(
    header_name: &str,
    trimmed_val: &str,
) -> (Option<&'static str>, Option<ClassifiedCredential>) {
    if trimmed_val.is_empty() {
        return (None, None);
    }
    let (scheme, rest) = match trimmed_val.split_once(char::is_whitespace) {
        Some((s, r)) => (s.trim(), r.trim()),
        None => ("", trimmed_val),
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "bearer" => {
            if is_template_placeholder(rest) {
                return (Some("bearer"), None);
            }
            (
                Some("bearer"),
                Some(ClassifiedCredential {
                    credential_kind: "bearer_token",
                    key_name: Some(header_name.to_owned()),
                    username: None,
                    secret: Zeroizing::new(rest.to_owned()),
                }),
            )
        }
        "basic" => {
            if is_template_placeholder(rest) {
                return (Some("basic"), None);
            }
            if let Some(decoded) = decode_base64_utf8(rest) {
                if let Some((user, pass)) = decoded.split_once(':') {
                    let username = (!user.is_empty()).then(|| user.to_owned());
                    let secret_val = if !pass.is_empty() {
                        pass.to_owned()
                    } else {
                        decoded.as_str().to_owned()
                    };
                    return (
                        Some("basic"),
                        Some(ClassifiedCredential {
                            credential_kind: "basic_auth",
                            key_name: Some(header_name.to_owned()),
                            username,
                            secret: Zeroizing::new(secret_val),
                        }),
                    );
                }
            }
            (
                Some("basic"),
                Some(ClassifiedCredential {
                    credential_kind: "basic_auth",
                    key_name: Some(header_name.to_owned()),
                    username: None,
                    secret: Zeroizing::new(rest.to_owned()),
                }),
            )
        }
        "apikey" | "api-key" => {
            if is_template_placeholder(rest) {
                return (Some("apikey"), None);
            }
            (
                Some("apikey"),
                Some(ClassifiedCredential {
                    credential_kind: "api_key",
                    key_name: Some(header_name.to_owned()),
                    username: None,
                    secret: Zeroizing::new(rest.to_owned()),
                }),
            )
        }
        "token" => {
            if is_template_placeholder(rest) {
                return (Some("token"), None);
            }
            (
                Some("token"),
                Some(ClassifiedCredential {
                    credential_kind: "bearer_token",
                    key_name: Some(header_name.to_owned()),
                    username: None,
                    secret: Zeroizing::new(rest.to_owned()),
                }),
            )
        }
        "digest" => {
            if is_template_placeholder(rest) {
                return (Some("digest"), None);
            }
            (
                Some("digest"),
                Some(ClassifiedCredential {
                    credential_kind: "auth_header",
                    key_name: Some(header_name.to_owned()),
                    username: None,
                    secret: Zeroizing::new(trimmed_val.to_owned()),
                }),
            )
        }
        "aws4-hmac-sha256" => {
            if is_template_placeholder(rest) {
                return (Some("awsv4"), None);
            }
            (
                Some("awsv4"),
                Some(ClassifiedCredential {
                    credential_kind: "auth_header",
                    key_name: Some(header_name.to_owned()),
                    username: None,
                    secret: Zeroizing::new(trimmed_val.to_owned()),
                }),
            )
        }
        _ => {
            if is_template_placeholder(trimmed_val) {
                return (Some("custom"), None);
            }
            (
                Some("custom"),
                Some(ClassifiedCredential {
                    credential_kind: "auth_header",
                    key_name: Some(header_name.to_owned()),
                    username: None,
                    secret: Zeroizing::new(trimmed_val.to_owned()),
                }),
            )
        }
    }
}

/// Sanitize a URL by extracting `host`, redacting any `user:pass@` credentials,
/// and redacting sensitive query parameter values.
pub fn sanitize_url(raw: &str) -> SanitizedUrl {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return SanitizedUrl {
            sanitized_url: String::new(),
            host: None,
            credentials: Vec::new(),
        };
    }

    let mut credentials = Vec::new();

    // Split fragment `#...`
    let (before_frag, fragment) = match trimmed.split_once('#') {
        Some((l, r)) => (l, Some(r)),
        None => (trimmed, None),
    };

    // Split query `?...`
    let (base_part, query_part) = match before_frag.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (before_frag, None),
    };

    // Parse scheme + authority + path
    let (sanitized_base, host) = if let Some(scheme_pos) = base_part.find("://") {
        let scheme = &base_part[..scheme_pos];
        let after_scheme = &base_part[scheme_pos + 3..];
        let (authority, path) = match after_scheme.find('/') {
            Some(slash) => (&after_scheme[..slash], &after_scheme[slash..]),
            None => (after_scheme, ""),
        };
        let (sanitized_auth, host) = sanitize_authority(authority, &mut credentials);
        (format!("{scheme}://{sanitized_auth}{path}"), host)
    } else {
        // URL without scheme (e.g. `{{baseUrl}}/v1/users` or `api.example.com/v1`)
        let host = extract_schemeless_host(base_part);
        (base_part.to_owned(), host)
    };

    let sanitized_query = query_part.map(|q| sanitize_query(q, &mut credentials));

    let mut out = sanitized_base;
    if let Some(q) = sanitized_query {
        out.push('?');
        out.push_str(&q);
    }
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }

    SanitizedUrl {
        sanitized_url: out,
        host,
        credentials,
    }
}

fn sanitize_authority(
    authority: &str,
    credentials: &mut Vec<ClassifiedCredential>,
) -> (String, Option<String>) {
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    let host = extract_host_from_hostport(hostport);

    if let Some(ui) = userinfo {
        if let Some((user, pass)) = ui.split_once(':') {
            if !is_template_placeholder(pass) {
                credentials.push(ClassifiedCredential {
                    credential_kind: "url_credential",
                    key_name: Some("url_userinfo".into()),
                    username: (!user.is_empty()).then(|| user.to_owned()),
                    secret: Zeroizing::new(pass.to_owned()),
                });
                return (format!("{user}:[REDACTED]@{hostport}"), host);
            }
            return (format!("{user}:{pass}@{hostport}"), host);
        }
        return (format!("{ui}@{hostport}"), host);
    }

    (authority.to_owned(), host)
}

fn extract_host_from_hostport(hostport: &str) -> Option<String> {
    let hp = hostport.trim();
    if hp.is_empty() || is_template_placeholder(hp) {
        return None;
    }
    if let Some(rest) = hp.strip_prefix('[') {
        // IPv6 literal `[::1]:8080`
        let end = rest.find(']')?;
        let ipv6 = &rest[..end];
        if ipv6.is_empty() {
            return None;
        }
        return Some(format!("[{ipv6}]"));
    }
    let host = match hp.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => hp,
    };
    if host.is_empty() || host.contains("{{") || host.contains("}}") || host.contains(' ') {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn extract_schemeless_host(base: &str) -> Option<String> {
    let first = base.split('/').next()?.trim();
    if first.is_empty()
        || first.contains("{{")
        || first.contains("}}")
        || first.starts_with('.')
        || !first.contains('.')
    {
        return None;
    }
    extract_host_from_hostport(first)
}

fn sanitize_query(query: &str, credentials: &mut Vec<ClassifiedCredential>) -> String {
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if (is_sensitive_query_param(k) || looks_like_secret_value(v))
                && !is_template_placeholder(v)
            {
                credentials.push(ClassifiedCredential {
                    credential_kind: "query_secret",
                    key_name: Some(k.to_owned()),
                    username: None,
                    secret: Zeroizing::new(v.to_owned()),
                });
                parts.push(format!("{k}=[REDACTED]"));
            } else {
                parts.push(pair.to_owned());
            }
        } else {
            parts.push(pair.to_owned());
        }
    }
    parts.join("&")
}

/// Pure-Rust strict Base64 decoder (standard or URL-safe alphabet) returning UTF-8 string in `Zeroizing`.
pub fn decode_base64_utf8(input: &str) -> Option<Zeroizing<String>> {
    let raw = decode_base64(input)?;
    let s = String::from_utf8(raw.to_vec()).ok()?;
    Some(Zeroizing::new(s))
}

/// Pure-Rust Base64 decoder supporting standard and URL-safe alphabets with optional padding.
pub fn decode_base64(input: &str) -> Option<Zeroizing<Vec<u8>>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || cleaned.len() > 64 * 1024 {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity((cleaned.len() * 3) / 4));
    let mut buf = 0_u32;
    let mut bits = 0_u8;
    let mut saw_pad = false;
    for &b in &cleaned {
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return None;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Normalize a JSON timestamp value (ISO 8601 string, epoch ms, or epoch secs) into RFC 3339 UTC.
pub fn normalize_timestamp_value(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                normalize_epoch_i64(i)
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).ok().and_then(normalize_epoch_i64)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f >= 0.0 && f < 4_102_444_800_000.0 {
                    normalize_epoch_i64(f as i64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Value::String(s) => normalize_timestamp_str(s),
        _ => None,
    }
}

pub fn normalize_timestamp_str(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let num = s.parse::<i64>().ok()?;
        return normalize_epoch_i64(num);
    }
    // Accept ISO 8601 / RFC 3339-like strings (YYYY-MM-DDTHH:MM:SS...)
    if s.len() >= 19
        && s.as_bytes().get(4) == Some(&b'-')
        && s.as_bytes().get(7) == Some(&b'-')
        && matches!(s.as_bytes().get(10), Some(b'T' | b't' | b' '))
        && s.as_bytes().get(13) == Some(&b':')
        && s.as_bytes().get(16) == Some(&b':')
    {
        let mut normalized = s.to_owned();
        if normalized.as_bytes()[10] == b' ' || normalized.as_bytes()[10] == b't' {
            normalized.replace_range(10..11, "T");
        }
        let has_tz = normalized.ends_with('Z')
            || normalized.ends_with('z')
            || normalized[19..].contains('+')
            || normalized[19..].contains('-');
        if !has_tz {
            normalized.push('Z');
        } else if normalized.ends_with('z') {
            normalized.pop();
            normalized.push('Z');
        }
        return Some(normalized);
    }
    None
}

fn normalize_epoch_i64(val: i64) -> Option<String> {
    if val <= 0 {
        return None;
    }
    // Heuristic: values >= 1e11 are epoch milliseconds (post-1973); smaller values are seconds.
    if val >= 100_000_000_000 {
        format_epoch_ms_utc(val)
    } else {
        format_epoch_secs_utc(val)
    }
}

/// Convert Unix epoch milliseconds to RFC 3339 UTC string.
pub fn format_epoch_ms_utc(ms: i64) -> Option<String> {
    // Reject absurd dates outside 1970..=9999.
    if !(0..=253_402_300_799_999).contains(&ms) {
        return None;
    }
    let secs = ms.div_euclid(1000);
    let rem_ms = ms.rem_euclid(1000);
    let (year, month, day, hour, minute, second) = unix_secs_to_utc(secs)?;
    if rem_ms == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{rem_ms:03}Z"
        ))
    }
}

/// Convert Unix epoch seconds to RFC 3339 UTC string.
pub fn format_epoch_secs_utc(secs: i64) -> Option<String> {
    if !(0..=253_402_300_799).contains(&secs) {
        return None;
    }
    let (year, month, day, hour, minute, second) = unix_secs_to_utc(secs)?;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn unix_secs_to_utc(secs: i64) -> Option<(i32, u32, u32, u32, u32, u32)> {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    let year = i32::try_from(year).ok()?;
    Some((year, m as u32, d as u32, hour, minute, second))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_ms_formatting_matches_known_utc_dates() {
        assert_eq!(
            format_epoch_ms_utc(0).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(
            format_epoch_ms_utc(1_700_000_000_000).as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        assert_eq!(
            format_epoch_ms_utc(1_709_208_000_456).as_deref(),
            Some("2024-02-29T12:00:00.456Z")
        );
    }

    #[test]
    fn url_sanitization_strips_userinfo_and_sensitive_query_params() {
        let s = sanitize_url(
            "https://alice:s3cr3tPass@api.example.com:8443/v1/items?api_key=ak_live_999&page=2#top",
        );
        assert_eq!(s.host.as_deref(), Some("api.example.com"));
        assert_eq!(
            s.sanitized_url,
            "https://alice:[REDACTED]@api.example.com:8443/v1/items?api_key=[REDACTED]&page=2#top"
        );
        assert!(!s.sanitized_url.contains("s3cr3tPass"));
        assert!(!s.sanitized_url.contains("ak_live_999"));
        assert_eq!(s.credentials.len(), 2);
        assert_eq!(s.credentials[0].credential_kind, "url_credential");
        assert_eq!(s.credentials[0].username.as_deref(), Some("alice"));
        assert_eq!(s.credentials[0].secret.as_str(), "s3cr3tPass");
        assert_eq!(s.credentials[1].credential_kind, "query_secret");
        assert_eq!(s.credentials[1].key_name.as_deref(), Some("api_key"));
        assert_eq!(s.credentials[1].secret.as_str(), "ak_live_999");
    }

    #[test]
    fn basic_and_bearer_headers_are_classified() {
        // "admin:hunter2" -> YWRtaW46aHVudGVyMg==
        let (auth, cred) = classify_header("Authorization", "Basic YWRtaW46aHVudGVyMg==");
        assert_eq!(auth, Some("basic"));
        let cred = cred.unwrap();
        assert_eq!(cred.credential_kind, "basic_auth");
        assert_eq!(cred.username.as_deref(), Some("admin"));
        assert_eq!(cred.secret.as_str(), "hunter2");

        let (auth2, cred2) = classify_header("Authorization", "Bearer tok_super_secret");
        assert_eq!(auth2, Some("bearer"));
        let cred2 = cred2.unwrap();
        assert_eq!(cred2.credential_kind, "bearer_token");
        assert_eq!(cred2.secret.as_str(), "tok_super_secret");

        // Placeholders do not emit fake credentials.
        let (auth3, cred3) = classify_header("Authorization", "Bearer {{access_token}}");
        assert_eq!(auth3, Some("bearer"));
        assert!(cred3.is_none());
    }
}
