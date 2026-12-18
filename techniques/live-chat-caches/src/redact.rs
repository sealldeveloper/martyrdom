//! Defense-in-depth token redaction and UTF-8 safe bounded string helpers.
//!
//! Ensures raw auth/session tokens (`xoxc-`, `xoxd-`, `mfa.`, Discord tokens,
//! `mx_access_token`, Matrix `syt_`/`syr_` tokens, `Bearer` credentials) are NEVER
//! emitted in artifacts, warnings, or stderr.

const REDACTED: &str = "[REDACTED]";

/// Returns true if a JSON/storage key name represents an authentication token or secret.
pub fn is_sensitive_token_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "token"
            | "tokens"
            | "auth_token"
            | "authtoken"
            | "access_token"
            | "accesstoken"
            | "refresh_token"
            | "refreshtoken"
            | "session_token"
            | "sessiontoken"
            | "enterprise_token"
            | "enterprisetoken"
            | "mx_access_token"
            | "mx_refresh_token"
            | "mx_crypto_pickle_key"
            | "pickle_key"
            | "xoxc"
            | "xoxd"
            | "cookie"
            | "cookies"
            | "authorization"
            | "password"
            | "secret"
            | "api_key"
            | "apikey"
    ) || lower.ends_with("_access_token")
        || lower.ends_with("_refresh_token")
        || lower.ends_with("_auth_token")
        || lower.ends_with("_session_token")
        || lower.ends_with("_pickle_key")
}

/// Returns true if `text` contains a recognizable raw chat/session token.
pub fn contains_secret_token(text: &str) -> bool {
    redact_tokens(text) != text
}

/// Scrub recognizable Slack, Discord, Matrix, and Bearer auth tokens from any string.
pub fn redact_tokens(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0_usize;

    while i < bytes.len() {
        // 1. Slack tokens: xox[baprsceod]-... (including URL-encoded %xx in xoxd cookies)
        if let Some(end) = match_slack_token(bytes, i) {
            out.push_str(REDACTED);
            i = end;
            continue;
        }
        // 2. Discord MFA tokens: mfa.<base64url>=... (20+ chars)
        if let Some(end) = match_discord_mfa_token(bytes, i) {
            out.push_str(REDACTED);
            i = end;
            continue;
        }
        // 3. Matrix / Synapse access & refresh tokens: syt_..., syr_..., mda_...
        if let Some(end) = match_matrix_token(bytes, i) {
            out.push_str(REDACTED);
            i = end;
            continue;
        }
        // 4. Bearer <token>
        if let Some(end) = match_bearer_token(bytes, i) {
            out.push_str("Bearer ");
            out.push_str(REDACTED);
            i = end;
            continue;
        }
        // 5. Classic 3-segment Discord user/bot token: <b64 18..34>.<b64 4..10>.<b64 20..48>
        if let Some(end) = match_discord_three_part_token(bytes, i) {
            out.push_str(REDACTED);
            i = end;
            continue;
        }

        // Advance one UTF-8 character safely.
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Sanitize and UTF-8 safely truncate a message body to at most `max_bytes`.
pub fn sanitize_body(text: &str, max_bytes: usize) -> String {
    let scrubbed = redact_tokens(text);
    truncate_utf8(&scrubbed, max_bytes)
}

/// Sanitize and UTF-8 safely truncate short metadata fields (IDs, names, topics).
pub fn sanitize_short(text: &str, max_bytes: usize) -> String {
    let scrubbed = redact_tokens(text.trim());
    truncate_utf8(&scrubbed, max_bytes)
}

/// Truncate `s` to at most `max_bytes` bytes on a valid UTF-8 character boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn is_token_boundary_before(bytes: &[u8], i: usize) -> bool {
    if i == 0 {
        return true;
    }
    let prev = bytes[i - 1];
    !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-')
}

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_slack_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'%' | b'+' | b'/' | b'=')
}

fn match_slack_token(bytes: &[u8], start: usize) -> Option<usize> {
    if !is_token_boundary_before(bytes, start) {
        return None;
    }
    if start + 15 > bytes.len() {
        return None;
    }
    if &bytes[start..start + 3] != b"xox" {
        return None;
    }
    let kind = bytes[start + 3];
    if !matches!(kind, b'a' | b'b' | b'c' | b'd' | b'e' | b'o' | b'p' | b'r' | b's') {
        return None;
    }
    if bytes[start + 4] != b'-' {
        return None;
    }
    let mut end = start + 5;
    while end < bytes.len() && is_slack_token_char(bytes[end]) {
        end += 1;
    }
    if end - (start + 5) >= 10 {
        Some(end)
    } else {
        None
    }
}

fn match_discord_mfa_token(bytes: &[u8], start: usize) -> Option<usize> {
    if !is_token_boundary_before(bytes, start) {
        return None;
    }
    if start + 24 > bytes.len() || &bytes[start..start + 4] != b"mfa." {
        return None;
    }
    let mut end = start + 4;
    while end < bytes.len() && is_b64url_char(bytes[end]) {
        end += 1;
    }
    if end - (start + 4) >= 20 {
        Some(end)
    } else {
        None
    }
}

fn match_matrix_token(bytes: &[u8], start: usize) -> Option<usize> {
    if !is_token_boundary_before(bytes, start) {
        return None;
    }
    if start + 20 > bytes.len() {
        return None;
    }
    let prefix = &bytes[start..start + 4];
    if prefix != b"syt_" && prefix != b"syr_" && prefix != b"mda_" {
        return None;
    }
    let mut end = start + 4;
    while end < bytes.len() && (is_b64url_char(bytes[end]) || bytes[end] == b'.') {
        end += 1;
    }
    if end - (start + 4) >= 16 {
        Some(end)
    } else {
        None
    }
}

fn match_bearer_token(bytes: &[u8], start: usize) -> Option<usize> {
    if !is_token_boundary_before(bytes, start) {
        return None;
    }
    if start + 27 > bytes.len() {
        return None;
    }
    if !bytes[start..start + 7].eq_ignore_ascii_case(b"bearer ") {
        return None;
    }
    let mut end = start + 7;
    while end < bytes.len()
        && (is_b64url_char(bytes[end]) || matches!(bytes[end], b'.' | b'=' | b'+' | b'/'))
    {
        end += 1;
    }
    if end - (start + 7) >= 20 {
        Some(end)
    } else {
        None
    }
}

fn match_discord_three_part_token(bytes: &[u8], start: usize) -> Option<usize> {
    if !is_token_boundary_before(bytes, start) {
        return None;
    }
    // Part 1: 18..=36 base64url chars (Discord user ID encoded in base64, e.g. MTIzNDU2Nzg5MDEyMzQ1Njc4)
    let mut p1_end = start;
    while p1_end < bytes.len() && is_b64url_char(bytes[p1_end]) {
        p1_end += 1;
        if p1_end - start > 36 {
            return None;
        }
    }
    let p1_len = p1_end - start;
    if !(18..=36).contains(&p1_len) || p1_end >= bytes.len() || bytes[p1_end] != b'.' {
        return None;
    }
    // Part 2: 4..=10 base64url chars (timestamp)
    let p2_start = p1_end + 1;
    let mut p2_end = p2_start;
    while p2_end < bytes.len() && is_b64url_char(bytes[p2_end]) {
        p2_end += 1;
        if p2_end - p2_start > 10 {
            return None;
        }
    }
    let p2_len = p2_end - p2_start;
    if !(4..=10).contains(&p2_len) || p2_end >= bytes.len() || bytes[p2_end] != b'.' {
        return None;
    }
    // Part 3: 20..=64 base64url chars (HMAC)
    let p3_start = p2_end + 1;
    let mut p3_end = p3_start;
    while p3_end < bytes.len() && is_b64url_char(bytes[p3_end]) {
        p3_end += 1;
        if p3_end - p3_start > 64 {
            return None;
        }
    }
    let p3_len = p3_end - p3_start;
    if !(20..=64).contains(&p3_len) {
        return None;
    }
    // Ensure not immediately followed by a dot+alnum (like a domain or longer dotted identifier)
    if p3_end < bytes.len() && bytes[p3_end] == b'.' {
        return None;
    }
    Some(p3_end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_slack_discord_and_matrix_tokens() {
        let slack_c = "token=xoxc-111111111111-222222222222-333333333333-abcdef0123456789";
        let slack_d = "cookie=xoxd-abcDEF123456%2F7890xyz==";
        let discord_mfa = "auth mfa.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_- end";
        let discord_std =
            "raw MTIzNDU2Nzg5MDEyMzQ1Njc4.GhIjKl.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let matrix_tok = "mx syt_YWxpY2U_AbCdEfGhIjKlMnOpQrSt_123456 ok";

        assert!(!redact_tokens(slack_c).contains("xoxc-"));
        assert!(!redact_tokens(slack_d).contains("xoxd-"));
        assert!(!redact_tokens(discord_mfa).contains("mfa."));
        assert!(!redact_tokens(discord_std).contains("MTIzNDU2Nzg5"));
        assert!(!redact_tokens(matrix_tok).contains("syt_"));
    }

    #[test]
    fn truncates_multibyte_utf8_safely() {
        let s = "hello 🚀 world";
        let t = truncate_utf8(s, 8);
        assert!(t.len() <= 8);
        assert_eq!(t, "hello ");
    }
}
