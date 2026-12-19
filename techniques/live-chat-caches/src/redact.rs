//! Token key classification and UTF-8 safe bounded string helpers.
//!
//! Preserves raw evidence text and extracted authentication/session tokens verbatim
//! within bounded byte limits.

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

/// UTF-8 safely truncate a message body to at most `max_bytes`, preserving evidence verbatim.
pub fn sanitize_body(text: &str, max_bytes: usize) -> String {
    truncate_utf8(text, max_bytes)
}

/// Trim and UTF-8 safely truncate short metadata/token fields to at most `max_bytes`,
/// preserving evidence verbatim.
pub fn sanitize_short(text: &str, max_bytes: usize) -> String {
    truncate_utf8(text.trim(), max_bytes)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_slack_discord_matrix_and_bearer_tokens_verbatim() {
        let slack_c = "token=xoxc-111111111111-222222222222-333333333333-abcdef0123456789";
        let slack_d = "cookie=xoxd-abcDEF123456%2F7890xyz==";
        let discord_mfa = "auth mfa.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_- end";
        let discord_std =
            "raw MTIzNDU2Nzg5MDEyMzQ1Njc4.GhIjKl.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let matrix_tok = "mx syt_YWxpY2U_AbCdEfGhIjKlMnOpQrSt_123456 ok";
        let bearer = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload1234567890.sig";

        assert_eq!(sanitize_body(slack_c, 1024), slack_c);
        assert_eq!(sanitize_body(slack_d, 1024), slack_d);
        assert_eq!(sanitize_body(discord_mfa, 1024), discord_mfa);
        assert_eq!(sanitize_body(discord_std, 1024), discord_std);
        assert_eq!(sanitize_body(matrix_tok, 1024), matrix_tok);
        assert_eq!(sanitize_short(bearer, 1024), bearer);
    }

    #[test]
    fn truncates_multibyte_utf8_safely() {
        let s = "hello 🚀 world";
        let t = truncate_utf8(s, 8);
        assert!(t.len() <= 8);
        assert_eq!(t, "hello ");
    }
}
