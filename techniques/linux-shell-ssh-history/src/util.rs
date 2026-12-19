//! Shared utilities for timestamp conversion, path/username parsing, UTF-8 safe bounding,
//! and potential secret triage heuristics.

use crate::PluginError;

pub const MAX_COMMAND_BYTES: usize = 16 * 1024;
const MAX_SOURCE_PATH_BYTES: usize = 4096;
/// 9999-12-31T23:59:59Z
const MAX_UNIX_EPOCH: u64 = 253_402_300_799;

/// Validate an untrusted source path string from protocol metadata.
pub fn validate_source_path(path: &str) -> Result<(), PluginError> {
    if path.is_empty()
        || path.len() > MAX_SOURCE_PATH_BYTES
        || path.chars().any(char::is_control)
    {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

/// Extract the final path component from a Unix or Windows-style path.
pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Normalize path separators to `/`.
pub fn normalize_slashes(path: &str) -> String {
    path.replace('\\', "/")
}

/// Infer username from a typical Linux/macOS home path:
/// - `/home/<user>/...`
/// - `/root/...`
/// - `/Users/<user>/...`
/// Also supports relative paths without a leading slash.
pub fn infer_username(source_path: &str) -> Option<String> {
    let normalized = normalize_slashes(source_path);
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|seg| !seg.is_empty())
        .collect();

    for (idx, seg) in segments.iter().enumerate() {
        if (*seg == "home" || *seg == "Users" || seg.eq_ignore_ascii_case("users"))
            && idx + 2 < segments.len()
        {
            let candidate = segments[idx + 1];
            if is_valid_username_segment(candidate) {
                return Some(candidate.to_owned());
            }
        }
    }

    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "root" && idx + 1 < segments.len() {
            let remaining = segments.len() - idx - 1;
            if idx == 0
                || remaining == 1
                || (remaining == 2 && segments[idx + 1] == ".ssh")
                || (remaining >= 2 && segments[idx + 1] == ".local")
                || (remaining >= 2 && segments[idx + 1] == ".config")
            {
                return Some("root".to_owned());
            }
        }
    }

    None
}

fn is_valid_username_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.starts_with('.')
        && segment.len() <= 128
        && !segment.chars().any(char::is_control)
}

/// Format a non-negative Unix timestamp (seconds since 1970-01-01T00:00:00Z) as RFC 3339 UTC.
pub fn epoch_to_rfc3339(epoch: u64) -> Option<String> {
    if epoch > MAX_UNIX_EPOCH {
        return None;
    }
    let days = (epoch / 86_400) as i64;
    let secs_of_day = epoch % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// UTF-8 safe byte-length bounding. Returns `(bounded_string, was_truncated)`.
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_owned(), true)
}

/// Split raw bytes into physical lines bounded by `max_line_bytes`.
/// Returns `(lines, any_line_truncated)` where each item is `(1-based line_number, slice_without_crlf)`.
pub fn split_bounded_lines(bytes: &[u8], max_line_bytes: usize) -> (Vec<(u64, &[u8])>, bool) {
    let mut lines = Vec::new();
    let mut truncated_any = false;
    let mut line_no = 0u64;
    let mut start = 0usize;

    while start < bytes.len() {
        line_no += 1;
        let rel_nl = bytes[start..].iter().position(|&b| b == b'\n');
        let (raw_end, next_start) = match rel_nl {
            Some(pos) => (start + pos, start + pos + 1),
            None => (bytes.len(), bytes.len()),
        };
        let mut line = &bytes[start..raw_end];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        if line.len() > max_line_bytes {
            line = &line[..max_line_bytes];
            truncated_any = true;
        }
        lines.push((line_no, line));
        start = next_start;
    }

    (lines, truncated_any)
}

/// Forensic triage heuristic flagging commands that likely contain inline credentials,
/// API tokens, or secrets, while keeping the raw command untouched for forensic fidelity.
pub fn has_potential_secret(command: &str) -> bool {
    if command.is_empty() {
        return false;
    }

    // Case-sensitive high-confidence token prefixes.
    const CASE_SENSITIVE_MARKERS: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "sk-proj-",
        "sk-ant-",
        "npm_",
        "pypi-",
    ];
    if CASE_SENSITIVE_MARKERS.iter().any(|m| command.contains(m)) {
        return true;
    }

    if contains_aws_access_key_id(command) {
        return true;
    }

    let lower = command.to_ascii_lowercase();

    // Case-insensitive credential / auth header / env var / flag patterns.
    const CASE_INSENSITIVE_MARKERS: &[&str] = &[
        "aws_secret_access_key",
        "aws_access_key_id",
        "aws_session_token",
        "authorization:",
        "--password",
        "--passwd",
        "--pass=",
        "--http-password",
        "--proxy-password",
        "--api-key",
        "--apikey",
        "--access-token",
        "--token=",
        "--secret",
        "pgpassword=",
        "mysql_pwd=",
        "sshpass=",
        "sshpass -p",
        "ssh_pass=",
        "begin private key",
        "begin rsa private key",
        "begin openssh private key",
        "begin ec private key",
        "begin dsa private key",
    ];
    if CASE_INSENSITIVE_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }

    // Inline key=value assignments with non-empty values.
    const KV_PREFIXES: &[&str] = &[
        "password=",
        "passwd=",
        "secret_key=",
        "api_key=",
        "access_token=",
        "auth_token=",
        "client_secret=",
        "private_key=",
    ];
    for prefix in KV_PREFIXES {
        if let Some(pos) = lower.find(prefix) {
            let after = &lower[pos + prefix.len()..];
            let val = after.split_whitespace().next().unwrap_or("");
            if !val.is_empty() && val != "\"\"" && val != "''" {
                return true;
            }
        }
    }

    // `Bearer <token>` (e.g. Authorization or custom header).
    if let Some(pos) = lower.find("bearer ") {
        let after = lower[pos + 7..].trim_start();
        let token = after
            .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .next()
            .unwrap_or("");
        if token.len() >= 8 {
            return true;
        }
    }

    // `curl ... -u ...` or `curl ... --user ...`
    if has_curl_basic_auth(&lower) {
        return true;
    }

    // `mysql ... -p<inline_secret>` (distinct from bare `-p` interactive prompt).
    if has_mysql_inline_password(&lower) {
        return true;
    }

    // Embedded URL credentials: `scheme://user:pass@host`
    if contains_url_credentials(command) {
        return true;
    }

    false
}

fn contains_aws_access_key_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=bytes.len() - 20 {
        let slice = &bytes[i..i + 20];
        if (slice.starts_with(b"AKIA") || slice.starts_with(b"ASIA"))
            && slice[4..]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            let boundary_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if boundary_ok {
                return true;
            }
        }
    }
    false
}

fn has_curl_basic_auth(lower: &str) -> bool {
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    let Some(curl_idx) = tokens
        .iter()
        .position(|t| *t == "curl" || t.ends_with("/curl"))
    else {
        return false;
    };
    for tok in &tokens[curl_idx + 1..] {
        if *tok == "-u"
            || *tok == "--user"
            || tok.starts_with("--user=")
            || (tok.starts_with("-u") && tok.len() > 2 && tok.contains(':'))
        {
            return true;
        }
    }
    false
}

fn has_mysql_inline_password(lower: &str) -> bool {
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    let Some(mysql_idx) = tokens
        .iter()
        .position(|t| *t == "mysql" || *t == "mysqldump" || t.ends_with("/mysql"))
    else {
        return false;
    };
    for tok in &tokens[mysql_idx + 1..] {
        if let Some(rest) = tok.strip_prefix("-p")
            && !rest.is_empty()
            && !rest.starts_with('-')
        {
            return true;
        }
    }
    false
}

fn contains_url_credentials(s: &str) -> bool {
    let mut rest = s;
    while let Some(idx) = rest.find("://") {
        let after_scheme = &rest[idx + 3..];
        let authority_end = after_scheme
            .find(|c: char| c.is_whitespace() || c == '/' || c == '"' || c == '\'')
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                let user = &userinfo[..colon_pos];
                let pass = &userinfo[colon_pos + 1..];
                if !user.is_empty() && !pass.is_empty() {
                    return true;
                }
            }
        }
        rest = &after_scheme[authority_end..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_formats_rfc3339_utc() {
        assert_eq!(epoch_to_rfc3339(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(
            epoch_to_rfc3339(1_700_000_000).as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        assert_eq!(
            epoch_to_rfc3339(1_709_164_800).as_deref(),
            Some("2024-02-29T00:00:00Z")
        );
        assert_eq!(epoch_to_rfc3339(u64::MAX), None);
    }

    #[test]
    fn username_inference_handles_linux_root_and_macos() {
        assert_eq!(
            infer_username("/home/alice/.bash_history").as_deref(),
            Some("alice")
        );
        assert_eq!(
            infer_username("/home/bob/.local/share/fish/fish_history").as_deref(),
            Some("bob")
        );
        assert_eq!(
            infer_username("/root/.ssh/authorized_keys").as_deref(),
            Some("root")
        );
        assert_eq!(
            infer_username("/Users/carol/.zsh_history").as_deref(),
            Some("carol")
        );
        assert_eq!(infer_username("/tmp/known_hosts"), None);
    }

    #[test]
    fn utf8_truncation_preserves_multibyte_boundaries() {
        let s = "hello🦀world"; // '🦀' is 4 bytes at indices 5..9
        let (t, trunc) = truncate_utf8_bytes(s, 7);
        assert!(trunc);
        assert_eq!(t, "hello");
        let (t2, trunc2) = truncate_utf8_bytes(s, 9);
        assert!(trunc2);
        assert_eq!(t2, "hello🦀");
        let (t3, trunc3) = truncate_utf8_bytes(s, 100);
        assert!(!trunc3);
        assert_eq!(t3, s);
    }

    #[test]
    fn secret_heuristic_flags_real_secrets_without_false_positives() {
        assert!(has_potential_secret(
            "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        ));
        assert!(has_potential_secret(
            "curl -H 'Authorization: Bearer secret_token_123' https://api.example.com"
        ));
        assert!(has_potential_secret(
            "git clone https://ghp_1234567890abcdef123456@github.com/acme/app.git"
        ));
        assert!(has_potential_secret(
            "curl -u admin:hunter2 https://internal.local/api"
        ));
        assert!(has_potential_secret("psql --password=supersecret"));
        assert!(has_potential_secret("mysql -u root -pMySecret123 prod"));

        assert!(!has_potential_secret("ls -la /home/alice"));
        assert!(!has_potential_secret("ssh alice@prod.example.com"));
        assert!(!has_potential_secret("mysql -u root -p"));
        assert!(!has_potential_secret("git status"));
    }
}
