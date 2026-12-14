//! Conservative, explicit transformations, not general-purpose secret detection.
use serde_json::{Value, json};

fn suspicious(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    ["auth", "oauth", "key", "sid"].contains(&s.as_str())
        || [
            "password",
            "passwd",
            "secret",
            "token",
            "authorization",
            "credential",
            "session",
            "apikey",
            "api_key",
            "access_key",
            "jwt",
            "bearer",
        ]
        .iter()
        .any(|w| s.contains(w))
}
fn opaque(s: &str) -> bool {
    s.len() > 64
        || (s.len() >= 24
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            && s.bytes().any(|b| b.is_ascii_digit())
            && s.bytes().any(|b| b.is_ascii_alphabetic()))
}
fn decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return None;
            }
            let h = (b[i + 1] as char).to_digit(16)?;
            let l = (b[i + 2] as char).to_digit(16)?;
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}
pub fn path(s: Option<&str>) -> Value {
    let Some(s) = s else {
        return json!({"value":null,"reason":"missing"});
    };
    if s.len() > 2048
        || !s.starts_with('/')
        || s.starts_with("//")
        || s.contains(['?', '#', ';', '\\', '@'])
    {
        return json!({"value":null,"reason":"ambiguous_or_oversize_path"});
    }
    let mut out = Vec::new();
    let mut redact_next = false;
    let mut redacted = 0;
    for segment in s.split('/') {
        let Some(decoded) = decode(segment) else {
            return json!({"value":null,"reason":"invalid_path_encoding"});
        };
        if !decoded.is_ascii()
            || decoded.bytes().any(|b| {
                b.is_ascii_control()
                    || matches!(
                        b,
                        b'/' | b'\\' | b'?' | b'#' | b';' | b'@' | b'%' | b'=' | b':'
                    )
            })
        {
            return json!({"value":null,"reason":"ambiguous_encoded_path"});
        }
        let sensitive = suspicious(&decoded);
        let hide = redact_next || sensitive || opaque(&decoded);
        redact_next = sensitive;
        if hide {
            out.push("[REDACTED]".to_owned());
            redacted += 1;
        } else {
            out.push(segment.to_owned());
        }
    }
    let value = out.join("/");
    if value.len() > 2048 {
        return json!({"value":null,"reason":"sanitized_path_expansion_limit","redacted_segments":redacted});
    }
    json!({"value":value,"reason":if redacted>0{"sensitive_or_opaque_segments_redacted"}else{"bounded_path_retained_not_secret_scanned"},"redacted_segments":redacted})
}
pub fn host(s: Option<&str>) -> Value {
    let Some(s) = s else {
        return json!({"value":null,"reason":"missing"});
    };
    if s.len() > 253
        || s.is_empty()
        || suspicious(s)
        || s.split('.').any(opaque)
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return json!({"value":null,"reason":"ambiguous_sensitive_or_invalid_host"});
    }
    json!({"value":s,"reason":"bounded_host_syntax_not_identity_verified"})
}
pub fn account(s: Option<&str>) -> Value {
    let Some(s) = s else {
        return json!({"value":null,"reason":"missing"});
    };
    if s.len() > 128
        || suspicious(s)
        || s.split(['\\', '@', '.']).any(opaque)
        || !s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'\\' | b'@' | b'$')
        })
    {
        return json!({"value":null,"reason":"ambiguous_sensitive_or_invalid_account"});
    }
    json!({"value":s,"reason":"bounded_account_syntax_not_identity_verified"})
}
pub fn query(s: Option<&str>) -> Value {
    let Some(s) = s else {
        return json!({"names":[],"values_omitted":true,"omitted_names":0,"reason":"missing"});
    };
    let mut names = Vec::new();
    let mut omitted = 0;
    for pair in s.split(['&', ';']).take(65) {
        if names.len() + omitted >= 64 {
            return json!({"names":[],"values_omitted":true,"omitted_names":null,"reason":"too_many_parameters"});
        }
        let Some((name, _)) = pair.split_once('=') else {
            omitted += 1;
            continue;
        };
        let decoded = decode(name);
        if let Some(n) = decoded.filter(|n| {
            !n.is_empty()
                && n.len() <= 48
                && !opaque(n)
                && n.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']')
                })
        }) {
            names.push(n)
        } else {
            omitted += 1;
        }
    }
    json!({"names":names,"values_omitted":true,"omitted_names":omitted,"reason":"identifier_names_only_all_values_omitted"})
}
/// Keep only familiar product names and numeric versions, never arbitrary UA text.
pub fn user_agent(s: Option<&str>) -> Value {
    let Some(s) = s else {
        return json!({"products":[],"reason":"missing"});
    };
    let mut products = Vec::new();
    for word in s.split([' ', '+', '(', ')', ';']).take(256) {
        if let Some((name, version)) = word.split_once('/') {
            if [
                "Mozilla",
                "AppleWebKit",
                "Chrome",
                "Chromium",
                "Firefox",
                "Safari",
                "Version",
                "Edg",
                "Edge",
                "Opera",
                "OPR",
                "curl",
                "Wget",
                "python-requests",
                "PostmanRuntime",
                "Go-http-client",
                "Microsoft-WebDAV-MiniRedir",
                "Apache-HttpClient",
                "sqlmap",
                "Nikto",
                "gobuster",
                "ffuf",
                "Nmap",
                "masscan",
                "feroxbuster",
                "zgrab",
            ]
            .contains(&name)
                && version.len() <= 24
                && !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && products.len() < 16
            {
                products.push(json!({"product":name,"version":version}));
            }
        }
    }
    json!({"products":products,"reason":"allowlisted_product_numeric_versions_only_remainder_omitted"})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retained_context() {
        assert_eq!(
            path(Some("/admin/login.aspx"))["value"],
            "/admin/login.aspx"
        );
        assert_eq!(host(Some("example.test:443"))["value"], "example.test:443");
        assert_eq!(account(Some("LAB\\analyst"))["value"], "LAB\\analyst");
        assert_eq!(
            query(Some("password=SECRET&returnUrl=%2Fhome"))["names"],
            json!(["password", "returnUrl"])
        );
        assert_eq!(
            user_agent(Some("Mozilla/5.0+(Secret/FOO)+Chrome/120.0.1"))["products"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    #[test]
    fn conservative_omissions() {
        for p in [
            "/token/SECRET",
            "/auth?password=SECRET",
            "/%74oken/SECRET",
            "/a%2Fb",
            "/%2541",
            "/foo;session=SECRET",
        ] {
            assert!(!path(Some(p)).to_string().contains("SECRET"));
        }
        assert!(account(Some("password_SECRET"))["value"].is_null());
        assert!(host(Some("user@host"))["value"].is_null());
        assert!(path(Some("/%xx"))["value"].is_null());
        assert_eq!(query(Some("%zz=secret&ok=secret"))["omitted_names"], 1);
        assert!(
            !user_agent(Some("Cookie/SECRET Authorization/SECRET"))
                .to_string()
                .contains("SECRET")
        );
    }
}
