//! Bounded, verbatim forensic field preservation with control-character rejection only.
use serde_json::{Value, json};

const MAX_FIELD_BYTES: usize = 2048;
const MAX_QUERY_NAMES: usize = 64;
const MAX_QUERY_NAME_BYTES: usize = 256;
const MAX_UA_PRODUCTS: usize = 16;

fn validate_bounded(s: Option<&str>, max_bytes: usize) -> Result<&str, &'static str> {
    let Some(s) = s else {
        return Err("missing");
    };
    if s.is_empty() {
        return Err("empty");
    }
    if s.len() > max_bytes {
        return Err("oversize");
    }
    if s.bytes().any(|b| b.is_ascii_control()) {
        return Err("invalid_control_chars");
    }
    Ok(s)
}

fn decode_percent(s: &str) -> Option<String> {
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
    match validate_bounded(s, MAX_FIELD_BYTES) {
        Ok(value) => json!({
            "value": value,
            "reason": "preserved",
            "redacted_segments": 0
        }),
        Err(reason) => json!({
            "value": null,
            "reason": reason,
            "redacted_segments": 0
        }),
    }
}

pub fn host(s: Option<&str>) -> Value {
    match validate_bounded(s, MAX_FIELD_BYTES) {
        Ok(value) => json!({"value": value, "reason": "preserved"}),
        Err(reason) => json!({"value": null, "reason": reason}),
    }
}

pub fn account(s: Option<&str>) -> Value {
    match validate_bounded(s, MAX_FIELD_BYTES) {
        Ok(value) => json!({"value": value, "reason": "preserved"}),
        Err(reason) => json!({"value": null, "reason": reason}),
    }
}

pub fn referer(s: Option<&str>) -> Value {
    match validate_bounded(s, MAX_FIELD_BYTES) {
        Ok(value) => json!({"value": value, "reason": "preserved"}),
        Err(reason) => json!({"value": null, "reason": reason}),
    }
}

pub fn cookie(s: Option<&str>) -> Value {
    match validate_bounded(s, MAX_FIELD_BYTES) {
        Ok(value) => json!({"value": value, "reason": "preserved"}),
        Err(reason) => json!({"value": null, "reason": reason}),
    }
}

pub fn authorization(s: Option<&str>) -> Value {
    match validate_bounded(s, MAX_FIELD_BYTES) {
        Ok(value) => json!({"value": value, "reason": "preserved"}),
        Err(reason) => json!({"value": null, "reason": reason}),
    }
}

pub fn query(s: Option<&str>) -> Value {
    let value = match validate_bounded(s, MAX_FIELD_BYTES) {
        Ok(v) => v,
        Err(reason) => {
            let values_omitted = !matches!(reason, "missing" | "empty");
            return json!({
                "value": null,
                "names": [],
                "values_omitted": values_omitted,
                "omitted_names": 0,
                "reason": reason
            });
        }
    };
    let mut names = Vec::new();
    let mut omitted = 0u64;
    for pair in value.split(['&', ';']) {
        if pair.is_empty() {
            continue;
        }
        if names.len() >= MAX_QUERY_NAMES {
            omitted += 1;
            continue;
        }
        let raw_name = pair.split_once('=').map_or(pair, |(name, _)| name);
        let decoded = decode_percent(raw_name).unwrap_or_else(|| raw_name.to_owned());
        if !decoded.is_empty()
            && decoded.len() <= MAX_QUERY_NAME_BYTES
            && !decoded.bytes().any(|b| b.is_ascii_control())
        {
            names.push(decoded);
        } else if !raw_name.is_empty()
            && raw_name.len() <= MAX_QUERY_NAME_BYTES
            && !raw_name.bytes().any(|b| b.is_ascii_control())
        {
            names.push(raw_name.to_owned());
        } else {
            omitted += 1;
        }
    }
    json!({
        "value": value,
        "names": names,
        "values_omitted": false,
        "omitted_names": omitted,
        "reason": "preserved"
    })
}

pub fn user_agent(s: Option<&str>) -> Value {
    let value = match validate_bounded(s, MAX_FIELD_BYTES) {
        Ok(v) => v,
        Err(reason) => {
            return json!({
                "value": null,
                "products": [],
                "reason": reason
            });
        }
    };
    let mut products = Vec::new();
    for word in value.split([' ', '+', '(', ')', ';']).take(256) {
        if let Some((name, version)) = word.split_once('/') {
            if !name.is_empty()
                && name.len() <= 64
                && !name.bytes().any(|b| b.is_ascii_control())
                && !version.is_empty()
                && version.len() <= 24
                && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && products.len() < MAX_UA_PRODUCTS
            {
                products.push(json!({"product": name, "version": version}));
            }
        }
    }
    json!({
        "value": value,
        "products": products,
        "reason": "preserved"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_paths_verbatim() {
        for p in [
            "/admin/login.aspx",
            "/token/SECRET",
            "/auth/oauth/key/sid/session/0123456789abcdef0123456789abcdef",
            "/auth?password=SECRET",
            "/%74oken/SECRET",
            "/a%2Fb",
            "/%2541",
            "/%xx",
            "/foo;session=SECRET#frag\\sub@host",
            "/café/résumé/日本語",
            "*",
        ] {
            let res = path(Some(p));
            assert_eq!(res["value"], p);
            assert_eq!(res["reason"], "preserved");
            assert_eq!(res["redacted_segments"], 0);
        }
    }

    #[test]
    fn preserves_hosts_accounts_queries_user_agents_and_referers_verbatim() {
        assert_eq!(host(Some("example.test:443"))["value"], "example.test:443");
        assert_eq!(host(Some("user@auth-host.local"))["value"], "user@auth-host.local");
        assert_eq!(
            host(Some("0123456789abcdef0123456789abcdef.example.test"))["value"],
            "0123456789abcdef0123456789abcdef.example.test"
        );

        assert_eq!(account(Some("LAB\\analyst"))["value"], "LAB\\analyst");
        assert_eq!(
            account(Some("password_svc_0123456789abcdef0123456789"))["value"],
            "password_svc_0123456789abcdef0123456789"
        );

        assert_eq!(
            referer(Some("https://example.test/auth?token=abc#done"))["value"],
            "https://example.test/auth?token=abc#done"
        );

        let q = query(Some("password=SECRET&returnUrl=%2Fhome&%zz=1&0123456789abcdef0123456789=val"));
        assert_eq!(
            q["value"],
            "password=SECRET&returnUrl=%2Fhome&%zz=1&0123456789abcdef0123456789=val"
        );
        assert_eq!(
            q["names"],
            json!(["password", "returnUrl", "%zz", "0123456789abcdef0123456789"])
        );
        assert_eq!(q["values_omitted"], false);
        assert_eq!(q["omitted_names"], 0);
        assert_eq!(q["reason"], "preserved");

        let ua = user_agent(Some("Mozilla/5.0+(Secret/FOO)+CustomBot/1.2+Chrome/120.0.1"));
        assert_eq!(
            ua["value"],
            "Mozilla/5.0+(Secret/FOO)+CustomBot/1.2+Chrome/120.0.1"
        );
        assert_eq!(ua["products"].as_array().unwrap().len(), 3);
        assert_eq!(ua["reason"], "preserved");

        let raw_ua = user_agent(Some("Cookie/SECRET Authorization/SECRET"));
        assert_eq!(raw_ua["value"], "Cookie/SECRET Authorization/SECRET");
        assert_eq!(raw_ua["reason"], "preserved");

        let ck = cookie(Some("sid=COOKIE_SECRET_123; theme=dark"));
        assert_eq!(ck["value"], "sid=COOKIE_SECRET_123; theme=dark");
        assert_eq!(ck["reason"], "preserved");

        let auth = authorization(Some("Bearer+JWT_SECRET_456"));
        assert_eq!(auth["value"], "Bearer+JWT_SECRET_456");
        assert_eq!(auth["reason"], "preserved");
    }

    #[test]
    fn rejects_only_missing_empty_oversize_and_control_chars() {
        assert_eq!(path(None)["reason"], "missing");
        assert!(path(None)["value"].is_null());
        assert_eq!(path(Some(""))["reason"], "empty");
        assert_eq!(path(Some("/bad\x00path"))["reason"], "invalid_control_chars");
        assert_eq!(path(Some("/bad\npath"))["reason"], "invalid_control_chars");
        assert_eq!(path(Some("/bad\x7fpath"))["reason"], "invalid_control_chars");

        let exact = "/".to_owned() + &"a".repeat(2047);
        assert_eq!(path(Some(&exact))["value"], exact);
        let too_long = "/".to_owned() + &"a".repeat(2048);
        assert_eq!(path(Some(&too_long))["reason"], "oversize");
        assert!(path(Some(&too_long))["value"].is_null());

        assert_eq!(host(Some("bad\rhost"))["reason"], "invalid_control_chars");
        assert_eq!(account(Some("bad\tuser"))["reason"], "invalid_control_chars");
        assert_eq!(referer(Some("bad\x1bref"))["reason"], "invalid_control_chars");
        assert_eq!(cookie(None)["reason"], "missing");
        assert_eq!(cookie(Some("bad\ncookie"))["reason"], "invalid_control_chars");
        assert_eq!(cookie(Some(&"c".repeat(2049)))["reason"], "oversize");
        assert_eq!(authorization(None)["reason"], "missing");
        assert_eq!(
            authorization(Some("bad\x00auth"))["reason"],
            "invalid_control_chars"
        );
        assert_eq!(
            authorization(Some(&"a".repeat(2049)))["reason"],
            "oversize"
        );

        let bad_q = query(Some("a=1\nb=2"));
        assert!(bad_q["value"].is_null());
        assert_eq!(bad_q["values_omitted"], true);
        assert_eq!(bad_q["reason"], "invalid_control_chars");

        let bad_ua = user_agent(Some("Agent\x00/1.0"));
        assert!(bad_ua["value"].is_null());
        assert_eq!(bad_ua["reason"], "invalid_control_chars");
    }
}
