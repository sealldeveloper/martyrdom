use std::net::{Ipv4Addr, Ipv6Addr};

use md5::{Digest, Md5};

/// Known Microsoft PKI / Windows Update / telemetry domains that routinely appear in
/// `CryptnetUrlCache` for CTLs, CRLs, OCSP, and root certificate updates.
const MICROSOFT_DOMAINS: &[&str] = &[
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "msftncsi.com",
    "msocsp.com",
    "msedge.net",
    "msecnd.net",
    "azure.com",
    "office.com",
    "office365.com",
    "live.com",
    "bing.com",
    "visualstudio.com",
    "aka.ms",
];

/// Well-known public Certificate Authority (CA) domains for CRL / OCSP / AIA fetches.
const TRUSTED_CA_DOMAINS: &[&str] = &[
    "digicert.com",
    "digicert.cn",
    "verisign.com",
    "symcb.com",
    "symcd.com",
    "thawte.com",
    "geotrust.com",
    "globalsign.com",
    "globalsign.net",
    "sectigo.com",
    "comodoca.com",
    "usertrust.com",
    "entrust.net",
    "entrust.com",
    "godaddy.com",
    "starfieldtech.com",
    "letsencrypt.org",
    "lencr.org",
    "pki.goog",
    "google.com",
    "gstatic.com",
    "amazontrust.com",
    "awstrust.com",
    "apple.com",
    "identrust.com",
    "quovadisglobal.com",
    "ssl.com",
    "certum.pl",
    "swisssign.net",
    "t-telesec.de",
    "d-trust.net",
    "actalis.it",
    "buypass.com",
    "harica.gr",
    "baltimore.ie",
    "addtrust.com",
    "startssl.com",
    "wosign.com",
    "cfca.com.cn",
];

/// File extensions strongly associated with `certutil -urlcache` LOLBin payload delivery.
const SUSPICIOUS_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".hta", ".msi", ".msp", ".zip",
    ".rar", ".7z", ".scr", ".pif", ".js", ".jse", ".wsf", ".wsh", ".jar",
];

/// Legitimate PKI extensions expected in CRL / OCSP / AIA / CTL fetches.
const PKI_EXTENSIONS: &[&str] = &[".crl", ".crt", ".cer", ".der", ".p7b", ".p7c", ".stl", ".ocsp"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub domain: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
    pub is_ip_literal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspiciousAssessment {
    pub is_suspicious: bool,
    pub reasons: Vec<String>,
}

/// Computes lowercase hex MD5 of the UTF-16LE URL bytes (without trailing NUL terminator),
/// matching Windows `cryptnet.dll` cache key derivation.
pub fn compute_url_md5(utf16le_without_nul: &[u8]) -> String {
    let digest = Md5::digest(utf16le_without_nul);
    hex::encode(digest)
}

/// Extracts a 32-hex-character MD5 digest from a `CryptnetUrlCache\MetaData` filename.
///
/// Accepts either `<32hex>` or `<32hex>_<suffix>` (Windows occasionally appends a secondary
/// hash suffix after an underscore).
pub fn extract_filename_md5(filename: &str) -> Option<String> {
    let candidate = filename.split('_').next()?;
    if candidate.len() == 32 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(candidate.to_ascii_lowercase())
    } else {
        None
    }
}

/// Pure-Rust RFC 3986 subset parser for HTTP/HTTPS/FTP/LDAP URLs found in `CryptnetUrlCache`.
pub fn parse_url(raw: &str) -> ParsedUrl {
    let trimmed = raw.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        // Handle scheme-without-authority forms such as `ldap:...` or `file:...`
        if let Some(colon) = trimmed.find(':') {
            let candidate = &trimmed[..colon];
            if is_valid_scheme(candidate) {
                let rest = &trimmed[colon + 1..];
                let path = strip_query_and_fragment(rest);
                return ParsedUrl {
                    scheme: Some(candidate.to_ascii_lowercase()),
                    host: None,
                    domain: None,
                    port: None,
                    path: (!path.is_empty()).then(|| path.to_owned()),
                    is_ip_literal: false,
                };
            }
        }
        return ParsedUrl {
            scheme: None,
            host: None,
            domain: None,
            port: None,
            path: (!trimmed.is_empty()).then(|| trimmed.to_owned()),
            is_ip_literal: false,
        };
    };

    let scheme_raw = &trimmed[..scheme_end];
    let scheme = is_valid_scheme(scheme_raw).then(|| scheme_raw.to_ascii_lowercase());
    let after_scheme = &trimmed[scheme_end + 3..];

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let remainder = &after_scheme[authority_end..];
    let path_str = strip_query_and_fragment(remainder);
    let path = if path_str.is_empty() {
        None
    } else {
        Some(path_str.to_owned())
    };

    // Strip optional userinfo (`user:pass@host`)
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);

    let (host, port, is_ip_literal) = parse_hostport(hostport);
    let domain = host
        .as_deref()
        .filter(|_| !is_ip_literal)
        .map(ToOwned::to_owned);

    ParsedUrl {
        scheme,
        host,
        domain,
        port,
        path,
        is_ip_literal,
    }
}

fn is_valid_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn strip_query_and_fragment(s: &str) -> &str {
    let end = s.find(['?', '#']).unwrap_or(s.len());
    &s[..end]
}

fn parse_hostport(hostport: &str) -> (Option<String>, Option<u16>, bool) {
    if hostport.is_empty() {
        return (None, None, false);
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let addr = &rest[..close];
            let port = rest[close + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            let is_ip = addr.parse::<Ipv6Addr>().is_ok();
            let host = (!addr.is_empty()).then(|| addr.to_ascii_lowercase());
            return (host, port, is_ip);
        }
    }

    let (host_raw, port) = if let Some((h, p)) = hostport.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h, Some(port_num))
        } else {
            (hostport, None)
        }
    } else {
        (hostport, None)
    };

    let normalized = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return (None, port, false);
    }
    let is_ip = normalized.parse::<Ipv4Addr>().is_ok() || normalized.parse::<Ipv6Addr>().is_ok();
    (Some(normalized), port, is_ip)
}

/// Evaluates whether a cached URL is a high-signal `certutil -urlcache` LOLBin payload download
/// rather than a routine Microsoft / CA PKI fetch.
pub fn classify_suspicious_url(parsed: &ParsedUrl) -> SuspiciousAssessment {
    let mut reasons = Vec::new();

    if parsed.is_ip_literal {
        reasons.push("ip_literal_host".into());
    }

    let is_trusted_pki_domain = parsed
        .domain
        .as_deref()
        .is_some_and(|d| domain_matches_any(d, MICROSOFT_DOMAINS) || domain_matches_any(d, TRUSTED_CA_DOMAINS));

    if !is_trusted_pki_domain
        && let Some(ext) = path_extension(parsed.path.as_deref())
        && SUSPICIOUS_EXTENSIONS.contains(&ext.as_str())
    {
        reasons.push(format!("suspicious_extension:{ext}"));
    }

    SuspiciousAssessment {
        is_suspicious: !reasons.is_empty(),
        reasons,
    }
}

/// Returns true if the URL path ends with a standard PKI extension (`.crl`, `.cer`, `.crt`, etc.).
pub fn has_pki_extension(parsed: &ParsedUrl) -> bool {
    path_extension(parsed.path.as_deref())
        .is_some_and(|ext| PKI_EXTENSIONS.contains(&ext.as_str()))
}

fn path_extension(path: Option<&str>) -> Option<String> {
    let path = path?;
    let segment = path.rsplit('/').next()?;
    let dot = segment.rfind('.')?;
    let ext = &segment[dot..];
    if ext.len() >= 2 && ext.len() <= 16 {
        Some(ext.to_ascii_lowercase())
    } else {
        None
    }
}

fn domain_matches_any(host: &str, suffixes: &[&str]) -> bool {
    let host = host.trim_end_matches('.');
    suffixes.iter().any(|suffix| {
        host.eq_ignore_ascii_case(suffix)
            || host
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Extracts `(user_profile, cache_scope)` from a Windows source path.
///
/// Supports per-user profiles (`Users/<name>/...`, `Documents and Settings/<name>/...`)
/// as well as `systemprofile`, `LocalService`, and `NetworkService`.
pub fn extract_user_profile(source_path: &str) -> (Option<String>, Option<String>) {
    let normalized = source_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();

    for (idx, part) in parts.iter().enumerate() {
        if part.eq_ignore_ascii_case("Users")
            && let Some(user) = parts.get(idx + 1)
            && !user.eq_ignore_ascii_case("AppData")
            && !user.eq_ignore_ascii_case("CryptnetUrlCache")
        {
            return (Some((*user).to_owned()), Some("user".into()));
        }
        if part.eq_ignore_ascii_case("Documents and Settings")
            && let Some(user) = parts.get(idx + 1)
        {
            return (Some((*user).to_owned()), Some("user".into()));
        }
        if part.eq_ignore_ascii_case("ServiceProfiles")
            && let Some(service) = parts.get(idx + 1)
        {
            let scope = if service.eq_ignore_ascii_case("LocalService") {
                "localservice"
            } else if service.eq_ignore_ascii_case("NetworkService") {
                "networkservice"
            } else {
                "service_profile"
            };
            return (Some((*service).to_owned()), Some(scope.into()));
        }
        if part.eq_ignore_ascii_case("systemprofile") {
            return (Some("systemprofile".into()), Some("systemprofile".into()));
        }
    }

    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls_and_classifies_suspicious_vs_benign() {
        let crl = parse_url("http://crl.microsoft.com/pki/crl/products/MicRooCerAut_2010-06-23.crl");
        assert_eq!(crl.scheme.as_deref(), Some("http"));
        assert_eq!(crl.host.as_deref(), Some("crl.microsoft.com"));
        assert_eq!(crl.domain.as_deref(), Some("crl.microsoft.com"));
        assert!(!crl.is_ip_literal);
        assert!(!classify_suspicious_url(&crl).is_suspicious);

        let digicert = parse_url("http://crl3.digicert.com/DigiCertTrustedRootG4.crl");
        assert!(!classify_suspicious_url(&digicert).is_suspicious);

        let ip_exe = parse_url("http://198.51.100.42:8080/payload.exe?v=1");
        assert_eq!(ip_exe.scheme.as_deref(), Some("http"));
        assert_eq!(ip_exe.host.as_deref(), Some("198.51.100.42"));
        assert_eq!(ip_exe.domain, None);
        assert_eq!(ip_exe.port, Some(8080));
        assert_eq!(ip_exe.path.as_deref(), Some("/payload.exe"));
        assert!(ip_exe.is_ip_literal);
        let assessed = classify_suspicious_url(&ip_exe);
        assert!(assessed.is_suspicious);
        assert!(assessed.reasons.iter().any(|r| r == "ip_literal_host"));
        assert!(assessed.reasons.iter().any(|r| r == "suspicious_extension:.exe"));

        let domain_ps1 = parse_url("https://cdn.evil-example.invalid/stage/dropper.ps1");
        let assessed_ps1 = classify_suspicious_url(&domain_ps1);
        assert!(assessed_ps1.is_suspicious);
        assert_eq!(assessed_ps1.reasons, vec!["suspicious_extension:.ps1"]);

        let ipv6 = parse_url("http://[2001:db8::1]:9000/stage");
        assert!(ipv6.is_ip_literal);
        assert_eq!(ipv6.host.as_deref(), Some("2001:db8::1"));
        assert_eq!(ipv6.port, Some(9000));
        assert!(classify_suspicious_url(&ipv6).is_suspicious);
    }

    #[test]
    fn extracts_filename_md5_and_user_profiles() {
        assert_eq!(
            extract_filename_md5("6BADA8974A10C4BD62CC921D13E43B18").as_deref(),
            Some("6bada8974a10c4bd62cc921d13e43b18")
        );
        assert_eq!(
            extract_filename_md5("6BADA8974A10C4BD62CC921D13E43B18_AABBCC").as_deref(),
            Some("6bada8974a10c4bd62cc921d13e43b18")
        );
        assert_eq!(extract_filename_md5("not-an-md5"), None);

        assert_eq!(
            extract_user_profile(
                r"C:\Users\Alice\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\6BADA8974A10C4BD62CC921D13E43B18"
            ),
            (Some("Alice".into()), Some("user".into()))
        );
        assert_eq!(
            extract_user_profile(
                "Windows/System32/config/systemprofile/AppData/LocalLow/Microsoft/CryptnetUrlCache/MetaData/ABC"
            ),
            (Some("systemprofile".into()), Some("systemprofile".into()))
        );
        assert_eq!(
            extract_user_profile(
                r"C:\Windows\ServiceProfiles\LocalService\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\ABC"
            ),
            (Some("LocalService".into()), Some("localservice".into()))
        );
    }
}
