mod runtime;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
pub const ID: &str = "org.martyrdom.linux.openwrt";
pub const MAX_BYTES: usize = (isize::MAX - 1) as usize;
type Result<T> = std::result::Result<T, &'static str>;
fn check(c: &AtomicBool) -> Result<()> {
    if c.load(Ordering::Relaxed) {
        Err("cancelled")
    } else {
        Ok(())
    }
}

fn allowed(package: &str, key: &str) -> bool {
    let fields = match package {
        "network" => {
            "device ifname proto ipaddr ip6addr netmask gateway ip6gw metric mtu dns defaultroute peerdns type name ports bridge_empty igmp_snooping vid vlan macaddr delegate force_link ula_prefix ip6assign interface target table onlink ip4table ip6table"
        }
        "wireless" => {
            "ssid device network mode encryption disabled hidden isolate macfilter maclist band channel htmode country path type txpower legacy_rates radio bandwidth"
        }
        "firewall" => {
            "name src dest src_ip dest_ip src_port dest_port proto family target enabled input output forward masq mtu_fix syn_flood flow_offloading flow_offloading_hw fullcone fullcone6 reflection limit icmp_type network device ipset"
        }
        "dhcp" => {
            "name mac ip interface start limit leasetime ignore ra ra_flags ra_slaac dhcpv4 dhcpv6 domain local address server authoritative domainneeded expandhosts readethers localise_queries rebind_protection rebind_localhost localservice cachesize min_cache_ttl max_preferred_lifetime max_valid_lifetime ednspacket_max maindhcp"
        }
        "system" => {
            "hostname timezone zonename server enabled enable_server log_size log_ip log_port ttylogin lang ipv6"
        }
        "dropbear" => {
            "interface passwordauth rootpasswordauth port rootlogin gatewayports bannerfile verbose rsakeyfile dsskeyfile ed25519keyfile"
        }
        "uhttpd" => {
            "listen_http listen_https home redirect_https rfc1918_filter cert key cgi_prefix lua_prefix script_timeout network_timeout tcp_keepalive http_keepalive max_requests max_connections ubus_prefix bits days key_type ec_curve country state location commonname"
        }
        "openvpn" => "enabled dev proto port mode topology client server keepalive persist_tun persist_key",
        "rpcd" => "socket timeout username read write",
        "fstab" => {
            "target uuid device fstype enabled anon_mount anon_swap auto_mount auto_swap check_fs delay_root"
        }
        _ => return false,
    };
    fields
        .split_whitespace()
        .any(|field| field.eq_ignore_ascii_case(key))
}
fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    let first = n[0];
    let first_upper = first.to_ascii_uppercase();
    let mut i = 0;
    let limit = h.len() - n.len();
    while i <= limit {
        let b = h[i];
        if (b == first || b == first_upper) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
        i += 1;
    }
    false
}
fn embedded_secret(value: &str) -> bool {
    [
        "password=",
        "passwd=",
        "psk=",
        "secret=",
        "token=",
        "-----begin ",
    ]
    .iter()
    .any(|marker| contains_ascii_ignore_case(value, marker))
        || value
            .split_once('@')
            .is_some_and(|(prefix, _)| prefix.contains(':'))
}
fn provenance(
    source: &str,
    offset: usize,
    length: usize,
    start_line: usize,
    end_line: usize,
    digest: &str,
    format: &str,
) -> Value {
    json!({"source":source,"parser":ID,"parserVersion":"martyrdom-openwrt-config/1","byteOffset":offset,"byteLength":length,
        "startLine":start_line,"endLine":end_line,"sourceSha256":digest,"format":format,"schemaVersion":"1"})
}
fn artifact(
    kind: &str,
    source: &str,
    fields: Value,
    span: martyrdom_uci::Span,
    digest: &str,
    format: &str,
) -> Value {
    json!({"type":kind,"category":"data","sensitivity":"private","attributes":fields,
        "provenance":provenance(source,span.offset,span.length,span.start_line,span.end_line,digest,format)})
}

pub fn parse_uci(
    text: &str,
    package: &str,
    source: &str,
    cancelled: &AtomicBool,
) -> Result<Vec<Value>> {
    check(cancelled)?;
    let sections = martyrdom_uci::parse(text, Some(package))?;
    let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
    let mut out = Vec::new();
    for section in sections {
        check(cancelled)?;
        let mut options = serde_json::Map::new();
        let mut redacted = Vec::new();
        let mut sources = serde_json::Map::new();
        for (name, setting) in &section.settings {
            sources.insert(name.clone(), json!(setting.sources));
            if allowed(package, name) && !setting.values.iter().any(|v| embedded_secret(v)) {
                options.insert(
                    name.clone(),
                    if setting.list {
                        json!(setting.values)
                    } else {
                        json!(setting.values.first())
                    },
                );
            } else {
                redacted.push(name.clone());
            }
        }
        let kind = match (package, section.kind.as_str()) {
            ("network", "interface" | "device") => "network.openwrt_interface",
            ("network", "route" | "route6") => "network.openwrt_route",
            ("wireless", "wifi-iface" | "wifi-device") => "network.openwrt_wifi",
            ("firewall", _) => "network.openwrt_firewall",
            _ => "os.router_configuration",
        };
        let label = section
            .name
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("@{}[{}]", section.kind, section.kind_index));
        let fields = json!({"platform":"linux","name":format!("{package}/{} {label}",section.kind),"config_package":package,
            "section_type":section.kind,"section_name":section.name,"section_type_index":section.kind_index,
            "options":options,"option_sources":sources,"redacted_option_names":redacted,
            "known_secret_option_values_emitted":false,"unrecognized_option_values_emitted":false,"configuration_only":true,
            "runtime_effectiveness":"not_assessed"});
        out.push(artifact(
            kind,
            source,
            fields,
            section.span,
            &digest,
            "openwrt_uci",
        ));
    }
    Ok(out)
}

fn emit_package(
    fields: &BTreeMap<String, String>,
    source: &str,
    span: martyrdom_uci::Span,
    digest: &str,
) -> Result<Option<Value>> {
    let name = fields
        .get("package")
        .ok_or("opkg record has no Package field")?;
    if name.is_empty()
        || name.len() > 256
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'.'))
    {
        return Err("invalid opkg package name");
    }
    let status = fields.get("status");
    // opkg Status is a three-token want/error/state tuple, not a substring.
    let installed = status.is_some_and(|value| {
        let mut parts = value.split_whitespace();
        let (Some(p0), Some(p1), Some(p2), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        ["unknown", "install", "deinstall", "purge", "hold"].contains(&p0)
            && [
                "ok",
                "reinstreq",
                "hold",
                "hold-reinstreq",
                "user",
                "replace",
                "noprune",
                "prefer",
                "obsolete",
            ]
            .contains(&p1)
            && p2 == "installed"
    });
    let values = json!({"platform":"linux","name":name,"package_name":name,"package_manager":"opkg",
        "version":fields.get("version"),"architecture":fields.get("architecture"),"package_status":status,
        "installed":installed,"depends":fields.get("depends"),"auto_installed":fields.get("auto-installed"),
        "install_time_raw":fields.get("installed-time"),"installation_paths":[],"executable_paths":[],
        "path_resolution":"not-present-in-selected-status-evidence","runtime_effectiveness":"not_assessed"});
    Ok(Some(artifact(
        if installed {
            "os.installed_application"
        } else {
            "os.package_state"
        },
        source,
        values,
        span,
        digest,
        "openwrt_opkg_status",
    )))
}

pub fn parse_opkg(text: &str, source: &str, cancelled: &AtomicBool) -> Result<Vec<Value>> {
    if text.len() > MAX_BYTES || text.contains('\0') {
        return Err("opkg input exceeds bound or contains NUL");
    }
    let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
    let mut fields = BTreeMap::<String, String>::new();
    let mut seen = BTreeSet::new();
    let mut previous = None::<String>;
    let mut out = Vec::new();
    let (mut offset, mut start, mut start_line, mut line_number, mut records) =
        (0usize, None, 1usize, 0usize, 0usize);
    for line in text.split_inclusive('\n') {
        check(cancelled)?;
        line_number += 1;
        let body = line.trim_end_matches(['\r', '\n']);
        if body.trim().is_empty() {
            if let Some(begin) = start.take() {
                records += 1;
                if records > 10000 {
                    return Err("opkg package count exceeds bound");
                }
                if let Some(artifact) = emit_package(
                    &fields,
                    source,
                    martyrdom_uci::Span {
                        offset: begin,
                        length: offset + line.len() - begin,
                        start_line,
                        end_line: line_number,
                    },
                    &digest,
                )? {
                    out.push(artifact);
                }
            }
            fields.clear();
            seen.clear();
            previous = None;
        } else {
            if start.is_none() {
                start = Some(offset);
                start_line = line_number;
            }
            if body.starts_with([' ', '\t']) {
                if let Some(key) = &previous {
                    let value = fields.get_mut(key).ok_or("invalid opkg continuation")?;
                    if value.len() + 1 + body.trim().len() > 4096 {
                        return Err("opkg field exceeds bound");
                    }
                    value.push(' ');
                    value.push_str(body.trim());
                }
            } else {
                let (key, value) = body.split_once(':').ok_or("malformed opkg status line")?;
                let key = key.to_ascii_lowercase();
                if key.len() > 128
                    || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || !seen.insert(key.clone())
                {
                    return Err("invalid or duplicate opkg field");
                }
                if seen.len() > 128 {
                    return Err("opkg field count exceeds bound");
                }
                if [
                    "package",
                    "version",
                    "architecture",
                    "status",
                    "depends",
                    "auto-installed",
                    "installed-time",
                ]
                .contains(&key.as_str())
                {
                    let value = value.trim();
                    if value.len() > 4096 || value.chars().any(char::is_control) {
                        return Err("opkg field exceeds bound");
                    }
                    fields.insert(key.clone(), value.to_owned());
                    previous = Some(key);
                } else {
                    previous = None;
                }
            }
        }
        offset += line.len();
    }
    if let Some(begin) = start {
        records += 1;
        if records > 10000 {
            return Err("opkg package count exceeds bound");
        }
        if let Some(artifact) = emit_package(
            &fields,
            source,
            martyrdom_uci::Span {
                offset: begin,
                length: offset - begin,
                start_line,
                end_line: line_number,
            },
            &digest,
        )? {
            out.push(artifact);
        }
    }
    Ok(out)
}

// Parse literal identification fields only. Never evaluate shell syntax or
// copy unrelated settings from an evidence file into artifact attributes.
fn release(text: &str, source: &str) -> Result<Vec<Value>> {
    if text.len() > 65536 || text.contains('\0') {
        return Err("invalid OpenWrt release file");
    }
    let mut fields = serde_json::Map::new();
    for line in text.lines() {
        let Some((key, raw)) = line.trim().split_once('=') else { continue };
        let field = match key {
            "DISTRIB_ID" => "distribution",
            "DISTRIB_RELEASE" => "version",
            "DISTRIB_REVISION" => "revision",
            "DISTRIB_TARGET" => "target",
            "DISTRIB_ARCH" => "architecture",
            _ => continue,
        };
        let value = raw.strip_prefix('\'').and_then(|v| v.strip_suffix('\''))
            .or_else(|| raw.strip_prefix('"').and_then(|v| v.strip_suffix('"')))
            .unwrap_or(raw);
        if value.is_empty() || value.len() > 128
            || !value.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+-/".contains(&c))
            || fields.insert(field.to_owned(), json!(value)).is_some()
        {
            return Err("invalid or duplicate OpenWrt release field");
        }
    }
    if !fields.contains_key("version") || !fields.contains_key("distribution") {
        return Ok(Vec::new());
    }
    let span = martyrdom_uci::Span { offset: 0, length: text.len(), start_line: 1, end_line: text.lines().count() };
    let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
    Ok(vec![artifact("os.firmware_release", source, Value::Object(fields), span, &digest, "openwrt_release")])
}

pub fn audit_file_limited(
    path: &Path,
    source: &str,
    _object: Option<&Value>,
    cancelled: &AtomicBool,
    limit: usize,
    companions: &[PathBuf],
) -> Result<Vec<Value>> {
    check(cancelled)?;
    if limit == 0
        || limit > MAX_BYTES
        || source.len() > 4096
        || source.chars().any(char::is_control)
        || !companions.is_empty()
    {
        return Err("invalid input configuration or companions");
    }
    let before = fs::symlink_metadata(path).map_err(|_| "cannot stat input")?;
    if !before.is_file() || before.file_type().is_symlink() || before.len() > limit as u64 {
        return Err("input must be a bounded regular non-symlink file");
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        // Per-open access-time suppression is Linux-specific. Other Unix hosts
        // require a read-only or no-atime evidence mount to preserve timestamps.
        #[cfg(target_os = "linux")]
        let flags = flags | libc::O_NOATIME;
        options.custom_flags(flags);
    }
    let file = options
        .open(path)
        .map_err(|_| "cannot open input read-only")?;
    let opened = file.metadata().map_err(|_| "cannot stat opened input")?;
    if !opened.is_file() || opened.len() != before.len() {
        return Err("input changed during open");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.ino() != before.ino() || opened.dev() != before.dev() {
            return Err("input identity changed");
        }
    }
    let mut bytes = Vec::with_capacity(opened.len().min(limit as u64) as usize);
    (&file)
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read input")?;
    if bytes.len() > limit || bytes.len() as u64 != opened.len() {
        return Err("input changed or exceeds bound");
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "input must be UTF-8 text")?;
    let normalized = format!("/{}", source.replace('\\', "/"));
    let name = normalized
        .rsplit('/')
        .next()
        .ok_or("missing source basename")?;
    let observation = [
        ("/tmp/dhcp.leases", "dnsmasq"), ("/var/lib/misc/dnsmasq.leases", "dnsmasq"),
        ("/proc/net/arp", "arp"), ("/proc/net/dev", "netdev"),
        ("/etc/resolv.conf", "resolver"), ("/tmp/resolv.conf.d/resolv.conf.auto", "resolver"),
    ].into_iter().find(|(suffix,_)| normalized.ends_with(suffix));
    let artifacts = if let Some((_,kind)) = observation {
        runtime::parse(text, source, kind, cancelled)?
    } else if normalized.ends_with("/etc/openwrt_release") {
        release(text, source)?
    } else if normalized.ends_with("/usr/lib/opkg/status")
        || normalized.ends_with("/var/lib/opkg/status")
    {
        parse_opkg(text, source, cancelled)?
    } else if [
        "network", "firewall", "wireless", "system", "dhcp", "dropbear", "rpcd", "uhttpd", "fstab", "openvpn",
    ]
    .contains(&name)
        && normalized.ends_with(&format!("/etc/config/{name}"))
    {
        parse_uci(text, name, source, cancelled)?
    } else {
        return Err("unsupported OpenWrt source path");
    };
    let after = file.metadata().map_err(|_| "cannot restat input")?;
    if after.len() != opened.len() || after.modified().ok() != opened.modified().ok() {
        return Err("input changed during parsing");
    }
    check(cancelled)?;
    Ok(artifacts)
}
