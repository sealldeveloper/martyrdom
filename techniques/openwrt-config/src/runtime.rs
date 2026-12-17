use super::*;
use std::net::IpAddr;

fn mac(value: &str) -> Option<String> {
    (value.len() == 17 && value.split(':').all(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit())))
        .then(|| value.to_ascii_lowercase())
}

fn record(kind: &str, line: &str) -> Option<Value> {
    let mut words = line.split_ascii_whitespace();
    let first = words.next()?;
    match kind {
        "dnsmasq" => {
            let expiry = first.parse::<u64>().ok()?;
            let device = mac(words.next()?)?;
            let ip = words.next()?.parse::<IpAddr>().ok()?;
            let host = words.next()?;
            let hostname = (host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))).then_some(host);
            // Client IDs can carry opaque identifiers. Never include the tail.
            Some(json!({"name":format!("DHCP {ip}"),"mac":device,"address":ip,"hostname":hostname,"expiryRaw":expiry}))
        }
        "arp" => {
            let ip = first.parse::<std::net::Ipv4Addr>().ok()?;
            let flags = words.nth(1)?;
            if u32::from_str_radix(flags.strip_prefix("0x")?,16).ok()? & 2 == 0 { return None; }
            let device = mac(words.next()?)?;
            Some(json!({"name":format!("ARP {ip}"),"mac":device,"address":ip}))
        }
        "resolver" if first == "nameserver" => {
            let ip = words.next()?.parse::<IpAddr>().ok()?;
            Some(json!({"name":format!("DNS {ip}"),"address":ip}))
        }
        "netdev" => {
            let (iface, counters) = line.split_once(':')?;
            let iface = iface.trim();
            if iface.is_empty() || iface.len() > 15 || !iface.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { return None; }
            let values = counters.split_ascii_whitespace().map(str::parse::<u64>).collect::<std::result::Result<Vec<_>,_>>().ok()?;
            if values.len() != 16 { return None; }
            Some(json!({"name":format!("Interface {iface}"),"interface":iface,"rxBytes":values[0],"rxPackets":values[1],"txBytes":values[8],"txPackets":values[9]}))
        }
        _ => None,
    }
}

pub(super) fn parse(text: &str, source: &str, kind: &str, cancelled: &AtomicBool) -> Result<Vec<Value>> {
    let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
    let mut out = Vec::new();
    let mut offset = 0;
    for (i,line) in text.split_inclusive('\n').enumerate() {
        check(cancelled)?;
        if line.len() <= 4096 && let Some(mut fields) = record(kind,line) {
            if out.len() >= 4096 { return Err("too many router observations"); }
            fields["observation"] = json!(kind);
            let span = martyrdom_uci::Span { offset, length:line.len(), start_line:i+1, end_line:i+1 };
            out.push(artifact("network.router_observation",source,fields,span,&digest,kind));
        }
        offset += line.len();
    }
    Ok(out)
}

#[test]
fn observations_are_scoped_and_redacted() {
    let lease = record("dnsmasq", "0 02:00:00:00:00:AA 192.0.2.1 client opaque-id").unwrap();
    let arp = record("arp", "192.0.2.1 0x1 0x2 02:00:00:00:00:aa * br-lan").unwrap();
    assert_eq!(lease["mac"],arp["mac"]);
    assert!(!lease.to_string().contains("opaque-id"));
    assert!(record("arp", "192.0.2.1 0x1 0x0 00:00:00:00:00:00 * wan").is_none());
    assert!(record("resolver", "nameserver example.invalid").is_none());
    assert_eq!(record("resolver", "nameserver 2001:db8::1").unwrap()["address"],"2001:db8::1");
    assert_eq!(record("netdev", "eth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0").unwrap()["txBytes"],200);
    let vpn = parse_uci("config openvpn 'home'\n option proto 'udp'\n option secret 'sensitive'\n", "openvpn", "etc/config/openvpn", &AtomicBool::new(false)).unwrap();
    assert_eq!(vpn[0]["attributes"]["options"]["proto"],"udp");
    assert!(!vpn[0].to_string().contains("sensitive"));
}
