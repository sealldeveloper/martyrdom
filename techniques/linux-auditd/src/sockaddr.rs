//! Binary `SOCKADDR` `saddr=<hex>` decoder for Linux auditd records.

use std::net::{Ipv4Addr, Ipv6Addr};

const MAX_SADDR_HEX_LEN: usize = 2048;

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const AF_NETLINK: u16 = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSockaddr {
    pub address_family: String,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub unix_socket_path: Option<String>,
    pub netlink_pid: Option<u32>,
    pub netlink_groups: Option<u32>,
}

/// Decode a Linux `SOCKADDR` hex-encoded `saddr` binary structure.
///
/// Supports `AF_INET` (2), `AF_INET6` (10), `AF_UNIX` (1), and `AF_NETLINK` (16).
pub fn decode_saddr_hex(raw_hex: &str) -> Option<DecodedSockaddr> {
    let trimmed = raw_hex.trim();
    if trimmed.len() < 4 || trimmed.len() > MAX_SADDR_HEX_LEN || trimmed.len() % 2 != 0 {
        return None;
    }

    let bytes = hex::decode(trimmed).ok()?;
    if bytes.len() < 2 {
        return None;
    }

    // Linux sa_family_t is 16-bit host-endian. Common address families fit in one byte,
    // so little-endian has [fam, 0x00] and big-endian has [0x00, fam].
    let (family, is_big_endian) = if bytes[0] == 0 && bytes[1] != 0 {
        (u16::from_be_bytes([bytes[0], bytes[1]]), true)
    } else {
        (u16::from_le_bytes([bytes[0], bytes[1]]), false)
    };

    match family {
        AF_INET => {
            if bytes.len() < 8 {
                return Some(DecodedSockaddr {
                    address_family: "AF_INET".to_owned(),
                    remote_ip: None,
                    remote_port: None,
                    unix_socket_path: None,
                    netlink_pid: None,
                    netlink_groups: None,
                });
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Some(DecodedSockaddr {
                address_family: "AF_INET".to_owned(),
                remote_ip: Some(ip.to_string()),
                remote_port: Some(port),
                unix_socket_path: None,
                netlink_pid: None,
                netlink_groups: None,
            })
        }
        AF_INET6 => {
            if bytes.len() < 24 {
                return Some(DecodedSockaddr {
                    address_family: "AF_INET6".to_owned(),
                    remote_ip: None,
                    remote_port: None,
                    unix_socket_path: None,
                    netlink_pid: None,
                    netlink_groups: None,
                });
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            let ip = Ipv6Addr::from(octets);
            Some(DecodedSockaddr {
                address_family: "AF_INET6".to_owned(),
                remote_ip: Some(ip.to_string()),
                remote_port: Some(port),
                unix_socket_path: None,
                netlink_pid: None,
                netlink_groups: None,
            })
        }
        AF_UNIX => {
            let path = decode_unix_path(&bytes[2..]);
            Some(DecodedSockaddr {
                address_family: "AF_UNIX".to_owned(),
                remote_ip: None,
                remote_port: None,
                unix_socket_path: path,
                netlink_pid: None,
                netlink_groups: None,
            })
        }
        AF_NETLINK => {
            let (pid, groups) = if bytes.len() >= 12 {
                let pid_bytes = [bytes[4], bytes[5], bytes[6], bytes[7]];
                let grp_bytes = [bytes[8], bytes[9], bytes[10], bytes[11]];
                if is_big_endian {
                    (
                        Some(u32::from_be_bytes(pid_bytes)),
                        Some(u32::from_be_bytes(grp_bytes)),
                    )
                } else {
                    (
                        Some(u32::from_le_bytes(pid_bytes)),
                        Some(u32::from_le_bytes(grp_bytes)),
                    )
                }
            } else {
                (None, None)
            };
            Some(DecodedSockaddr {
                address_family: "AF_NETLINK".to_owned(),
                remote_ip: None,
                remote_port: None,
                unix_socket_path: None,
                netlink_pid: pid,
                netlink_groups: groups,
            })
        }
        other => Some(DecodedSockaddr {
            address_family: format!("AF_UNKNOWN({other})"),
            remote_ip: None,
            remote_port: None,
            unix_socket_path: None,
            netlink_pid: None,
            netlink_groups: None,
        }),
    }
}

fn decode_unix_path(sun_path: &[u8]) -> Option<String> {
    if sun_path.is_empty() {
        return None;
    }
    if sun_path[0] == 0 {
        // Abstract namespace socket (leading NUL) or unnamed socket (all NULs).
        let mut rest = &sun_path[1..];
        while let Some(&0) = rest.last() {
            rest = &rest[..rest.len() - 1];
        }
        if rest.is_empty() {
            return None;
        }
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        let raw = String::from_utf8_lossy(&rest[..end]);
        let sanitized = sanitize_path(&raw);
        if sanitized.is_empty() {
            None
        } else {
            Some(format!("@{sanitized}"))
        }
    } else {
        let end = sun_path
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(sun_path.len());
        if end == 0 {
            return None;
        }
        let raw = String::from_utf8_lossy(&sun_path[..end]);
        let sanitized = sanitize_path(&raw);
        if sanitized.is_empty() {
            None
        } else {
            Some(sanitized)
        }
    }
}

fn sanitize_path(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_af_inet() {
        // AF_INET (0200), port 443 (01BB), 198.51.100.7 (C6336407)
        let decoded = decode_saddr_hex("020001BBC63364070000000000000000").unwrap();
        assert_eq!(decoded.address_family, "AF_INET");
        assert_eq!(decoded.remote_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(decoded.remote_port, Some(443));
        assert_eq!(decoded.unix_socket_path, None);
    }

    #[test]
    fn decodes_af_inet6() {
        // AF_INET6 (0A00), port 22 (0016), flowinfo (00000000), 2001:db8::1, scope_id (00000000)
        let decoded =
            decode_saddr_hex("0A0000160000000020010DB800000000000000000000000100000000").unwrap();
        assert_eq!(decoded.address_family, "AF_INET6");
        assert_eq!(decoded.remote_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(decoded.remote_port, Some(22));
    }

    #[test]
    fn decodes_af_unix_filesystem_and_abstract() {
        // AF_UNIX (0100) + "/var/run/docker.sock\0"
        let mut bytes = vec![0x01, 0x00];
        bytes.extend_from_slice(b"/var/run/docker.sock\0\0\0");
        let decoded = decode_saddr_hex(&hex::encode(bytes)).unwrap();
        assert_eq!(decoded.address_family, "AF_UNIX");
        assert_eq!(
            decoded.unix_socket_path.as_deref(),
            Some("/var/run/docker.sock")
        );

        // Abstract namespace socket: \0 + "systemd-notify"
        let mut abs_bytes = vec![0x01, 0x00, 0x00];
        abs_bytes.extend_from_slice(b"systemd-notify\0\0");
        let decoded_abs = decode_saddr_hex(&hex::encode(abs_bytes)).unwrap();
        assert_eq!(decoded_abs.address_family, "AF_UNIX");
        assert_eq!(
            decoded_abs.unix_socket_path.as_deref(),
            Some("@systemd-notify")
        );
    }

    #[test]
    fn decodes_af_netlink() {
        // AF_NETLINK (1000), pad (0000), pid 1234 (D2040000 LE), groups 1 (01000000 LE)
        let decoded = decode_saddr_hex("10000000D204000001000000").unwrap();
        assert_eq!(decoded.address_family, "AF_NETLINK");
        assert_eq!(decoded.netlink_pid, Some(1234));
        assert_eq!(decoded.netlink_groups, Some(1));
    }
}
