use base64::{Engine as _, engine::general_purpose::STANDARD};
use martyrdom_vpn_client_artifacts::{
    CollectingSink, InputMessage, ParserConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

fn make_input(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.to_owned(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

fn synthetic_tailscale_state() -> (String, String, String) {
    let machine_privkey =
        "privkey:1111111111111111222222222222222233333333333333334444444444444444";
    let node_privkey =
        "privkey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let nl_privkey =
        "nlpriv:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let profiles = json!([
        {
            "ID": "prof01",
            "Name": "alice@example.org",
            "ControlURL": "https://controlplane.tailscale.com",
            "Key": "profile-prof01",
            "NetworkProfile": {
                "MagicDNSName": "tail9f2a1.ts.net",
                "DomainName": "example.org"
            },
            "UserProfile": {
                "ID": 4242,
                "LoginName": "alice@example.org",
                "DisplayName": "Alice Forensic"
            },
            "NodeID": "n123456CNTRL"
        }
    ]);

    let profile_doc = json!({
        "ControlURL": "https://controlplane.tailscale.com",
        "Hostname": "analyst-laptop",
        "ExitNodeID": "n999999EXIT",
        "ExitNodeIP": "100.64.0.1",
        "WantRunning": true,
        "RunSSH": false,
        "CorpDNS": true,
        "AdvertiseRoutes": ["10.20.0.0/16", "192.168.50.0/24"],
        "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1234"],
        "Config": {
            "PrivateMachineKey": machine_privkey,
            "PrivateNodeKey": node_privkey,
            "NetworkLockKey": nl_privkey,
            "LoginName": "alice@example.org",
            "NodeID": "n123456CNTRL"
        },
        "Peers": [
            {
                "Name": "exit-eu-01.tail9f2a1.ts.net.",
                "StableID": "n999999EXIT",
                "Hostinfo": { "Hostname": "exit-eu-01" },
                "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
                "Endpoints": ["198.51.100.20:41641"]
            }
        ]
    });

    let state = json!({
        "_machinekey": STANDARD.encode(machine_privkey),
        "_current-profile": STANDARD.encode("prof01"),
        "_profiles": STANDARD.encode(profiles.to_string()),
        "profile-prof01": STANDARD.encode(profile_doc.to_string()),
    });

    (
        state.to_string(),
        machine_privkey.to_owned(),
        node_privkey.to_owned(),
    )
}

fn synthetic_ovpn_with_inline_keys() -> (String, String, String) {
    let private_key_body = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDSYNTHETICKEY1\nSYNTHETICPRIVATEKEYBODYDONOTLEAKTHISANYWHEREINOUTPUTJSON12345678\n-----END PRIVATE KEY-----";
    let tls_crypt_body = "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef0123456789abcdef\nfedcba9876543210fedcba9876543210\n-----END OpenVPN Static key V1-----";

    let ovpn = format!(
        r#"# Synthetic corporate OpenVPN profile
client
dev tun
proto udp
remote vpn1.example.net 1194
remote 203.0.113.45 443 tcp
resolv-retry infinite
nobind
cipher AES-256-GCM
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA256
auth-user-pass "C:\Program Files\OpenVPN\config\creds.txt"
route 10.99.0.0 255.255.0.0
redirect-gateway def1
<ca>
-----BEGIN CERTIFICATE-----
MIIDSyntheticCA000000000000000000000000000000000000000000000000
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIDSyntheticClientCert1111111111111111111111111111111111111111
-----END CERTIFICATE-----
</cert>
<key>
{private_key_body}
</key>
<tls-crypt>
{tls_crypt_body}
</tls-crypt>
"#
    );

    (
        ovpn,
        private_key_body.to_owned(),
        tls_crypt_body.to_owned(),
    )
}

#[test]
fn tailscale_state_parses_metadata_and_preserves_privkey() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("tailscaled.state");
    let (state_json, machine_privkey, node_privkey) = synthetic_tailscale_state();
    fs::write(&path, &state_json).unwrap();

    let input = make_input("ts-1", path, "/var/lib/tailscale/tailscaled.state");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts.len(), 1);

    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "network.vpn_config");
    assert_eq!(art.category, "network");
    assert_eq!(art.sensitivity, "restricted");
    assert_eq!(art.attributes["vpn_client"], json!("tailscale"));
    assert_eq!(art.attributes["profile_id"], json!("prof01"));
    assert_eq!(art.attributes["is_current_profile"], json!(true));
    assert_eq!(art.attributes["tailnet_name"], json!("tail9f2a1.ts.net"));
    assert_eq!(art.attributes["login_name"], json!("alice@example.org"));
    assert_eq!(art.attributes["display_name"], json!("Alice Forensic"));
    assert_eq!(art.attributes["node_id"], json!("n123456CNTRL"));
    assert_eq!(art.attributes["hostname"], json!("analyst-laptop"));
    assert_eq!(art.attributes["exit_node_id"], json!("n999999EXIT"));
    assert_eq!(
        art.attributes["control_url"],
        json!("https://controlplane.tailscale.com")
    );
    assert_eq!(
        art.attributes["tailscale_ips"],
        json!(["100.101.102.103", "fd7a:115c:a1e0::1234"])
    );
    assert_eq!(
        art.attributes["advertise_routes"],
        json!(["10.20.0.0/16", "192.168.50.0/24"])
    );
    assert_eq!(art.attributes["has_private_key"], json!(true));
    assert_eq!(art.attributes["peers"].as_array().unwrap().len(), 1);
    assert_eq!(
        art.attributes["peers"][0]["dns_name"],
        json!("exit-eu-01.tail9f2a1.ts.net")
    );

    let expected_node_fp = hex::encode(Sha256::digest(node_privkey.as_bytes()));
    let expected_machine_fp = hex::encode(Sha256::digest(machine_privkey.as_bytes()));
    let fps = art.attributes["private_key_fingerprints"]
        .as_object()
        .unwrap();
    assert_eq!(fps["privatenodekey_sha256"], json!(expected_node_fp));
    assert_eq!(fps["privatemachinekey_sha256"], json!(expected_machine_fp));

    // Verbatim private keys are preserved along with fingerprints.
    let keys = art.attributes["private_keys"].as_object().unwrap();
    assert_eq!(keys["privatenodekey"], json!(node_privkey));
    assert_eq!(keys["privatemachinekey"], json!(machine_privkey));
    assert_eq!(keys["machine_key"], json!(machine_privkey));
    let serialized = serde_json::to_string(&art).unwrap();
    assert!(serialized.contains(&machine_privkey));
    assert!(serialized.contains(&node_privkey));
    assert!(serialized.contains("nlpriv:"));
    assert!(!serialized.contains("[REDACTED"));
}

#[test]
fn tailscale_server_mode_and_log_parsing() {
    let dir = TempDir::new().unwrap();

    // Direct JSON server-mode-state.json variant
    let sm_path = dir.path().join("server-mode-state.json");
    let sm_doc = json!({
        "Hostname": "win-server-01",
        "ControlURL": "https://controlplane.tailscale.com",
        "ExitNodeID": "n555EXIT",
        "AdvertiseRoutes": ["10.0.0.0/8"],
        "Config": {
            "PrivateNodeKey": "privkey:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        }
    });
    fs::write(&sm_path, sm_doc.to_string()).unwrap();

    let mut sink = CollectingSink::default();
    parse_input(
        &make_input(
            "ts-sm",
            sm_path,
            "C:/ProgramData/Tailscale/server-mode-state.json",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["hostname"], json!("win-server-01"));
    assert_eq!(sink.artifacts[0].attributes["has_private_key"], json!(true));
    assert_eq!(
        sink.artifacts[0].attributes["private_keys"]["privatenodekey"],
        json!("privkey:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
    );

    // Tailscale log with both plain line and JSON logtail line plus a privkey token preserved verbatim
    let log_path = dir.path().join("tailscaled.log");
    let log_content = concat!(
        "2025-02-14T08:15:22.125Z Switching ipn state Starting -> Running (100.101.102.103)\n",
        "2025/02/14 08:16:00 magicsock: derp-4 connected via 198.51.100.9:443 privkey:deadbeef12345678\n",
        "{\"logtail\":{\"client_time\":\"2025-02-14T09:00:00Z\"},\"text\":\"control: NetMap: self=workstation.tail9f2a1.ts.net 100.101.102.103\"}\n"
    );
    fs::write(&log_path, log_content).unwrap();

    let mut log_sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("ts-log", log_path, "/var/log/Tailscale/tailscaled.log"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut log_sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 3);
    assert_eq!(log_sink.artifacts[0].artifact_type, "network.vpn_event");
    assert_eq!(log_sink.artifacts[0].attributes["event_type"], json!("connected"));
    assert_eq!(
        log_sink.artifacts[0].timestamp.as_deref(),
        Some("2025-02-14T08:15:22.125Z")
    );
    assert_eq!(
        log_sink.artifacts[1].attributes["remote_ip"],
        json!("198.51.100.9")
    );
    let serialized_logs = serde_json::to_string(&log_sink.artifacts).unwrap();
    assert!(serialized_logs.contains("privkey:deadbeef12345678"));
    assert!(!serialized_logs.contains("[REDACTED"));
}

#[test]
fn openvpn_config_extracts_metadata_and_preserves_inline_keys() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("corp-eu.ovpn");
    let (ovpn, priv_key, tls_crypt) = synthetic_ovpn_with_inline_keys();
    fs::write(&path, &ovpn).unwrap();

    let input = make_input("ovpn-1", path, "/Users/alice/OpenVPN/config/corp-eu.ovpn");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "network.vpn_config");
    assert_eq!(art.category, "network");
    assert_eq!(art.sensitivity, "restricted");
    assert_eq!(art.attributes["vpn_client"], json!("openvpn"));
    assert_eq!(art.attributes["tunnel_name"], json!("corp-eu"));
    assert_eq!(art.attributes["proto"], json!("udp"));
    assert_eq!(art.attributes["cipher"], json!("AES-256-GCM"));
    assert_eq!(art.attributes["auth"], json!("SHA256"));
    assert_eq!(art.attributes["dev"], json!("tun"));
    assert_eq!(
        art.attributes["auth_user_pass_file"],
        json!(r"C:\Program Files\OpenVPN\config\creds.txt")
    );
    assert_eq!(art.attributes["has_inline_ca"], json!(true));
    assert_eq!(art.attributes["has_inline_cert"], json!(true));
    assert_eq!(art.attributes["has_inline_key"], json!(true));
    assert_eq!(art.attributes["has_inline_tls_key"], json!(true));
    assert_eq!(art.attributes["has_private_key"], json!(true));
    assert_eq!(art.attributes["remotes"].as_array().unwrap().len(), 2);
    assert_eq!(art.attributes["remotes"][0]["host"], json!("vpn1.example.net"));
    assert_eq!(art.attributes["remotes"][0]["port"], json!(1194));
    assert_eq!(art.attributes["remotes"][1]["host"], json!("203.0.113.45"));
    assert_eq!(art.attributes["remotes"][1]["port"], json!(443));
    assert_eq!(art.attributes["remotes"][1]["proto"], json!("tcp"));

    let expected_key_fp = hex::encode(Sha256::digest(priv_key.trim().as_bytes()));
    let expected_tls_fp = hex::encode(Sha256::digest(tls_crypt.trim().as_bytes()));
    assert_eq!(art.attributes["inline_key_sha256"], json!(expected_key_fp));
    assert_eq!(
        art.attributes["inline_tls_key_sha256"],
        json!(expected_tls_fp)
    );

    // Verbatim inline private key and tls-crypt PEM bodies are preserved.
    assert_eq!(art.attributes["inline_key"], json!(priv_key.trim()));
    assert_eq!(art.attributes["inline_tls_key"], json!(tls_crypt.trim()));
    let serialized = serde_json::to_string(&art).unwrap();
    assert!(serialized.contains("BEGIN PRIVATE KEY"));
    assert!(serialized.contains("SYNTHETICPRIVATEKEYBODY"));
    assert!(serialized.contains("OpenVPN Static key V1"));
    assert!(serialized.contains("0123456789abcdef"));
    assert!(!serialized.contains("[REDACTED"));
}

#[test]
fn openvpn_log_parses_connection_events() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("openvpn-client.log");
    let log = concat!(
        "2025-02-14 10:20:30 us=123456 UDPv4 link remote: [AF_INET]203.0.113.45:1194\n",
        "2025-02-14 10:20:32 us=654321 Peer Connection Initiated with [AF_INET]203.0.113.45:1194\n",
        "Fri Feb 14 10:20:33 2025 Initialization Sequence Completed\n",
        "Fri Feb 14 11:05:00 2025 SIGTERM[hard,] received, process exiting\n"
    );
    fs::write(&path, log).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("ovpn-log", path, "/var/log/OpenVPN/openvpn-client.log"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);
    assert_eq!(sink.artifacts[0].attributes["event_type"], json!("connecting"));
    assert_eq!(sink.artifacts[0].attributes["remote_ip"], json!("203.0.113.45"));
    assert_eq!(sink.artifacts[0].attributes["remote_port"], json!(1194));
    assert_eq!(
        sink.artifacts[0].timestamp.as_deref(),
        Some("2025-02-14T10:20:30.123456Z")
    );
    assert_eq!(sink.artifacts[2].attributes["event_type"], json!("connected"));
    assert_eq!(
        sink.artifacts[2].timestamp.as_deref(),
        Some("2025-02-14T10:20:33Z")
    );
    assert_eq!(
        sink.artifacts[3].attributes["event_type"],
        json!("disconnected")
    );
}

#[test]
fn mullvad_settings_and_daemon_log_parsing() {
    let dir = TempDir::new().unwrap();

    let settings_path = dir.path().join("settings.json");
    let raw_account = "1234567890123456";
    let settings = json!({
        "relay_settings": {
            "normal": {
                "location": {
                    "only": {
                        "location": {
                            "country": "se",
                            "city": "got",
                            "hostname": "se-got-wg-001"
                        }
                    }
                },
                "tunnel_protocol": "wireguard",
                "wireguard_constraints": {
                    "use_multihop": true,
                    "entry_location": {
                        "only": {
                            "location": {
                                "country": "ch",
                                "city": "zrh"
                            }
                        }
                    }
                }
            }
        },
        "allow_lan": true,
        "auto_connect": true,
        "block_when_disconnected": true,
        "bridge_state": "auto",
        "tunnel_options": {
            "wireguard": {
                "mtu": 1380,
                "quantum_resistant": "on"
            },
            "generic": {
                "enable_ipv6": true
            },
            "dns_options": {
                "state": "custom",
                "custom_options": {
                    "addresses": ["1.1.1.1"]
                }
            }
        },
        "account_token": raw_account,
        "device": {
            "id": "dev-42",
            "name": "Brave Badger"
        },
        "settings_version": 12
    });
    fs::write(&settings_path, settings.to_string()).unwrap();

    let mut cfg_sink = CollectingSink::default();
    parse_input(
        &make_input(
            "mv-cfg",
            settings_path,
            "C:/ProgramData/Mullvad VPN/settings.json",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut cfg_sink,
    )
    .unwrap();

    assert_eq!(cfg_sink.artifacts.len(), 1);
    let cfg = &cfg_sink.artifacts[0];
    assert_eq!(cfg.artifact_type, "network.vpn_config");
    assert_eq!(cfg.sensitivity, "restricted");
    assert_eq!(cfg.attributes["vpn_client"], json!("mullvad"));
    assert_eq!(cfg.attributes["country"], json!("se"));
    assert_eq!(cfg.attributes["city"], json!("got"));
    assert_eq!(cfg.attributes["relay_hostname"], json!("se-got-wg-001"));
    assert_eq!(cfg.attributes["tunnel_protocol"], json!("wireguard"));
    assert_eq!(cfg.attributes["use_multihop"], json!(true));
    assert_eq!(cfg.attributes["entry_country"], json!("ch"));
    assert_eq!(cfg.attributes["device_name"], json!("Brave Badger"));
    assert_eq!(cfg.attributes["has_account_token"], json!(true));
    assert_eq!(cfg.attributes["account_token"], json!(raw_account));
    assert!(serde_json::to_string(cfg).unwrap().contains(raw_account));

    // Mullvad daemon.log
    let log_path = dir.path().join("daemon.log");
    let daemon_log = concat!(
        "[2025-02-14 14:20:00.001][mullvad_daemon::account_history][INFO] Device logged in: Brave Badger\n",
        "[2025-02-14 14:22:10.123][mullvad_daemon][INFO] New tunnel state: Connecting { endpoint: 185.213.154.68:51820/UDP, location: Some(GeoIpLocation { country: \"Sweden\", city: Some(\"Gothenburg\"), hostname: Some(\"se-got-wg-001\") }) }\n",
        "[2025-02-14 14:22:11.456][mullvad_daemon][INFO] New tunnel state: Connected { endpoint: 185.213.154.68:51820/UDP, location: Some(GeoIpLocation { country: \"Sweden\", city: Some(\"Gothenburg\"), hostname: Some(\"se-got-wg-001\") }) }\n",
        "[2025-02-14 15:01:03.012][mullvad_daemon][INFO] New tunnel state: Disconnected\n"
    );
    fs::write(&log_path, daemon_log).unwrap();

    let mut log_sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("mv-log", log_path, "/var/log/mullvad-vpn/daemon.log"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut log_sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);
    assert_eq!(log_sink.artifacts[0].attributes["event_type"], json!("device_login"));
    assert_eq!(log_sink.artifacts[1].attributes["event_type"], json!("connecting"));
    assert_eq!(log_sink.artifacts[2].attributes["event_type"], json!("connected"));
    assert_eq!(
        log_sink.artifacts[2].timestamp.as_deref(),
        Some("2025-02-14T14:22:11.456Z")
    );
    assert_eq!(
        log_sink.artifacts[2].attributes["remote_ip"],
        json!("185.213.154.68")
    );
    assert_eq!(log_sink.artifacts[2].attributes["remote_port"], json!(51820));
    assert_eq!(
        log_sink.artifacts[2].attributes["remote_host"],
        json!("se-got-wg-001")
    );
    assert_eq!(log_sink.artifacts[2].attributes["country"], json!("Sweden"));
    assert_eq!(log_sink.artifacts[2].attributes["city"], json!("Gothenburg"));
    assert_eq!(
        log_sink.artifacts[2].attributes["protocol"],
        json!("wireguard")
    );
    assert_eq!(
        log_sink.artifacts[3].attributes["event_type"],
        json!("disconnected")
    );
}

#[test]
fn protonvpn_service_logs_and_user_config_parsing() {
    let dir = TempDir::new().unwrap();

    let log_path = dir.path().join("service-logs.txt");
    let logs = concat!(
        "2025-02-14T16:30:01.412Z | INFO | CONN:CONNECT | Connecting to server CH#45 (185.159.157.10) using WireGuard UDP port 51820\n",
        "2025-02-14T16:30:03.118Z | INFO | CONN:CONNECT | Connected to CH#45 (185.159.157.10), Country: Switzerland, Protocol: WireGuard\n",
        "2025-02-14T17:15:22.005Z | INFO | CONN:DISCONNECT | Disconnected from CH#45 (185.159.157.10)\n",
        "2025-02-14 18:00:00,250 [INFO] [ProtonVPN.Service] Connection state changed to Connected | {\"ServerIp\":\"149.22.80.10\",\"ServerName\":\"US-NY#12\",\"VpnProtocol\":\"OpenVpnUdp\",\"Country\":\"US\"}\n"
    );
    fs::write(&log_path, logs).unwrap();

    let mut log_sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(
            "pv-log",
            log_path,
            "C:/ProgramData/Proton/ProtonVPN/Logs/service-logs.txt",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut log_sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);
    assert_eq!(log_sink.artifacts[0].artifact_type, "network.vpn_event");
    assert_eq!(log_sink.artifacts[0].attributes["vpn_client"], json!("protonvpn"));
    assert_eq!(log_sink.artifacts[0].attributes["event_type"], json!("connecting"));
    assert_eq!(log_sink.artifacts[0].attributes["remote_ip"], json!("185.159.157.10"));
    assert_eq!(log_sink.artifacts[0].attributes["remote_host"], json!("CH#45"));
    assert_eq!(log_sink.artifacts[0].attributes["country"], json!("CH"));
    assert_eq!(log_sink.artifacts[0].attributes["protocol"], json!("wireguard"));

    assert_eq!(log_sink.artifacts[1].attributes["event_type"], json!("connected"));
    assert_eq!(log_sink.artifacts[1].attributes["country"], json!("Switzerland"));

    assert_eq!(log_sink.artifacts[2].attributes["event_type"], json!("disconnected"));

    assert_eq!(log_sink.artifacts[3].attributes["event_type"], json!("connected"));
    assert_eq!(log_sink.artifacts[3].attributes["remote_ip"], json!("149.22.80.10"));
    assert_eq!(log_sink.artifacts[3].attributes["remote_host"], json!("US-NY#12"));
    assert_eq!(log_sink.artifacts[3].attributes["country"], json!("US"));
    assert_eq!(log_sink.artifacts[3].attributes["protocol"], json!("openvpn"));

    // ProtonVPN user.config
    let cfg_path = dir.path().join("user.config");
    let secret_token = "SECRET-PROTON-ACCESS-TOKEN-DO-NOT-LEAK";
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <userSettings>
    <ProtonVPN.Properties.Settings>
      <setting name="Username" serializeAs="String"><value>alice_vpn</value></setting>
      <setting name="VpnProtocol" serializeAs="String"><value>WireGuardUdp</value></setting>
      <setting name="LastConnectedServer" serializeAs="String"><value>CH#45</value></setting>
      <setting name="KillSwitchMode" serializeAs="String"><value>Hard</value></setting>
      <setting name="AccessToken" serializeAs="String"><value>{secret_token}</value></setting>
    </ProtonVPN.Properties.Settings>
  </userSettings>
</configuration>"#
    );
    fs::write(&cfg_path, xml).unwrap();

    let mut cfg_sink = CollectingSink::default();
    parse_input(
        &make_input(
            "pv-cfg",
            cfg_path,
            "C:/Users/alice/AppData/Local/ProtonVPN/user.config",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut cfg_sink,
    )
    .unwrap();

    assert_eq!(cfg_sink.artifacts.len(), 1);
    let art = &cfg_sink.artifacts[0];
    assert_eq!(art.artifact_type, "network.vpn_config");
    assert_eq!(art.sensitivity, "restricted");
    assert_eq!(art.attributes["username"], json!("alice_vpn"));
    assert_eq!(art.attributes["protocol"], json!("wireguard"));
    assert_eq!(art.attributes["last_connected_server"], json!("CH#45"));
    assert_eq!(art.attributes["has_secret_settings"], json!(true));
    assert_eq!(
        art.attributes["secret_settings"]["accesstoken"],
        json!(secret_token)
    );
    assert!(serde_json::to_string(art).unwrap().contains(secret_token));
}

#[cfg(unix)]
#[test]
fn symlink_input_is_rejected() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real_path = dir.path().join("real.ovpn");
    let link_path = dir.path().join("link.ovpn");
    fs::write(&real_path, "client\ndev tun\nremote vpn.example.com 1194\n").unwrap();
    symlink(&real_path, &link_path).unwrap();

    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("sym-1", link_path, "/etc/openvpn/link.ovpn"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput));
    assert_eq!(err.code(), "UNSUPPORTED_INPUT");
    assert!(sink.artifacts.is_empty());
}

#[test]
fn cancellation_aborts_cleanly() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("corp.ovpn");
    fs::write(&path, "client\ndev tun\nremote vpn.example.com 1194\n").unwrap();

    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &make_input("cancel-1", path, "/etc/openvpn/corp.ovpn"),
        &ParserConfig::default(),
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");
    assert!(sink.artifacts.is_empty());
}

#[test]
fn jsonl_binary_protocol_end_to_end() {
    let dir = TempDir::new().unwrap();

    let ts_path = dir.path().join("tailscaled.state");
    let (ts_json, _, _) = synthetic_tailscale_state();
    fs::write(&ts_path, ts_json).unwrap();

    let ovpn_path = dir.path().join("office.ovpn");
    let (ovpn_text, _, _) = synthetic_ovpn_with_inline_keys();
    fs::write(&ovpn_path, ovpn_text).unwrap();

    let pv_path = dir.path().join("service-logs.txt");
    fs::write(
        &pv_path,
        "2025-02-14T16:30:03.118Z | INFO | CONN:CONNECT | Connected to CH#45 (185.159.157.10), Country: Switzerland, Protocol: WireGuard\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-vpn-client-artifacts");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let frames = [
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-test-1",
                "config": {}
            }),
            json!({
                "type": "input",
                "input_id": "in-ts",
                "staged_path": ts_path,
                "metadata": { "source_path": "/var/lib/tailscale/tailscaled.state" }
            }),
            json!({
                "type": "input",
                "input_id": "in-ovpn",
                "staged_path": ovpn_path,
                "metadata": { "source_path": "/home/alice/office.ovpn" }
            }),
            json!({
                "type": "input",
                "input_id": "in-pv",
                "staged_path": pv_path,
                "metadata": { "source_path": "C:/ProgramData/Proton/ProtonVPN/Logs/service-logs.txt" }
            }),
            json!({ "type": "finish" }),
        ];
        for frame in &frames {
            writeln!(stdin, "{frame}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    // Verbatim keys and inline PEM blocks are preserved in emitted artifacts; stderr stays empty.
    assert!(stdout.contains("privkey:"));
    assert!(stdout.contains("nlpriv:"));
    assert!(stdout.contains("BEGIN PRIVATE KEY"));
    assert!(stdout.contains("SYNTHETICPRIVATEKEYBODY"));
    assert!(stdout.contains("OpenVPN Static key V1"));
    assert!(!stdout.contains("[REDACTED"));
    assert!(stderr.is_empty());

    let parsed: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();

    assert_eq!(parsed[0]["type"], json!("ready"));
    assert_eq!(parsed[0]["plugin_version"], json!("0.1.0"));

    let artifact_frames: Vec<&Value> = parsed
        .iter()
        .filter(|v| v["type"] == json!("artifact"))
        .collect();
    assert_eq!(artifact_frames.len(), 3);
    assert_eq!(
        artifact_frames[0]["artifact"]["type"],
        json!("network.vpn_config")
    );
    assert_eq!(
        artifact_frames[0]["artifact"]["attributes"]["vpn_client"],
        json!("tailscale")
    );
    assert_eq!(
        artifact_frames[1]["artifact"]["type"],
        json!("network.vpn_config")
    );
    assert_eq!(
        artifact_frames[1]["artifact"]["attributes"]["vpn_client"],
        json!("openvpn")
    );
    assert_eq!(
        artifact_frames[2]["artifact"]["type"],
        json!("network.vpn_event")
    );
    assert_eq!(
        artifact_frames[2]["artifact"]["attributes"]["vpn_client"],
        json!("protonvpn")
    );

    let complete_frames: Vec<&Value> = parsed
        .iter()
        .filter(|v| v["type"] == json!("complete"))
        .collect();
    assert_eq!(complete_frames.len(), 3);
}

#[test]
fn jsonl_binary_protocol_handles_errors_and_cancel() {
    let dir = TempDir::new().unwrap();
    let bad_path = dir.path().join("tailscaled.state");
    fs::write(&bad_path, "{not valid json").unwrap();

    let ovpn_path = dir.path().join("after-cancel.ovpn");
    fs::write(&ovpn_path, "client\ndev tun\nremote vpn.example.com 1194\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-vpn-client-artifacts");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let frames = [
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v999",
                "run_id": "bad-proto",
                "config": {}
            }),
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-err-cancel",
                "config": {}
            }),
            json!({
                "type": "input",
                "input_id": "bad-1",
                "staged_path": bad_path,
                "metadata": { "source_path": "/var/lib/tailscale/tailscaled.state" }
            }),
            json!({ "type": "cancel" }),
            json!({
                "type": "input",
                "input_id": "cancelled-2",
                "staged_path": ovpn_path,
                "metadata": { "source_path": "/etc/openvpn/after-cancel.ovpn" }
            }),
            json!({ "type": "finish" }),
        ];
        for frame in &frames {
            writeln!(stdin, "{frame}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let parsed: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();

    assert_eq!(parsed[0]["type"], json!("error"));
    assert_eq!(parsed[0]["code"], json!("PROTOCOL_ERROR"));
    assert_eq!(parsed[1]["type"], json!("ready"));

    let cancel_err = parsed
        .iter()
        .find(|v| v["type"] == json!("error") && v["input_id"] == json!("cancelled-2"))
        .expect("expected CANCELLED error frame");
    assert_eq!(cancel_err["code"], json!("CANCELLED"));

    let cancel_complete = parsed
        .iter()
        .find(|v| v["type"] == json!("complete") && v["input_id"] == json!("cancelled-2"))
        .expect("expected complete frame for cancelled input");
    assert_eq!(cancel_complete["stats"]["cancelled"], json!(true));
}
