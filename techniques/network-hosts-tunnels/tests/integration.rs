use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_network_hosts_tunnels::{
    CollectingSink, InputMessage, PLUGIN_ID, ParserConfig, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn make_input(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_hosts_lmhosts_and_resolv_conf_with_sinkhole_detection() {
    let dir = TempDir::new().unwrap();

    // hosts
    let hosts_path = dir.path().join("hosts");
    let hosts_text = concat!(
        "# System hosts\n",
        "127.0.0.1 localhost localhost.localdomain\n",
        "0.0.0.0 update.defender.example edr-telemetry.example # block AV\n",
        "198.51.100.77 corp-sso.internal\n"
    );
    std::fs::write(&hosts_path, hosts_text).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("h-1", hosts_path, "/etc/hosts"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 3);
    assert_eq!(sink.artifacts[0].artifact_type, "network.hosts_entry");
    assert_eq!(sink.artifacts[0].attributes["is_loopback_sinkhole"], false);
    assert_eq!(sink.artifacts[1].attributes["ip"], "0.0.0.0");
    assert_eq!(sink.artifacts[1].attributes["is_loopback_sinkhole"], true);
    assert_eq!(
        sink.artifacts[1].attributes["hostnames"],
        json!(["update.defender.example", "edr-telemetry.example"])
    );
    assert_eq!(sink.artifacts[2].attributes["is_loopback_sinkhole"], false);
    assert_eq!(sink.artifacts[2].provenance.parser, PLUGIN_ID);

    // lmhosts
    let lm_path = dir.path().join("lmhosts");
    std::fs::write(&lm_path, "10.0.0.5 CORPDC01 #PRE #DOM:CORP\n").unwrap();
    let mut sink_lm = CollectingSink::default();
    parse_input(
        &make_input("lm-1", lm_path, r"C:\Windows\System32\drivers\etc\lmhosts"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_lm,
    )
    .unwrap();
    assert_eq!(sink_lm.artifacts.len(), 1);
    assert_eq!(sink_lm.artifacts[0].attributes["source_format"], "lmhosts");
    assert_eq!(
        sink_lm.artifacts[0].attributes["lmhosts_tags"],
        json!(["#PRE", "#DOM:CORP"])
    );

    // resolv.conf
    let resolv_path = dir.path().join("resolv.conf");
    std::fs::write(
        &resolv_path,
        "nameserver 1.1.1.1\nsearch corp.local lab.local\n",
    )
    .unwrap();
    let mut sink_res = CollectingSink::default();
    parse_input(
        &make_input("res-1", resolv_path, "/etc/resolv.conf"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_res,
    )
    .unwrap();
    assert_eq!(sink_res.artifacts.len(), 2);
    assert_eq!(sink_res.artifacts[0].attributes["directive"], "nameserver");
    assert_eq!(sink_res.artifacts[0].attributes["ip"], "1.1.1.1");
    assert_eq!(sink_res.artifacts[1].attributes["directive"], "search");
}

#[test]
fn parses_pfirewall_log_and_enforces_record_bound() {
    let dir = TempDir::new().unwrap();
    let log_path = dir.path().join("pfirewall.log");
    let log = concat!(
        "#Version: 1.5\n",
        "#Software: Microsoft Windows Firewall\n",
        "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path\n",
        "2026-05-01 14:30:22 ALLOW TCP 192.168.1.50 203.0.113.10 51234 443 60 S 100 0 65535 - - - SEND\n",
        "2026-05-01 14:31:00 DROP UDP 198.51.100.9 192.168.1.50 4444 137 78 - - - - - - - RECEIVE\n",
        "2026-05-01 14:32:00 DROP TCP 198.51.100.9 192.168.1.50 5555 3389 52 S 1 0 8192 - - - RECEIVE\n"
    );
    std::fs::write(&log_path, log).unwrap();

    let cfg = ParserConfig {
        max_records: 2,
        ..Default::default()
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(
            "fw-1",
            log_path,
            r"C:\Windows\System32\LogFiles\Firewall\pfirewall.log",
        ),
        &cfg,
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert!(stats.truncated);
    assert_eq!(sink.artifacts[0].artifact_type, "network.firewall_event");
    assert_eq!(
        sink.artifacts[0].timestamp.as_deref(),
        Some("2026-05-01T14:30:22Z")
    );
    assert_eq!(sink.artifacts[0].attributes["action"], "ALLOW");
    assert_eq!(sink.artifacts[0].attributes["protocol"], "TCP");
    assert_eq!(sink.artifacts[0].attributes["src_ip"], "192.168.1.50");
    assert_eq!(sink.artifacts[0].attributes["dst_ip"], "203.0.113.10");
    assert_eq!(sink.artifacts[0].attributes["dst_port"], 443);
    assert_eq!(sink.artifacts[0].attributes["path"], "SEND");
    assert_eq!(sink.artifacts[1].attributes["action"], "DROP");
}

#[test]
fn parses_all_tunnel_and_proxy_configs_without_leaking_raw_secrets() {
    let dir = TempDir::new().unwrap();

    // 1. ngrok.yml
    let ngrok_secret = "2abcSUPERSECRETNGROKTOKEN999";
    let ngrok_path = dir.path().join("ngrok.yml");
    std::fs::write(
        &ngrok_path,
        format!(
            "version: \"2\"\nauthtoken: {ngrok_secret}\nregion: us\ntunnels:\n  rdp:\n    proto: tcp\n    addr: 127.0.0.1:3389\n  web:\n    proto: http\n    addr: 8080\n    hostname: exfil.ngrok.app\n"
        ),
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &make_input("tun-ngrok", ngrok_path, "/home/alice/.config/ngrok/ngrok.yml"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    let ng = &sink.artifacts[0];
    assert_eq!(ng.artifact_type, "network.tunnel_config");
    assert_eq!(ng.sensitivity, "private");
    assert_eq!(ng.attributes["tool"], "ngrok");
    assert_eq!(ng.attributes["has_auth_token"], true);
    assert_eq!(ng.attributes["routes"].as_array().unwrap().len(), 2);
    assert!(!serde_json::to_string(ng).unwrap().contains(ngrok_secret));

    // 2. cloudflared JSON credentials + YAML config
    let cf_secret = "BASE64SUPERSECRETCLOUDFLARETUNNEL==";
    let cf_acct = "acct_99887766554433221100";
    let cf_json_path = dir.path().join("11111111-2222-3333-4444-555555555555.json");
    std::fs::write(
        &cf_json_path,
        json!({
            "AccountTag": cf_acct,
            "TunnelSecret": cf_secret,
            "TunnelID": "11111111-2222-3333-4444-555555555555"
        })
        .to_string(),
    )
    .unwrap();
    let mut sink_cfj = CollectingSink::default();
    parse_input(
        &make_input(
            "tun-cfj",
            cf_json_path,
            "/etc/cloudflared/11111111-2222-3333-4444-555555555555.json",
        ),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_cfj,
    )
    .unwrap();
    let cfj_str = serde_json::to_string(&sink_cfj.artifacts[0]).unwrap();
    assert_eq!(
        sink_cfj.artifacts[0].attributes["tunnel_id"],
        "11111111-2222-3333-4444-555555555555"
    );
    assert_eq!(sink_cfj.artifacts[0].attributes["has_auth_token"], true);
    assert!(!cfj_str.contains(cf_secret));
    assert!(!cfj_str.contains(cf_acct));

    let cf_yml_path = dir.path().join("config.yml");
    std::fs::write(
        &cf_yml_path,
        "tunnel: 11111111-2222-3333-4444-555555555555\ncredentials-file: /etc/cloudflared/11111111-2222-3333-4444-555555555555.json\ningress:\n  - hostname: ssh.corp-drop.example\n    service: ssh://localhost:22\n  - service: http_status:404\n",
    )
    .unwrap();
    let mut sink_cfy = CollectingSink::default();
    parse_input(
        &make_input("tun-cfy", cf_yml_path, "/etc/cloudflared/config.yml"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_cfy,
    )
    .unwrap();
    assert_eq!(
        sink_cfy.artifacts[0].attributes["routes"][0]["hostname"],
        "ssh.corp-drop.example"
    );
    assert_eq!(
        sink_cfy.artifacts[0].attributes["routes"][0]["local_target"],
        "ssh://localhost:22"
    );

    // 3. frpc.toml
    let frp_token = "FRP_TOP_SECRET_TOKEN_XYZ";
    let frp_path = dir.path().join("frpc.toml");
    std::fs::write(
        &frp_path,
        format!(
            "serverAddr = \"203.0.113.55\"\nserverPort = 7000\nauth.token = \"{frp_token}\"\n\n[[proxies]]\nname = \"internal-smb\"\ntype = \"tcp\"\nlocalIP = \"10.10.0.5\"\nlocalPort = 445\nremotePort = 1445\n"
        ),
    )
    .unwrap();
    let mut sink_frp = CollectingSink::default();
    parse_input(
        &make_input("tun-frp", frp_path, "/opt/frp/frpc.toml"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_frp,
    )
    .unwrap();
    let frp_str = serde_json::to_string(&sink_frp.artifacts[0]).unwrap();
    assert_eq!(
        sink_frp.artifacts[0].attributes["server_endpoint"],
        "203.0.113.55:7000"
    );
    assert_eq!(
        sink_frp.artifacts[0].attributes["routes"][0]["local_target"],
        "10.10.0.5:445"
    );
    assert_eq!(sink_frp.artifacts[0].attributes["has_auth_token"], true);
    assert!(!frp_str.contains(frp_token));

    // 4. proxychains4.conf
    let pc_path = dir.path().join("proxychains4.conf");
    std::fs::write(
        &pc_path,
        "dynamic_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 9050\nhttp 198.51.100.20 3128 alice SecretPass123\n",
    )
    .unwrap();
    let mut sink_pc = CollectingSink::default();
    parse_input(
        &make_input("tun-pc", pc_path, "/etc/proxychains4.conf"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_pc,
    )
    .unwrap();
    let pc_str = serde_json::to_string(&sink_pc.artifacts[0]).unwrap();
    assert_eq!(sink_pc.artifacts[0].attributes["chain_mode"], "dynamic_chain");
    assert_eq!(
        sink_pc.artifacts[0].attributes["proxy_hops"].as_array().unwrap().len(),
        2
    );
    assert_eq!(sink_pc.artifacts[0].attributes["has_auth_token"], true);
    assert!(!pc_str.contains("SecretPass123"));

    // 5. torrc
    let tor_path = dir.path().join("torrc");
    std::fs::write(
        &tor_path,
        "SocksPort 9050\nHiddenServiceDir /var/lib/tor/c2_service/\nHiddenServicePort 80 127.0.0.1:8080\nBridge obfs4 192.0.2.10:443 FINGERPRINT\nHashedControlPassword 16:AABBCCDD\n",
    )
    .unwrap();
    let mut sink_tor = CollectingSink::default();
    parse_input(
        &make_input("tun-tor", tor_path, "/etc/tor/torrc"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_tor,
    )
    .unwrap();
    let tor_str = serde_json::to_string(&sink_tor.artifacts[0]).unwrap();
    assert_eq!(
        sink_tor.artifacts[0].attributes["tor_hidden_services"][0]["directory"],
        "/var/lib/tor/c2_service/"
    );
    assert_eq!(
        sink_tor.artifacts[0].attributes["tor_hidden_services"][0]["ports"][0],
        "80 127.0.0.1:8080"
    );
    assert_eq!(sink_tor.artifacts[0].attributes["tor_socks_ports"][0], "9050");
    assert_eq!(sink_tor.artifacts[0].attributes["has_auth_token"], true);
    assert!(!tor_str.contains("16:AABBCCDD"));

    // 6. zerotier-one/*.conf
    let zt_path = dir.path().join("8056c2e21c000001.conf");
    std::fs::write(&zt_path, "allowManaged=1\nallowGlobal=1\nallowDefault=0\n").unwrap();
    let mut sink_zt = CollectingSink::default();
    parse_input(
        &make_input(
            "tun-zt",
            zt_path,
            "/var/lib/zerotier-one/networks.d/8056c2e21c000001.conf",
        ),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_zt,
    )
    .unwrap();
    assert_eq!(
        sink_zt.artifacts[0].attributes["zerotier_network_id"],
        "8056c2e21c000001"
    );
    assert_eq!(
        sink_zt.artifacts[0].attributes["settings"]["allowGlobal"],
        "1"
    );

    // 7. frpc.ini and zerotier local.conf JSON
    let frp_ini_path = dir.path().join("frpc.ini");
    std::fs::write(
        &frp_ini_path,
        "[common]\nserver_addr = 198.51.100.88\nserver_port = 7000\ntoken = INI_SECRET_999\n[rdp]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 3389\nremote_port = 13389\n",
    )
    .unwrap();
    let mut sink_frpi = CollectingSink::default();
    parse_input(
        &make_input("tun-frpi", frp_ini_path, r"C:\Tools\frp\frpc.ini"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_frpi,
    )
    .unwrap();
    let frpi_str = serde_json::to_string(&sink_frpi.artifacts[0]).unwrap();
    assert_eq!(
        sink_frpi.artifacts[0].attributes["server_endpoint"],
        "198.51.100.88:7000"
    );
    assert_eq!(sink_frpi.artifacts[0].attributes["has_auth_token"], true);
    assert!(!frpi_str.contains("INI_SECRET_999"));

    let zt_local_path = dir.path().join("local.conf");
    std::fs::write(
        &zt_local_path,
        json!({"settings": {"primaryPort": 9993, "portMappingEnabled": true}}).to_string(),
    )
    .unwrap();
    let mut sink_ztl = CollectingSink::default();
    parse_input(
        &make_input("tun-ztl", zt_local_path, "/var/lib/zerotier-one/local.conf"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink_ztl,
    )
    .unwrap();
    assert_eq!(
        sink_ztl.artifacts[0].attributes["settings"]["primaryPort"],
        "9993"
    );
}

#[test]
fn cli_protocol_roundtrip_emits_hosts_entry() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("hosts");
    std::fs::write(&path, "127.0.0.1 blocked.example\n").unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-network-hosts-tunnels"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "net1",
                "staged_path": path,
                "metadata": {"source_path": "/etc/hosts"}
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["artifact"]["type"], "network.hosts_entry");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["is_loopback_sinkhole"],
        true
    );
}
