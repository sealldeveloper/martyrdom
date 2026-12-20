use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use martyrdom_server_service_configs::{
    CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParserConfig, PluginError,
    parse_input,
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
fn parses_sshd_config_and_flags_security_notable_settings() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("sshd_config");
    let content = concat!(
        "# OpenSSH Server config\n",
        "Port 2222\n",
        "PermitRootLogin yes\n",
        "PasswordAuthentication no\n",
        "PubkeyAuthentication yes\n",
        "PermitEmptyPasswords yes\n",
        "AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/backdoor_keys\n",
        "AllowUsers deploy admin\n",
        "AllowGroups wheel\n",
        "Subsystem sftp /usr/lib/openssh/sftp-server\n",
        "Match User backup\n",
        "    PasswordAuthentication yes\n",
        "    ForceCommand /usr/local/bin/backup-wrapper\n"
    );
    std::fs::write(&cfg_path, content).unwrap();

    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("ssh-1", cfg_path, "/etc/ssh/sshd_config"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 12);
    assert!(sink.artifacts.iter().all(|a| a.artifact_type == "server.service_config"));

    let permit_root = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["directive"] == "PermitRootLogin")
        .unwrap();
    assert_eq!(permit_root.attributes["security_notable"], true);
    assert!(
        permit_root.attributes["security_flags"]
            .as_array()
            .unwrap()
            .contains(&json!("permit_root_login_yes"))
    );

    let empty_pw = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["directive"] == "PermitEmptyPasswords")
        .unwrap();
    assert!(
        empty_pw.attributes["security_flags"]
            .as_array()
            .unwrap()
            .contains(&json!("permit_empty_passwords_yes"))
    );

    let auth_keys = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["directive"] == "AuthorizedKeysFile")
        .unwrap();
    assert!(
        auth_keys.attributes["security_flags"]
            .as_array()
            .unwrap()
            .contains(&json!("custom_authorized_keys_file"))
    );

    let force_cmd = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["directive"] == "ForceCommand")
        .unwrap();
    assert_eq!(force_cmd.attributes["match_context"], "User backup");
    assert!(
        force_cmd.attributes["security_flags"]
            .as_array()
            .unwrap()
            .contains(&json!("force_command_configured"))
    );
}

#[test]
fn parses_iis_application_host_config() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("applicationHost.config");
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" managedRuntimeVersion="v4.0" autoStart="true">
        <processModel identityType="ApplicationPoolIdentity" />
      </add>
      <add name="LegacyAdminPool" managedRuntimeVersion="v4.0">
        <processModel identityType="SpecificUser" userName="CORP\svc_iis" />
      </add>
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1" serverAutoStart="true">
        <application path="/" applicationPool="DefaultAppPool">
          <virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" />
          <virtualDirectory path="/uploads" physicalPath="C:\Data\WebUploads" />
        </application>
        <bindings>
          <binding protocol="http" bindingInformation="*:80:" />
          <binding protocol="https" bindingInformation="*:443:portal.corp.local" sslFlags="1" />
        </bindings>
      </site>
    </sites>
  </system.applicationHost>
</configuration>
"#;
    std::fs::write(&cfg_path, xml).unwrap();

    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input(
            "iis-1",
            cfg_path,
            r"C:\Windows\System32\inetsrv\config\applicationHost.config",
        ),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 3);
    let site = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["config_kind"] == "site")
        .unwrap();
    assert_eq!(site.attributes["site_name"], "Default Web Site");
    assert_eq!(site.attributes["site_id"], "1");
    assert_eq!(site.attributes["bindings"].as_array().unwrap().len(), 2);
    assert_eq!(
        site.attributes["bindings"][1]["binding_information"],
        "*:443:portal.corp.local"
    );
    assert_eq!(
        site.attributes["virtual_directories"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        site.attributes["virtual_directories"][1]["physical_path"],
        r"C:\Data\WebUploads"
    );

    let legacy_pool = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("application_pool") == Some(&json!("LegacyAdminPool")))
        .unwrap();
    assert_eq!(legacy_pool.attributes["identity_type"], "SpecificUser");
    assert_eq!(legacy_pool.attributes["user_name"], r"CORP\svc_iis");
}

#[test]
fn parses_nginx_and_apache_configs() {
    let dir = TempDir::new().unwrap();

    let nginx_path = dir.path().join("api.conf");
    let nginx_cfg = concat!(
        "server {\n",
        "    listen 443 ssl;\n",
        "    server_name api.corp.local;\n",
        "    ssl_certificate /etc/letsencrypt/live/api.corp.local/fullchain.pem;\n",
        "    root /var/www/api;\n",
        "    location /admin/ {\n",
        "        proxy_pass http://127.0.0.1:8080/;\n",
        "    }\n",
        "    location /static/ {\n",
        "        alias /srv/static/;\n",
        "    }\n",
        "}\n"
    );
    std::fs::write(&nginx_path, nginx_cfg).unwrap();

    let cancelled = AtomicBool::new(false);
    let mut nginx_sink = CollectingSink::default();
    let nstats = parse_input(
        &make_input("ng-1", nginx_path, "/etc/nginx/sites-enabled/api.conf"),
        &ParserConfig::default(),
        &cancelled,
        &mut nginx_sink,
    )
    .unwrap();
    assert_eq!(nstats.artifacts, 6);
    let proxy = nginx_sink
        .artifacts
        .iter()
        .find(|a| a.attributes["directive"] == "proxy_pass")
        .unwrap();
    assert_eq!(proxy.attributes["value"], "http://127.0.0.1:8080/");
    assert_eq!(proxy.attributes["block_context"], "server > location /admin/");

    let apache_path = dir.path().join("httpd.conf");
    let apache_cfg = concat!(
        "Listen 80\n",
        "<VirtualHost *:80>\n",
        "    ServerName intranet.corp.local\n",
        "    DocumentRoot /var/www/intranet\n",
        "    ProxyPass /app http://10.0.0.5:3000/\n",
        "    Alias /files /mnt/share/files\n",
        "</VirtualHost>\n"
    );
    std::fs::write(&apache_path, apache_cfg).unwrap();

    let mut apache_sink = CollectingSink::default();
    let astats = parse_input(
        &make_input("ap-1", apache_path, "/etc/httpd/conf/httpd.conf"),
        &ParserConfig::default(),
        &cancelled,
        &mut apache_sink,
    )
    .unwrap();
    assert_eq!(astats.artifacts, 5);
    let doc_root = apache_sink
        .artifacts
        .iter()
        .find(|a| a.attributes["directive"] == "DocumentRoot")
        .unwrap();
    assert_eq!(doc_root.attributes["value"], "/var/www/intranet");
    assert_eq!(doc_root.attributes["block_context"], "VirtualHost *:80");
}

#[test]
fn parses_sudoers_and_tcp_wrappers() {
    let dir = TempDir::new().unwrap();

    let sudo_path = dir.path().join("99-backdoor");
    let sudo_content = concat!(
        "# Persistent sudoers rule\n",
        "Defaults !authenticate\n",
        "Defaults env_keep += \"LD_PRELOAD\"\n",
        "svc_web ALL=(ALL:ALL) \\\n",
        "    NOPASSWD: ALL\n",
        "%wheel ALL=(ALL) ALL\n",
        "#includedir /etc/sudoers.d\n"
    );
    std::fs::write(&sudo_path, sudo_content).unwrap();

    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &make_input("sudo-1", sudo_path, "/etc/sudoers.d/99-backdoor"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 5);
    assert!(sink.artifacts.iter().all(|a| a.artifact_type == "os.privilege_policy"));

    let svc = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["subject"] == "svc_web")
        .unwrap();
    let svc_flags = svc.attributes["flags"].as_array().unwrap();
    assert!(svc_flags.contains(&json!("nopasswd")));
    assert!(svc_flags.contains(&json!("unrestricted_all")));
    assert_eq!(svc.provenance.line_start, Some(4));
    assert_eq!(svc.provenance.line_end, Some(5));

    let allow_path = dir.path().join("hosts.allow");
    std::fs::write(
        &allow_path,
        "sshd : 10.0.0.0/8 : spawn /bin/echo %h >> /tmp/ssh.log\nALL : ALL\n",
    )
    .unwrap();
    let mut allow_sink = CollectingSink::default();
    parse_input(
        &make_input("allow-1", allow_path, "/etc/hosts.allow"),
        &ParserConfig::default(),
        &cancelled,
        &mut allow_sink,
    )
    .unwrap();
    assert_eq!(allow_sink.artifacts.len(), 2);
    assert!(
        allow_sink.artifacts[0].attributes["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("tcp_wrapper_command_or_option"))
    );
    assert!(
        allow_sink.artifacts[1].attributes["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("wildcard_allow_all"))
    );

    let deny_path = dir.path().join("hosts.deny");
    std::fs::write(&deny_path, "ALL : ALL\n").unwrap();
    let mut deny_sink = CollectingSink::default();
    parse_input(
        &make_input("deny-1", deny_path, "/etc/hosts.deny"),
        &ParserConfig::default(),
        &cancelled,
        &mut deny_sink,
    )
    .unwrap();
    assert_eq!(deny_sink.artifacts.len(), 1);
    assert_eq!(deny_sink.artifacts[0].attributes["rule_kind"], "tcp_wrapper_deny");
}

#[test]
fn enforces_protocol_and_cancellation() {
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("01-custom.conf");
    std::fs::write(&p, "PermitRootLogin yes\n").unwrap();

    let cancelled = AtomicBool::new(true);
    let err = parse_input(
        &make_input("c-1", p.clone(), "/etc/ssh/sshd_config.d/01-custom.conf"),
        &ParserConfig::default(),
        &cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    let bin = env!("CARGO_BIN_EXE_martyrdom-server-service-configs");
    let mut child = Command::new(bin)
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
                "input_id": "in-1",
                "staged_path": p,
                "metadata": {"source_path": "/etc/ssh/sshd_config.d/01-custom.conf"}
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
    assert_eq!(frames[0]["plugin_version"], PLUGIN_VERSION);
    let arts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(arts.len(), 1);
    assert_eq!(arts[0]["artifact"]["provenance"]["parser"], PLUGIN_ID);
    assert_eq!(frames.last().unwrap()["type"], "complete");
}
