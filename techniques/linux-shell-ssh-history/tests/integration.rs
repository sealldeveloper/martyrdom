use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use martyrdom_linux_shell_ssh_history::{
    CollectingSink, InputMessage, ParserConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn make_ed25519_key_b64(seed_byte: u8) -> (String, String) {
    let mut blob = Vec::new();
    blob.extend_from_slice(&11u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(&[seed_byte; 32]);
    let b64 = STANDARD.encode(&blob);
    let fp = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob)));
    (b64, fp)
}

fn input_for(path: &Path, source_path: &str, input_id: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: input_id.into(),
        object_id: None,
        staged_path: path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_bash_history_with_timestamps_username_and_secret_triage() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join(".bash_history");
    let content = "\
#1700000000
ls -la /var/log
#1700000060
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
curl -u admin:s3cr3t https://internal.example/api
# non-timestamp comment command
";
    fs::write(&file, content).unwrap();

    let input = input_for(&file, "/home/alice/.bash_history", "in-bash-1");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);
    assert_eq!(sink.artifacts.len(), 4);

    let a0 = &sink.artifacts[0];
    assert_eq!(a0.artifact_type, "linux.shell_history");
    assert_eq!(a0.category, "execution");
    assert_eq!(a0.sensitivity, "private");
    assert_eq!(a0.timestamp.as_deref(), Some("2023-11-14T22:13:20Z"));
    assert_eq!(a0.attributes["shell_type"], "bash");
    assert_eq!(a0.attributes["username"], "alice");
    assert_eq!(a0.attributes["command"], "ls -la /var/log");
    assert_eq!(a0.attributes["line_number"], 2);
    assert_eq!(a0.attributes["entry_index"], 0);
    assert_eq!(a0.attributes["has_potential_secret"], false);
    assert_eq!(a0.provenance.line_start, Some(1));
    assert_eq!(a0.provenance.line_end, Some(2));

    let a1 = &sink.artifacts[1];
    assert_eq!(a1.timestamp.as_deref(), Some("2023-11-14T22:14:20Z"));
    assert_eq!(
        a1.attributes["command"],
        "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    );
    assert_eq!(a1.attributes["has_potential_secret"], true);

    let a2 = &sink.artifacts[2];
    assert_eq!(a2.timestamp, None);
    assert_eq!(a2.attributes["has_potential_secret"], true);
    assert_eq!(a2.attributes["line_number"], 5);

    let a3 = &sink.artifacts[3];
    assert_eq!(a3.attributes["command"], "# non-timestamp comment command");
    assert_eq!(a3.attributes["has_potential_secret"], false);
}

#[test]
fn parses_zsh_history_extended_multiline_plain_and_metafied_bytes() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join(".zsh_history");

    // Entry 1: extended with multi-line backslash continuation
    // Entry 2: extended with Zsh metafied UTF-8 bytes for em-dash U+2014 (E2 80 94 -> E2 80 83 B4)
    // Entry 3: plain non-extended line
    let mut raw = Vec::new();
    raw.extend_from_slice(b": 1700000100:12;for h in a b; do \\\n");
    raw.extend_from_slice(b"  echo \"$h\" \\\n");
    raw.extend_from_slice(b"done\n");
    raw.extend_from_slice(b": 1700000200:0;echo \xe2\x80\x83\xb4 metafied\n");
    raw.extend_from_slice(b"git status\n");
    fs::write(&file, &raw).unwrap();

    let input = input_for(&file, "/Users/bob/.zsh_history", "in-zsh-1");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 3);

    let a0 = &sink.artifacts[0];
    assert_eq!(a0.attributes["shell_type"], "zsh");
    assert_eq!(a0.attributes["username"], "bob");
    assert_eq!(a0.timestamp.as_deref(), Some("2023-11-14T22:15:00Z"));
    assert_eq!(a0.attributes["elapsed_seconds"], 12);
    assert_eq!(
        a0.attributes["command"],
        "for h in a b; do \n  echo \"$h\" \ndone"
    );
    assert_eq!(a0.attributes["line_number"], 1);
    assert_eq!(a0.provenance.line_start, Some(1));
    assert_eq!(a0.provenance.line_end, Some(3));

    let a1 = &sink.artifacts[1];
    assert_eq!(a1.timestamp.as_deref(), Some("2023-11-14T22:16:40Z"));
    assert_eq!(a1.attributes["elapsed_seconds"], 0);
    assert_eq!(a1.attributes["command"], "echo — metafied");
    assert_eq!(a1.attributes["metafied"], true);
    assert_eq!(a1.attributes["line_number"], 4);

    let a2 = &sink.artifacts[2];
    assert_eq!(a2.timestamp, None);
    assert!(a2.attributes.get("elapsed_seconds").is_none());
    assert_eq!(a2.attributes["command"], "git status");
    assert_eq!(a2.attributes["line_number"], 5);
}

#[test]
fn parses_fish_history_with_when_paths_and_unescaping() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("fish_history");
    let content = "\
- cmd: echo line1\\nline2\\npath=C:\\\\temp
  when: 1700000300
  paths:
    - /etc/passwd
    - /tmp/dir\\\\sub
- cmd: curl -H 'Authorization: Bearer tok_abcdefghij' https://api.local
  when: 1700000360
";
    fs::write(&file, content).unwrap();

    let input = input_for(
        &file,
        "/home/carol/.local/share/fish/fish_history",
        "in-fish-1",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);

    let a0 = &sink.artifacts[0];
    assert_eq!(a0.attributes["shell_type"], "fish");
    assert_eq!(a0.attributes["username"], "carol");
    assert_eq!(a0.timestamp.as_deref(), Some("2023-11-14T22:18:20Z"));
    assert_eq!(a0.attributes["command"], "echo line1\nline2\npath=C:\\temp");
    assert_eq!(
        a0.attributes["referenced_paths"],
        json!(["/etc/passwd", "/tmp/dir\\sub"])
    );
    assert_eq!(a0.attributes["has_potential_secret"], false);
    assert_eq!(a0.provenance.line_start, Some(1));
    assert_eq!(a0.provenance.line_end, Some(5));

    let a1 = &sink.artifacts[1];
    assert_eq!(a1.timestamp.as_deref(), Some("2023-11-14T22:19:20Z"));
    assert_eq!(a1.attributes["has_potential_secret"], true);
}

#[test]
fn parses_mysql_octal_and_other_repl_less_viminfo_histories() {
    let tmp = TempDir::new().unwrap();

    // MySQL with _HiStOrY_V2_ and octal escapes
    let mysql_file = tmp.path().join(".mysql_history");
    fs::write(
        &mysql_file,
        "_HiStOrY_V2_\nSELECT\\040user\\040FROM\\040mysql.user;\\012SHOW\\040GRANTS;\nSELECT\\040'\\\\'\\040AS\\040slash,\\040'\\134';\n",
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input_for(&mysql_file, "/root/.mysql_history", "in-mysql"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 2);
    assert_eq!(sink.artifacts[0].attributes["shell_type"], "mysql");
    assert_eq!(sink.artifacts[0].attributes["username"], "root");
    assert_eq!(
        sink.artifacts[0].attributes["command"],
        "SELECT user FROM mysql.user;\nSHOW GRANTS;"
    );
    assert_eq!(
        sink.artifacts[1].attributes["command"],
        "SELECT '\\\\' AS slash, '\\';"
    );

    // Python, psql, sqlite
    for (filename, shell, sample) in [
        (".python_history", "python", "import os\nprint(os.getcwd())\n"),
        (".psql_history", "psql", "\\dt\nSELECT now();\n"),
        (".sqlite_history", "sqlite", ".tables\nSELECT count(*) FROM events;\n"),
    ] {
        let p = tmp.path().join(filename);
        fs::write(&p, sample).unwrap();
        let mut s = CollectingSink::default();
        parse_input(
            &input_for(&p, &format!("/home/dev/{filename}"), "in-repl"),
            &ParserConfig::default(),
            &AtomicBool::new(false),
            &mut s,
        )
        .unwrap();
        assert_eq!(s.artifacts.len(), 2);
        assert_eq!(s.artifacts[0].attributes["shell_type"], shell);
        assert_eq!(s.artifacts[0].attributes["username"], "dev");
    }

    // Less (.lesshst)
    let less_file = tmp.path().join(".lesshst");
    fs::write(
        &less_file,
        ".less-history-file:\n.search\n\"password\n\"error\n.shell\n\"id\n!uname -a\n.mark\nm a 1 /etc/hosts\n",
    )
    .unwrap();
    let mut less_sink = CollectingSink::default();
    parse_input(
        &input_for(&less_file, "/home/dev/.lesshst", "in-less"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut less_sink,
    )
    .unwrap();
    assert_eq!(less_sink.artifacts.len(), 4);
    assert_eq!(less_sink.artifacts[0].attributes["entry_kind"], "search");
    assert_eq!(less_sink.artifacts[0].attributes["command"], "password");
    assert_eq!(less_sink.artifacts[2].attributes["entry_kind"], "shell");
    assert_eq!(less_sink.artifacts[2].attributes["command"], "id");
    assert_eq!(less_sink.artifacts[3].attributes["command"], "uname -a");

    // Vim (.viminfo)
    let vim_file = tmp.path().join(".viminfo");
    fs::write(
        &vim_file,
        "\
# Command Line History (newest to oldest):
:wq
|2,0,1700000400,,\"wq\"
:!cat /etc/shadow
# Search String History (newest to oldest):
/AWS_SECRET_ACCESS_KEY
|2,1,1700000410,,\"AWS_SECRET_ACCESS_KEY\"
# History of marks within files (newest to oldest):
> /etc/ssh/sshd_config
\t*\t1700000500\t0
\t\"\t12\t0
",
    )
    .unwrap();
    let mut vim_sink = CollectingSink::default();
    parse_input(
        &input_for(&vim_file, "/home/dev/.viminfo", "in-vim"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut vim_sink,
    )
    .unwrap();
    assert_eq!(vim_sink.artifacts.len(), 4);
    assert_eq!(vim_sink.artifacts[0].attributes["shell_type"], "vim");
    assert_eq!(vim_sink.artifacts[0].attributes["entry_kind"], "command");
    assert_eq!(vim_sink.artifacts[0].attributes["command"], ":wq");
    assert_eq!(
        vim_sink.artifacts[0].timestamp.as_deref(),
        Some("2023-11-14T22:20:00Z")
    );
    assert_eq!(vim_sink.artifacts[1].attributes["command"], ":!cat /etc/shadow");
    assert_eq!(vim_sink.artifacts[2].attributes["entry_kind"], "search");
    assert_eq!(
        vim_sink.artifacts[2].attributes["command"],
        "/AWS_SECRET_ACCESS_KEY"
    );
    assert_eq!(
        vim_sink.artifacts[2].attributes["has_potential_secret"],
        true
    );
    assert_eq!(
        vim_sink.artifacts[2].timestamp.as_deref(),
        Some("2023-11-14T22:20:10Z")
    );
    assert_eq!(vim_sink.artifacts[3].attributes["entry_kind"], "file_mark");
    assert_eq!(
        vim_sink.artifacts[3].attributes["referenced_paths"],
        json!(["/etc/ssh/sshd_config"])
    );
    assert_eq!(
        vim_sink.artifacts[3].timestamp.as_deref(),
        Some("2023-11-14T22:21:40Z")
    );
}

#[test]
fn parses_known_hosts_plain_hashed_revoked_and_verifies_sha256_fingerprint() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("known_hosts");
    let (k1_b64, k1_fp) = make_ed25519_key_b64(0x11);
    let (k2_b64, k2_fp) = make_ed25519_key_b64(0x22);
    let (k3_b64, k3_fp) = make_ed25519_key_b64(0x33);

    let content = format!(
        "\
# comment line
github.com,140.82.121.4 ssh-ed25519 {k1_b64} github host key
|1|F1E1KeoE/eEWhi10WpGv4OdiO6Y=|3988620917238491234567890AB= ssh-ed25519 {k2_b64}
@revoked *.compromised.example ssh-ed25519 {k3_b64} revoked cert
"
    );
    fs::write(&file, content).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input_for(&file, "/home/alice/.ssh/known_hosts", "in-kh"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 3);
    assert_eq!(stats.warnings, 0);

    let r0 = &sink.artifacts[0];
    assert_eq!(r0.artifact_type, "linux.ssh_trust");
    assert_eq!(r0.category, "network");
    assert_eq!(r0.sensitivity, "private");
    assert_eq!(r0.attributes["record_kind"], "known_host");
    assert_eq!(r0.attributes["username"], "alice");
    assert_eq!(
        r0.attributes["host_patterns"],
        json!(["github.com", "140.82.121.4"])
    );
    assert_eq!(r0.attributes["is_hashed_host"], false);
    assert_eq!(r0.attributes["key_type"], "ssh-ed25519");
    assert_eq!(r0.attributes["key_fingerprint_sha256"], k1_fp);
    assert_eq!(r0.attributes["comment"], "github host key");
    assert_eq!(r0.attributes["line_number"], 2);

    let r1 = &sink.artifacts[1];
    assert_eq!(r1.attributes["is_hashed_host"], true);
    assert_eq!(
        r1.attributes["host_patterns"],
        json!(["|1|F1E1KeoE/eEWhi10WpGv4OdiO6Y=|3988620917238491234567890AB="])
    );
    assert_eq!(r1.attributes["key_fingerprint_sha256"], k2_fp);

    let r2 = &sink.artifacts[2];
    assert_eq!(r2.attributes["marker"], "@revoked");
    assert_eq!(r2.attributes["host_patterns"], json!(["*.compromised.example"]));
    assert_eq!(r2.attributes["key_fingerprint_sha256"], k3_fp);
    assert_eq!(r2.attributes["comment"], "revoked cert");
}

#[test]
fn parses_authorized_keys_with_quoted_command_and_from_options() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("authorized_keys");
    let (k1_b64, k1_fp) = make_ed25519_key_b64(0x55);
    let (k2_b64, k2_fp) = make_ed25519_key_b64(0x66);

    let content = format!(
        "\
command=\"/usr/local/bin/backup --tags \\\"a, b\\\"\",from=\"10.0.0.0/8,192.168.1.50\",no-pty,no-port-forwarding,restrict ssh-ed25519 {k1_b64} backup@ops
ssh-ed25519 {k2_b64} alice@laptop
"
    );
    fs::write(&file, content).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input_for(&file, "/root/.ssh/authorized_keys", "in-ak"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.warnings, 0);

    let r0 = &sink.artifacts[0];
    assert_eq!(r0.artifact_type, "linux.ssh_trust");
    assert_eq!(r0.attributes["record_kind"], "authorized_key");
    assert_eq!(r0.attributes["username"], "root");
    assert_eq!(
        r0.attributes["forced_command"],
        "/usr/local/bin/backup --tags \"a, b\""
    );
    assert_eq!(
        r0.attributes["from_restriction"],
        "10.0.0.0/8,192.168.1.50"
    );
    assert_eq!(r0.attributes["key_options"].as_array().unwrap().len(), 5);
    assert_eq!(r0.attributes["key_type"], "ssh-ed25519");
    assert_eq!(r0.attributes["key_fingerprint_sha256"], k1_fp);
    assert_eq!(r0.attributes["comment"], "backup@ops");

    let r1 = &sink.artifacts[1];
    assert!(r1.attributes.get("key_options").is_none());
    assert!(r1.attributes.get("forced_command").is_none());
    assert_eq!(r1.attributes["key_fingerprint_sha256"], k2_fp);
    assert_eq!(r1.attributes["comment"], "alice@laptop");
}

#[test]
fn parses_ssh_config_host_and_match_blocks() {
    let tmp = TempDir::new().unwrap();
    let ssh_dir = tmp.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let file = ssh_dir.join("config");

    let content = "\
# Bastion and internal jump
Host prod-db prod-db.internal
    HostName 10.20.30.40
    User dbadmin
    Port 2222
    IdentityFile ~/.ssh/id_prod_ed25519
    IdentityFile ~/.ssh/id_fallback
    ProxyJump bastion@jump.corp:2200
    LocalForward 5432 127.0.0.1:5432
    RemoteForward 9000 127.0.0.1:9000
    DynamicForward 1080
    ForwardAgent yes

Match host *.staging.corp user deploy
    ProxyCommand ssh -W %h:%p gateway.corp
    ForwardAgent no
";
    fs::write(&file, content).unwrap();

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input_for(&file, "/home/ops/.ssh/config", "in-cfg"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.warnings, 0);

    let r0 = &sink.artifacts[0];
    assert_eq!(r0.attributes["record_kind"], "ssh_config");
    assert_eq!(r0.attributes["username"], "ops");
    assert_eq!(
        r0.attributes["host_patterns"],
        json!(["prod-db", "prod-db.internal"])
    );
    assert_eq!(r0.attributes["hostname"], "10.20.30.40");
    assert_eq!(r0.attributes["ssh_user"], "dbadmin");
    assert_eq!(r0.attributes["port"], 2222);
    assert_eq!(
        r0.attributes["identity_files"],
        json!(["~/.ssh/id_prod_ed25519", "~/.ssh/id_fallback"])
    );
    assert_eq!(r0.attributes["proxy_jump"], "bastion@jump.corp:2200");
    assert_eq!(
        r0.attributes["local_forwards"],
        json!(["5432 127.0.0.1:5432"])
    );
    assert_eq!(
        r0.attributes["remote_forwards"],
        json!(["9000 127.0.0.1:9000"])
    );
    assert_eq!(r0.attributes["dynamic_forwards"], json!(["1080"]));
    assert_eq!(r0.attributes["forward_agent"], true);
    assert_eq!(r0.attributes["port_forwards"].as_array().unwrap().len(), 3);
    assert_eq!(r0.attributes["line_number"], 2);

    let r1 = &sink.artifacts[1];
    assert_eq!(r1.attributes["marker"], "Match");
    assert_eq!(
        r1.attributes["host_patterns"],
        json!(["host *.staging.corp user deploy"])
    );
    assert_eq!(
        r1.attributes["proxy_command"],
        "ssh -W %h:%p gateway.corp"
    );
    assert_eq!(r1.attributes["forward_agent"], false);
}

#[test]
fn rejects_symlinks_unknown_config_and_honors_cancellation() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("real_bash_history");
    fs::write(&target, "echo hello\n").unwrap();

    #[cfg(unix)]
    {
        let link = tmp.path().join(".bash_history");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut sink = CollectingSink::default();
        let err = parse_input(
            &input_for(&link, "/home/alice/.bash_history", "in-sym"),
            &ParserConfig::default(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::InputLimit));
    }

    // Strict start.config allowlist
    assert!(ParserConfig::from_json(&json!({"unknownKey": 1})).is_err());
    assert!(ParserConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
    assert!(ParserConfig::from_json(&json!({"maxRecords": 10, "maxLineBytes": 4096})).is_ok());

    // Cancellation
    let cancelled = AtomicBool::new(true);
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input_for(&target, "/home/alice/.bash_history", "in-cancel"),
        &ParserConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());

    // Command bounding <= 16 KiB on UTF-8 boundary
    let huge_file = tmp.path().join(".python_history");
    let huge_cmd = "é".repeat(12_000); // 24,000 bytes (> 16 KiB)
    fs::write(&huge_file, format!("{huge_cmd}\n")).unwrap();
    let mut huge_sink = CollectingSink::default();
    let stats = parse_input(
        &input_for(&huge_file, "/home/alice/.python_history", "in-huge"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut huge_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert!(stats.warnings >= 1);
    let cmd = huge_sink.artifacts[0].attributes["command"]
        .as_str()
        .unwrap();
    assert!(cmd.len() <= 16 * 1024);
    assert_eq!(huge_sink.artifacts[0].attributes["command_truncated"], true);
}

#[test]
fn subprocess_jsonl_protocol_roundtrip_and_cancel() {
    let tmp = TempDir::new().unwrap();
    let bash_file = tmp.path().join(".bash_history");
    fs::write(&bash_file, "#1700000000\necho hello\n").unwrap();

    let (key_b64, key_fp) = make_ed25519_key_b64(0x99);
    let kh_file = tmp.path().join("known_hosts");
    fs::write(&kh_file, format!("example.org ssh-ed25519 {key_b64} prod\n")).unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-linux-shell-ssh-history");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        let frames = [
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-1",
                "config": { "maxInputBytes": 1048576, "maxRecords": 1000, "maxLineBytes": 8192 }
            }),
            json!({
                "type": "input",
                "input_id": "in-1",
                "staged_path": bash_file,
                "metadata": { "source_path": "/home/alice/.bash_history" }
            }),
            json!({
                "type": "input",
                "input_id": "in-2",
                "staged_path": kh_file,
                "metadata": { "source_path": "/home/alice/.ssh/known_hosts" }
            }),
            json!({ "type": "finish" }),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").unwrap();
        }
        stdin.flush().unwrap();
    }

    let stdout = child.stdout.take().unwrap();
    let frames: Vec<Value> = BufReader::new(stdout)
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();
    let status = child.wait().unwrap();
    assert!(status.success());

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["plugin_version"], "0.1.0");

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);
    assert_eq!(artifacts[0]["input_id"], "in-1");
    assert_eq!(artifacts[0]["artifact"]["type"], "linux.shell_history");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["command"], "echo hello");

    assert_eq!(artifacts[1]["input_id"], "in-2");
    assert_eq!(artifacts[1]["artifact"]["type"], "linux.ssh_trust");
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["key_fingerprint_sha256"],
        key_fp
    );

    let completes: Vec<&Value> = frames.iter().filter(|f| f["type"] == "complete").collect();
    assert_eq!(completes.len(), 2);
    assert_eq!(completes[0]["stats"]["artifacts"], 1);
    assert_eq!(completes[1]["stats"]["artifacts"], 1);
}

#[test]
fn subprocess_rejects_unknown_config_and_handles_cancel_frame() {
    let tmp = TempDir::new().unwrap();
    let bash_file = tmp.path().join(".bash_history");
    fs::write(&bash_file, "echo one\necho two\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-linux-shell-ssh-history");

    // 1) Unknown config key rejected with INVALID_CONFIG.
    let mut bad_child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = bad_child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-bad",
                "config": { "bogusOption": true }
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({ "type": "finish" })).unwrap();
        stdin.flush().unwrap();
    }
    let bad_frames: Vec<Value> = BufReader::new(bad_child.stdout.take().unwrap())
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();
    assert!(bad_child.wait().unwrap().success());
    assert_eq!(bad_frames[0]["type"], "error");
    assert_eq!(bad_frames[0]["code"], "INVALID_CONFIG");

    // 2) Cancel before input produces CANCELLED error and stats.cancelled == true.
    let mut cancel_child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = cancel_child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-cancel",
                "config": {}
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({ "type": "cancel" })).unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "in-cancelled",
                "staged_path": bash_file,
                "metadata": { "source_path": "/home/alice/.bash_history" }
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({ "type": "finish" })).unwrap();
        stdin.flush().unwrap();
    }
    let cancel_frames: Vec<Value> = BufReader::new(cancel_child.stdout.take().unwrap())
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();
    assert!(cancel_child.wait().unwrap().success());
    assert_eq!(cancel_frames[0]["type"], "ready");
    assert!(
        cancel_frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "CANCELLED")
    );
    assert!(
        cancel_frames
            .iter()
            .any(|f| f["type"] == "complete" && f["stats"]["cancelled"] == true)
    );
}

#[test]
fn rejects_directories_and_enforces_max_records_and_authorized_keys2() {
    let tmp = TempDir::new().unwrap();
    let dir_path = tmp.path().join(".bash_history");
    fs::create_dir(&dir_path).unwrap();
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input_for(&dir_path, "/home/alice/.bash_history", "in-dir"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::InputLimit));

    // maxRecords truncation
    let hist = tmp.path().join("zsh_history");
    fs::write(&hist, "cmd1\ncmd2\ncmd3\n").unwrap();
    let cfg = ParserConfig {
        max_records: 2,
        ..Default::default()
    };
    let mut trunc_sink = CollectingSink::default();
    let stats = parse_input(
        &input_for(&hist, "/home/alice/zsh_history", "in-trunc"),
        &cfg,
        &AtomicBool::new(false),
        &mut trunc_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert!(stats.truncated);
    assert!(stats.warnings >= 1);

    // authorized_keys2 + @cert-authority in known_hosts
    let (k_b64, k_fp) = make_ed25519_key_b64(0x77);
    let ak2 = tmp.path().join("authorized_keys2");
    fs::write(&ak2, format!("ssh-ed25519 {k_b64} legacy@host\n")).unwrap();
    let mut ak2_sink = CollectingSink::default();
    parse_input(
        &input_for(&ak2, "/home/alice/.ssh/authorized_keys2", "in-ak2"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut ak2_sink,
    )
    .unwrap();
    assert_eq!(ak2_sink.artifacts.len(), 1);
    assert_eq!(
        ak2_sink.artifacts[0].attributes["key_fingerprint_sha256"],
        k_fp
    );

    let kh = tmp.path().join("known_hosts");
    fs::write(
        &kh,
        format!("@cert-authority *.corp.example ssh-ed25519 {k_b64} corp CA\n"),
    )
    .unwrap();
    let mut kh_sink = CollectingSink::default();
    parse_input(
        &input_for(&kh, "/home/alice/.ssh/known_hosts", "in-kh-ca"),
        &ParserConfig::default(),
        &AtomicBool::new(false),
        &mut kh_sink,
    )
    .unwrap();
    assert_eq!(kh_sink.artifacts.len(), 1);
    assert_eq!(kh_sink.artifacts[0].attributes["marker"], "@cert-authority");
}
