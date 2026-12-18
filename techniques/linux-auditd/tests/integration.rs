use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_linux_auditd::{
    CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParserConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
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

#[test]
fn correlates_syscall_execve_proctitle_cwd_path_eoe_with_hex_and_split_args() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit.log");

    // a1 is split across a1[0] and a1[1] (hex for "echo hello world from auditd")
    let part0 = hex::encode_upper(b"echo hello world ");
    let part1 = hex::encode_upper(b"from auditd");
    // a2 is hex-encoded with a space ("/tmp/my script.sh")
    let a2_hex = hex::encode_upper(b"/tmp/my script.sh");
    // proctitle fallback test on second event (no EXECVE)
    let proctitle_2 = hex::encode_upper(b"/usr/bin/cat\0/etc/shadow\0");

    let content = format!(
        concat!(
            "node=app-01 type=SYSCALL msg=audit(1700000100.123:456): arch=c000003e syscall=59 success=yes exit=0 a0=55a1b2c3 a1=55a1b2d0 a2=55a1b2e0 a3=8 items=2 ppid=1001 pid=2002 auid=1000 uid=0 gid=0 euid=0 tty=pts0 ses=4 comm=\"bash\" exe=\"/usr/bin/bash\" key=\"exec_watch\"\n",
            "node=app-01 type=EXECVE msg=audit(1700000100.123:456): argc=3 a0=\"bash\" a1_len=28 a1[0]={part0} a1[1]={part1} a2={a2_hex}\n",
            "node=app-01 type=CWD msg=audit(1700000100.123:456): cwd=2F746D702F776F726B20646972\n",
            "node=app-01 type=PATH msg=audit(1700000100.123:456): item=1 name=\"/lib64/ld-linux-x86-64.so.2\" inode=654321 mode=0100755 ouid=0 nametype=NORMAL\n",
            "node=app-01 type=PATH msg=audit(1700000100.123:456): item=0 name=\"/usr/bin/bash\" inode=123456 mode=0100755 ouid=0 nametype=NORMAL\n",
            "node=app-01 type=PROCTITLE msg=audit(1700000100.123:456): proctitle=62617368002D63\n",
            "node=app-01 type=EOE msg=audit(1700000100.123:456):\n",
            "type=SYSCALL msg=audit(1700000101.005:457): arch=c00000b7 syscall=56 success=no exit=-13 ppid=2002 pid=2005 auid=4294967295 uid=1000 gid=1000 euid=1000 tty=(none) comm=\"cat\" exe=\"/usr/bin/cat\" key=\"shadow_read\"\n",
            "type=PROCTITLE msg=audit(1700000101.005:457): proctitle={proctitle_2}\n",
            "type=EOE msg=audit(1700000101.005:457):\n",
        ),
        part0 = part0,
        part1 = part1,
        a2_hex = a2_hex,
        proctitle_2 = proctitle_2,
    );
    fs::write(&path, &content).unwrap();
    let expected_sha = hex::encode(Sha256::digest(content.as_bytes()));

    let input = make_input("aud-1", path, "/var/log/audit/audit.log");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.warnings, 0);
    assert_eq!(sink.artifacts.len(), 2);

    // Event 1: full EXECVE correlation with split args & hex-decoded CWD.
    let e1 = &sink.artifacts[0];
    assert_eq!(e1.artifact_type, "linux.audit_event");
    assert_eq!(e1.category, "system");
    assert_eq!(e1.sensitivity, "private");
    assert_eq!(e1.timestamp.as_deref(), Some("2023-11-14T22:15:00.123Z"));
    assert_eq!(e1.provenance.source, "/var/log/audit/audit.log");
    assert_eq!(e1.provenance.input_id, "aud-1");
    assert_eq!(e1.provenance.parser, PLUGIN_ID);
    assert_eq!(e1.provenance.parser_version, PLUGIN_VERSION);
    assert_eq!(e1.provenance.sha256, expected_sha);
    assert_eq!(e1.provenance.location.as_deref(), Some("lines:1-7"));

    let a1 = &e1.attributes;
    assert_eq!(a1["timestamp"], json!("2023-11-14T22:15:00.123Z"));
    assert_eq!(a1["audit_serial"], json!(456));
    assert_eq!(a1["node"], json!("app-01"));
    assert_eq!(a1["primary_type"], json!("SYSCALL"));
    assert_eq!(
        a1["event_types"],
        json!(["SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE", "EOE"])
    );
    assert_eq!(a1["arch"], json!("x86_64"));
    assert_eq!(a1["syscall"], json!("execve"));
    assert_eq!(a1["syscall_number"], json!(59));
    assert_eq!(a1["pid"], json!(2002));
    assert_eq!(a1["ppid"], json!(1001));
    assert_eq!(a1["uid"], json!(0));
    assert_eq!(a1["euid"], json!(0));
    assert_eq!(a1["auid"], json!(1000));
    assert_eq!(a1["auid_unset"], json!(false));
    assert_eq!(a1["gid"], json!(0));
    assert_eq!(a1["exe"], json!("/usr/bin/bash"));
    assert_eq!(a1["comm"], json!("bash"));
    assert_eq!(
        a1["command_line"],
        json!("bash echo hello world from auditd /tmp/my script.sh")
    );
    assert_eq!(a1["cwd"], json!("/tmp/work dir"));
    assert_eq!(a1["audit_key"], json!("exec_watch"));
    assert_eq!(a1["success"], json!(true));
    assert_eq!(a1["exit_code"], json!(0));
    assert_eq!(a1["terminal"], json!("pts0"));
    assert_eq!(a1["line_start"], json!(1));
    assert_eq!(a1["line_end"], json!(7));

    let paths = a1["paths"].as_array().unwrap();
    assert_eq!(paths.len(), 2);
    // Sorted by `item` index: item=0 first, item=1 second.
    assert_eq!(paths[0]["name"], json!("/usr/bin/bash"));
    assert_eq!(paths[0]["nametype"], json!("NORMAL"));
    assert_eq!(paths[0]["inode"], json!(123456));
    assert_eq!(paths[0]["mode"], json!("0100755"));
    assert_eq!(paths[0]["ouid"], json!(0));
    assert_eq!(paths[1]["name"], json!("/lib64/ld-linux-x86-64.so.2"));

    // Event 2: aarch64 openat, auid=4294967295 unset, negative exit_code, PROCTITLE fallback.
    let e2 = &sink.artifacts[1];
    let a2 = &e2.attributes;
    assert_eq!(a2["arch"], json!("aarch64"));
    assert_eq!(a2["syscall"], json!("openat"));
    assert_eq!(a2["syscall_number"], json!(56));
    assert_eq!(a2["auid"], Value::Null);
    assert_eq!(a2["auid_unset"], json!(true));
    assert_eq!(a2["success"], json!(false));
    assert_eq!(a2["exit_code"], json!(-13));
    assert_eq!(a2["command_line"], json!("/usr/bin/cat /etc/shadow"));
    assert_eq!(a2["terminal"], Value::Null);
    assert_eq!(a2["line_start"], json!(8));
    assert_eq!(a2["line_end"], json!(10));
}

#[test]
fn decodes_sockaddr_inet_inet6_unix_and_netlink() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit.log");

    // AF_UNIX (0100) + "/var/run/docker.sock\0"
    let mut unix_bytes = vec![0x01, 0x00];
    unix_bytes.extend_from_slice(b"/var/run/docker.sock\0");
    let unix_hex = hex::encode_upper(unix_bytes);

    let content = format!(
        concat!(
            "type=SYSCALL msg=audit(1700000200.100:10): arch=c000003e syscall=42 success=yes exit=0 pid=3001 uid=0 auid=0 comm=\"curl\" exe=\"/usr/bin/curl\"\n",
            "type=SOCKADDR msg=audit(1700000200.100:10): saddr=020001BBC63364070000000000000000\n",
            "type=EOE msg=audit(1700000200.100:10):\n",
            "type=SYSCALL msg=audit(1700000201.200:11): arch=c000003e syscall=42 success=yes exit=0 pid=3002 uid=0 auid=0 comm=\"ssh\" exe=\"/usr/bin/ssh\"\n",
            "type=SOCKADDR msg=audit(1700000201.200:11): saddr=0A0000160000000020010DB800000000000000000000000100000000\n",
            "type=EOE msg=audit(1700000201.200:11):\n",
            "type=SYSCALL msg=audit(1700000202.300:12): arch=c000003e syscall=42 success=yes exit=0 pid=3003 uid=0 auid=0 comm=\"docker\" exe=\"/usr/bin/docker\"\n",
            "type=SOCKADDR msg=audit(1700000202.300:12): saddr={unix_hex}\n",
            "type=EOE msg=audit(1700000202.300:12):\n",
            "type=SYSCALL msg=audit(1700000203.400:13): arch=c000003e syscall=49 success=yes exit=0 pid=3004 uid=0 auid=0 comm=\"auditd\" exe=\"/usr/sbin/auditd\"\n",
            "type=SOCKADDR msg=audit(1700000203.400:13): saddr=10000000D204000001000000\n",
            "type=EOE msg=audit(1700000203.400:13):\n",
        ),
        unix_hex = unix_hex,
    );
    fs::write(&path, &content).unwrap();

    let input = make_input("sock-1", path, "/var/log/audit/audit.log");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);

    // AF_INET
    assert_eq!(sink.artifacts[0].attributes["syscall"], json!("connect"));
    assert_eq!(sink.artifacts[0].attributes["address_family"], json!("AF_INET"));
    assert_eq!(sink.artifacts[0].attributes["remote_ip"], json!("198.51.100.7"));
    assert_eq!(sink.artifacts[0].attributes["remote_port"], json!(443));
    assert_eq!(sink.artifacts[0].attributes["unix_socket_path"], Value::Null);

    // AF_INET6
    assert_eq!(sink.artifacts[1].attributes["address_family"], json!("AF_INET6"));
    assert_eq!(sink.artifacts[1].attributes["remote_ip"], json!("2001:db8::1"));
    assert_eq!(sink.artifacts[1].attributes["remote_port"], json!(22));

    // AF_UNIX
    assert_eq!(sink.artifacts[2].attributes["address_family"], json!("AF_UNIX"));
    assert_eq!(
        sink.artifacts[2].attributes["unix_socket_path"],
        json!("/var/run/docker.sock")
    );
    assert_eq!(sink.artifacts[2].attributes["remote_ip"], Value::Null);

    // AF_NETLINK
    assert_eq!(sink.artifacts[3].attributes["syscall"], json!("bind"));
    assert_eq!(sink.artifacts[3].attributes["address_family"], json!("AF_NETLINK"));
    assert_eq!(sink.artifacts[3].attributes["netlink_pid"], json!(1234));
    assert_eq!(sink.artifacts[3].attributes["netlink_groups"], json!(1));
}

#[test]
fn parses_user_auth_login_cmd_avc_config_change_and_bpf() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit.log.1");

    let cmd_hex = hex::encode_upper(b"cat /etc/shadow");
    let content = format!(
        concat!(
            "type=USER_AUTH msg=audit(1700000300.001:500): pid=3100 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication grantors=pam_unix acct=\"alice\" exe=\"/usr/sbin/sshd\" hostname=198.51.100.42 addr=198.51.100.42 terminal=ssh res=failed'\n",
            "type=USER_LOGIN msg=audit(1700000301.050:501): pid=3100 uid=0 auid=1000 ses=12 msg='op=login acct=\"alice\" exe=\"/usr/sbin/sshd\" hostname=bastion.example.com addr=198.51.100.42 terminal=/dev/pts/1 res=success'\n",
            "type=USER_CMD msg=audit(1700000305.250:502): pid=3150 uid=1000 auid=1000 ses=12 msg='cwd=\"/home/alice\" cmd={cmd_hex} terminal=pts/1 res=success'\n",
            "type=AVC msg=audit(1700000400.777:600): avc:  denied  {{ read open }} for  pid=4100 comm=\"nginx\" name=\"shadow\" dev=\"dm-0\" ino=262144 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0\n",
            "type=SYSCALL msg=audit(1700000400.777:600): arch=c000003e syscall=257 success=no exit=-13 ppid=1 pid=4100 auid=4294967295 uid=33 gid=33 euid=33 comm=\"nginx\" exe=\"/usr/sbin/nginx\"\n",
            "type=EOE msg=audit(1700000400.777:600):\n",
            "type=CONFIG_CHANGE msg=audit(1700000510.200:701): auid=1000 ses=12 op=add_rule key=\"watch_passwd\" list=4 res=1\n",
            "type=BPF msg=audit(1700000520.300:702): prog-id=42 op=LOAD\n",
            "type=SYSCALL msg=audit(1700000520.300:702): arch=c000003e syscall=321 success=yes exit=3 ppid=1 pid=4500 auid=0 uid=0 gid=0 euid=0 comm=\"bpftool\" exe=\"/usr/sbin/bpftool\"\n",
            "type=EOE msg=audit(1700000520.300:702):\n",
        ),
        cmd_hex = cmd_hex,
    );
    fs::write(&path, &content).unwrap();

    let input = make_input("events-1", path, "/var/log/audit/audit.log.1");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 6);
    assert_eq!(stats.warnings, 0);

    // Note: AVC (serial 600) and BPF (serial 702) have EOE so they flush as EOE arrives,
    // while single-record events without EOE flush at EOF in first-seen order.
    let by_type = |t: &str| {
        sink.artifacts
            .iter()
            .find(|a| a.attributes["primary_type"] == json!(t))
            .unwrap()
    };

    let auth = by_type("USER_AUTH");
    assert_eq!(auth.attributes["user_acct"], json!("alice"));
    assert_eq!(auth.attributes["exe"], json!("/usr/sbin/sshd"));
    assert_eq!(auth.attributes["hostname"], json!("198.51.100.42"));
    assert_eq!(auth.attributes["source_addr"], json!("198.51.100.42"));
    assert_eq!(auth.attributes["terminal"], json!("ssh"));
    assert_eq!(auth.attributes["result"], json!("failed"));
    assert_eq!(auth.attributes["success"], json!(false));
    assert_eq!(auth.attributes["auid_unset"], json!(true));

    let login = by_type("USER_LOGIN");
    assert_eq!(login.attributes["user_acct"], json!("alice"));
    assert_eq!(login.attributes["hostname"], json!("bastion.example.com"));
    assert_eq!(login.attributes["source_addr"], json!("198.51.100.42"));
    assert_eq!(login.attributes["terminal"], json!("/dev/pts/1"));
    assert_eq!(login.attributes["result"], json!("success"));
    assert_eq!(login.attributes["success"], json!(true));
    assert_eq!(login.attributes["auid"], json!(1000));

    let cmd = by_type("USER_CMD");
    assert_eq!(cmd.attributes["cwd"], json!("/home/alice"));
    assert_eq!(cmd.attributes["command_line"], json!("cat /etc/shadow"));
    assert_eq!(cmd.attributes["terminal"], json!("pts/1"));
    assert_eq!(cmd.attributes["result"], json!("success"));

    let avc = by_type("AVC");
    assert_eq!(avc.attributes["event_types"], json!(["AVC", "SYSCALL", "EOE"]));
    assert_eq!(avc.attributes["result"], json!("denied"));
    assert_eq!(avc.attributes["success"], json!(false));
    assert_eq!(avc.attributes["avc_permissions"], json!(["read", "open"]));
    assert_eq!(
        avc.attributes["scontext"],
        json!("system_u:system_r:httpd_t:s0")
    );
    assert_eq!(
        avc.attributes["tcontext"],
        json!("system_u:object_r:shadow_t:s0")
    );
    assert_eq!(avc.attributes["tclass"], json!("file"));
    assert_eq!(avc.attributes["permissive"], json!(0));
    assert_eq!(avc.attributes["syscall"], json!("openat"));
    assert_eq!(avc.attributes["paths"][0]["name"], json!("shadow"));
    assert_eq!(avc.attributes["paths"][0]["inode"], json!(262144));

    let cfg = by_type("CONFIG_CHANGE");
    assert_eq!(cfg.attributes["op"], json!("add_rule"));
    assert_eq!(cfg.attributes["audit_key"], json!("watch_passwd"));
    assert_eq!(cfg.attributes["result"], json!("1"));
    assert_eq!(cfg.attributes["success"], json!(true));

    let bpf = by_type("BPF");
    assert_eq!(bpf.attributes["event_types"], json!(["BPF", "SYSCALL", "EOE"]));
    assert_eq!(bpf.attributes["bpf_prog_id"], json!(42));
    assert_eq!(bpf.attributes["op"], json!("LOAD"));
    assert_eq!(bpf.attributes["syscall"], json!("bpf"));
    assert_eq!(bpf.attributes["syscall_number"], json!(321));
    assert_eq!(bpf.attributes["exe"], json!("/usr/sbin/bpftool"));
}

#[test]
fn handles_interleaved_and_out_of_order_serials_with_bounded_window() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit.log");

    // Interleave serials 900 and 901, with EXECVE arriving before SYSCALL on 901,
    // plus 902 and 903 to exercise bounded open group eviction (`maxOpenGroups: 2`).
    let content = concat!(
        "type=SYSCALL msg=audit(1700000900.000:900): arch=c000003e syscall=59 success=yes exit=0 pid=100 uid=0 auid=0 comm=\"id\" exe=\"/usr/bin/id\"\n",
        "type=EXECVE msg=audit(1700000901.000:901): argc=2 a0=\"uname\" a1=\"-a\"\n",
        "type=CWD msg=audit(1700000900.000:900): cwd=\"/root\"\n",
        "type=SYSCALL msg=audit(1700000901.000:901): arch=c000003e syscall=59 success=yes exit=0 pid=101 uid=0 auid=0 comm=\"uname\" exe=\"/usr/bin/uname\"\n",
        "type=USER_AUTH msg=audit(1700000902.000:902): pid=102 uid=0 auid=0 msg='acct=\"bob\" res=success'\n",
        "type=USER_AUTH msg=audit(1700000903.000:903): pid=103 uid=0 auid=0 msg='acct=\"carol\" res=success'\n",
    );
    fs::write(&path, content).unwrap();

    let cfg = ParserConfig {
        max_open_groups: 2,
        ..Default::default()
    };
    let input = make_input("interleaved-1", path, "/var/log/audit/audit.log");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);
    let serials: Vec<u64> = sink
        .artifacts
        .iter()
        .map(|a| a.attributes["audit_serial"].as_u64().unwrap())
        .collect();
    // Deterministic first-seen eviction/flush order: 900, 901, 902, 903.
    assert_eq!(serials, vec![900, 901, 902, 903]);

    // Verify 900 correlated SYSCALL + CWD.
    assert_eq!(sink.artifacts[0].attributes["cwd"], json!("/root"));
    assert_eq!(sink.artifacts[0].attributes["line_start"], json!(1));
    assert_eq!(sink.artifacts[0].attributes["line_end"], json!(3));

    // Verify 901 correlated out-of-order EXECVE + SYSCALL with primary_type == SYSCALL.
    assert_eq!(sink.artifacts[1].attributes["primary_type"], json!("SYSCALL"));
    assert_eq!(sink.artifacts[1].attributes["command_line"], json!("uname -a"));
    assert_eq!(sink.artifacts[1].attributes["exe"], json!("/usr/bin/uname"));
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_directories() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let target = dir.path().join("real_audit.log");
    fs::write(
        &target,
        "type=USER_AUTH msg=audit(1700000000.000:1): pid=1 uid=0 auid=0 msg='acct=\"root\" res=success'\n",
    )
    .unwrap();

    let link = dir.path().join("audit.log");
    symlink(&target, &link).unwrap();

    let input = make_input("sym-1", link, "/var/log/audit/audit.log");
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput));
    assert_eq!(err.code(), "UNSUPPORTED_INPUT");
    assert!(sink.artifacts.is_empty());

    // Directory must also be rejected.
    let subdir = dir.path().join("audit_dir");
    fs::create_dir(&subdir).unwrap();
    let dir_input = make_input("dir-1", subdir, "/var/log/audit/audit.log");
    let err_dir = parse_input(
        &dir_input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err_dir, PluginError::UnsupportedInput));
}

#[test]
fn honors_cancellation_and_bounded_line_length() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit.log");
    let long_garbage = "A".repeat(2048);
    let content = format!(
        "{long_garbage}\ntype=USER_AUTH msg=audit(1700000000.000:1): pid=1 uid=0 auid=0 msg='acct=\"root\" res=success'\n"
    );
    fs::write(&path, content).unwrap();

    // Cancelled immediately.
    let input = make_input("cancel-1", path.clone(), "/var/log/audit/audit.log");
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");

    // Overlong line exceeds max_line_bytes -> skipped with warning, valid line still parsed.
    let cfg = ParserConfig {
        max_line_bytes: 512,
        ..Default::default()
    };
    let stats = parse_input(
        &input,
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.warnings, 1);
    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts[0].attributes["user_acct"], json!("root"));
}

#[test]
fn jsonl_subprocess_protocol_end_to_end_with_cancel_and_config_validation() {
    let dir = TempDir::new().unwrap();
    let log_path = dir.path().join("audit.log");
    fs::write(
        &log_path,
        concat!(
            "type=SYSCALL msg=audit(1700001000.500:42): arch=c000003e syscall=59 success=yes exit=0 ppid=10 pid=20 auid=1000 uid=0 gid=0 euid=0 tty=pts0 comm=\"id\" exe=\"/usr/bin/id\" key=\"whoami\"\n",
            "type=EXECVE msg=audit(1700001000.500:42): argc=2 a0=\"id\" a1=\"-a\"\n",
            "type=EOE msg=audit(1700001000.500:42):\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-linux-auditd");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let frames = [
            // Invalid protocol -> PROTOCOL_ERROR
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v999",
                "run_id": "bad-proto",
                "config": {}
            }),
            // Unknown config key -> INVALID_CONFIG (without echoing secret)
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "bad-cfg",
                "config": { "bogusKey": "super-secret-value" }
            }),
            // Valid start
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-1",
                "config": { "maxEvents": 1000, "maxOpenGroups": 128 }
            }),
            // Valid input
            json!({
                "type": "input",
                "input_id": "in-1",
                "staged_path": log_path,
                "metadata": { "source_path": "/var/log/audit/audit.log" }
            }),
            // Cancel then another input -> CANCELLED
            json!({ "type": "cancel" }),
            json!({
                "type": "input",
                "input_id": "in-2",
                "staged_path": log_path,
                "metadata": { "source_path": "/var/log/audit/audit.log" }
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
    assert!(stderr.is_empty());
    assert!(!stdout.contains("super-secret-value"));
    assert!(!stdout.contains("bogusKey"));

    let frames: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();

    assert_eq!(frames[0]["type"], json!("error"));
    assert_eq!(frames[0]["code"], json!("PROTOCOL_ERROR"));

    assert_eq!(frames[1]["type"], json!("error"));
    assert_eq!(frames[1]["code"], json!("INVALID_CONFIG"));

    assert_eq!(frames[2]["type"], json!("ready"));
    assert_eq!(frames[2]["plugin_version"], json!(PLUGIN_VERSION));

    let artifact = frames
        .iter()
        .find(|f| f["type"] == json!("artifact"))
        .expect("expected artifact frame");
    assert_eq!(artifact["input_id"], json!("in-1"));
    assert_eq!(artifact["artifact"]["type"], json!("linux.audit_event"));
    assert_eq!(artifact["artifact"]["category"], json!("system"));
    assert_eq!(artifact["artifact"]["sensitivity"], json!("private"));
    assert_eq!(
        artifact["artifact"]["attributes"]["command_line"],
        json!("id -a")
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["syscall"],
        json!("execve")
    );

    let ok_complete = frames
        .iter()
        .find(|f| f["type"] == json!("complete") && f["input_id"] == json!("in-1"))
        .expect("expected complete frame for in-1");
    assert_eq!(ok_complete["stats"]["artifacts"], json!(1));
    assert_eq!(ok_complete["stats"]["cancelled"], json!(false));

    let cancel_err = frames
        .iter()
        .find(|f| f["type"] == json!("error") && f["input_id"] == json!("in-2"))
        .expect("expected CANCELLED error frame for in-2");
    assert_eq!(cancel_err["code"], json!("CANCELLED"));

    let cancel_complete = frames
        .iter()
        .find(|f| f["type"] == json!("complete") && f["input_id"] == json!("in-2"))
        .expect("expected complete frame for in-2");
    assert_eq!(cancel_complete["stats"]["cancelled"], json!(true));
}

#[test]
fn parses_cred_service_account_anom_i386_and_enforces_event_and_input_limits() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit.log");
    let content = concat!(
        "type=CRED_ACQ msg=audit(1700002000.000:1): pid=100 uid=0 auid=1000 msg='op=PAM:setcred grantors=pam_unix acct=\"alice\" exe=\"/usr/sbin/sshd\" hostname=host.example addr=10.1.2.3 terminal=ssh res=success'\n",
        "type=SERVICE_START msg=audit(1700002001.000:2): pid=1 uid=0 auid=4294967295 msg='unit=sshd comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'\n",
        "type=ADD_USER msg=audit(1700002002.000:3): pid=200 uid=0 auid=1000 msg='op=adding user acct=\"mallory\" exe=\"/usr/sbin/useradd\" hostname=? addr=? terminal=pts/0 res=success'\n",
        "type=DEL_USER msg=audit(1700002003.000:4): pid=201 uid=0 auid=1000 msg='op=delete-user acct=\"mallory\" exe=\"/usr/sbin/userdel\" hostname=? addr=? terminal=pts/0 res=success'\n",
        "type=USER_ROLE_CHANGE msg=audit(1700002004.000:5): pid=202 uid=0 auid=1000 msg='pam: default-context=unconfined_u:unconfined_r:unconfined_t:s0 acct=\"alice\" exe=\"/usr/bin/sudo\" terminal=pts/0 res=success'\n",
        "type=ANOM_ABEND msg=audit(1700002005.000:6): auid=1000 uid=1000 gid=1000 pid=300 comm=\"crashme\" exe=\"/tmp/crashme\" sig=11 res=1\n",
        "type=SYSCALL msg=audit(1700002006.000:7): arch=40000003 syscall=11 success=yes exit=0 a0=deadbeef a1=cafebabe pid=400 ppid=1 uid=0 gid=0 euid=0 auid=0 comm=\"legacy\" exe=\"/opt/legacy\"\n",
    );
    fs::write(&path, content).unwrap();

    let input = make_input("misc-1", path.clone(), "/var/log/audit/audit.log");
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 7);

    // Multi-word unquoted `op=adding user` inside msg='...'
    assert_eq!(sink.artifacts[2].attributes["primary_type"], json!("ADD_USER"));
    assert_eq!(sink.artifacts[2].attributes["op"], json!("adding user"));
    assert_eq!(sink.artifacts[2].attributes["user_acct"], json!("mallory"));

    // SERVICE_START unit and unset `?` sentinels normalized to null
    assert_eq!(sink.artifacts[1].attributes["service_unit"], json!("sshd"));
    assert_eq!(sink.artifacts[1].attributes["hostname"], Value::Null);
    assert_eq!(sink.artifacts[1].attributes["source_addr"], Value::Null);
    assert_eq!(sink.artifacts[1].attributes["terminal"], Value::Null);

    // i386 execve: SYSCALL a0/a1 register pointers must NOT become command_line
    let i386 = &sink.artifacts[6];
    assert_eq!(i386.attributes["arch"], json!("i386"));
    assert_eq!(i386.attributes["syscall"], json!("execve"));
    assert_eq!(i386.attributes["command_line"], Value::Null);

    // Enforce maxEvents limit
    let mut capped_sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParserConfig {
            max_events: 3,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut capped_sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::EventLimit(3)));
    assert_eq!(capped_sink.artifacts.len(), 3);

    // Enforce maxInputBytes limit
    let mut size_sink = CollectingSink::default();
    let err_size = parse_input(
        &input,
        &ParserConfig {
            max_input_bytes: 32,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut size_sink,
    )
    .unwrap_err();
    assert!(matches!(err_size, PluginError::InputLimit));
}

