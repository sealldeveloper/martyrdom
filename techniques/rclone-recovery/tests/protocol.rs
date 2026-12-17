use martyrdom_rclone_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::{encrypt_rclone_conf, obscure_with_iv},
    recover_input,
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tempfile::tempdir;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-rclone-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in messages {
            serde_json::to_writer(&mut *stdin, m).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "stderr: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

fn multi_remote_ini() -> String {
    let mega_pass = obscure_with_iv("MegaSecretPass!99", &[0x11; 16]);
    let sftp_pass = obscure_with_iv("SftpRootPass#42", &[0x22; 16]);
    let sftp_key_pass = obscure_with_iv("SshKeyPassphrase!", &[0x33; 16]);
    let crypt_pw = obscure_with_iv("CryptPrimaryPassword1234567890", &[0x44; 16]);
    let crypt_salt = obscure_with_iv("CryptSecondarySaltPassword!", &[0x55; 16]);

    format!(
        r#"# Rclone configuration fixture
[corp-s3]
type = s3
provider = AWS
region = us-east-1
endpoint = https://s3.us-east-1.amazonaws.com
bucket = corp-exfil-bucket
access_key_id = AKIAIOSFODNN7EXAMPLE
secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

[exfil-mega]
type = mega
user = operator@example.test
pass = {mega_pass}

[backup-sftp]
type = sftp
host = sftp.internal.test
port = 2222
user = backup
pass = {sftp_pass}
key_file = /home/operator/.ssh/id_ed25519
key_file_pass = {sftp_key_pass}

[vault-crypt]
type = crypt
remote = corp-s3:corp-exfil-bucket/encrypted
filename_encryption = standard
directory_name_encryption = true
password = {crypt_pw}
password2 = {crypt_salt}

[public-local]
type = local
remote = /srv/public-mirror
"#
    )
}

#[test]
fn encrypted_rclone_conf_full_decryption_and_deobscuration() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("rclone.conf");
    let config_pw = "Master-Rclone-Vault-Passphrase-2026!";
    let salt = [0xa1u8; 16];
    let nonce = [0xb2u8; 24];

    let encrypted = encrypt_rclone_conf(multi_remote_ini().as_bytes(), &salt, &nonce, config_pw)
        .unwrap();
    fs::write(&cfg_path, encrypted.as_bytes()).unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-enc-1",
            "config": {"rcloneConfigPassword": config_pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-1",
            "staged_path": cfg_path,
            "metadata": {"source_path": "C:/Users/alice/AppData/Roaming/rclone/rclone.conf"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    // Master config password must never be reflected in protocol output.
    assert!(!stdout.contains(config_pw));
    assert!(!stderr.contains(config_pw));

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 5);

    // 1. S3 remote
    let s3 = &artifacts[0]["artifact"];
    assert_eq!(s3["type"], "cloud.rclone_remote");
    assert_eq!(s3["sensitivity"], "secret");
    assert_eq!(s3["attributes"]["remote_name"], "corp-s3");
    assert_eq!(s3["attributes"]["remote_type"], "s3");
    assert_eq!(s3["attributes"]["provider"], "AWS");
    assert_eq!(s3["attributes"]["region"], "us-east-1");
    assert_eq!(s3["attributes"]["bucket"], "corp-exfil-bucket");
    assert_eq!(s3["attributes"]["access_key_id"], "AKIAIOSFODNN7EXAMPLE");
    assert_eq!(
        s3["attributes"]["secret_access_key"],
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    );
    assert_eq!(s3["attributes"]["config_encrypted"], true);
    assert_eq!(s3["attributes"]["decryption_state"], "decrypted");
    assert_eq!(s3["attributes"]["decryption_authenticated"], true);
    let s3_secrets = s3["attributes"]["secret_fields"].as_array().unwrap();
    assert!(s3_secrets.contains(&json!("access_key_id")));
    assert!(s3_secrets.contains(&json!("secret_access_key")));

    // 2. MEGA remote (de-obscured pass)
    let mega = &artifacts[1]["artifact"];
    assert_eq!(mega["sensitivity"], "secret");
    assert_eq!(mega["attributes"]["remote_name"], "exfil-mega");
    assert_eq!(mega["attributes"]["remote_type"], "mega");
    assert_eq!(mega["attributes"]["user"], "operator@example.test");
    assert_eq!(mega["attributes"]["pass"], "MegaSecretPass!99");
    assert_eq!(mega["attributes"]["deobscured_fields"], json!(["pass"]));
    assert_eq!(mega["attributes"]["secret_fields"], json!(["pass"]));

    // 3. SFTP remote (de-obscured pass + key_file_pass)
    let sftp = &artifacts[2]["artifact"];
    assert_eq!(sftp["sensitivity"], "secret");
    assert_eq!(sftp["attributes"]["remote_name"], "backup-sftp");
    assert_eq!(sftp["attributes"]["host"], "sftp.internal.test");
    assert_eq!(sftp["attributes"]["port"], "2222");
    assert_eq!(sftp["attributes"]["pass"], "SftpRootPass#42");
    assert_eq!(sftp["attributes"]["key_file_pass"], "SshKeyPassphrase!");
    assert_eq!(
        sftp["attributes"]["deobscured_fields"],
        json!(["key_file_pass", "pass"])
    );

    // 4. Crypt remote (de-obscured password + password2)
    let crypt = &artifacts[3]["artifact"];
    assert_eq!(crypt["sensitivity"], "secret");
    assert_eq!(crypt["attributes"]["remote_name"], "vault-crypt");
    assert_eq!(crypt["attributes"]["remote_type"], "crypt");
    assert_eq!(
        crypt["attributes"]["remote"],
        "corp-s3:corp-exfil-bucket/encrypted"
    );
    assert_eq!(
        crypt["attributes"]["password"],
        "CryptPrimaryPassword1234567890"
    );
    assert_eq!(
        crypt["attributes"]["password2"],
        "CryptSecondarySaltPassword!"
    );
    assert_eq!(
        crypt["attributes"]["deobscured_fields"],
        json!(["password", "password2"])
    );

    // 5. Non-secret local remote gets "private" sensitivity
    let local = &artifacts[4]["artifact"];
    assert_eq!(local["sensitivity"], "private");
    assert_eq!(local["attributes"]["remote_name"], "public-local");
    assert_eq!(local["attributes"]["remote_type"], "local");
    assert_eq!(local["attributes"]["secret_fields"], json!([]));
    assert_eq!(local["attributes"]["config_encrypted"], true);
    assert_eq!(local["attributes"]["decryption_authenticated"], true);

    // Provenance verification
    assert_eq!(
        s3["provenance"]["parser"],
        "org.martyrdom.cloud.rclone-recovery"
    );
    assert_eq!(s3["provenance"]["input_id"], "in-1");
    assert_eq!(
        s3["provenance"]["sha256"].as_str().unwrap().len(),
        64
    );
}

#[test]
fn encrypted_rclone_conf_without_password_emits_secret_required() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("rclone.conf");
    let encrypted = encrypt_rclone_conf(
        b"[secret-remote]\ntype = mega\nuser = a@b.test\n",
        &[0x01; 16],
        &[0x02; 24],
        "hidden-pass",
    )
    .unwrap();
    fs::write(&cfg_path, encrypted.as_bytes()).unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r", "config": {}}),
        json!({
            "type": "input",
            "input_id": "locked-1",
            "staged_path": cfg_path,
            "metadata": {"source_path": "/home/alice/.config/rclone/rclone.conf"}
        }),
        json!({"type": "finish"}),
    ]);

    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "cloud.rclone_remote");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(artifact["artifact"]["attributes"]["config_encrypted"], true);
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_state"],
        "secret_required"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_authenticated"],
        false
    );
    assert_eq!(artifact["artifact"]["attributes"]["secret_fields"], json!([]));
    assert!(!stdout.contains("secret-remote"));
    assert!(!stdout.contains("hidden-pass"));
    assert!(frames.iter().all(|f| f["type"] != "error"));
}

#[test]
fn encrypted_rclone_conf_with_wrong_password_fails_closed() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("rclone.conf");
    let encrypted = encrypt_rclone_conf(
        b"[secret-remote]\ntype = s3\nsecret_access_key = DO_NOT_LEAK\n",
        &[0x10; 16],
        &[0x20; 24],
        "correct-password",
    )
    .unwrap();
    fs::write(&cfg_path, encrypted.as_bytes()).unwrap();

    let wrong_pw = "wrong-password-sentinel-999";
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r",
            "config": {"rcloneConfigPassword": wrong_pw}
        }),
        json!({
            "type": "input",
            "input_id": "wrong-1",
            "staged_path": cfg_path,
            "metadata": {"source_path": "/home/alice/.config/rclone/rclone.conf"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(wrong_pw));
    assert!(!stdout.contains("DO_NOT_LEAK"));
    assert!(!stdout.contains("secret-remote"));

    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_authenticated"],
        false
    );
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "DECRYPTION_FAILED"));
}

#[test]
fn plaintext_rclone_conf_deobscure_toggle() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("rclone.conf");
    let obscured = obscure_with_iv("PlaintextConfigPass!", &[0x77; 16]);
    let ini = format!(
        "[webdav-backup]\ntype = webdav\nurl = https://dav.example.test/files\nuser = dave\npass = {obscured}\n"
    );
    fs::write(&cfg_path, ini.as_bytes()).unwrap();

    // Default: rcloneDeobscure = true
    let (frames_on, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {}}),
        json!({
            "type": "input",
            "input_id": "p1",
            "staged_path": cfg_path,
            "metadata": {"source_path": "/Users/dave/.config/rclone/work.conf"}
        }),
        json!({"type": "finish"}),
    ]);
    let a_on = frames_on.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(a_on["artifact"]["sensitivity"], "secret");
    assert_eq!(
        a_on["artifact"]["attributes"]["pass"],
        "PlaintextConfigPass!"
    );
    assert_eq!(a_on["artifact"]["attributes"]["config_encrypted"], false);
    assert_eq!(
        a_on["artifact"]["attributes"]["decryption_method"],
        "rclone_obscure_aes256_ctr"
    );
    assert_eq!(
        a_on["artifact"]["attributes"]["decryption_authenticated"],
        false
    );

    // Explicit opt-out: rcloneDeobscure = false
    let (frames_off, stdout_off, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r2", "config": {"rcloneDeobscure": false}}),
        json!({
            "type": "input",
            "input_id": "p2",
            "staged_path": cfg_path,
            "metadata": {"source_path": "/Users/dave/.config/rclone/work.conf"}
        }),
        json!({"type": "finish"}),
    ]);
    let a_off = frames_off.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(a_off["artifact"]["sensitivity"], "secret");
    assert_eq!(a_off["artifact"]["attributes"]["pass"], obscured);
    assert_eq!(a_off["artifact"]["attributes"]["deobscured_fields"], json!([]));
    assert!(!stdout_off.contains("PlaintextConfigPass!"));
}

#[cfg(unix)]
#[test]
fn symlink_input_is_rejected() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let real_path = dir.path().join("real.conf");
    let link_path = dir.path().join("rclone.conf");
    fs::write(&real_path, b"[r]\ntype = local\n").unwrap();
    symlink(&real_path, &link_path).unwrap();

    let (frames, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r", "config": {}}),
        json!({
            "type": "input",
            "input_id": "sym-1",
            "staged_path": link_path,
            "metadata": {"source_path": "/home/alice/.config/rclone/rclone.conf"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "INPUT_LIMIT"));
    assert!(frames.iter().all(|f| f["type"] != "artifact"));
}

#[test]
fn cancellation_aborts_before_emitting_artifacts() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("rclone.conf");
    let encrypted = encrypt_rclone_conf(
        b"[s]\ntype = local\n",
        &[0xaa; 16],
        &[0xbb; 24],
        "cancel-pass",
    )
    .unwrap();
    fs::write(&cfg_path, encrypted.as_bytes()).unwrap();

    let cfg = RecoveryConfig::from_json(&json!({"rcloneConfigPassword": "cancel-pass"})).unwrap();
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!("/home/alice/.config/rclone/rclone.conf"),
    );
    let input = InputMessage {
        input_id: "cancel-1".into(),
        object_id: None,
        staged_path: cfg_path,
        companions: vec![],
        metadata,
    };
    let cancelled = Arc::new(AtomicBool::new(true));
    cancelled.store(true, Ordering::Relaxed);
    let mut sink = CollectingSink::default();

    let err = recover_input(&input, &cfg, cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");
    assert!(sink.artifacts.is_empty());
}

#[test]
fn invalid_config_is_not_reflected_and_manifest_is_valid() {
    let sentinel = "do-not-reflect-secret-value";
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r",
            "config": {"rcloneConfigPassword": format!("{sentinel}\0")}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(sentinel));

    let manifest: Value = serde_json::from_slice(
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.cloud.rclone-recovery");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["cloud.rclone_remote"]));
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["maximumBytes"].as_u64().unwrap() <= 16 * 1024 * 1024)
    );
}

#[test]
fn tampered_encrypted_config_rejects_poly1305_tag() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("rclone.conf");
    let pw = "tamper-test-password";
    let encrypted = encrypt_rclone_conf(
        b"[corp]\ntype = s3\nsecret_access_key = VERY_SECRET_VALUE\n",
        &[0x31; 16],
        &[0x42; 24],
        pw,
    )
    .unwrap();
    // Flip a character near the end of the base64 payload (tampering ciphertext/tag).
    let mut lines: Vec<String> = encrypted.lines().map(str::to_owned).collect();
    let last = lines.last_mut().unwrap();
    let mut chars: Vec<char> = last.chars().collect();
    let idx = chars.len() - 4;
    chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
    *last = chars.into_iter().collect();
    fs::write(&cfg_path, lines.join("\n")).unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "t", "config": {"rcloneConfigPassword": pw}}),
        json!({
            "type": "input",
            "input_id": "tamper-1",
            "staged_path": cfg_path,
            "metadata": {"source_path": "/home/alice/.config/rclone/rclone.conf"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains("VERY_SECRET_VALUE"));
    assert!(!stdout.contains(pw));
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "DECRYPTION_FAILED"));
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_authenticated"],
        false
    );
}

#[test]
fn non_rclone_path_and_malformed_ini_fail_closed() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("other.conf");
    fs::write(&cfg_path, b"[ok]\ntype = local\n").unwrap();

    let (frames, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "c", "config": {}}),
        json!({
            "type": "input",
            "input_id": "ctx-1",
            "staged_path": cfg_path,
            "metadata": {"source_path": "/etc/nginx/nginx.conf"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "INVALID_CONTEXT"));

    let bad_path = dir.path().join("rclone.conf");
    fs::write(&bad_path, b"not-a-section-header\n").unwrap();
    let (frames2, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "m", "config": {}}),
        json!({
            "type": "input",
            "input_id": "bad-1",
            "staged_path": bad_path,
            "metadata": {"source_path": "/home/alice/.config/rclone/rclone.conf"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(frames2.iter().any(|f| f["type"] == "error" && f["code"] == "MALFORMED_RCLONE_CONFIG"));
}

