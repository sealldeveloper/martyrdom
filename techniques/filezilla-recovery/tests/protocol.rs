use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use martyrdom_filezilla_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::encrypt_crypt_password_for_test, recover_input,
};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-filezilla-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for msg in messages {
            serde_json::to_writer(&mut *stdin, msg).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "worker exited non-zero: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

fn build_sitemanager_xml(master_password: &str) -> (String, String) {
    let b64_pw = BASE64.encode("B64DeployPass!1");
    let (crypt_pubkey, crypt_body) = encrypt_crypt_password_for_test(
        b"CryptVaultPass#3",
        master_password,
        None,
        [0x21u8; 32],
        [0x55u8; 32],
        true,
    );

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="windows">
  <Servers>
    <Folder expanded="1">Production
      <Folder expanded="0">EU-West
        <Server>
          <Host>sftp.corp.example</Host>
          <Port>22</Port>
          <Protocol>1</Protocol>
          <Type>0</Type>
          <User>deploy</User>
          <Pass encoding="base64">{b64_pw}</Pass>
          <Logontype>1</Logontype>
          <Account>ops-acct</Account>
          <Keyfile>C:\Users\alice\.ssh\id_ed25519.ppk</Keyfile>
          <LocalDir>C:\work\releases</LocalDir>
          <RemoteDir>1 0 3 var 3 www</RemoteDir>
          <Comments>Primary EU SFTP</Comments>
          <Name>EU SFTP</Name>
        </Server>
      </Folder>
      <Server>
        <Host>ftps.corp.example</Host>
        <Port>990</Port>
        <Protocol>3</Protocol>
        <User>backup</User>
        <Pass encoding="plain">PlainTextPass$2</Pass>
        <Logontype>1</Logontype>
        <Name>Backup FTPS</Name>
      </Server>
      <Server>
        <Host>vault.corp.example</Host>
        <Port>21</Port>
        <Protocol>4</Protocol>
        <User>admin</User>
        <Pass encoding="crypt" pubkey="{crypt_pubkey}">{crypt_body}</Pass>
        <Logontype>1</Logontype>
        <Name>Encrypted FTPES</Name>
      </Server>
    </Folder>
    <Server>
      <Host>s3.corp.example</Host>
      <Port>443</Port>
      <Protocol>6</Protocol>
      <User>AKIAEXAMPLE</User>
      <Logontype>2</Logontype>
      <Name>S3 Bucket</Name>
    </Server>
    <Server>
      <Host>dav.corp.example</Host>
      <Port>443</Port>
      <Protocol>7</Protocol>
      <User>webdav-user</User>
      <Pass>ImplicitPlain#4</Pass>
      <Logontype>1</Logontype>
      <Name>WebDAV Share</Name>
    </Server>
  </Servers>
</FileZilla3>"#
    );
    (xml, crypt_pubkey)
}

#[test]
fn sitemanager_recovers_folders_base64_plain_and_crypt_with_master_password() {
    let dir = tempdir().unwrap();
    let xml_path = dir.path().join("sitemanager.xml");
    let master = "FileZillaMaster#99";
    let (xml, crypt_pubkey) = build_sitemanager_xml(master);
    fs::write(&xml_path, xml).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r-sm-1",
            "config": { "filezillaMasterPassword": master }
        }),
        json!({
            "type": "input",
            "input_id": "in-sm-1",
            "staged_path": xml_path,
            "metadata": { "source_path": "C:/Users/alice/AppData/Roaming/FileZilla/sitemanager.xml" }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 5);

    // 0: nested folder + base64
    let a0 = &artifacts[0]["artifact"];
    assert_eq!(a0["type"], "remote.saved_session");
    assert_eq!(a0["category"], "remote-access");
    assert_eq!(a0["sensitivity"], "secret");
    assert_eq!(a0["attributes"]["client"], "FileZilla");
    assert_eq!(a0["attributes"]["source_kind"], "site_manager");
    assert_eq!(a0["attributes"]["name"], "EU SFTP");
    assert_eq!(a0["attributes"]["host"], "sftp.corp.example");
    assert_eq!(a0["attributes"]["port"], 22);
    assert_eq!(a0["attributes"]["protocol"], "SFTP");
    assert_eq!(a0["attributes"]["user"], "deploy");
    assert_eq!(a0["attributes"]["account"], "ops-acct");
    assert_eq!(a0["attributes"]["logon_type"], "normal");
    assert_eq!(
        a0["attributes"]["keyfile"],
        r"C:\Users\alice\.ssh\id_ed25519.ppk"
    );
    assert_eq!(a0["attributes"]["local_dir"], r"C:\work\releases");
    assert_eq!(a0["attributes"]["remote_dir"], "1 0 3 var 3 www");
    assert_eq!(a0["attributes"]["comments"], "Primary EU SFTP");
    assert_eq!(a0["attributes"]["folder_path"], "Production/EU-West");
    assert_eq!(a0["attributes"]["password"], "B64DeployPass!1");
    assert_eq!(a0["attributes"]["secret_fields"], json!(["password"]));
    assert_eq!(a0["attributes"]["decryption_state"], "decrypted");
    assert_eq!(a0["attributes"]["decryption_method"], "filezilla_base64");
    assert_eq!(a0["attributes"]["decryption_authenticated"], false);
    assert_eq!(
        a0["provenance"]["parser"],
        "org.martyrdom.remote.filezilla-recovery"
    );

    // 1: explicit plain
    let a1 = &artifacts[1]["artifact"];
    assert_eq!(a1["sensitivity"], "secret");
    assert_eq!(a1["attributes"]["protocol"], "FTPS");
    assert_eq!(a1["attributes"]["folder_path"], "Production");
    assert_eq!(a1["attributes"]["password"], "PlainTextPass$2");
    assert_eq!(a1["attributes"]["decryption_method"], "plaintext");

    // 2: encoding="crypt" decrypted with master password
    let a2 = &artifacts[2]["artifact"];
    assert_eq!(a2["sensitivity"], "secret");
    assert_eq!(a2["attributes"]["protocol"], "FTPES");
    assert_eq!(a2["attributes"]["pubkey"], crypt_pubkey);
    assert_eq!(a2["attributes"]["password"], "CryptVaultPass#3");
    assert_eq!(a2["attributes"]["secret_fields"], json!(["password"]));
    assert_eq!(a2["attributes"]["decryption_state"], "decrypted");
    assert_eq!(
        a2["attributes"]["decryption_method"],
        "filezilla_x25519_aes256_gcm"
    );
    assert_eq!(a2["attributes"]["decryption_authenticated"], true);

    // 3: no password (S3)
    let a3 = &artifacts[3]["artifact"];
    assert_eq!(a3["sensitivity"], "private");
    assert_eq!(a3["attributes"]["protocol"], "S3");
    assert_eq!(a3["attributes"]["folder_path"], Value::Null);
    assert_eq!(a3["attributes"]["decryption_state"], "no_password");
    assert!(a3["attributes"].get("password").is_none());
    assert!(a3["attributes"].get("secret_fields").is_none());

    // 4: absent encoding attribute -> plaintext (WebDAV)
    let a4 = &artifacts[4]["artifact"];
    assert_eq!(a4["sensitivity"], "secret");
    assert_eq!(a4["attributes"]["protocol"], "WebDAV");
    assert_eq!(a4["attributes"]["password"], "ImplicitPlain#4");
    assert_eq!(a4["attributes"]["decryption_method"], "plaintext");

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 5);
    assert_eq!(complete["stats"]["recovered"], 4);
    assert_eq!(complete["stats"]["warnings"], 0);
}

#[test]
fn sitemanager_crypt_missing_and_wrong_master_password() {
    let dir = tempdir().unwrap();
    let xml_path = dir.path().join("sitemanager.xml");
    let (xml, crypt_pubkey) = build_sitemanager_xml("CorrectMaster#1");
    fs::write(&xml_path, xml).unwrap();

    // Missing master password -> secret_required + pubkey, no password.
    let (frames_missing, stdout_missing, stderr_missing) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-miss","config":{}}),
        json!({
            "type":"input",
            "input_id":"in-miss",
            "staged_path":xml_path,
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/sitemanager.xml"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr_missing.is_empty());
    assert!(!stdout_missing.contains("CryptVaultPass#3"));
    let artifacts_missing: Vec<&Value> = frames_missing
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    let crypt_missing = &artifacts_missing[2]["artifact"];
    assert_eq!(crypt_missing["sensitivity"], "private");
    assert_eq!(crypt_missing["attributes"]["host"], "vault.corp.example");
    assert_eq!(crypt_missing["attributes"]["pubkey"], crypt_pubkey);
    assert_eq!(
        crypt_missing["attributes"]["decryption_state"],
        "secret_required"
    );
    assert!(crypt_missing["attributes"].get("password").is_none());
    assert!(crypt_missing["attributes"].get("secret_fields").is_none());

    // Wrong master password -> decryption_failed + secret non-reflection.
    let wrong_sentinel = "WRONG-MASTER-SENTINEL-DO-NOT-ECHO";
    let (frames_wrong, stdout_wrong, stderr_wrong) = run_worker(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"r-wrong",
            "config":{"filezillaMasterPassword": wrong_sentinel}
        }),
        json!({
            "type":"input",
            "input_id":"in-wrong",
            "staged_path":xml_path,
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/sitemanager.xml"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr_wrong.is_empty());
    assert!(!stdout_wrong.contains(wrong_sentinel));
    assert!(!stdout_wrong.contains("CryptVaultPass#3"));
    let artifacts_wrong: Vec<&Value> = frames_wrong
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    let crypt_wrong = &artifacts_wrong[2]["artifact"];
    assert_eq!(crypt_wrong["sensitivity"], "private");
    assert_eq!(crypt_wrong["attributes"]["pubkey"], crypt_pubkey);
    assert_eq!(
        crypt_wrong["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert!(crypt_wrong["attributes"].get("password").is_none());
    let complete = frames_wrong.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["warnings"], 1);
}

#[test]
fn recentservers_and_filezilla_xml_lastserver_with_encryptor() {
    let dir = tempdir().unwrap();

    // recentservers.xml
    let recent_path = dir.path().join("recentservers.xml");
    let recent_pw = BASE64.encode("RecentFtpPass!");
    fs::write(
        &recent_path,
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="linux">
  <RecentServers>
    <Server>
      <Host>ftp.archive.example</Host>
      <Port>21</Port>
      <Protocol>0</Protocol>
      <User>mirror</User>
      <Pass encoding="base64">{recent_pw}</Pass>
      <Logontype>1</Logontype>
    </Server>
  </RecentServers>
</FileZilla3>"#
        ),
    )
    .unwrap();

    // filezilla.xml with Master password encryptor and LastServer
    let master = "LastServerMaster!7";
    let master_salt = [0x77u8; 32];
    let (encryptor_b64, pass_blob) = encrypt_crypt_password_for_test(
        b"LastConnSecret#8",
        master,
        Some(master_salt),
        [0x31u8; 32],
        [0x88u8; 32],
        false,
    );
    let fz_path = dir.path().join("filezilla.xml");
    fs::write(
        &fz_path,
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="linux">
  <Settings>
    <Setting name="Master password encryptor">{encryptor_b64}</Setting>
    <LastServer>
      <Host>last.corp.example</Host>
      <Port>22</Port>
      <Protocol>1</Protocol>
      <User>ops</User>
      <Pass encoding="crypt">{pass_blob}</Pass>
      <Logontype>1</Logontype>
    </LastServer>
  </Settings>
</FileZilla3>"#
        ),
    )
    .unwrap();

    // filezilla.xml without LastServer (empty settings)
    let fz_empty_path = dir.path().join("filezilla_empty.xml");
    fs::write(
        &fz_empty_path,
        r#"<?xml version="1.0" encoding="UTF-8"?><FileZilla3 version="3.67.1"><Settings><Setting name="Kiosk mode">0</Setting></Settings></FileZilla3>"#,
    )
    .unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"r-rfz",
            "config":{"filezillaMasterPassword": master}
        }),
        json!({
            "type":"input",
            "input_id":"in-recent",
            "staged_path":recent_path,
            "metadata":{"source_path":"/home/alice/.config/filezilla/recentservers.xml"}
        }),
        json!({
            "type":"input",
            "input_id":"in-fz",
            "staged_path":fz_path,
            "metadata":{"source_path":"/home/alice/.config/filezilla/filezilla.xml"}
        }),
        json!({
            "type":"input",
            "input_id":"in-fz-empty",
            "staged_path":fz_empty_path,
            "metadata":{"source_path":"/home/alice/.config/filezilla/filezilla.xml"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    let r0 = &artifacts[0]["artifact"];
    assert_eq!(r0["attributes"]["source_kind"], "recent_server");
    assert_eq!(r0["attributes"]["protocol"], "FTP");
    assert_eq!(r0["attributes"]["password"], "RecentFtpPass!");
    assert_eq!(r0["attributes"]["decryption_method"], "filezilla_base64");

    let r1 = &artifacts[1]["artifact"];
    assert_eq!(r1["attributes"]["source_kind"], "last_server");
    assert_eq!(r1["attributes"]["host"], "last.corp.example");
    assert_eq!(r1["attributes"]["protocol"], "SFTP");
    assert_eq!(r1["attributes"]["password"], "LastConnSecret#8");
    assert_eq!(
        r1["attributes"]["decryption_method"],
        "filezilla_x25519_aes256_gcm"
    );
    assert_eq!(r1["attributes"]["decryption_authenticated"], true);
}

fn create_synthetic_queue_db(path: &Path, wal_mode: bool) {
    let conn = Connection::open(path).unwrap();
    if wal_mode {
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        // Prevent automatic checkpointing on close so uncheckpointed frames remain in -wal.
        conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    }
    conn.execute_batch(
        "CREATE TABLE servers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host TEXT NOT NULL,
            port INTEGER,
            user TEXT,
            password TEXT,
            protocol INTEGER,
            transfer_mode TEXT
        );
        CREATE TABLE local_paths (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL
        );
        CREATE TABLE remote_paths (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL
        );
        CREATE TABLE files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server INTEGER NOT NULL,
            source_file TEXT NOT NULL,
            target_file TEXT,
            local_path INTEGER NOT NULL,
            remote_path INTEGER NOT NULL,
            download INTEGER NOT NULL,
            size INTEGER,
            priority INTEGER,
            ascii_file INTEGER
        );
        INSERT INTO servers (id, host, port, user, password, protocol, transfer_mode)
            VALUES (1, 'sftp.exfil.example', 22, 'alice', 'DO_NOT_LEAK_QUEUE_PW', 1, 'default');
        INSERT INTO servers (id, host, port, user, password, protocol, transfer_mode)
            VALUES (2, 'ftp.drop.example', 21, 'bob', NULL, 0, 'passive');
        INSERT INTO local_paths (id, path) VALUES (1, 'C:\\Users\\alice\\Documents');
        INSERT INTO local_paths (id, path) VALUES (2, '/tmp/downloads');
        INSERT INTO remote_paths (id, path) VALUES (1, '1 0 3 var 3 www 7 uploads');
        INSERT INTO remote_paths (id, path) VALUES (2, '/pub/releases');
        INSERT INTO files (server, source_file, target_file, local_path, remote_path, download, size, priority, ascii_file)
            VALUES (1, 'financials.xlsx', 'q4_financials.xlsx', 1, 1, 0, 1048576, 3, 0);
        INSERT INTO files (server, source_file, target_file, local_path, remote_path, download, size, priority, ascii_file)
            VALUES (2, 'README.txt', NULL, 2, 2, 1, 4096, 2, 1);",
    )
    .unwrap();

    if wal_mode {
        // Keep connection open while copying out the uncheckpointed db + wal below if needed,
        // or insert an extra row and leak/checkpoint manually.
        conn.execute(
            "INSERT INTO files (server, source_file, target_file, local_path, remote_path, download, size, priority, ascii_file)
             VALUES (1, 'wal_staged.bin', NULL, 1, 1, 0, -1, 4, 0)",
            [],
        )
        .unwrap();
        // Copy out before close so close() does not checkpoint the WAL away.
        let stage_dir = path.parent().unwrap().join("wal_snapshot");
        fs::create_dir_all(&stage_dir).unwrap();
        fs::copy(path, stage_dir.join("queue.sqlite3")).unwrap();
        let wal_src = path.with_file_name(format!(
            "{}-wal",
            path.file_name().unwrap().to_str().unwrap()
        ));
        fs::copy(&wal_src, stage_dir.join("queue.sqlite3-wal")).unwrap();
    }
}

#[test]
fn queue_sqlite_parses_uploads_downloads_and_wal_companions() {
    let dir = tempdir().unwrap();

    // 1. Standard rollback-journal queue.sqlite3
    let db_path = dir.path().join("queue.sqlite3");
    create_synthetic_queue_db(&db_path, false);

    let (frames, stdout, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-q1","config":{}}),
        json!({
            "type":"input",
            "input_id":"in-q1",
            "staged_path":db_path,
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/queue.sqlite3"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    // Queue transfer artifacts are sensitivity=private and must never leak servers.password.
    assert!(!stdout.contains("DO_NOT_LEAK_QUEUE_PW"));

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    let upload = &artifacts[0]["artifact"];
    assert_eq!(upload["type"], "remote.file_transfer");
    assert_eq!(upload["category"], "remote-access");
    assert_eq!(upload["sensitivity"], "private");
    assert_eq!(upload["attributes"]["client"], "FileZilla");
    assert_eq!(upload["attributes"]["host"], "sftp.exfil.example");
    assert_eq!(upload["attributes"]["port"], 22);
    assert_eq!(upload["attributes"]["protocol"], "SFTP");
    assert_eq!(upload["attributes"]["user"], "alice");
    assert_eq!(upload["attributes"]["direction"], "upload");
    assert_eq!(
        upload["attributes"]["local_file"],
        r"C:\Users\alice\Documents\financials.xlsx"
    );
    assert_eq!(upload["attributes"]["remote_file"], "q4_financials.xlsx");
    assert_eq!(upload["attributes"]["remote_path"], "/var/www/uploads");
    assert_eq!(upload["attributes"]["size"], 1_048_576);
    assert_eq!(upload["attributes"]["priority"], "high");
    assert_eq!(upload["attributes"]["transfer_mode"], "binary");

    let download = &artifacts[1]["artifact"];
    assert_eq!(download["attributes"]["direction"], "download");
    assert_eq!(download["attributes"]["protocol"], "FTP");
    assert_eq!(download["attributes"]["local_file"], "/tmp/downloads/README.txt");
    assert_eq!(download["attributes"]["remote_file"], "README.txt");
    assert_eq!(download["attributes"]["remote_path"], "/pub/releases");
    assert_eq!(download["attributes"]["size"], 4096);
    assert_eq!(download["attributes"]["priority"], "normal");
    assert_eq!(download["attributes"]["transfer_mode"], "ascii");

    // 2. WAL-mode queue.sqlite3 with explicit -wal companion (and no -shm).
    let wal_live = dir.path().join("live_wal.sqlite3");
    create_synthetic_queue_db(&wal_live, true);
    let snap_db = dir.path().join("wal_snapshot").join("queue.sqlite3");
    let snap_wal = dir.path().join("wal_snapshot").join("queue.sqlite3-wal");
    let before_db = fs::read(&snap_db).unwrap();
    let before_wal = fs::read(&snap_wal).unwrap();

    let (wal_frames, _, wal_stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-q2","config":{}}),
        json!({
            "type":"input",
            "input_id":"in-q2",
            "staged_path":snap_db,
            "companions":[snap_wal],
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/queue.sqlite3"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(wal_stderr.is_empty());
    let wal_artifacts: Vec<&Value> = wal_frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(wal_artifacts.len(), 3);
    assert_eq!(
        wal_artifacts[2]["artifact"]["attributes"]["remote_file"],
        "wal_staged.bin"
    );
    assert_eq!(wal_artifacts[2]["artifact"]["attributes"]["size"], Value::Null);
    assert_eq!(wal_artifacts[2]["artifact"]["attributes"]["priority"], "highest");

    // Verify original staged files were NOT modified.
    assert_eq!(fs::read(&snap_db).unwrap(), before_db);
    assert_eq!(fs::read(&snap_wal).unwrap(), before_wal);
    assert!(!snap_db.with_file_name("queue.sqlite3-shm").exists());
}

#[test]
fn rejects_dtd_symlinks_oversized_and_bad_protocol_without_leaking_secrets() {
    let dir = tempdir().unwrap();

    // 1. DTD / XXE rejection
    let dtd_path = dir.path().join("sitemanager.xml");
    fs::write(
        &dtd_path,
        r#"<?xml version="1.0"?>
<!DOCTYPE FileZilla3 [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<FileZilla3><Servers><Server><Host>&xxe;</Host></Server></Servers></FileZilla3>"#,
    )
    .unwrap();

    let sentinel = "SECRET-PASSWORD-MUST-NOT-REFLECT";
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"r-dtd",
            "config":{"filezillaMasterPassword": sentinel}
        }),
        json!({
            "type":"input",
            "input_id":"in-dtd",
            "staged_path":dtd_path,
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/sitemanager.xml"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(sentinel));
    let err_frame = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err_frame["code"], "MALFORMED_FILEZILLA_XML");

    // 2. Symlink rejection
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_xml = dir.path().join("real.xml");
        fs::write(&real_xml, "<FileZilla3><Servers/></FileZilla3>").unwrap();
        let link_xml = dir.path().join("link_sitemanager.xml");
        symlink(&real_xml, &link_xml).unwrap();

        let (sym_frames, _, _) = run_worker(&[
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-sym","config":{}}),
            json!({
                "type":"input",
                "input_id":"in-sym",
                "staged_path":link_xml,
                "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/sitemanager.xml"}
            }),
            json!({"type":"finish"}),
        ]);
        let sym_err = sym_frames.iter().find(|f| f["type"] == "error").unwrap();
        assert_eq!(sym_err["code"], "INPUT_LIMIT");
    }

    // 3. Invalid config secret non-reflection & unsupported protocol & input before start
    let bad_sentinel = "BAD-CFG-SECRET-SENTINEL";
    let (proto_frames, proto_stdout, proto_stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v99","run_id":"r-bad","config":{}}),
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"r-badcfg",
            "config":{"filezillaMasterPassword": format!("{bad_sentinel}\0")}
        }),
        json!({
            "type":"input",
            "input_id":"in-nostart",
            "staged_path":dtd_path,
            "metadata":{}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(proto_stderr.is_empty());
    assert!(!proto_stdout.contains(bad_sentinel));
    let codes: Vec<&str> = proto_frames
        .iter()
        .filter(|f| f["type"] == "error")
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert_eq!(codes, vec!["PROTOCOL_ERROR", "INVALID_CONFIG", "INVALID_CONFIG"]);
    // 4. Oversized XML rejection via maxXmlBytes
    let big_xml = dir.path().join("big_sitemanager.xml");
    fs::write(&big_xml, format!("<FileZilla3><!--{}--></FileZilla3>", "A".repeat(2048))).unwrap();
    let (over_frames, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-over","config":{"maxXmlBytes":512}}),
        json!({
            "type":"input",
            "input_id":"in-over",
            "staged_path":big_xml,
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/sitemanager.xml"}
        }),
        json!({"type":"finish"}),
    ]);
    let over_err = over_frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(over_err["code"], "INPUT_LIMIT");

    // 5. Queue row cap truncation warning
    let q_path = dir.path().join("bounded_queue.sqlite3");
    create_synthetic_queue_db(&q_path, false);
    let (q_frames, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-qcap","config":{"maxQueueRows":1}}),
        json!({
            "type":"input",
            "input_id":"in-qcap",
            "staged_path":q_path,
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/queue.sqlite3"}
        }),
        json!({"type":"finish"}),
    ]);
    let q_artifacts: Vec<&Value> = q_frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(q_artifacts.len(), 1);
    let q_complete = q_frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(q_complete["stats"]["warnings"], 1);
}

#[test]
fn cancellation_stops_processing_cleanly() {
    let dir = tempdir().unwrap();
    let xml_path = dir.path().join("sitemanager.xml");
    fs::write(
        &xml_path,
        r#"<FileZilla3><Servers><Server><Host>a.example</Host></Server></Servers></FileZilla3>"#,
    )
    .unwrap();

    // Library-level cancellation
    let cancelled = Arc::new(AtomicBool::new(true));
    let config = RecoveryConfig::from_json(&json!({})).unwrap();
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        Value::String("C:/Users/alice/AppData/Roaming/FileZilla/sitemanager.xml".into()),
    );
    let input = InputMessage {
        input_id: "in-cancel".into(),
        object_id: None,
        staged_path: xml_path.clone(),
        companions: Vec::new(),
        metadata,
    };
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &config, cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());

    // Worker JSONL cancel frame
    let (frames, _, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-c","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"in-c",
            "staged_path":xml_path,
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/FileZilla/sitemanager.xml"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    let err_frame = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err_frame["code"], "CANCELLED");
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
}

#[test]
fn manifest_declares_expected_contract() {
    let raw = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/technique.json")).unwrap();
    let manifest: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.remote.filezilla-recovery");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"],
        json!(["remote.saved_session", "remote.file_transfer"])
    );
    assert_eq!(manifest["selectors"].as_array().unwrap().len(), 8);
}
