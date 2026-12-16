use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

use aes::{Aes128, Aes256};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use cbc::cipher::{
    BlockDecryptMut, BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rusqlite::Connection;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-electron-chat-secrets"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            serde_json::to_writer(&mut *stdin, message).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn default_off_protocol_recovers_plaintext_discord_cookie_only_from_atomic_group() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("Cookies");
    let connection = Connection::open(&db).unwrap();
    connection.execute_batch("CREATE TABLE meta(key TEXT,value INTEGER); INSERT INTO meta VALUES('version',23); CREATE TABLE cookies(host_key TEXT,name TEXT,path TEXT,creation_utc INTEGER,expires_utc INTEGER,value TEXT,encrypted_value BLOB,is_secure INTEGER); INSERT INTO cookies VALUES('.discord.com','session','/',1,2,'protocol-cookie-sentinel',x'',1);").unwrap();
    drop(connection);
    let local = dir.path().join("Local State");
    fs::write(&local, b"{}").unwrap();
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cookie","config":{}}),
        json!({"type":"input","input_id":"cookie","staged_path":db,"companions":[local],"metadata":{"basename":"Cookies","source_path":"/home/a/.config/discord/Cookies"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(output[0]["type"], "ready");
    let artifact = &output
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap()["artifact"];
    assert_eq!(artifact["type"], "web.cookie");
    assert_eq!(artifact["attributes"]["secret_fields"], json!(["value"]));
    assert_eq!(artifact["sensitivity"], "secret");
    assert_eq!(artifact["attributes"]["value"], "protocol-cookie-sentinel");
    assert!(
        !artifact["provenance"]
            .to_string()
            .contains("protocol-cookie-sentinel")
    );
    assert!(
        output
            .iter()
            .filter(|frame| frame["type"] == "warning")
            .all(|frame| !frame.to_string().contains("protocol-cookie-sentinel"))
    );
}

#[test]
fn direct_protocol_rejects_missing_and_cross_directory_companions() {
    let primary_dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let db = primary_dir.path().join("Cookies");
    fs::write(&db, b"not sqlite").unwrap();
    let local = other.path().join("Local State");
    fs::write(&local, b"{}").unwrap();
    let missing = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"missing","config":{}}),
        json!({"type":"input","input_id":"x","staged_path":db,"metadata":{"source_path":"/home/a/.config/discord/Cookies"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        missing
            .iter()
            .any(|frame| frame["code"] == "UNSAFE_COMPANIONS")
    );
    let db = primary_dir.path().join("Cookies");
    let crossed = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cross","config":{}}),
        json!({"type":"input","input_id":"x","staged_path":db,"companions":[local],"metadata":{"source_path":"/home/a/.config/discord/Cookies"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        crossed
            .iter()
            .any(|frame| frame["code"] == "UNSAFE_COMPANIONS")
    );
}

#[test]
fn discord_leveldb_marker_decrypts_to_one_strict_app_credential() {
    let dir = tempfile::tempdir().unwrap();
    let current = dir.path().join("CURRENT");
    let manifest = dir.path().join("MANIFEST-000001");
    let log = dir.path().join("000003.log");
    let local = dir.path().join("Local State");
    fs::write(&current, b"MANIFEST-000001\n").unwrap();
    fs::write(&manifest, b"").unwrap();
    fs::write(&local, b"{}").unwrap();
    let key = [0x31_u8; 32];
    let nonce = [0x22_u8; 12];
    let token = b"synthetic.discord.protocol.token.value";
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let mut envelope = b"v10".to_vec();
    envelope.extend(nonce);
    envelope.extend(
        cipher
            .encrypt(Nonce::from_slice(&nonce), token.as_slice())
            .unwrap(),
    );
    let value = [
        b"prefix dQw4w9WgXcQ:".as_slice(),
        STANDARD.encode(envelope).as_bytes(),
        b"\"",
    ]
    .concat();
    fs::write(&log, leveldb_log_record(b"discord-token", &value)).unwrap();
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"discord","config":{"electronDecryptSecrets":true,"electronPlatform":"linux","electronMasterKeyHex":hex::encode(key)}}),
        json!({"type":"input","input_id":"leveldb","staged_path":current,"companions":[local,manifest,log],"metadata":{"basename":"CURRENT","source_path":"/home/a/.config/discord/Local Storage/leveldb/CURRENT"}}),
        json!({"type":"finish"}),
    ]);
    let artifacts = output
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 1, "{output:?}");
    let artifact = &artifacts[0]["artifact"];
    assert_eq!(artifact["type"], "app.credential");
    assert_eq!(artifact["attributes"]["state"], "recovered");
    assert_eq!(artifact["attributes"]["secret_fields"], json!(["value"]));
    assert_eq!(
        artifact["attributes"]["value"],
        String::from_utf8_lossy(token).as_ref()
    );
    let mut redacted = artifact.clone();
    redacted["attributes"]
        .as_object_mut()
        .unwrap()
        .remove("value");
    assert!(!redacted.to_string().contains("synthetic.discord.protocol"));
}

#[test]
fn signal_sqlcipher_database_is_exported_as_a_valid_decrypted_copy() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let local = dir.path().join("Local State");
    let database = dir.path().join("db.sqlite");
    let derived = dir.path().join("derived");
    fs::create_dir(&derived).unwrap();
    fs::write(&local, b"{}").unwrap();
    let key = [0x4d_u8; 32];
    fs::write(
        &config,
        serde_json::to_vec(&json!({"key":hex::encode(key)})).unwrap(),
    )
    .unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch(&format!("PRAGMA cipher_log_level=NONE; PRAGMA cipher_log_source=NONE; PRAGMA key=\"x'{}'\"; PRAGMA cipher_compatibility=4; CREATE TABLE conversations(id TEXT,json TEXT); INSERT INTO conversations VALUES('c1','{{}}'); CREATE TABLE messages(id TEXT,conversationId TEXT,sent_at INTEGER,received_at INTEGER,type TEXT,body TEXT,json TEXT); INSERT INTO messages VALUES('m1','c1',1,2,'incoming','protocol-signal-body','{{}}');",hex::encode(key))).unwrap();
    drop(connection);
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"signal","config":{"electronDecryptSecrets":true,"outputDirectory":derived}}),
        json!({"type":"input","input_id":"signal","staged_path":config,"companions":[local,database],"metadata":{"source_path":"/home/a/.config/Signal/config.json"}}),
        json!({"type":"finish"}),
    ]);
    let file_artifact = output
        .iter()
        .find(|frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "file.decrypted")
        .unwrap_or_else(|| panic!("missing decrypted artifact: {output:?}"));
    assert_eq!(file_artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        file_artifact["artifact"]["attributes"]["validation"],
        "sqlcipher_key_and_plaintext_quick_check"
    );
    let claim = output
        .iter()
        .find(|frame| frame["type"] == "derived_file")
        .unwrap();
    assert_eq!(claim["relationship"], "decrypted_copy");
    assert_eq!(claim["name"], "db.sqlite");
    assert_eq!(claim["sha256"].as_str().unwrap().len(), 64);
    let plaintext = claim["path"].as_str().unwrap();
    assert!(
        fs::read(plaintext)
            .unwrap()
            .starts_with(b"SQLite format 3\0")
    );
    let plain = Connection::open(plaintext).unwrap();
    assert_eq!(
        plain
            .query_row("SELECT body FROM messages WHERE id='m1'", [], |row| row
                .get::<_, String>(
                0
            ))
            .unwrap(),
        "protocol-signal-body"
    );
    let mut non_secret = output.clone();
    for frame in &mut non_secret {
        if frame["type"] == "artifact" && frame["artifact"]["type"] == "app.credential" {
            frame["artifact"]["attributes"]
                .as_object_mut()
                .unwrap()
                .remove("value");
        }
    }
    assert!(
        !serde_json::to_string(&non_secret)
            .unwrap()
            .contains(&hex::encode(key))
    );
}

const SIGNAL_FIXTURE_KEY: [u8; 32] = [0x4d; 32];
const SIGNAL_FIXTURE_PROFILE_KEY: [u8; 32] = [0x31; 32];
const SIGNAL_FIXTURE_NONCE: [u8; 12] = [0x22; 12];
const SIGNAL_FIXTURE_SALT: [u8; 16] = [0x53; 16];
const SIGNAL_FIXTURE_MESSAGE: &str = "martyrdom-signal-e2e-message";

fn zero_sqlite_btree_free_space(page: &mut [u8], page_index: usize) {
    let header = if page_index == 0 { 100 } else { 0 };
    if page.len() < header + 12 {
        return;
    }
    let header_size = match page[header] {
        0x02 | 0x05 => 12,
        0x0a | 0x0d => 8,
        _ => return,
    };
    let cells = usize::from(u16::from_be_bytes([page[header + 3], page[header + 4]]));
    let cell_start = usize::from(u16::from_be_bytes([page[header + 5], page[header + 6]]));
    let pointer_end = header + header_size + cells.saturating_mul(2);
    if pointer_end <= cell_start && cell_start <= page.len() {
        page[pointer_end..cell_start].fill(0);
    }
    let mut freeblock = usize::from(u16::from_be_bytes([page[header + 1], page[header + 2]]));
    let mut visited = 0;
    while freeblock != 0 && freeblock + 4 <= page.len() && visited < page.len() / 4 {
        let next = usize::from(u16::from_be_bytes([page[freeblock], page[freeblock + 1]]));
        let size = usize::from(u16::from_be_bytes([
            page[freeblock + 2],
            page[freeblock + 3],
        ]));
        if size < 4 || freeblock + size > page.len() {
            break;
        }
        page[freeblock + 4..freeblock + size].fill(0);
        freeblock = next;
        visited += 1;
    }
}

fn normalize_sqlcipher_v4(path: &std::path::Path, key: &[u8; 32]) {
    const PAGE_SIZE: usize = 4096;
    const RESERVE: usize = 80;
    const IV_SIZE: usize = 16;
    const HMAC_SIZE: usize = 64;

    let mut bytes = fs::read(path).unwrap();
    assert_eq!(bytes.len() % PAGE_SIZE, 0);
    let mut hmac_salt = SIGNAL_FIXTURE_SALT;
    for byte in &mut hmac_salt {
        *byte ^= 0x3a;
    }
    let mut hmac_key = [0_u8; 32];
    pbkdf2_hmac::<Sha512>(key, &hmac_salt, 2, &mut hmac_key);

    for (page_index, page) in bytes.chunks_exact_mut(PAGE_SIZE).enumerate() {
        let payload_start = if page_index == 0 { 16 } else { 0 };
        let reserve_start = PAGE_SIZE - RESERVE;
        let iv_start = reserve_start;
        let hmac_start = iv_start + IV_SIZE;
        let old_iv: [u8; IV_SIZE] = page[iv_start..hmac_start].try_into().unwrap();
        let mut plaintext = cbc::Decryptor::<Aes256>::new_from_slices(key, &old_iv)
            .unwrap()
            .decrypt_padded_vec_mut::<NoPadding>(&page[payload_start..reserve_start])
            .unwrap();
        if page_index == 0 {
            let mut full_page = vec![0_u8; reserve_start];
            full_page[16..].copy_from_slice(&plaintext);
            full_page[24..28].copy_from_slice(&1_u32.to_be_bytes());
            full_page[92..96].copy_from_slice(&1_u32.to_be_bytes());
            zero_sqlite_btree_free_space(&mut full_page, page_index);
            plaintext.copy_from_slice(&full_page[16..]);
        } else {
            zero_sqlite_btree_free_space(&mut plaintext, page_index);
        }
        let digest = Sha256::digest(format!("martyrdom-signal-page-{page_index}").as_bytes());
        let new_iv: [u8; IV_SIZE] = digest[..IV_SIZE].try_into().unwrap();
        let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(key, &new_iv)
            .unwrap()
            .encrypt_padded_vec_mut::<NoPadding>(&plaintext);
        page[payload_start..reserve_start].copy_from_slice(&ciphertext);
        page[iv_start..hmac_start].copy_from_slice(&new_iv);
        if page_index == 0 {
            page[..16].copy_from_slice(&SIGNAL_FIXTURE_SALT);
        }
        let page_number = u32::try_from(page_index + 1).unwrap().to_le_bytes();
        let mut authenticator = <Hmac<Sha512> as Mac>::new_from_slice(&hmac_key).unwrap();
        authenticator.update(&page[payload_start..hmac_start]);
        authenticator.update(&page_number);
        page[hmac_start..hmac_start + HMAC_SIZE]
            .copy_from_slice(&authenticator.finalize().into_bytes());
    }
    fs::write(path, bytes).unwrap();
}

fn build_signal_sqlcipher_fixture(root: &std::path::Path) {
    let profile = root.join("Users/Alice/AppData/Roaming/Signal");
    let sql = profile.join("sql");
    fs::create_dir_all(&sql).unwrap();
    fs::write(profile.join("Local State"), b"{}\n").unwrap();
    let cipher = Aes256Gcm::new_from_slice(&SIGNAL_FIXTURE_PROFILE_KEY).unwrap();
    let mut encrypted_key = b"v10".to_vec();
    encrypted_key.extend(SIGNAL_FIXTURE_NONCE);
    encrypted_key.extend(
        cipher
            .encrypt(
                Nonce::from_slice(&SIGNAL_FIXTURE_NONCE),
                SIGNAL_FIXTURE_KEY.as_slice(),
            )
            .unwrap(),
    );
    fs::write(
        profile.join("config.json"),
        format!(
            "{{\"encryptedKey\":\"{}\"}}\n",
            STANDARD.encode(encrypted_key)
        ),
    )
    .unwrap();
    let database = sql.join("db.sqlite");
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(&format!(
            "PRAGMA cipher_log_level=NONE; PRAGMA cipher_log_source=NONE; PRAGMA key=\"x'{}'\"; PRAGMA cipher_compatibility=4; PRAGMA journal_mode=DELETE; CREATE TABLE conversations(id TEXT PRIMARY KEY,json TEXT NOT NULL); INSERT INTO conversations VALUES('conversation-e2e','{{}}'); CREATE TABLE messages(id TEXT PRIMARY KEY,conversationId TEXT NOT NULL,sent_at INTEGER,received_at INTEGER,type TEXT,body TEXT,json TEXT NOT NULL); INSERT INTO messages VALUES('message-e2e','conversation-e2e',1700000000000,1700000001000,'incoming','{}','{{}}');",
            hex::encode(SIGNAL_FIXTURE_KEY),
            SIGNAL_FIXTURE_MESSAGE,
        ))
        .unwrap();
    drop(connection);
    normalize_sqlcipher_v4(&database, &SIGNAL_FIXTURE_KEY);

    let verified = Connection::open(&database).unwrap();
    verified
        .execute_batch(&format!(
            "PRAGMA cipher_log_level=NONE; PRAGMA cipher_log_source=NONE; PRAGMA key=\"x'{}{}'\"; PRAGMA cipher_compatibility=4;",
            hex::encode(SIGNAL_FIXTURE_KEY),
            hex::encode(SIGNAL_FIXTURE_SALT),
        ))
        .unwrap();
    assert_eq!(
        verified
            .query_row(
                "SELECT body FROM messages WHERE id='message-e2e'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        SIGNAL_FIXTURE_MESSAGE
    );
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_signal_sqlcipher_fixture() {
    let destination = std::env::var_os("MARTYRDOM_EXPORT_SIGNAL_SQLCIPHER_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_SIGNAL_SQLCIPHER_FIXTURE to the destination directory");
    let destination = std::path::PathBuf::from(destination);
    if destination.exists() {
        fs::remove_dir_all(&destination).unwrap();
    }
    build_signal_sqlcipher_fixture(&destination);
}

#[test]
fn manifest_selects_only_atomic_primaries_and_excludes_native_zoom_database() {
    let manifest: Value = serde_json::from_slice(
        &fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.chat.electron-secrets");
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(selectors.iter().any(|value| value["basename"] == "CURRENT"));
    assert!(
        selectors
            .iter()
            .any(|value| value["basename"] == "config.json")
    );
    assert!(!selectors.iter().any(|value| {
        value["extension"] == "encks.db"
            || value["basename"]
                .as_str()
                .is_some_and(|name| name.ends_with(".encks.db"))
    }));
    assert_eq!(
        manifest["outputs"],
        json!([
            "web.cookie",
            "web.login",
            "app.credential",
            "file.decrypted"
        ])
    );
    assert_eq!(manifest["network"], false);
}

const DPAPI_GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const DPAPI_PREKEY: [u8; 20] = [0x42; 20];
const DPAPI_MASTER_KEY: [u8; 64] = [
    0x98, 0x28, 0xd9, 0x87, 0x37, 0x35, 0x43, 0x9e, 0x82, 0x3d, 0xbd, 0x21, 0x62, 0x05, 0xff, 0x88,
    0x26, 0x6d, 0x28, 0xad, 0x68, 0x5a, 0x41, 0x39, 0x70, 0xc6, 0x40, 0xd5, 0xee, 0x94, 0x31, 0x54,
    0xbb, 0xad, 0xe3, 0x1f, 0xad, 0xa6, 0x73, 0xd5, 0x42, 0xc7, 0x2d, 0x70, 0x7a, 0x16, 0x3b, 0xb3,
    0xd1, 0xbc, 0xeb, 0x0c, 0x50, 0x46, 0x5b, 0x35, 0x9a, 0xe0, 0x69, 0x98, 0x48, 0x1b, 0x0c, 0xe3,
];
const LOCAL_STATE_B64: &str = "RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6wEAAAAz8Z9e40C+SoouK05ivQzGAAAAAAIAAAAAABBmAAAAAQAAIAAAAAARIjNEVWZ3iJmqu8zd7v8AESIzRFVmd4iZqrvM3e7/AAAAAA6AAAAAAgAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAA+t/5261X1EPXoNd8+fv91ognzpGyym/1M78vdGfOMphl2Zzre4QfJx4U0fUIzjosQAAAAP5yd3Yln699MQCEn7TqSfxp/Ba+vR7Ji1pSJ7TPr7zimD/5Slev0vK6H5r6Mq46ohSMEPLzAWzKvD5xxvJt1sA=";

fn synthetic_masterkey() -> Vec<u8> {
    let salt = [0x31; 16];
    let hmac_salt = [0x57; 16];
    let mut first = <Hmac<Sha512> as Mac>::new_from_slice(&DPAPI_PREKEY).unwrap();
    first.update(&hmac_salt);
    let first = first.finalize().into_bytes();
    let mut verifier = <Hmac<Sha512> as Mac>::new_from_slice(&first).unwrap();
    verifier.update(&DPAPI_MASTER_KEY);
    let stored = verifier.finalize().into_bytes();
    let mut clear = Vec::with_capacity(144);
    clear.extend(hmac_salt);
    clear.extend(stored);
    clear.extend(DPAPI_MASTER_KEY);
    let mut derived = [0_u8; 48];
    pbkdf2_hmac::<Sha512>(&DPAPI_PREKEY, &salt, 8_000, &mut derived);
    let encrypted = cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..])
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&clear);
    let mut subfield = Vec::new();
    subfield.extend(2_u32.to_le_bytes());
    subfield.extend(salt);
    subfield.extend(8_000_u32.to_le_bytes());
    subfield.extend(0x800e_u32.to_le_bytes());
    subfield.extend(0x6610_u32.to_le_bytes());
    subfield.extend(encrypted);
    let mut file = vec![0_u8; 128];
    file[..4].copy_from_slice(&2_u32.to_le_bytes());
    let guid = DPAPI_GUID
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    file[12..12 + guid.len()].copy_from_slice(&guid);
    file[96..104].copy_from_slice(&(subfield.len() as u64).to_le_bytes());
    file.extend(subfield);
    file
}

fn build_electron_dpapi_fixture(root: &std::path::Path) {
    let profile = root.join("Users/Alice/AppData/Roaming/Slack");
    let protect = root.join("Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1");
    fs::create_dir_all(&profile).unwrap();
    fs::create_dir_all(&protect).unwrap();

    let profile_key: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
    let nonce = [0x19; 12];
    let cipher = Aes256Gcm::new_from_slice(&profile_key).unwrap();
    let plaintext = b"ELECTRON-DPAPI-CANARY";
    let mut encrypted = b"v10".to_vec();
    encrypted.extend(nonce);
    encrypted.extend(
        cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
            .unwrap(),
    );
    let connection = Connection::open(profile.join("Login Data")).unwrap();
    connection.execute_batch("CREATE TABLE logins(origin_url TEXT,action_url TEXT,username_value TEXT,signon_realm TEXT,password_value BLOB,date_created INTEGER);").unwrap();
    connection
        .execute(
            "INSERT INTO logins VALUES (?1,'','alice','',?2,1)",
            rusqlite::params!["https://slack.invalid", encrypted],
        )
        .unwrap();
    drop(connection);
    fs::write(
        profile.join("Local State"),
        format!(r#"{{"os_crypt":{{"encrypted_key":"{LOCAL_STATE_B64}"}}}}"#),
    )
    .unwrap();
    fs::write(protect.join(DPAPI_GUID), synthetic_masterkey()).unwrap();
}

#[test]
fn dpapi_local_state_recovers_electron_profile_key_without_emitting_key_material() {
    let dir = tempfile::tempdir().unwrap();
    build_electron_dpapi_fixture(dir.path());
    let source_profile = dir.path().join("Users/Alice/AppData/Roaming/Slack");
    let source_master = dir
        .path()
        .join("Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1")
        .join(DPAPI_GUID);
    let stage = tempfile::tempdir().unwrap();
    let db = stage.path().join("Login Data");
    let local = stage.path().join("Local State");
    let master = stage.path().join(DPAPI_GUID);
    fs::copy(source_profile.join("Login Data"), &db).unwrap();
    fs::copy(source_profile.join("Local State"), &local).unwrap();
    fs::copy(source_master, &master).unwrap();
    let profile_key: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
    let prekey = hex::encode(DPAPI_PREKEY);
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"dpapi","config":{"electronDecryptSecrets":true,"electronPlatform":"windows","dpapiPrekeyHex":prekey}}),
        json!({"type":"input","input_id":"login","staged_path":db,"companions":[local,master],"metadata":{"source_path":"C:/Users/Alice/AppData/Roaming/Slack/Login Data","companion_source_paths":{"Local State":"C:/Users/Alice/AppData/Roaming/Slack/Local State",(DPAPI_GUID):format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{DPAPI_GUID}")}}}),
        json!({"type":"finish"}),
    ]);
    let artifact = output
        .iter()
        .find(|frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "web.login")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["password"],
        "ELECTRON-DPAPI-CANARY"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_method"],
        "windows_dpapi_local_state_aes256_gcm"
    );
    let text = serde_json::to_string(&output).unwrap();
    assert!(!text.contains(&prekey));
    assert!(!text.contains(&hex::encode(DPAPI_MASTER_KEY)));
    assert!(!text.contains(&hex::encode(profile_key)));
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_electron_dpapi_fixture() {
    let destination = std::env::var_os("MARTYRDOM_EXPORT_ELECTRON_DPAPI_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_ELECTRON_DPAPI_FIXTURE to the destination directory");
    let destination = std::path::PathBuf::from(destination);
    if destination.exists() {
        fs::remove_dir_all(&destination).unwrap();
    }
    build_electron_dpapi_fixture(&destination);
}

const LINUX_KEYRING_PASSWORD: &str = "correct horse battery staple";
const GNOME_SAFE_STORAGE_SECRET: &[u8] = b"electron-slack-safe-storage";
const GNOME_LOGIN_CANARY: &str = "ELECTRON-GNOME-KEYRING-CANARY";
const KWALLET_SAFE_STORAGE_SECRET: &[u8] = b"kwallet-slack-safe-storage";
const KWALLET_LOGIN_CANARY: &str = "ELECTRON-KWALLET-CANARY";
const SLACK_KEYRING: &[u8] = include_bytes!("vectors/slack.keyring");
const MODERN_KWALLET: &[u8] = include_bytes!(
    "../../../crates/martyrdom-linux-keyrings/tests/vectors/kdewallet-modern.kwl"
);
const MODERN_KWALLET_SALT: &[u8] = include_bytes!(
    "../../../crates/martyrdom-linux-keyrings/tests/vectors/kdewallet-modern.salt"
);

fn linux_keyring_ciphertext(safe_storage_secret: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut key = [0_u8; 16];
    pbkdf2_hmac::<Sha1>(safe_storage_secret, b"saltysalt", 1, &mut key);
    let encrypted = cbc::Encryptor::<Aes128>::new_from_slices(&key, &[b' '; 16])
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut envelope = b"v11".to_vec();
    envelope.extend(encrypted);
    envelope
}

fn write_electron_linux_login(database: &std::path::Path, canary: &str, secret: &[u8]) {
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    let connection = Connection::open(database).unwrap();
    connection.execute_batch("CREATE TABLE logins(origin_url TEXT,action_url TEXT,username_value TEXT,signon_realm TEXT,password_value BLOB,date_created INTEGER);").unwrap();
    connection
        .execute(
            "INSERT INTO logins VALUES (?1,'','alice','',?2,1)",
            rusqlite::params![
                "https://slack.invalid",
                linux_keyring_ciphertext(secret, canary.as_bytes())
            ],
        )
        .unwrap();
}

fn build_electron_gnome_keyring_fixture(root: &std::path::Path) {
    let profile = root.join("home/alice/.config/Slack");
    let keyring = root.join("home/alice/.local/share/keyrings/login.keyring");
    fs::create_dir_all(keyring.parent().unwrap()).unwrap();
    write_electron_linux_login(
        &profile.join("Login Data"),
        GNOME_LOGIN_CANARY,
        GNOME_SAFE_STORAGE_SECRET,
    );
    fs::write(profile.join("Local State"), b"{}\n").unwrap();
    fs::write(keyring, SLACK_KEYRING).unwrap();
}

fn build_electron_kwallet_fixture(root: &std::path::Path) {
    let profile = root.join("home/alice/.config/Slack");
    let wallet = root.join("home/alice/.local/share/kwalletd/kdewallet.kwl");
    fs::create_dir_all(wallet.parent().unwrap()).unwrap();
    write_electron_linux_login(
        &profile.join("Login Data"),
        KWALLET_LOGIN_CANARY,
        KWALLET_SAFE_STORAGE_SECRET,
    );
    fs::write(profile.join("Local State"), b"{}\n").unwrap();
    fs::write(&wallet, MODERN_KWALLET).unwrap();
    fs::write(wallet.with_extension("salt"), MODERN_KWALLET_SALT).unwrap();
}

fn staged_electron_linux_fixture(
    source_root: &std::path::Path,
    companion_names: &[&str],
) -> (tempfile::TempDir, std::path::PathBuf, Vec<std::path::PathBuf>) {
    let stage = tempfile::tempdir().unwrap();
    let profile = source_root.join("home/alice/.config/Slack");
    let database = stage.path().join("Login Data");
    fs::copy(profile.join("Login Data"), &database).unwrap();
    let local_state = stage.path().join("Local State");
    fs::copy(profile.join("Local State"), &local_state).unwrap();
    let mut companions = vec![local_state];
    for name in companion_names {
        let source = if name.ends_with(".keyring") {
            source_root.join("home/alice/.local/share/keyrings").join(name)
        } else {
            source_root.join("home/alice/.local/share/kwalletd").join(name)
        };
        let target = stage.path().join(name);
        fs::copy(source, &target).unwrap();
        companions.push(target);
    }
    (stage, database, companions)
}

fn assert_linux_login_recovery(
    output: &[Value],
    expected_canary: &str,
    safe_storage_secret: &[u8],
) {
    let artifact = output
        .iter()
        .find(|frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "web.login")
        .unwrap_or_else(|| panic!("missing login: {output:?}"));
    assert_eq!(artifact["artifact"]["attributes"]["password"], expected_canary);
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_method"],
        "linux_v11_keyring_secret_aes128_cbc"
    );
    let serialized = serde_json::to_string(output).unwrap();
    assert!(!serialized.contains(LINUX_KEYRING_PASSWORD));
    assert!(!serialized.contains(std::str::from_utf8(safe_storage_secret).unwrap()));
}

#[test]
fn linux_gnome_keyring_recovers_exact_slack_safe_storage_secret() {
    let source = tempfile::tempdir().unwrap();
    build_electron_gnome_keyring_fixture(source.path());
    let (_stage, database, companions) =
        staged_electron_linux_fixture(source.path(), &["login.keyring"]);
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"keyring","config":{"electronDecryptSecrets":true,"electronPlatform":"linux","linuxKeyringPassword":LINUX_KEYRING_PASSWORD}}),
        json!({"type":"input","input_id":"login","staged_path":database,"companions":companions,"metadata":{"source_path":"/home/alice/.config/Slack/Login Data","companion_source_paths":{"login.keyring":"/home/alice/.local/share/keyrings/login.keyring"}}}),
        json!({"type":"finish"}),
    ]);
    assert_linux_login_recovery(&output, GNOME_LOGIN_CANARY, GNOME_SAFE_STORAGE_SECRET);
}

#[test]
fn linux_kwallet_recovers_exact_slack_safe_storage_secret() {
    let source = tempfile::tempdir().unwrap();
    build_electron_kwallet_fixture(source.path());
    let (_stage, database, companions) = staged_electron_linux_fixture(
        source.path(),
        &["kdewallet.kwl", "kdewallet.salt"],
    );
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"kwallet","config":{"electronDecryptSecrets":true,"electronPlatform":"linux","linuxKeyringPassword":LINUX_KEYRING_PASSWORD}}),
        json!({"type":"input","input_id":"login","staged_path":database,"companions":companions,"metadata":{"source_path":"/home/alice/.config/Slack/Login Data","companion_source_paths":{"kdewallet.kwl":"/home/alice/.local/share/kwalletd/kdewallet.kwl","kdewallet.salt":"/home/alice/.local/share/kwalletd/kdewallet.salt"}}}),
        json!({"type":"finish"}),
    ]);
    assert_linux_login_recovery(&output, KWALLET_LOGIN_CANARY, KWALLET_SAFE_STORAGE_SECRET);
}

fn fixture_bytes(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    fn visit(
        root: &std::path::Path,
        directory: &std::path::Path,
        output: &mut Vec<(std::path::PathBuf, Vec<u8>)>,
    ) {
        let mut entries = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                visit(root, &path, output);
            } else {
                output.push((path.strip_prefix(root).unwrap().to_owned(), fs::read(path).unwrap()));
            }
        }
    }
    let mut output = Vec::new();
    visit(root, root, &mut output);
    output
}

#[test]
fn electron_linux_keyring_fixture_exports_are_byte_deterministic() {
    for builder in [
        build_electron_gnome_keyring_fixture as fn(&std::path::Path),
        build_electron_kwallet_fixture,
    ] {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        builder(first.path());
        builder(second.path());
        assert_eq!(fixture_bytes(first.path()), fixture_bytes(second.path()));
    }
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_electron_gnome_keyring_fixture() {
    let destination = std::env::var_os("MARTYRDOM_EXPORT_ELECTRON_GNOME_KEYRING_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_ELECTRON_GNOME_KEYRING_FIXTURE to the destination directory");
    let destination = std::path::PathBuf::from(destination);
    if destination.exists() {
        fs::remove_dir_all(&destination).unwrap();
    }
    build_electron_gnome_keyring_fixture(&destination);
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_electron_kwallet_fixture() {
    let destination = std::env::var_os("MARTYRDOM_EXPORT_ELECTRON_KWALLET_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_ELECTRON_KWALLET_FIXTURE to the destination directory");
    let destination = std::path::PathBuf::from(destination);
    if destination.exists() {
        fs::remove_dir_all(&destination).unwrap();
    }
    build_electron_kwallet_fixture(&destination);
}

#[test]
fn linux_keyring_config_and_recovery_fail_without_secret_reflection() {
    let sentinel = "keyring-password-sentinel";
    let invalid = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad-keyring","config":{"electronDecryptSecrets":true,"electronPlatform":"linux","electronSafeStoragePassword":"raw-secret","linuxKeyringPassword":sentinel}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["type"], "error");
    assert!(!serde_json::to_string(&invalid).unwrap().contains(sentinel));
    let platform = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad-platform","config":{"electronDecryptSecrets":true,"electronPlatform":"macos","linuxKeyringPassword":sentinel}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(platform[0]["type"], "error");
    assert!(!serde_json::to_string(&platform).unwrap().contains(sentinel));
}

#[test]
fn invalid_dpapi_config_and_companions_fail_without_secret_reflection() {
    let sentinel = "not-hex-secret-sentinel";
    let invalid = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":{"electronDecryptSecrets":true,"electronPlatform":"windows","dpapiPrekeyHex":sentinel}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["type"], "error");
    assert!(!serde_json::to_string(&invalid).unwrap().contains(sentinel));
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("Login Data");
    let connection = Connection::open(&db).unwrap();
    connection
        .execute_batch("CREATE TABLE logins(origin_url TEXT,password_value BLOB);")
        .unwrap();
    connection
        .execute(
            "INSERT INTO logins VALUES (?1,?2)",
            rusqlite::params!["https://slack.invalid", b"v10malformed".as_slice()],
        )
        .unwrap();
    drop(connection);
    let local = dir.path().join("Local State");
    let master = dir.path().join(DPAPI_GUID);
    fs::write(&local, br#"{"os_crypt":{"encrypted_key":"not-base64"}}"#).unwrap();
    fs::write(&master, b"bad").unwrap();
    let prekey = hex::encode(DPAPI_PREKEY);
    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"context","config":{"electronDecryptSecrets":true,"electronPlatform":"windows","dpapiPrekeyHex":prekey}}),
        json!({"type":"input","input_id":"login","staged_path":db,"companions":[local,master],"metadata":{"source_path":"C:/Users/alice/AppData/Roaming/Slack/Login Data","companion_source_paths":{(DPAPI_GUID):format!("C:/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{DPAPI_GUID}")}}}),
        json!({"type":"finish"}),
    ]);
    assert!(output.iter().any(
        |frame| frame["type"] == "warning" && frame["code"] == "ELECTRON_DPAPI_CONTEXT_INVALID"
    ));
    assert!(!serde_json::to_string(&output).unwrap().contains(&prekey));
}

fn leveldb_log_record(key: &[u8], value: &[u8]) -> Vec<u8> {
    assert!(key.len() < 128 && value.len() < 128);
    let mut batch = Vec::new();
    batch.extend(1_u64.to_le_bytes());
    batch.extend(1_u32.to_le_bytes());
    batch.push(1);
    batch.push(key.len() as u8);
    batch.extend(key);
    batch.push(value.len() as u8);
    batch.extend(value);
    let mut output = Vec::new();
    output.extend(1_u32.to_le_bytes());
    output.extend((batch.len() as u16).to_le_bytes());
    output.push(1);
    output.extend(batch);
    output
}
