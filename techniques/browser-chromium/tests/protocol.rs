use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use aes::{Aes128, Aes256};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use cbc::cipher::{
    BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::Sha512;
use tempfile::tempdir;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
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
const DPAPI_CANARY: &str = "DPAPI-PROFILE-RECOVERY-CANARY";
const DPAPI_SID: &str = "S-1-5-21-1";
const KEYRING_PASSWORD: &str = "correct horse battery staple";
const KEYRING_SAFE_STORAGE_SECRET: &[u8] = b"raw-keyring-secret-12345";
const KEYRING_CANARY: &str = "GNOME-KEYRING-RECOVERY-CANARY";
const KWALLET_SAFE_STORAGE_SECRET: &[u8] = b"kwallet-chrome-safe-storage";
const KWALLET_CANARY: &str = "KWALLET-RECOVERY-CANARY";
const GNOME_KEYRING: &[u8] =
    include_bytes!("../../../crates/martyrdom-linux-keyrings/tests/vectors/login.keyring");
const MODERN_KWALLET: &[u8] =
    include_bytes!("../../../crates/martyrdom-linux-keyrings/tests/vectors/kdewallet-modern.kwl");
const MODERN_KWALLET_SALT: &[u8] =
    include_bytes!("../../../crates/martyrdom-linux-keyrings/tests/vectors/kdewallet-modern.salt");

struct DpapiFixture {
    database: PathBuf,
    local_state: PathBuf,
    masterkey: PathBuf,
}

struct LinuxKeyringFixture {
    database: PathBuf,
    keyring: PathBuf,
}

struct KWalletFixture {
    database: PathBuf,
    wallet: PathBuf,
    salt: PathBuf,
}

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

fn write_dpapi_fixture(root: &Path) -> DpapiFixture {
    let user_data = root.join("Users/Alice/AppData/Local/Google/Chrome/User Data");
    let database = user_data.join("Default/Login Data");
    let local_state = user_data.join("Local State");
    let masterkey = root
        .join("Users/Alice/AppData/Roaming/Microsoft/Protect")
        .join(DPAPI_SID)
        .join(DPAPI_GUID);
    std::fs::create_dir_all(database.parent().unwrap()).unwrap();
    std::fs::create_dir_all(masterkey.parent().unwrap()).unwrap();

    let profile_key: [u8; 32] = core::array::from_fn(|index| 0x20 + index as u8);
    let nonce = [0x19; 12];
    let cipher = Aes256Gcm::new_from_slice(&profile_key).unwrap();
    let mut encrypted = b"v10".to_vec();
    encrypted.extend(nonce);
    encrypted.extend(
        cipher
            .encrypt(Nonce::from_slice(&nonce), DPAPI_CANARY.as_bytes())
            .unwrap(),
    );
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE logins(origin_url TEXT, username_value TEXT, password_value BLOB);",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO logins(origin_url,username_value,password_value) VALUES (?1,?2,?3)",
            params!["https://example.invalid", "alice", encrypted],
        )
        .unwrap();
    drop(connection);
    std::fs::write(
        &local_state,
        format!(r#"{{"os_crypt":{{"encrypted_key":"{LOCAL_STATE_B64}"}}}}"#),
    )
    .unwrap();
    std::fs::write(&masterkey, synthetic_masterkey()).unwrap();

    DpapiFixture {
        database,
        local_state,
        masterkey,
    }
}

fn linux_ciphertext(safe_storage_secret: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut key = [0_u8; 16];
    pbkdf2_hmac::<Sha1>(safe_storage_secret, b"saltysalt", 1, &mut key);
    let encrypted = cbc::Encryptor::<Aes128>::new_from_slices(&key, &[b' '; 16])
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut value = b"v11".to_vec();
    value.extend(encrypted);
    value
}

fn write_linux_keyring_fixture(root: &Path) -> LinuxKeyringFixture {
    let database = root.join("home/alice/.config/google-chrome/Default/Login Data");
    let keyring = root.join("home/alice/.local/share/keyrings/login.keyring");
    std::fs::create_dir_all(database.parent().unwrap()).unwrap();
    std::fs::create_dir_all(keyring.parent().unwrap()).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE logins(origin_url TEXT, username_value TEXT, password_value BLOB);",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO logins(origin_url,username_value,password_value) VALUES (?1,?2,?3)",
            params![
                "https://keyring.example.invalid",
                "alice-keyring",
                linux_ciphertext(KEYRING_SAFE_STORAGE_SECRET, KEYRING_CANARY.as_bytes())
            ],
        )
        .unwrap();
    drop(connection);
    std::fs::write(&keyring, GNOME_KEYRING).unwrap();
    LinuxKeyringFixture { database, keyring }
}

fn write_kwallet_fixture(root: &Path) -> KWalletFixture {
    let database = root.join("home/alice/.config/google-chrome/Default/Login Data");
    let wallet = root.join("home/alice/.local/share/kwalletd/kdewallet.kwl");
    let salt = root.join("home/alice/.local/share/kwalletd/kdewallet.salt");
    std::fs::create_dir_all(database.parent().unwrap()).unwrap();
    std::fs::create_dir_all(wallet.parent().unwrap()).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE logins(origin_url TEXT, username_value TEXT, password_value BLOB);",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO logins(origin_url,username_value,password_value) VALUES (?1,?2,?3)",
            params![
                "https://kwallet.example.invalid",
                "alice-kwallet",
                linux_ciphertext(KWALLET_SAFE_STORAGE_SECRET, KWALLET_CANARY.as_bytes())
            ],
        )
        .unwrap();
    drop(connection);
    std::fs::write(&wallet, MODERN_KWALLET).unwrap();
    std::fs::write(&salt, MODERN_KWALLET_SALT).unwrap();
    KWalletFixture {
        database,
        wallet,
        salt,
    }
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-chromium"))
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
        .map(|line| serde_json::from_str(line).expect("stdout must contain JSONL only"))
        .collect()
}

#[test]
fn linux_keyring_password_is_ephemeral_and_platform_scoped() {
    let secret = "unique-linux-keyring-password-do-not-reflect";
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"run-keyring-invalid",
            "config":{
                "chromiumDecryptSecrets":true,
                "chromiumPlatform":"windows",
                "linuxKeyringPassword":secret
            }
        }),
        json!({"type":"finish"}),
    ]);
    let serialized = serde_json::to_string(&frames).unwrap();
    assert!(!serialized.contains(secret));
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
}

#[test]
fn gnome_keyring_companion_recovers_linux_login_without_reflecting_password() {
    let temp = tempdir().unwrap();
    let fixture = write_linux_keyring_fixture(temp.path());
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"gnome-keyring-success",
            "config":{
                "chromiumDecryptSecrets":true,
                "chromiumPlatform":"linux",
                "linuxKeyringPassword":KEYRING_PASSWORD
            }
        }),
        json!({
            "type":"input",
            "input_id":"login",
            "staged_path":fixture.database,
            "companions":[fixture.keyring],
            "metadata":{
                "basename":"Login Data",
                "source_path":"/home/alice/.config/google-chrome/Default/Login Data",
                "companion_source_paths":{
                    "login.keyring":"/home/alice/.local/share/keyrings/login.keyring"
                }
            }
        }),
        json!({"type":"finish"}),
    ]);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "web.login")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["origin_url"],
        "https://keyring.example.invalid"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["username"],
        "alice-keyring"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["password"],
        KEYRING_CANARY
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_method"],
        "linux_v11_keyring_secret_aes128_cbc"
    );
    assert_eq!(artifact["artifact"]["sensitivity"], "highly_sensitive");
    let output = serde_json::to_string(&frames).unwrap();
    assert!(!output.contains(KEYRING_PASSWORD));
    assert!(!output.contains(std::str::from_utf8(KEYRING_SAFE_STORAGE_SECRET).unwrap()));
}

#[test]
fn kwallet_companions_recover_linux_login_without_reflecting_password() {
    let temp = tempdir().unwrap();
    let fixture = write_kwallet_fixture(temp.path());
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"kwallet-success",
            "config":{
                "chromiumDecryptSecrets":true,
                "chromiumPlatform":"linux",
                "linuxKeyringPassword":KEYRING_PASSWORD
            }
        }),
        json!({
            "type":"input",
            "input_id":"login",
            "staged_path":fixture.database,
            "companions":[fixture.wallet, fixture.salt],
            "metadata":{
                "basename":"Login Data",
                "source_path":"/home/alice/.config/google-chrome/Default/Login Data",
                "companion_source_paths":{
                    "kdewallet.kwl":"/home/alice/.local/share/kwalletd/kdewallet.kwl",
                    "kdewallet.salt":"/home/alice/.local/share/kwalletd/kdewallet.salt"
                }
            }
        }),
        json!({"type":"finish"}),
    ]);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "web.login")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["origin_url"],
        "https://kwallet.example.invalid"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["username"],
        "alice-kwallet"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["password"],
        KWALLET_CANARY
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_method"],
        "linux_v11_keyring_secret_aes128_cbc"
    );
    assert_eq!(artifact["artifact"]["sensitivity"], "highly_sensitive");
    let output = serde_json::to_string(&frames).unwrap();
    assert!(!output.contains(KEYRING_PASSWORD));
    assert!(!output.contains(std::str::from_utf8(KWALLET_SAFE_STORAGE_SECRET).unwrap()));
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_chromium_linux_keyring_fixture() {
    let output = std::env::var_os("MARTYRDOM_EXPORT_CHROMIUM_LINUX_KEYRING_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_CHROMIUM_LINUX_KEYRING_FIXTURE to an output directory");
    let output = PathBuf::from(output);
    if output.exists() {
        std::fs::remove_dir_all(&output).unwrap();
    }
    std::fs::create_dir_all(&output).unwrap();
    write_linux_keyring_fixture(&output);
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_chromium_kwallet_fixture() {
    let output = std::env::var_os("MARTYRDOM_EXPORT_CHROMIUM_KWALLET_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_CHROMIUM_KWALLET_FIXTURE to an output directory");
    let output = PathBuf::from(output);
    if output.exists() {
        std::fs::remove_dir_all(&output).unwrap();
    }
    std::fs::create_dir_all(&output).unwrap();
    write_kwallet_fixture(&output);
}

#[test]
fn speaks_martyrdom_jsonl_protocol() {
    let path = fixture("Bookmarks-modern.json");
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-1","config":{"progressInterval":1}}),
        json!({
            "type":"input",
            "input_id":"bookmarks-1",
            "object_id":99,
            "staged_path":path,
            "companions":[],
            "metadata":{
                "basename":"Bookmarks",
                "source_path":"/evidence/Chrome/User Data/Profile 2/Bookmarks"
            }
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames.first().unwrap()["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["input_id"], "bookmarks-1");
    assert_eq!(artifact["artifact"]["type"], "web.bookmark");
    assert_eq!(artifact["artifact"]["category"], "data");
    assert_eq!(artifact["artifact"]["sensitivity"], "private");
    assert_eq!(artifact["artifact"]["attributes"]["profile"], "Profile 2");
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn protocol_emits_distinct_local_state_profile_paths() {
    let source = r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Local State";
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-local-state","config":{}}),
        json!({
            "type":"input",
            "input_id":"local-state-1",
            "object_id":102,
            "staged_path":fixture("LocalState-modern.json"),
            "companions":[],
            "metadata":{
                "basename":"Local State",
                "source_path":source
            }
        }),
        json!({"type":"finish"}),
    ]);

    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2);
    let profiles = artifacts
        .iter()
        .map(|frame| {
            (
                frame["artifact"]["attributes"]["profile"].as_str().unwrap(),
                frame["artifact"]["attributes"]["profile_path"]
                    .as_str()
                    .unwrap(),
            )
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        profiles,
        BTreeSet::from([
            (
                "Default",
                "C:/Users/alice/AppData/Local/Google/Chrome/User Data/Default"
            ),
            (
                "Profile 1",
                "C:/Users/alice/AppData/Local/Google/Chrome/User Data/Profile 1"
            ),
        ])
    );
    assert!(artifacts.iter().all(|frame| {
        frame["artifact"]["attributes"]["profile"] != "Local State"
            && frame["artifact"]["provenance"]["source"] == source
    }));
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn protocol_dispatches_favicons_and_keeps_bitmap_data_out_of_output() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-favicons","config":{"progressInterval":1}}),
        json!({
            "type":"input",
            "input_id":"favicons-1",
            "object_id":100,
            "staged_path":fixture("Favicons-modern.sqlite"),
            "companions":[],
            "metadata":{
                "basename":"Favicons",
                "source_path":"/evidence/Microsoft/Edge/User Data/Default/Favicons"
            }
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames.first().unwrap()["type"], "ready");
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2);
    let artifact = artifacts[0];
    assert_eq!(artifact["input_id"], "favicons-1");
    assert_eq!(artifact["artifact"]["type"], "web.favicon");
    assert_eq!(
        artifact["artifact"]["attributes"]["browser"],
        "Microsoft Edge"
    );
    assert_eq!(artifact["artifact"]["attributes"]["profile"], "Default");
    assert_eq!(
        artifact["artifact"]["attributes"]["image_data_present"],
        true
    );
    assert_eq!(artifact["artifact"]["attributes"]["image_data_bytes"], 5);
    assert!(
        artifact["artifact"]["attributes"]
            .get("image_data")
            .is_none()
    );
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn protocol_emits_plaintext_cookie_value_but_not_encrypted_ciphertext() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-cookies","config":{}}),
        json!({
            "type":"input",
            "input_id":"cookies-1",
            "object_id":101,
            "staged_path":fixture("Cookies-modern.sqlite"),
            "companions":[],
            "metadata":{
                "basename":"Cookies",
                "source_path":"/evidence/Chrome/User Data/Default/Network/Cookies"
            }
        }),
        json!({"type":"finish"}),
    ]);

    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "web.cookie");
    assert_eq!(
        artifact["artifact"]["attributes"]["plaintext_value_present"],
        true
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["encrypted_value_present"],
        true
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["value"],
        "PLAINTEXT_COOKIE_SHOULD_NOT_LEAK"
    );
    assert_eq!(artifact["artifact"]["sensitivity"], "secret");
    let output = serde_json::to_string(&frames).unwrap();
    assert!(output.contains("PLAINTEXT_COOKIE_SHOULD_NOT_LEAK"));
    assert!(!output.contains("ENCRYPTED_COOKIE_SHOULD_NOT_LEAK"));
}

#[test]
fn invalid_master_key_is_rejected_without_echoing_it() {
    let secret = "not-a-valid-key";
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"invalid-key",
            "config":{"chromiumMasterKeyHex":secret}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert!(!serde_json::to_string(&frames).unwrap().contains(secret));
}

#[test]
fn invalid_chromium_platform_is_rejected_without_echoing_secrets() {
    let secret = "raw-keyring-secret-12345";
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"invalid-platform",
            "config":{
                "chromiumPlatform":"solaris",
                "chromiumSafeStoragePassword":secret
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert!(!serde_json::to_string(&frames).unwrap().contains(secret));
}

#[test]
fn invalid_dpapi_secret_is_rejected_without_reflection() {
    let sentinel = "not-hex-and-must-not-leak";
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"invalid-dpapi",
            "config":{"chromiumDecryptSecrets":true,"chromiumPlatform":"windows","dpapiPrekeyHex":sentinel}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert!(!serde_json::to_string(&frames).unwrap().contains(sentinel));
}

#[test]
fn dpapi_local_state_recovery_decrypts_windows_gcm_without_emitting_keys() {
    let temp = tempdir().unwrap();
    let fixture = write_dpapi_fixture(temp.path());
    let profile_key: [u8; 32] = core::array::from_fn(|index| 0x20 + index as u8);
    let prekey = DPAPI_PREKEY
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"dpapi-success",
            "config":{"chromiumDecryptSecrets":true,"chromiumPlatform":"windows","dpapiPrekeyHex":prekey}
        }),
        json!({
            "type":"input","input_id":"login","staged_path":fixture.database,
            "companions":[fixture.local_state, fixture.masterkey],
            "metadata":{
                "basename":"Login Data",
                "source_path":"C:/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Login Data",
                "companion_source_paths":{
                    "Local State":"C:/Users/alice/AppData/Local/Google/Chrome/User Data/Local State",
                    (DPAPI_GUID):format!("C:/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{DPAPI_GUID}")
                }
            }
        }),
        json!({"type":"finish"}),
    ]);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "web.login")
        .unwrap();
    assert_eq!(artifact["artifact"]["attributes"]["password"], DPAPI_CANARY);
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_method"],
        "windows_aes256_gcm_examiner_key"
    );
    let output = serde_json::to_string(&frames).unwrap();
    assert!(!output.contains(&prekey));
    assert!(
        !output.contains(
            &DPAPI_MASTER_KEY
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    );
    assert!(
        !output.contains(
            &profile_key
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    );
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_chromium_dpapi_fixture() {
    let output = std::env::var_os("MARTYRDOM_EXPORT_CHROMIUM_DPAPI_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_CHROMIUM_DPAPI_FIXTURE to an output directory");
    let output = PathBuf::from(output);
    if output.exists() {
        std::fs::remove_dir_all(&output).unwrap();
    }
    std::fs::create_dir_all(&output).unwrap();
    write_dpapi_fixture(&output);
}

#[test]
fn dpapi_companions_fail_closed_without_disclosing_recovery_material() {
    let temp = tempdir().unwrap();
    let database = temp.path().join("Login Data");
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch("CREATE TABLE logins(origin_url TEXT, password_value BLOB);")
        .unwrap();
    connection
        .execute(
            "INSERT INTO logins(origin_url,password_value) VALUES (?1,?2)",
            params![
                "https://example.invalid",
                b"v10synthetic-encrypted-password".as_slice()
            ],
        )
        .unwrap();
    drop(connection);
    let local_state = temp.path().join("Local State");
    let guid = "00000000-0000-0000-0000-000000000001";
    let masterkey = temp.path().join(guid);
    std::fs::write(
        &local_state,
        br#"{"os_crypt":{"encrypted_key":"not-base64"}}"#,
    )
    .unwrap();
    std::fs::write(&masterkey, b"not-a-masterkey").unwrap();
    let prekey = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"dpapi-context",
            "config":{"chromiumDecryptSecrets":true,"chromiumPlatform":"windows","dpapiPrekeyHex":prekey}
        }),
        json!({
            "type":"input","input_id":"login","staged_path":database,
            "companions":[local_state, masterkey],
            "metadata":{
                "basename":"Login Data",
                "source_path":"C:/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Login Data",
                "companion_source_paths":{
                    "Local State":"C:/Users/alice/AppData/Local/Google/Chrome/User Data/Local State",
                    (guid):format!("C:/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{guid}")
                }
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.first().unwrap()["type"], "ready");
    assert!(frames.iter().any(
        |frame| frame["type"] == "warning" && frame["code"] == "CHROMIUM_DPAPI_CONTEXT_INVALID"
    ));
    assert!(!serde_json::to_string(&frames).unwrap().contains(prekey));
}

#[test]
fn cancel_message_stops_the_run_before_input() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled-input",
            "staged_path":fixture("History-modern.sqlite"),
            "metadata":{"basename":"History"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error"
            && frame["input_id"] == "cancelled-input"
            && frame["code"] == "CANCELLED"
    }));
}
