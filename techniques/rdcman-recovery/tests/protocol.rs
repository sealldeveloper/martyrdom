use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{
    BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use hmac::{Hmac, Mac};
use martyrdom_rdcman_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig, recover_input,
};
use martyrdom_windows_dpapi::derive_dpapi_prekeys_from_password;
use serde_json::{Map, Value, json};
use sha1::{Digest as _, Sha1};
use sha2::Sha512;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;

const SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";
const GUID_A: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const GUID_B: &str = "11223344-5566-7788-99aa-bbccddeeff00";
const MASTER_KEY_A_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";
const MASTER_KEY_B_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
const USER_PASSWORD: &str = "AliceSyntheticPass#2026";
const PREKEY_HEX: &str = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";

fn hmac_sha512(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn derive_mk_key(prekey: &[u8], salt: &[u8], rounds: u32, out_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut first = salt.to_vec();
        first.extend(counter.to_be_bytes());
        counter += 1;
        let mut block = hmac_sha512(prekey, &first);
        for _ in 1..rounds {
            let next = hmac_sha512(prekey, &block);
            for (a, b) in block.iter_mut().zip(&next) {
                *a ^= *b;
            }
        }
        out.extend(block);
    }
    out.truncate(out_len);
    out
}

fn build_synthetic_masterkey(guid: &str, prekey: &[u8; 20], master_key: &[u8; 64]) -> Vec<u8> {
    let salt = [0x31u8; 16];
    let hmac_salt = [0x42u8; 16];
    let first = hmac_sha512(prekey, &hmac_salt);
    let stored = hmac_sha512(&first, master_key);
    let mut clear = hmac_salt.to_vec();
    clear.extend(stored);
    clear.extend(master_key);
    assert_eq!(clear.len() % 16, 0);

    let derived = derive_mk_key(prekey, &salt, 1000, 48);
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..])
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&clear);

    let mut sub = Vec::new();
    sub.extend(2u32.to_le_bytes());
    sub.extend(salt);
    sub.extend(1000u32.to_le_bytes());
    sub.extend(0x800eu32.to_le_bytes());
    sub.extend(0x6610u32.to_le_bytes());
    sub.extend(ciphertext);

    let mut file = vec![0u8; 128];
    file[0..4].copy_from_slice(&2u32.to_le_bytes());
    let utf16_guid: Vec<u8> = guid
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    file[12..12 + utf16_guid.len()].copy_from_slice(&utf16_guid);
    file[96..104].copy_from_slice(&(sub.len() as u64).to_le_bytes());
    file.extend(sub);
    file
}

fn guid_to_mixed_endian(guid: &str) -> [u8; 16] {
    let parts: Vec<&str> = guid.split('-').collect();
    assert_eq!(parts.len(), 5);
    let d1 = u32::from_str_radix(parts[0], 16).unwrap();
    let d2 = u16::from_str_radix(parts[1], 16).unwrap();
    let d3 = u16::from_str_radix(parts[2], 16).unwrap();
    let d4 = hex::decode(parts[3]).unwrap();
    let d5 = hex::decode(parts[4]).unwrap();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4);
    out[10..16].copy_from_slice(&d5);
    out
}

fn build_synthetic_dpapi_blob_b64(
    guid: &str,
    master_key: &[u8; 64],
    plaintext_password: &str,
    trailing_nul: bool,
    seed: u8,
) -> String {
    let mut plaintext: Vec<u8> = plaintext_password
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    if trailing_nul {
        plaintext.extend_from_slice(&[0, 0]);
    }

    let mk_sha1 = Sha1::digest(master_key);
    let salt = [seed; 32];
    let hmac_salt = [seed.wrapping_add(1); 32];

    let session_key = hmac_sha512(&mk_sha1, &salt);
    let iv = [0u8; 16];
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&session_key[..32], &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(&plaintext);

    let mut blob = Vec::new();
    // Version = 1
    blob.extend(1u32.to_le_bytes());
    // DPAPI provider GUID: df9d8cd0-1501-11d1-8c7a-00c04fc297eb
    blob.extend(hex::decode("d08c9ddf0115d1118c7a00c04fc297eb").unwrap());

    let to_sign_start = blob.len();
    // MasterKey version = 1
    blob.extend(1u32.to_le_bytes());
    // MasterKey GUID (mixed-endian)
    blob.extend(guid_to_mixed_endian(guid));
    // Flags = 0
    blob.extend(0u32.to_le_bytes());
    // Description (empty UTF-16LE NUL)
    blob.extend(2u32.to_le_bytes());
    blob.extend([0u8, 0u8]);
    // alg_id_encrypt = CALG_AES_256 (0x6610), alg_len = 256
    blob.extend(0x6610u32.to_le_bytes());
    blob.extend(256u32.to_le_bytes());
    // Salt
    blob.extend((salt.len() as u32).to_le_bytes());
    blob.extend(salt);
    // hmac_key (empty)
    blob.extend(0u32.to_le_bytes());
    // alg_id_hash = CALG_SHA_512 (0x800e), alg_len = 512
    blob.extend(0x800eu32.to_le_bytes());
    blob.extend(512u32.to_le_bytes());
    // hmac (salt for signature key)
    blob.extend((hmac_salt.len() as u32).to_le_bytes());
    blob.extend(hmac_salt);
    // ciphertext
    blob.extend((ciphertext.len() as u32).to_le_bytes());
    blob.extend(&ciphertext);

    let mut sign_msg = hmac_salt.to_vec();
    sign_msg.extend_from_slice(&blob[to_sign_start..]);
    let signature = hmac_sha512(&mk_sha1, &sign_msg);
    blob.extend((signature.len() as u32).to_le_bytes());
    blob.extend(signature);

    BASE64.encode(blob)
}

fn master_key_a() -> [u8; 64] {
    hex::decode(MASTER_KEY_A_HEX).unwrap().try_into().unwrap()
}

fn master_key_b() -> [u8; 64] {
    hex::decode(MASTER_KEY_B_HEX).unwrap().try_into().unwrap()
}

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-rdcman-recovery"))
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

fn build_rich_rdg(
    profile_blob_b64: &str,
    unused_profile_blob_b64: &str,
    server_blob_b64: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<RDCMan programVersion="2.93" schemaVersion="3">
  <file>
    <credentialsProfiles>
      <credentialsProfile inherit="None">
        <profileName scope="Local">CorpAdmin</profileName>
        <userName>Administrator</userName>
        <password storeAsClearText="False">{profile_blob_b64}</password>
        <domain>CORP</domain>
      </credentialsProfile>
      <credentialsProfile inherit="None">
        <profileName scope="Local">DormantBreakGlass</profileName>
        <userName>breakglass</userName>
        <password storeAsClearText="False">{unused_profile_blob_b64}</password>
        <domain>CORP</domain>
      </credentialsProfile>
    </credentialsProfiles>
    <properties>
      <expanded>True</expanded>
      <name>Enterprise</name>
    </properties>
    <connectionSettings inherit="None">
      <port>3389</port>
    </connectionSettings>
    <group>
      <properties>
        <expanded>True</expanded>
        <name>Production</name>
      </properties>
      <logonCredentials inherit="None">
        <profileName scope="Local">CorpAdmin</profileName>
      </logonCredentials>
      <group>
        <properties>
          <expanded>True</expanded>
          <name>EU-West</name>
        </properties>
        <logonCredentials inherit="FromParent" />
        <server>
          <properties>
            <displayName>DC01 Primary</displayName>
            <name>dc01.corp.example</name>
            <comment>Domain Controller</comment>
          </properties>
          <logonCredentials inherit="FromParent" />
          <connectionSettings inherit="FromParent" />
        </server>
        <server>
          <properties>
            <displayName>DB01 Custom</displayName>
            <name>10.10.2.50</name>
            <comment>SQL Server</comment>
          </properties>
          <logonCredentials inherit="None">
            <profileName scope="Local">Custom</profileName>
            <userName>sqladmin</userName>
            <password storeAsClearText="False">{server_blob_b64}</password>
            <domain>DBCORP</domain>
          </logonCredentials>
          <connectionSettings inherit="None">
            <port>3390</port>
          </connectionSettings>
        </server>
      </group>
    </group>
    <server>
      <properties>
        <displayName>Lab ClearBox</displayName>
        <name>lab01.example</name>
        <comment>Clear text lab box</comment>
      </properties>
      <logonCredentials inherit="None">
        <profileName scope="Local">Custom</profileName>
        <userName>labuser</userName>
        <password storeAsClearText="True">ClearLabPass!42</password>
        <domain>LAB</domain>
      </logonCredentials>
    </server>
    <server>
      <properties>
        <displayName>Public Kiosk</displayName>
        <name>kiosk.example</name>
      </properties>
      <logonCredentials inherit="None">
        <profileName scope="Local">Custom</profileName>
        <userName>kiosk</userName>
        <password storeAsClearText="False" />
        <domain />
      </logonCredentials>
    </server>
  </file>
</RDCMan>"#
    )
}

#[test]
fn nested_groups_profile_inheritance_and_dpapi_password_recovery() {
    let dir = tempdir().unwrap();
    let mk_a = master_key_a();
    let derived = derive_dpapi_prekeys_from_password(USER_PASSWORD, SID).unwrap();
    let mk_file_bytes = build_synthetic_masterkey(GUID_A, &derived.local, &mk_a);

    let profile_blob = build_synthetic_dpapi_blob_b64(GUID_A, &mk_a, "CorpAdminSecret#1", false, 0x10);
    let unused_blob = build_synthetic_dpapi_blob_b64(GUID_A, &mk_a, "BreakGlass!99", true, 0x20);
    let server_blob = build_synthetic_dpapi_blob_b64(GUID_A, &mk_a, "SqlServerPass$2", true, 0x30);

    let rdg_path = dir.path().join("enterprise.rdg");
    let mk_path = dir.path().join(GUID_A);
    fs::write(
        &rdg_path,
        build_rich_rdg(&profile_blob, &unused_blob, &server_blob),
    )
    .unwrap();
    fs::write(&mk_path, mk_file_bytes).unwrap();

    let source = "C:/Users/Alice/Documents/enterprise.rdg";
    let mk_source = format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_A}");

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "rdc-1",
            "config": {"dpapiPassword": USER_PASSWORD}
        }),
        json!({
            "type": "input",
            "input_id": "in-1",
            "staged_path": rdg_path,
            "companions": [mk_path],
            "metadata": {
                "source_path": source,
                "companion_source_paths": {(GUID_A): mk_source}
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(USER_PASSWORD));
    assert!(!stdout.contains(MASTER_KEY_A_HEX));

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 5);

    // 1. Inherited from Production -> EU-West -> CorpAdmin profile
    let dc01 = &artifacts[0]["artifact"];
    assert_eq!(dc01["type"], "remote.saved_session");
    assert_eq!(dc01["category"], "remote-access");
    assert_eq!(dc01["sensitivity"], "secret");
    assert_eq!(dc01["attributes"]["client"], "RDCMan");
    assert_eq!(dc01["attributes"]["entry_kind"], "server");
    assert_eq!(dc01["attributes"]["name"], "DC01 Primary");
    assert_eq!(dc01["attributes"]["hostname"], "dc01.corp.example");
    assert_eq!(dc01["attributes"]["port"], 3389);
    assert_eq!(dc01["attributes"]["protocol"], "RDP");
    assert_eq!(dc01["attributes"]["username"], "Administrator");
    assert_eq!(dc01["attributes"]["domain"], "CORP");
    assert_eq!(dc01["attributes"]["comment"], "Domain Controller");
    assert_eq!(dc01["attributes"]["folder_path"], "Production/EU-West");
    assert_eq!(dc01["attributes"]["credential_profile"], "CorpAdmin");
    assert_eq!(dc01["attributes"]["program_version"], "2.93");
    assert_eq!(dc01["attributes"]["schema_version"], "3");
    assert_eq!(dc01["attributes"]["decryption_state"], "decrypted");
    assert_eq!(dc01["attributes"]["decryption_method"], "windows_dpapi");
    assert_eq!(dc01["attributes"]["decryption_authenticated"], true);
    assert_eq!(dc01["attributes"]["masterkey_guid"], GUID_A);
    assert_eq!(dc01["attributes"]["password"], "CorpAdminSecret#1");
    assert_eq!(dc01["attributes"]["secret_fields"], json!(["password"]));
    assert_eq!(dc01["provenance"]["source"], source);
    assert_eq!(
        dc01["provenance"]["parser"],
        "org.martyrdom.remote.rdcman-recovery"
    );

    // 2. Custom server overriding credentials & port (with trailing NUL stripped)
    let db01 = &artifacts[1]["artifact"];
    assert_eq!(db01["sensitivity"], "secret");
    assert_eq!(db01["attributes"]["name"], "DB01 Custom");
    assert_eq!(db01["attributes"]["hostname"], "10.10.2.50");
    assert_eq!(db01["attributes"]["port"], 3390);
    assert_eq!(db01["attributes"]["folder_path"], "Production/EU-West");
    assert_eq!(db01["attributes"]["credential_profile"], Value::Null);
    assert_eq!(db01["attributes"]["username"], "sqladmin");
    assert_eq!(db01["attributes"]["domain"], "DBCORP");
    assert_eq!(db01["attributes"]["password"], "SqlServerPass$2");
    assert_eq!(db01["attributes"]["decryption_state"], "decrypted");

    // 3. storeAsClearText="True"
    let lab = &artifacts[2]["artifact"];
    assert_eq!(lab["sensitivity"], "secret");
    assert_eq!(lab["attributes"]["name"], "Lab ClearBox");
    assert_eq!(lab["attributes"]["hostname"], "lab01.example");
    assert_eq!(lab["attributes"]["port"], 3389);
    assert_eq!(lab["attributes"]["folder_path"], Value::Null);
    assert_eq!(lab["attributes"]["store_as_clear_text"], true);
    assert_eq!(lab["attributes"]["has_encrypted_password"], false);
    assert_eq!(lab["attributes"]["decryption_state"], "stored_plaintext");
    assert_eq!(lab["attributes"]["decryption_method"], "plaintext");
    assert_eq!(lab["attributes"]["decryption_authenticated"], false);
    assert_eq!(lab["attributes"]["password"], "ClearLabPass!42");
    assert_eq!(lab["attributes"]["secret_fields"], json!(["password"]));

    // 4. Empty password -> no_password, private
    let kiosk = &artifacts[3]["artifact"];
    assert_eq!(kiosk["sensitivity"], "private");
    assert_eq!(kiosk["attributes"]["name"], "Public Kiosk");
    assert_eq!(kiosk["attributes"]["decryption_state"], "no_password");
    assert!(kiosk["attributes"].get("password").is_none());
    assert!(kiosk["attributes"].get("secret_fields").is_none());

    // 5. Unreferenced credential profile still recovered!
    let dormant = &artifacts[4]["artifact"];
    assert_eq!(dormant["sensitivity"], "secret");
    assert_eq!(dormant["attributes"]["entry_kind"], "credential_profile");
    assert_eq!(dormant["attributes"]["name"], "DormantBreakGlass");
    assert_eq!(dormant["attributes"]["hostname"], Value::Null);
    assert_eq!(
        dormant["attributes"]["credential_profile"],
        "DormantBreakGlass"
    );
    assert_eq!(dormant["attributes"]["username"], "breakglass");
    assert_eq!(dormant["attributes"]["password"], "BreakGlass!99");

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 5);
    assert_eq!(complete["stats"]["recovered"], 4);
    assert_eq!(complete["stats"]["warnings"], 0);
}

#[test]
fn missing_dpapi_secret_or_masterkey_emits_metadata_with_secret_required() {
    let dir = tempdir().unwrap();
    let mk_a = master_key_a();
    let blob = build_synthetic_dpapi_blob_b64(GUID_A, &mk_a, "HiddenPass!1", false, 0x44);

    let rdg_path = dir.path().join("locked.rdg");
    fs::write(
        &rdg_path,
        format!(
            r#"<RDCMan programVersion="2.93" schemaVersion="3">
  <file>
    <group>
      <properties><name>Finance</name></properties>
      <server>
        <properties>
          <displayName>ERP01</displayName>
          <name>erp01.corp.local</name>
          <comment>Accounting</comment>
        </properties>
        <logonCredentials inherit="None">
          <profileName scope="Local">Custom</profileName>
          <userName>finadmin</userName>
          <password storeAsClearText="False">{blob}</password>
          <domain>CORP</domain>
        </logonCredentials>
      </server>
    </group>
  </file>
</RDCMan>"#
        ),
    )
    .unwrap();

    // Case 1: empty config {} (no DPAPI secret supplied)
    let (frames, stdout, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-no-sec", "config": {}}),
        json!({
            "type": "input",
            "input_id": "i1",
            "staged_path": rdg_path,
            "metadata": {"source_path": "C:/Users/Alice/Desktop/locked.rdg"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!stdout.contains("HiddenPass!1"));
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "private");
    assert_eq!(art["artifact"]["attributes"]["name"], "ERP01");
    assert_eq!(art["artifact"]["attributes"]["hostname"], "erp01.corp.local");
    assert_eq!(art["artifact"]["attributes"]["folder_path"], "Finance");
    assert_eq!(art["artifact"]["attributes"]["username"], "finadmin");
    assert_eq!(art["artifact"]["attributes"]["domain"], "CORP");
    assert_eq!(
        art["artifact"]["attributes"]["decryption_state"],
        "secret_required"
    );
    assert_eq!(art["artifact"]["attributes"]["masterkey_guid"], GUID_A);
    assert!(art["artifact"]["attributes"].get("password").is_none());
    assert!(art["artifact"]["attributes"].get("secret_fields").is_none());

    // Case 2: DPAPI password supplied, but companion belongs to a DIFFERENT user (Bob != Alice)
    let prekey: [u8; 20] = hex::decode(PREKEY_HEX).unwrap().try_into().unwrap();
    let mk_path = dir.path().join(GUID_A);
    fs::write(&mk_path, build_synthetic_masterkey(GUID_A, &prekey, &mk_a)).unwrap();
    let (frames2, stdout2, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-cross-user", "config": {"dpapiPrekeyHex": PREKEY_HEX}}),
        json!({
            "type": "input",
            "input_id": "i2",
            "staged_path": rdg_path,
            "companions": [mk_path],
            "metadata": {
                "source_path": "C:/Users/Alice/Desktop/locked.rdg",
                "companion_source_paths": [format!("C:/Users/Bob/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_A}")]
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!stdout2.contains("HiddenPass!1"));
    let art2 = frames2.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art2["artifact"]["sensitivity"], "private");
    assert_eq!(
        art2["artifact"]["attributes"]["decryption_state"],
        "secret_required"
    );
    assert_eq!(art2["artifact"]["attributes"]["masterkey_guid"], GUID_A);
    assert!(art2["artifact"]["attributes"].get("password").is_none());
}

#[test]
fn wrong_dpapi_password_emits_decryption_failed_without_leaking_secret() {
    let dir = tempdir().unwrap();
    let mk_b = master_key_b();
    let derived = derive_dpapi_prekeys_from_password(USER_PASSWORD, SID).unwrap();
    let mk_path = dir.path().join(GUID_B);
    fs::write(
        &mk_path,
        build_synthetic_masterkey(GUID_B, &derived.local, &mk_b),
    )
    .unwrap();

    let blob = build_synthetic_dpapi_blob_b64(GUID_B, &mk_b, "NeverRevealMe!9", false, 0x77);
    let rdg_path = dir.path().join("wrong.rdg");
    fs::write(
        &rdg_path,
        format!(
            r#"<RDCMan schemaVersion="3">
  <file>
    <server>
      <properties><name>srv-wrong.corp</name></properties>
      <logonCredentials inherit="None">
        <userName>ops</userName>
        <password storeAsClearText="False">{blob}</password>
      </logonCredentials>
    </server>
  </file>
</RDCMan>"#
        ),
    )
    .unwrap();

    let wrong_pw = "TotallyWrongPasswordSentinel#000";
    let (frames, stdout, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-wrong", "config": {"dpapiPassword": wrong_pw}}),
        json!({
            "type": "input",
            "input_id": "i-wrong",
            "staged_path": rdg_path,
            "companions": [mk_path],
            "metadata": {
                "source_path": "C:/Users/Alice/wrong.rdg",
                "companion_source_paths": {(GUID_B): format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_B}")}
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains("NeverRevealMe!9"));
    assert!(!stdout.contains(wrong_pw));
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "private");
    assert_eq!(art["artifact"]["attributes"]["name"], "srv-wrong.corp");
    assert_eq!(art["artifact"]["attributes"]["hostname"], "srv-wrong.corp");
    assert_eq!(
        art["artifact"]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(art["artifact"]["attributes"]["masterkey_guid"], GUID_B);
    assert!(art["artifact"]["attributes"].get("password").is_none());

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 1);
    assert_eq!(complete["stats"]["recovered"], 0);
    assert_eq!(complete["stats"]["warnings"], 1);
}

#[test]
fn rejects_dtd_and_symlinks() {
    let dir = tempdir().unwrap();

    // DTD injection must be rejected
    let dtd_path = dir.path().join("dtd.rdg");
    fs::write(
        &dtd_path,
        r#"<?xml version="1.0"?>
<!DOCTYPE RDCMan [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<RDCMan programVersion="2.93" schemaVersion="3">
  <file>
    <server>
      <properties><name>&xxe;</name></properties>
    </server>
  </file>
</RDCMan>"#,
    )
    .unwrap();

    let (frames, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-dtd", "config": {}}),
        json!({"type": "input", "input_id": "i-dtd", "staged_path": dtd_path, "metadata": {"source_path": "C:/Users/Alice/dtd.rdg"}}),
        json!({"type": "finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "MALFORMED_RDCMAN_XML"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));

    // Symlinked .rdg input must be rejected
    #[cfg(unix)]
    {
        let real_rdg = dir.path().join("real.rdg");
        fs::write(
            &real_rdg,
            r#"<RDCMan programVersion="2.93" schemaVersion="3"><file /></RDCMan>"#,
        )
        .unwrap();
        let link_rdg = dir.path().join("link.rdg");
        std::os::unix::fs::symlink(&real_rdg, &link_rdg).unwrap();

        let (sym_frames, _, _) = run_worker(&[
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-sym", "config": {}}),
            json!({"type": "input", "input_id": "i-sym", "staged_path": link_rdg, "metadata": {"source_path": "C:/Users/Alice/link.rdg"}}),
            json!({"type": "finish"}),
        ]);
        assert!(sym_frames.iter().any(|f| f["code"] == "INPUT_LIMIT"));

        // Symlinked Protect masterkey companion must also be rejected
        let mk_a = master_key_a();
        let prekey: [u8; 20] = hex::decode(PREKEY_HEX).unwrap().try_into().unwrap();
        let real_mk = dir.path().join("real_mk");
        fs::write(&real_mk, build_synthetic_masterkey(GUID_A, &prekey, &mk_a)).unwrap();
        let link_mk = dir.path().join(GUID_A);
        std::os::unix::fs::symlink(&real_mk, &link_mk).unwrap();

        let blob = build_synthetic_dpapi_blob_b64(GUID_A, &mk_a, "SymTestPass!", false, 0x55);
        let rdg_for_mk = dir.path().join("with_sym_mk.rdg");
        fs::write(
            &rdg_for_mk,
            format!(
                r#"<RDCMan schemaVersion="3"><file><server><properties><name>h</name></properties><logonCredentials inherit="None"><password storeAsClearText="False">{blob}</password></logonCredentials></server></file></RDCMan>"#
            ),
        )
        .unwrap();

        let (mk_sym_frames, mk_sym_out, _) = run_worker(&[
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-sym-mk", "config": {"dpapiPrekeyHex": PREKEY_HEX}}),
            json!({
                "type": "input",
                "input_id": "i-sym-mk",
                "staged_path": rdg_for_mk,
                "companions": [link_mk],
                "metadata": {
                    "source_path": "C:/Users/Alice/with_sym_mk.rdg",
                    "companion_source_paths": {(GUID_A): format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_A}")}
                }
            }),
            json!({"type": "finish"}),
        ]);
        assert!(mk_sym_frames.iter().any(|f| f["code"] == "INPUT_LIMIT"));
        assert!(!mk_sym_out.contains("SymTestPass!"));
    }
}

#[test]
fn cancellation_and_protocol_error_handling_and_secret_non_reflection() {
    let dir = tempdir().unwrap();
    let rdg_path = dir.path().join("basic.rdg");
    fs::write(
        &rdg_path,
        r#"<RDCMan programVersion="2.93" schemaVersion="3"><file><server><properties><name>box1</name></properties></server></file></RDCMan>"#,
    )
    .unwrap();

    // Direct library cancellation check
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!("C:/Users/Alice/basic.rdg"));
    let input = InputMessage {
        input_id: "cancel-lib".into(),
        object_id: None,
        staged_path: rdg_path.clone(),
        companions: Vec::new(),
        metadata,
    };
    let config = RecoveryConfig::from_json(&json!({})).unwrap();
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &config, cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());

    // Protocol-level cancel before input
    let (cancel_frames, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-c", "config": {}}),
        json!({"type": "cancel"}),
        json!({"type": "input", "input_id": "i-c", "staged_path": rdg_path, "metadata": {"source_path": "C:/Users/Alice/basic.rdg"}}),
        json!({"type": "finish"}),
    ]);
    assert!(cancel_frames.iter().any(|f| f["code"] == "CANCELLED"));
    let complete = cancel_frames
        .iter()
        .find(|f| f["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);

    // Invalid config sentinel is never reflected; bad protocol rejected; input before start rejected
    let sentinel = "super-secret-sentinel-never-echo";
    let (err_frames, stdout, stderr) = run_worker(&[
        json!({"type": "input", "input_id": "early", "staged_path": rdg_path}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v999", "run_id": "r-bad", "config": {}}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-bad2", "config": {"dpapiPrekeyHex": sentinel}}),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(sentinel));
    assert_eq!(err_frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(err_frames[1]["code"], "PROTOCOL_ERROR");
    assert_eq!(err_frames[2]["code"], "INVALID_CONFIG");

    // Verify manifest bounds
    let manifest: Value = serde_json::from_slice(
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.remote.rdcman-recovery");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["remote.saved_session"]));
    assert_eq!(manifest["limits"]["memoryMb"], 128);
    assert_eq!(manifest["limits"]["maxOutputMb"], 16);
}
