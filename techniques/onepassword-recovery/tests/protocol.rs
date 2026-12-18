use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::tempdir;
use zip::{ZipWriter, write::SimpleFileOptions};

fn encrypt_opdata01(plaintext: &[u8], iv: [u8; 16], enc_key: &[u8], mac_key: &[u8]) -> String {
    let block_multiple = ((plaintext.len() + 16) / 16) * 16;
    let pad_len = block_multiple - plaintext.len();
    let mut padded = Vec::with_capacity(block_multiple);
    for i in 0..pad_len {
        padded.push(((i * 53 + 7) & 0xff) as u8);
    }
    padded.extend_from_slice(plaintext);

    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(enc_key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&padded);

    let mut blob = Vec::with_capacity(8 + 8 + 16 + ciphertext.len() + 32);
    blob.extend_from_slice(b"opdata01");
    blob.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    blob.extend_from_slice(&iv);
    blob.extend_from_slice(&ciphertext);

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key).unwrap();
    mac.update(&blob);
    blob.extend_from_slice(&mac.finalize().into_bytes());
    BASE64.encode(blob)
}

fn encrypt_item_key(item_key_64: &[u8; 64], iv: [u8; 16], master_enc: &[u8], master_mac: &[u8]) -> String {
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(master_enc, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(item_key_64);
    assert_eq!(ct.len(), 64);

    let mut raw = Vec::with_capacity(112);
    raw.extend_from_slice(&iv);
    raw.extend_from_slice(&ct);

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(master_mac).unwrap();
    mac.update(&raw);
    raw.extend_from_slice(&mac.finalize().into_bytes());
    BASE64.encode(raw)
}

struct SyntheticOpvault {
    profile_path: PathBuf,
    band0_path: PathBuf,
    folders_path: PathBuf,
}

fn build_synthetic_opvault(
    dir: &Path,
    password: &str,
    iterations: u64,
    tamper_item_mac: bool,
) -> SyntheticOpvault {
    let vault_dir = dir.join("Primary.opvault").join("default");
    fs::create_dir_all(&vault_dir).unwrap();

    let salt = b"synthetic-1p-slt";
    let mut derived = [0u8; 64];
    // For DoS fixture tests (iterations == 0 or > 5_000_000), only use 1 round to construct
    // the synthetic envelope so fixture setup stays instantaneous while profile.js carries the
    // declared DoS iteration count.
    let effective_rounds = if (1..=5_000_000).contains(&iterations) {
        iterations as u32
    } else {
        1
    };
    pbkdf2_hmac::<Sha512>(password.as_bytes(), salt, effective_rounds, &mut derived);
    let derived_enc = &derived[0..32];
    let derived_mac = &derived[32..64];

    let master_raw = [0x17u8; 256];
    let overview_raw = [0x29u8; 256];
    let master_key_b64 = encrypt_opdata01(&master_raw, [0x01; 16], derived_enc, derived_mac);
    let overview_key_b64 = encrypt_opdata01(&overview_raw, [0x02; 16], derived_enc, derived_mac);

    let master_hash = Sha512::digest(master_raw);
    let overview_hash = Sha512::digest(overview_raw);
    let (master_enc, master_mac) = (&master_hash[0..32], &master_hash[32..64]);
    let (overview_enc, overview_mac) = (&overview_hash[0..32], &overview_hash[32..64]);

    let profile_json = json!({
        "uuid": "PROFILEUUID000000000000000001",
        "profileName": "default",
        "salt": BASE64.encode(salt),
        "iterations": iterations,
        "masterKey": master_key_b64,
        "overviewKey": overview_key_b64,
        "createdAt": 1_700_000_000i64,
        "updatedAt": 1_700_003_600i64,
        "lastUpdatedBy": "1PasswordTest"
    });
    let profile_path = vault_dir.join("profile.js");
    fs::write(&profile_path, format!("var profile={profile_json};")).unwrap();

    // folders.js
    let folder_uuid = "FOLDERUUID000000000000000001";
    let folder_overview = encrypt_opdata01(
        br#"{"title":"Work Credentials"}"#,
        [0x03; 16],
        overview_enc,
        overview_mac,
    );
    let folders_json = json!({
        (folder_uuid): {
            "uuid": folder_uuid,
            "overview": folder_overview,
            "created": 1_700_000_100i64,
            "updated": 1_700_000_200i64
        }
    });
    let folders_path = vault_dir.join("folders.js");
    fs::write(&folders_path, format!("loadFolders({folders_json});")).unwrap();

    // Item 1: Login with password, notes, TOTP, concealed API token
    let item1_key = [0x33u8; 64];
    let item1_o = encrypt_opdata01(
        serde_json::to_vec(&json!({
            "title": "Corp Portal",
            "ainfo": "alice@corp.example",
            "url": "https://portal.corp.example/login",
            "URLs": [
                {"l": "website", "u": "https://portal.corp.example/login"},
                {"l": "sso", "u": "https://sso.corp.example"}
            ],
            "tags": ["corporate", "sso"]
        }))
        .unwrap()
        .as_slice(),
        [0x10; 16],
        overview_enc,
        overview_mac,
    );
    let item1_k = encrypt_item_key(&item1_key, [0x11; 16], master_enc, master_mac);
    let mut item1_d = encrypt_opdata01(
        serde_json::to_vec(&json!({
            "notesPlain": "Recovery backup code: 9876-5432",
            "fields": [
                {"designation": "username", "type": "T", "name": "user", "value": "alice@corp.example"},
                {"designation": "password", "type": "P", "name": "pass", "value": "Tr0ub4dor&3!"}
            ],
            "sections": [
                {
                    "name": "Section_Security",
                    "title": "Security",
                    "fields": [
                        {"k": "concealed", "n": "TOTP_1234", "t": "one-time password", "v": "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP"},
                        {"k": "concealed", "n": "api_key", "t": "API Key", "v": "sk_live_opvault_999"}
                    ]
                }
            ]
        }))
        .unwrap()
        .as_slice(),
        [0x12; 16],
        &item1_key[0..32],
        &item1_key[32..64],
    );
    if tamper_item_mac {
        let mut raw = BASE64.decode(&item1_d).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x5A;
        item1_d = BASE64.encode(raw);
    }

    // Item 2: Trashed Password item with top-level password
    let item2_key = [0x44u8; 64];
    let item2_o = encrypt_opdata01(
        br#"{"title":"Old Router Password","url":"http://192.168.1.1"}"#,
        [0x20; 16],
        overview_enc,
        overview_mac,
    );
    let item2_k = encrypt_item_key(&item2_key, [0x21; 16], master_enc, master_mac);
    let item2_d = encrypt_opdata01(
        br#"{"password":"OldRouterPass#42"}"#,
        [0x22; 16],
        &item2_key[0..32],
        &item2_key[32..64],
    );

    // Item 3: Metadata-only item (no secret fields -> sensitivity: "private")
    let item3_key = [0x55u8; 64];
    let item3_o = encrypt_opdata01(
        br#"{"title":"Public Bookmark","url":"https://docs.example.org"}"#,
        [0x30; 16],
        overview_enc,
        overview_mac,
    );
    let item3_k = encrypt_item_key(&item3_key, [0x31; 16], master_enc, master_mac);
    let item3_d = encrypt_opdata01(
        br#"{"sections":[]}"#,
        [0x32; 16],
        &item3_key[0..32],
        &item3_key[32..64],
    );

    let band0_json = json!({
        "0001ITEMUUID": {
            "uuid": "0001ITEMUUID",
            "category": "001",
            "created": 1_700_010_000i64,
            "updated": 1_700_020_000i64,
            "trashed": false,
            "folder": folder_uuid,
            "o": item1_o,
            "k": item1_k,
            "d": item1_d
        },
        "0002ITEMUUID": {
            "uuid": "0002ITEMUUID",
            "category": "005",
            "created": 1_690_000_000i64,
            "updated": 1_695_000_000i64,
            "trashed": true,
            "o": item2_o,
            "k": item2_k,
            "d": item2_d
        },
        "0003ITEMUUID": {
            "uuid": "0003ITEMUUID",
            "category": "003",
            "created": 1_700_030_000i64,
            "o": item3_o,
            "k": item3_k,
            "d": item3_d
        }
    });
    let band0_path = vault_dir.join("band_0.js");
    fs::write(&band0_path, format!("ld({band0_json});")).unwrap();

    SyntheticOpvault {
        profile_path,
        band0_path,
        folders_path,
    }
}

fn build_synthetic_1pux(path: &Path, include_traversal_entry: bool) {
    let file = fs::File::create(path).unwrap();
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    if include_traversal_entry {
        zip.start_file("../evil.txt", opts).unwrap();
        zip.write_all(b"escape").unwrap();
    }

    let export_data = json!({
        "accounts": [
            {
                "attrs": {
                    "accountName": "Alice Work",
                    "email": "alice@example.com",
                    "uuid": "ACC1"
                },
                "vaults": [
                    {
                        "attrs": {
                            "uuid": "VAULT1",
                            "name": "Engineering",
                            "type": "U"
                        },
                        "items": [
                            {
                                "uuid": "1PUX-ITEM-1",
                                "createdAt": 1_614_298_956i64,
                                "updatedAt": 1_709_164_800i64,
                                "state": "active",
                                "categoryUuid": "001",
                                "overview": {
                                    "title": "GitHub Enterprise",
                                    "subtitle": "alice-dev",
                                    "url": "https://git.corp.example",
                                    "urls": [{"label": "website", "url": "https://git.corp.example"}],
                                    "tags": ["dev"]
                                },
                                "details": {
                                    "loginFields": [
                                        {"value": "alice-dev", "name": "login", "fieldType": "T", "designation": "username"},
                                        {"value": "GhSuperSecret#2026", "name": "password", "fieldType": "P", "designation": "password"}
                                    ],
                                    "notesPlain": "SSH backup passphrase in locker",
                                    "sections": [
                                        {
                                            "title": "MFA & Tokens",
                                            "name": "sec_1",
                                            "fields": [
                                                {"title": "one-time password", "id": "TOTP_gh", "value": {"totp": "otpauth://totp/GitHub:alice-dev?secret=ABCDEF123456"}},
                                                {"title": "Personal Access Token", "id": "pat", "value": {"concealed": "ghp_secretTokenValue000"}}
                                            ]
                                        }
                                    ]
                                }
                            },
                            {
                                "uuid": "1PUX-ITEM-2",
                                "createdAt": 1_614_298_956i64,
                                "state": "archived",
                                "categoryUuid": "003",
                                "overview": {
                                    "title": "Empty Archived Note"
                                },
                                "details": {}
                            }
                        ]
                    }
                ]
            }
        ]
    });

    zip.start_file("export.data", opts).unwrap();
    zip.write_all(&serde_json::to_vec(&export_data).unwrap())
        .unwrap();
    zip.finish().unwrap();
}

fn run_binary(messages: &[Value]) -> (bool, Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-onepassword-recovery"))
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
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();
    (output.status.success(), frames, stdout, stderr)
}

#[test]
fn opvault_full_roundtrip_decryption_with_bands_and_folders() {
    let dir = tempdir().unwrap();
    let master_pw = "MasterVaultPassphrase!NeverReflect";
    let vault = build_synthetic_opvault(dir.path(), master_pw, 250, false);

    let (ok, frames, stdout, stderr) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-opvault-01:batch-000001",
            "config": {"onepasswordPassword": master_pw}
        }),
        json!({
            "type": "input",
            "input_id": "run-opvault-01:batch-000001:0",
            "staged_path": vault.profile_path,
            "companions": [vault.band0_path, vault.folders_path],
            "metadata": {
                "source_path": "/Users/alice/1Password/Primary.opvault/default/profile.js",
                "companion_source_paths": {
                    "band_0.js": "/Users/alice/1Password/Primary.opvault/default/band_0.js",
                    "folders.js": "/Users/alice/1Password/Primary.opvault/default/folders.js"
                }
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(ok, "stderr: {stderr}");
    assert!(!stdout.contains(master_pw), "master password must never be reflected in stdout");
    assert!(!stderr.contains(master_pw), "master password must never be reflected in stderr");

    let ready = frames.iter().find(|f| f["type"] == "ready").unwrap();
    assert_eq!(ready["capabilities"]["authenticated_opvault_decryption"], true);
    assert_eq!(ready["capabilities"]["persistent_key_material"], false);

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);

    // Item 1: Login with full secrets and resolved folder name
    let a1 = &artifacts[0]["artifact"];
    assert_eq!(a1["type"], "vault.entry");
    assert_eq!(a1["category"], "credential-access");
    assert_eq!(a1["sensitivity"], "secret");
    assert_eq!(a1["attributes"]["vault_format"], "opvault");
    assert_eq!(a1["attributes"]["decryption_state"], "decrypted");
    assert_eq!(a1["attributes"]["authentication_verified"], true);
    assert_eq!(a1["attributes"]["item_uuid"], "0001ITEMUUID");
    assert_eq!(a1["attributes"]["category_code"], "001");
    assert_eq!(a1["attributes"]["category_name"], "login");
    assert_eq!(a1["attributes"]["folder_name"], "Work Credentials");
    assert_eq!(a1["attributes"]["title"], "Corp Portal");
    assert_eq!(a1["attributes"]["url"], "https://portal.corp.example/login");
    assert_eq!(a1["attributes"]["username"], "alice@corp.example");
    assert_eq!(a1["attributes"]["password"], "Tr0ub4dor&3!");
    assert_eq!(a1["attributes"]["notes"], "Recovery backup code: 9876-5432");
    assert_eq!(
        a1["attributes"]["totp"],
        "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP"
    );
    assert_eq!(
        a1["attributes"]["concealed_fields"][0]["value"],
        "sk_live_opvault_999"
    );
    assert_eq!(a1["attributes"]["trashed"], false);
    assert_eq!(a1["attributes"]["created_at"], "2023-11-15T01:00:00Z");
    assert_eq!(a1["attributes"]["updated_at"], "2023-11-15T03:46:40Z");
    assert_eq!(
        a1["attributes"]["secret_fields"],
        json!(["password", "notes", "totp", "concealed_fields"])
    );

    // Item 2: Trashed password item
    let a2 = &artifacts[1]["artifact"];
    assert_eq!(a2["sensitivity"], "secret");
    assert_eq!(a2["attributes"]["item_uuid"], "0002ITEMUUID");
    assert_eq!(a2["attributes"]["category_name"], "password");
    assert_eq!(a2["attributes"]["password"], "OldRouterPass#42");
    assert_eq!(a2["attributes"]["trashed"], true);
    assert_eq!(a2["attributes"]["secret_fields"], json!(["password"]));

    // Item 3: Non-secret metadata-only item
    let a3 = &artifacts[2]["artifact"];
    assert_eq!(a3["sensitivity"], "private");
    assert_eq!(a3["attributes"]["item_uuid"], "0003ITEMUUID");
    assert_eq!(a3["attributes"]["secret_fields"], json!([]));

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 3);
    assert_eq!(complete["stats"]["recovered"], 2);
}

#[test]
fn opvault_missing_password_emits_secret_required() {
    let dir = tempdir().unwrap();
    let vault = build_synthetic_opvault(dir.path(), "real-pass", 500, false);

    let (ok, frames, _, stderr) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-secret-req",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-1",
            "staged_path": vault.profile_path,
            "companions": [vault.band0_path],
            "metadata": {"source_path": "/evidence/My.opvault/default/profile.js"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(ok, "stderr: {stderr}");
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 1);
    let art = &artifacts[0]["artifact"];
    assert_eq!(art["type"], "vault.entry");
    assert_eq!(art["category"], "credential-access");
    assert_eq!(art["sensitivity"], "private");
    assert_eq!(art["attributes"]["vault_format"], "opvault");
    assert_eq!(art["attributes"]["decryption_state"], "secret_required");
    assert_eq!(art["attributes"]["authentication_verified"], false);
    assert_eq!(art["attributes"]["profile_name"], "default");
    assert_eq!(art["attributes"]["iterations"], 500);
    assert!(art["attributes"]["created_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(art["attributes"]["secret_fields"], json!([]));
    assert!(!frames.iter().any(|f| f["type"] == "error"));
}

#[test]
fn opvault_wrong_password_fails_closed_without_reflection() {
    let dir = tempdir().unwrap();
    let vault = build_synthetic_opvault(dir.path(), "correct-password", 200, false);
    let wrong_sentinel = "WRONG-SENTINEL-DO-NOT-REFLECT-999";

    let (ok, frames, stdout, stderr) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-wrong-pw",
            "config": {"onepasswordPassword": wrong_sentinel}
        }),
        json!({
            "type": "input",
            "input_id": "in-wrong",
            "staged_path": vault.profile_path,
            "companions": [vault.band0_path],
            "metadata": {"source_path": "/evidence/My.opvault/default/profile.js"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(ok, "stderr: {stderr}");
    assert!(!stdout.contains(wrong_sentinel));
    assert!(!stderr.contains(wrong_sentinel));
    assert!(!stdout.contains("Tr0ub4dor"));

    let art = &frames.iter().find(|f| f["type"] == "artifact").unwrap()["artifact"];
    assert_eq!(art["attributes"]["decryption_state"], "decryption_failed");
    assert_eq!(art["sensitivity"], "private");
    assert_eq!(art["attributes"]["secret_fields"], json!([]));

    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "DECRYPTION_FAILED");
}

#[test]
fn opvault_tampered_item_hmac_rejected_fail_closed() {
    let dir = tempdir().unwrap();
    let vault = build_synthetic_opvault(dir.path(), "valid-pw", 100, true);

    let (ok, frames, stdout, stderr) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-tamper",
            "config": {"onepasswordPassword": "valid-pw"}
        }),
        json!({
            "type": "input",
            "input_id": "in-tamper",
            "staged_path": vault.profile_path,
            "companions": [vault.band0_path],
            "metadata": {"source_path": "/evidence/My.opvault/default/profile.js"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(ok, "stderr: {stderr}");
    assert!(!stdout.contains("Tr0ub4dor"));
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "DECRYPTION_FAILED"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
}

#[test]
fn opvault_dos_iteration_cap_rejected_immediately() {
    let dir = tempdir().unwrap();
    let vault_high = build_synthetic_opvault(dir.path(), "pw", 5_000_001, false);

    let (ok, frames, _, stderr) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-dos",
            "config": {"onepasswordPassword": "pw"}
        }),
        json!({
            "type": "input",
            "input_id": "in-dos-high",
            "staged_path": vault_high.profile_path,
            "metadata": {"source_path": "/evidence/Dos.opvault/default/profile.js"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(ok, "stderr: {stderr}");
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "WORK_FACTOR_LIMIT"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));

    let dir_zero = tempdir().unwrap();
    let vault_zero = build_synthetic_opvault(dir_zero.path(), "pw", 0, false);
    let (ok, frames, _, stderr) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-dos-zero",
            "config": {"onepasswordPassword": "pw"}
        }),
        json!({
            "type": "input",
            "input_id": "in-dos-zero",
            "staged_path": vault_zero.profile_path,
            "metadata": {"source_path": "/evidence/DosZero.opvault/default/profile.js"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(ok, "stderr: {stderr}");
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "WORK_FACTOR_LIMIT"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
}

#[test]
fn opvault_works_with_same_staging_dir_companions_without_companion_source_paths() {
    let dir = tempdir().unwrap();
    let vault = build_synthetic_opvault(dir.path(), "staging-pw", 100, false);

    let (ok, frames, stdout, stderr) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-same-dir",
            "config": {"onepasswordPassword": "staging-pw"}
        }),
        json!({
            "type": "input",
            "input_id": "in-same-dir",
            "staged_path": vault.profile_path,
            "companions": [vault.band0_path, vault.folders_path]
        }),
        json!({"type": "finish"}),
    ]);

    assert!(ok, "stderr: {stderr}");
    assert!(!stdout.contains("staging-pw"));
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);
    assert_eq!(artifacts[0]["artifact"]["attributes"]["folder_name"], "Work Credentials");
}

#[test]
fn onepux_export_parsing_and_zip_traversal_rejection() {
    let dir = tempdir().unwrap();
    let export_path = dir.path().join("backup.1pux");
    build_synthetic_1pux(&export_path, false);

    let (ok, frames, _, stderr) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-1pux",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-1pux",
            "staged_path": export_path,
            "metadata": {"source_path": "/Users/alice/Downloads/backup.1pux"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(ok, "stderr: {stderr}");
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    let a1 = &artifacts[0]["artifact"];
    assert_eq!(a1["type"], "vault.entry");
    assert_eq!(a1["category"], "credential-access");
    assert_eq!(a1["sensitivity"], "secret");
    assert_eq!(a1["attributes"]["vault_format"], "1pux");
    assert_eq!(a1["attributes"]["decryption_state"], "plaintext_export");
    assert_eq!(a1["attributes"]["authentication_verified"], false);
    assert_eq!(a1["attributes"]["account_name"], "Alice Work");
    assert_eq!(a1["attributes"]["vault_name"], "Engineering");
    assert_eq!(a1["attributes"]["item_uuid"], "1PUX-ITEM-1");
    assert_eq!(a1["attributes"]["category_name"], "login");
    assert_eq!(a1["attributes"]["title"], "GitHub Enterprise");
    assert_eq!(a1["attributes"]["url"], "https://git.corp.example");
    assert_eq!(a1["attributes"]["username"], "alice-dev");
    assert_eq!(a1["attributes"]["password"], "GhSuperSecret#2026");
    assert_eq!(a1["attributes"]["notes"], "SSH backup passphrase in locker");
    assert_eq!(
        a1["attributes"]["totp"],
        "otpauth://totp/GitHub:alice-dev?secret=ABCDEF123456"
    );
    assert_eq!(
        a1["attributes"]["concealed_fields"][0]["value"],
        "ghp_secretTokenValue000"
    );
    assert_eq!(a1["attributes"]["created_at"], "2021-02-26T00:22:36Z");
    assert_eq!(a1["attributes"]["updated_at"], "2024-02-29T00:00:00Z");
    assert_eq!(a1["attributes"]["trashed"], false);
    assert_eq!(
        a1["attributes"]["secret_fields"],
        json!(["password", "notes", "totp", "concealed_fields"])
    );

    let a2 = &artifacts[1]["artifact"];
    assert_eq!(a2["sensitivity"], "private");
    assert_eq!(a2["attributes"]["trashed"], true);
    assert_eq!(a2["attributes"]["secret_fields"], json!([]));

    // Path traversal inside ZIP must be rejected
    let evil_path = dir.path().join("evil.1pux");
    build_synthetic_1pux(&evil_path, true);
    let (ok, frames, _, _) = run_binary(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-1pux-evil",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-evil",
            "staged_path": evil_path,
            "metadata": {"source_path": "/Users/alice/Downloads/evil.1pux"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(ok);
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "INVALID_CONTEXT"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
}

#[cfg(unix)]
#[test]
fn symlink_inputs_and_cross_directory_companions_are_rejected() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().unwrap();
    let vault = build_synthetic_opvault(dir.path(), "pw", 100, false);

    // 1. Symlinked profile.js
    let link_profile = dir.path().join("profile.js");
    symlink(&vault.profile_path, &link_profile).unwrap();
    let (ok, frames, _, _) = run_binary(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {"onepasswordPassword": "pw"}}),
        json!({"type": "input", "input_id": "i1", "staged_path": link_profile, "metadata": {"source_path": "/a.opvault/default/profile.js"}}),
        json!({"type": "finish"}),
    ]);
    assert!(ok);
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "INPUT_LIMIT"));

    // 2. Symlinked companion band_1.js inside vault dir
    let outside = dir.path().join("outside.js");
    fs::write(&outside, "ld({});").unwrap();
    let link_band = vault.profile_path.parent().unwrap().join("band_1.js");
    symlink(&outside, &link_band).unwrap();
    let (ok, frames, _, _) = run_binary(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r2", "config": {"onepasswordPassword": "pw"}}),
        json!({
            "type": "input",
            "input_id": "i2",
            "staged_path": vault.profile_path,
            "companions": [link_band],
            "metadata": {
                "source_path": "/Users/alice/Primary.opvault/default/profile.js",
                "companion_source_paths": {"band_1.js": "/Users/alice/Primary.opvault/default/band_1.js"}
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(ok);
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "INPUT_LIMIT"));

    // 3. Companion claimed from a different source directory via companion_source_paths
    let (ok, frames, _, _) = run_binary(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r3", "config": {"onepasswordPassword": "pw"}}),
        json!({
            "type": "input",
            "input_id": "i3",
            "staged_path": vault.profile_path,
            "companions": [vault.band0_path],
            "metadata": {
                "source_path": "/Users/alice/Primary.opvault/default/profile.js",
                "companion_source_paths": {"band_0.js": "/Users/bob/Other.opvault/default/band_0.js"}
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(ok);
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "INVALID_CONTEXT"));
}

#[test]
fn cancellation_and_protocol_validation_enforced() {
    let dir = tempdir().unwrap();
    let vault = build_synthetic_opvault(dir.path(), "pw", 100, false);

    // Cancellation before input produces CANCELLED and zero artifacts
    let (ok, frames, _, _) = run_binary(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-cancel", "config": {"onepasswordPassword": "pw"}}),
        json!({"type": "cancel"}),
        json!({"type": "input", "input_id": "i-cancel", "staged_path": vault.profile_path, "companions": [vault.band0_path]}),
        json!({"type": "finish"}),
    ]);
    assert!(ok);
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "CANCELLED"));
    assert!(frames.iter().any(|f| f["type"] == "complete" && f["stats"]["cancelled"] == true));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));

    // Invalid config rejects secret without reflection
    let bad_secret = "bad-secret-with-\0-nul";
    let (ok, frames, stdout, stderr) = run_binary(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-badcfg", "config": {"onepasswordPassword": bad_secret}}),
        json!({"type": "finish"}),
    ]);
    assert!(ok);
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "INVALID_CONFIG"));
    assert!(!stdout.contains("bad-secret"));
    assert!(!stderr.contains("bad-secret"));
}
