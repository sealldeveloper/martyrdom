use martyrdom_bitwarden_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::{
        KdfParams, derive_master_key, encrypt_enc_string_type0, encrypt_enc_string_type2,
        stretch_master_key,
    },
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-bitwarden-recovery"))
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

fn enc2(text: &str, enc_key: &[u8; 32], mac_key: &[u8; 32], seed: u8) -> String {
    encrypt_enc_string_type2(text.as_bytes(), enc_key, mac_key, &[seed; 16])
}

fn wrap_user_key(
    password: &str,
    email: &str,
    kdf: &KdfParams,
    user_enc: &[u8; 32],
    user_mac: &[u8; 32],
) -> String {
    let mk = derive_master_key(
        password.as_bytes(),
        email.trim().to_ascii_lowercase().as_bytes(),
        kdf,
    )
    .unwrap();
    let stretched = stretch_master_key(&mk);
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(user_enc);
    combined[32..64].copy_from_slice(user_mac);
    encrypt_enc_string_type2(
        &combined,
        &stretched.enc_key,
        stretched.mac_key.as_ref().unwrap(),
        &[0xaa; 16],
    )
}

fn build_modern_data_json(
    uid: &str,
    email: Option<&str>,
    password: &str,
    kdf: &KdfParams,
    user_enc: &[u8; 32],
    user_mac: &[u8; 32],
) -> Value {
    let effective_email = email.unwrap_or("alice@example.test");
    let wrapped_key = wrap_user_key(password, effective_email, kdf, user_enc, user_mac);

    let kdf_json = match *kdf {
        KdfParams::Pbkdf2Sha256 { iterations } => json!({
            "kdfType": 0,
            "iterations": iterations
        }),
        KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => json!({
            "kdfType": 1,
            "iterations": iterations,
            "memory": memory_mib,
            "parallelism": parallelism
        }),
    };

    let folder_id = "folder-work-001";
    let mut root = Map::new();
    if let Some(em) = email {
        root.insert(
            "global_account_accounts".into(),
            json!({
                uid: {
                    "email": em,
                    "name": "Alice Investigator",
                    "emailVerified": true
                }
            }),
        );
    } else {
        root.insert(
            "global_account_accounts".into(),
            json!({
                uid: {
                    "name": "Alice Without Email"
                }
            }),
        );
    }
    root.insert("global_account_activeAccountId".into(), json!(uid));
    root.insert(format!("user_{uid}_kdfConfig_kdfConfig"), kdf_json);
    root.insert(format!("user_{uid}_crypto_userKey"), json!(wrapped_key));
    root.insert(
        format!("user_{uid}_folders_folders"),
        json!({
            folder_id: {
                "id": folder_id,
                "name": enc2("Corporate Infra", user_enc, user_mac, 0x01)
            }
        }),
    );
    root.insert(
        format!("user_{uid}_ciphers_ciphers"),
        json!({
            "cipher-001-login": {
                "id": "cipher-001-login",
                "organizationId": null,
                "folderId": folder_id,
                "type": 1,
                "name": enc2("Prod Bastion SSH", user_enc, user_mac, 0x10),
                "notes": enc2("Jump host credentials for incident response", user_enc, user_mac, 0x11),
                "favorite": true,
                "creationDate": "2026-01-10T08:00:00Z",
                "revisionDate": "2026-02-15T12:30:00Z",
                "login": {
                    "username": enc2("ops-admin", user_enc, user_mac, 0x12),
                    "password": enc2("BastionP@ssw0rd!2026", user_enc, user_mac, 0x13),
                    "totp": enc2("JBSWY3DPEHPK3PXP", user_enc, user_mac, 0x14),
                    "uris": [
                        { "uri": enc2("https://bastion.corp.internal", user_enc, user_mac, 0x15) }
                    ]
                },
                "fields": [
                    {
                        "name": enc2("Recovery Token", user_enc, user_mac, 0x16),
                        "value": enc2("REC-9988-7766", user_enc, user_mac, 0x17),
                        "type": 1
                    },
                    {
                        "name": enc2("Environment", user_enc, user_mac, 0x18),
                        "value": enc2("production", user_enc, user_mac, 0x19),
                        "type": 0
                    }
                ]
            },
            "cipher-002-card": {
                "id": "cipher-002-card",
                "organizationId": null,
                "folderId": null,
                "type": 3,
                "name": enc2("Corporate Travel Card", user_enc, user_mac, 0x20),
                "notes": null,
                "revisionDate": "2026-02-20T09:00:00Z",
                "card": {
                    "cardholderName": enc2("Alice Investigator", user_enc, user_mac, 0x21),
                    "brand": enc2("Visa", user_enc, user_mac, 0x22),
                    "number": enc2("4111111111111111", user_enc, user_mac, 0x23),
                    "expMonth": enc2("12", user_enc, user_mac, 0x24),
                    "expYear": enc2("2029", user_enc, user_mac, 0x25),
                    "code": enc2("987", user_enc, user_mac, 0x26)
                }
            },
            "cipher-003-public-bookmark": {
                "id": "cipher-003-public-bookmark",
                "organizationId": null,
                "folderId": null,
                "type": 1,
                "name": enc2("Status Page", user_enc, user_mac, 0x30),
                "notes": null,
                "login": {
                    "username": enc2("viewer", user_enc, user_mac, 0x31),
                    "password": null,
                    "totp": null,
                    "uris": [
                        { "uri": enc2("https://status.example.test", user_enc, user_mac, 0x32) }
                    ]
                }
            }
        }),
    );

    Value::Object(root)
}

#[test]
fn pbkdf2_modern_multi_account_data_json_recovery() {
    let dir = tempdir().unwrap();
    let data_path = dir.path().join("data.json");
    let pw = "Master-Bitwarden-Passphrase-2026!";
    let kdf = KdfParams::Pbkdf2Sha256 { iterations: 1000 };
    let user_enc = [0x11u8; 32];
    let user_mac = [0x22u8; 32];

    let mut doc = build_modern_data_json(
        "11111111-2222-3333-4444-555555555555",
        Some("Alice@Example.Test"), // verify case-insensitive email normalization
        pw,
        &kdf,
        &user_enc,
        &user_mac,
    );

    // Add a second account using a different user key and same test password to verify
    // multi-account recovery.
    let uid2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let user2_enc = [0x33u8; 32];
    let user2_mac = [0x44u8; 32];
    let wrapped2 = wrap_user_key(pw, "bob@example.test", &kdf, &user2_enc, &user2_mac);
    let root = doc.as_object_mut().unwrap();
    root.get_mut("global_account_accounts")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(uid2.into(), json!({"email": "bob@example.test"}));
    root.insert(
        format!("user_{uid2}_kdfConfig_kdfConfig"),
        json!({"kdfType": 0, "iterations": 1000}),
    );
    root.insert(format!("user_{uid2}_crypto_userKey"), json!(wrapped2));
    root.insert(
        format!("user_{uid2}_ciphers_ciphers"),
        json!({
            "cipher-bob-note": {
                "id": "cipher-bob-note",
                "type": 2,
                "name": enc2("Backup Codes", &user2_enc, &user2_mac, 0x50),
                "notes": enc2("CODE-1111 CODE-2222", &user2_enc, &user2_mac, 0x51),
                "revisionDate": "2026-03-01T10:00:00Z"
            }
        }),
    );

    fs::write(&data_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-modern-1",
            "config": {"bitwardenPassword": pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-modern-1",
            "staged_path": data_path,
            "metadata": {"source_path": "C:\\Users\\alice\\AppData\\Roaming\\Bitwarden\\data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(pw), "master password reflected in stdout");
    assert!(!stderr.contains(pw), "master password reflected in stderr");

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 4);

    // 1. Login cipher
    let login = &artifacts[0]["artifact"];
    assert_eq!(login["type"], "vault.entry");
    assert_eq!(login["category"], "credential-access");
    assert_eq!(login["sensitivity"], "secret");
    assert_eq!(login["timestamp"], "2026-02-15T12:30:00Z");
    assert_eq!(login["attributes"]["vault_format"], "bitwarden_desktop_data_json");
    assert_eq!(login["attributes"]["decryption_state"], "decrypted");
    assert_eq!(login["attributes"]["decryption_authenticated"], true);
    assert_eq!(login["attributes"]["kdf_type"], "pbkdf2_sha256");
    assert_eq!(login["attributes"]["kdf_iterations"], 1000);
    assert_eq!(login["attributes"]["folder_name"], "Corporate Infra");
    assert_eq!(login["attributes"]["name"], "Prod Bastion SSH");
    assert_eq!(login["attributes"]["username"], "ops-admin");
    assert_eq!(login["attributes"]["password"], "BastionP@ssw0rd!2026");
    assert_eq!(login["attributes"]["totp"], "JBSWY3DPEHPK3PXP");
    assert_eq!(
        login["attributes"]["uris"],
        json!(["https://bastion.corp.internal"])
    );
    assert_eq!(
        login["attributes"]["notes"],
        "Jump host credentials for incident response"
    );
    let login_secrets = login["attributes"]["secret_fields"].as_array().unwrap();
    assert!(login_secrets.contains(&json!("password")));
    assert!(login_secrets.contains(&json!("totp")));
    assert!(login_secrets.contains(&json!("notes")));
    assert!(login_secrets.contains(&json!("custom_fields")));
    assert_eq!(
        login["provenance"]["parser"],
        "org.martyrdom.password.bitwarden-recovery"
    );
    assert_eq!(
        login["provenance"]["sha256"].as_str().unwrap().len(),
        64
    );

    // 2. Card cipher
    let card = &artifacts[1]["artifact"];
    assert_eq!(card["sensitivity"], "secret");
    assert_eq!(card["attributes"]["entry_type"], "card");
    assert_eq!(card["attributes"]["card_number"], "4111111111111111");
    assert_eq!(card["attributes"]["card_code"], "987");
    let card_secrets = card["attributes"]["secret_fields"].as_array().unwrap();
    assert!(card_secrets.contains(&json!("card_number")));
    assert!(card_secrets.contains(&json!("card_code")));

    // 3. Bookmark cipher (no secret fields -> private)
    let bookmark = &artifacts[2]["artifact"];
    assert_eq!(bookmark["sensitivity"], "private");
    assert_eq!(bookmark["attributes"]["secret_fields"], json!([]));

    // 4. Second account secure note
    let note = &artifacts[3]["artifact"];
    assert_eq!(note["sensitivity"], "secret");
    assert_eq!(note["attributes"]["account_id"], uid2);
    assert_eq!(note["attributes"]["account_email"], "bob@example.test");
    assert_eq!(note["attributes"]["entry_type"], "secure_note");
    assert_eq!(note["attributes"]["notes"], "CODE-1111 CODE-2222");
    assert_eq!(note["attributes"]["secret_fields"], json!(["notes"]));

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 4);
    assert_eq!(complete["stats"]["recovered"], 3);
}

#[test]
fn pbkdf2_classic_flat_data_json_recovery() {
    let dir = tempdir().unwrap();
    let data_path = dir.path().join("data.json");
    let pw = "Classic-Layout-Pass-99!";
    let email = "classic@example.test";
    let kdf = KdfParams::Pbkdf2Sha256 { iterations: 2000 };
    let user_enc = [0x51u8; 32];
    let user_mac = [0x52u8; 32];
    let wrapped_key = wrap_user_key(pw, email, &kdf, &user_enc, &user_mac);

    let doc = json!({
        "authenticatedAccounts": ["classic-user-uuid-1"],
        "activeUserId": "classic-user-uuid-1",
        "classic-user-uuid-1": {
            "profile": {
                "email": email,
                "kdfType": 0,
                "kdfIterations": 2000
            },
            "keys": {
                "cryptoSymmetricKey": {
                    "encrypted": wrapped_key
                }
            },
            "data": {
                "ciphers": {
                    "encrypted": {
                        "c-1": {
                            "id": "c-1",
                            "type": 1,
                            "name": enc2("Legacy VPN", &user_enc, &user_mac, 0x60),
                            "login": {
                                "username": enc2("vpn-user", &user_enc, &user_mac, 0x61),
                                "password": enc2("VpnSecret#2026", &user_enc, &user_mac, 0x62),
                                "uris": [
                                    {"uri": enc2("https://vpn.example.test", &user_enc, &user_mac, 0x63)}
                                ]
                            },
                            "revisionDate": "2025-11-11T11:11:11Z"
                        }
                    }
                }
            }
        }
    });
    fs::write(&data_path, serde_json::to_vec(&doc).unwrap()).unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-classic-1",
            "config": {"bitwardenPassword": pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-classic-1",
            "staged_path": data_path,
            "metadata": {"source_path": "/home/alice/.config/Bitwarden/data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(pw));
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 1);
    let entry = &artifacts[0]["artifact"];
    assert_eq!(entry["sensitivity"], "secret");
    assert_eq!(entry["attributes"]["decryption_state"], "decrypted");
    assert_eq!(entry["attributes"]["decryption_authenticated"], true);
    assert_eq!(entry["attributes"]["name"], "Legacy VPN");
    assert_eq!(entry["attributes"]["username"], "vpn-user");
    assert_eq!(entry["attributes"]["password"], "VpnSecret#2026");
    assert_eq!(entry["attributes"]["secret_fields"], json!(["password"]));
}

#[test]
fn argon2id_data_json_recovery() {
    let dir = tempdir().unwrap();
    let data_path = dir.path().join("data.json");
    let pw = "Argon2id-Vault-Master-2026!";
    let kdf = KdfParams::Argon2id {
        iterations: 2,
        memory_mib: 1,
        parallelism: 2,
    };
    let user_enc = [0x71u8; 32];
    let user_mac = [0x72u8; 32];

    let doc = build_modern_data_json(
        "argon-uid-001",
        Some("argon@example.test"),
        pw,
        &kdf,
        &user_enc,
        &user_mac,
    );
    fs::write(&data_path, serde_json::to_vec(&doc).unwrap()).unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-argon-1",
            "config": {"bitwardenPassword": pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-argon-1",
            "staged_path": data_path,
            "metadata": {"source_path": "vault/data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(pw));
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);
    let login = &artifacts[0]["artifact"];
    assert_eq!(login["attributes"]["kdf_type"], "argon2id");
    assert_eq!(login["attributes"]["kdf_iterations"], 2);
    assert_eq!(login["attributes"]["kdf_memory_mib"], 1);
    assert_eq!(login["attributes"]["kdf_parallelism"], 2);
    assert_eq!(
        login["attributes"]["decryption_method"],
        "argon2id_hkdf_aes256_cbc_hmac_sha256"
    );
    assert_eq!(login["attributes"]["decryption_authenticated"], true);
    assert_eq!(login["attributes"]["password"], "BastionP@ssw0rd!2026");
}

#[test]
fn password_protected_encrypted_json_export_pbkdf2_and_argon2id() {
    let dir = tempdir().unwrap();

    for (idx, kdf) in [
        KdfParams::Pbkdf2Sha256 { iterations: 1500 },
        KdfParams::Argon2id {
            iterations: 2,
            memory_mib: 1,
            parallelism: 1,
        },
    ]
    .iter()
    .enumerate()
    {
        let export_path = dir
            .path()
            .join(format!("bitwarden_encrypted_export_2026010{idx}.json"));
        let pw = "Export-Protection-Password-2026!";
        let salt = "RandomExportSalt_ABC123xyz";

        let mk = derive_master_key(pw.as_bytes(), salt.as_bytes(), kdf).unwrap();
        let stretched = stretch_master_key(&mk);
        let validation = encrypt_enc_string_type2(
            b"8c3d7b0a-1234-4567-89ab-cdef01234567",
            &stretched.enc_key,
            stretched.mac_key.as_ref().unwrap(),
            &[0x91; 16],
        );

        let inner_payload = json!({
            "encrypted": false,
            "folders": [
                { "id": "f-1", "name": "Finance" }
            ],
            "items": [
                {
                    "id": "exp-item-1",
                    "folderId": "f-1",
                    "type": 1,
                    "name": "Bank Portal",
                    "notes": "Security Q: first pet",
                    "revisionDate": "2026-03-10T14:00:00Z",
                    "login": {
                        "username": "alice.bank",
                        "password": "BankSecretPassword!88",
                        "totp": "otpauth://totp/Bank:alice?secret=ABCDEF",
                        "uris": [
                            {"uri": "https://bank.example.test/login"}
                        ]
                    }
                },
                {
                    "id": "exp-item-2",
                    "type": 3,
                    "name": "Debit Card",
                    "card": {
                        "cardholderName": "Alice",
                        "brand": "Mastercard",
                        "number": "5500000000000004",
                        "expMonth": "05",
                        "expYear": "2028",
                        "code": "321"
                    }
                }
            ]
        });

        let enc_data = encrypt_enc_string_type2(
            serde_json::to_string(&inner_payload).unwrap().as_bytes(),
            &stretched.enc_key,
            stretched.mac_key.as_ref().unwrap(),
            &[0x92; 16],
        );

        let export_doc = match *kdf {
            KdfParams::Pbkdf2Sha256 { iterations } => json!({
                "encrypted": true,
                "passwordProtected": true,
                "salt": salt,
                "kdfType": 0,
                "kdfIterations": iterations,
                "kdfMemory": null,
                "kdfParallelism": null,
                "encKeyValidation_DO_NOT_EDIT": validation,
                "data": enc_data
            }),
            KdfParams::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => json!({
                "encrypted": true,
                "passwordProtected": true,
                "salt": salt,
                "kdfType": 1,
                "kdfIterations": iterations,
                "kdfMemory": memory_mib,
                "kdfParallelism": parallelism,
                "encKeyValidation_DO_NOT_EDIT": validation,
                "data": enc_data
            }),
        };

        fs::write(&export_path, serde_json::to_vec(&export_doc).unwrap()).unwrap();

        let (frames, stdout, stderr) = run_worker(&[
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": format!("run-exp-{idx}"),
                "config": {"bitwardenPassword": pw}
            }),
            json!({
                "type": "input",
                "input_id": format!("in-exp-{idx}"),
                "staged_path": export_path,
                "metadata": {"source_path": format!("/Users/alice/Downloads/bitwarden_encrypted_export_2026010{idx}.json")}
            }),
            json!({"type": "finish"}),
        ]);

        assert!(stderr.is_empty());
        assert!(!stdout.contains(pw));
        let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
        assert_eq!(artifacts.len(), 2);

        let bank = &artifacts[0]["artifact"];
        assert_eq!(bank["attributes"]["vault_format"], "bitwarden_encrypted_export");
        assert_eq!(bank["attributes"]["decryption_state"], "decrypted");
        assert_eq!(bank["attributes"]["decryption_authenticated"], true);
        assert_eq!(bank["attributes"]["kdf_type"], kdf.kdf_type_name());
        assert_eq!(bank["attributes"]["folder_name"], "Finance");
        assert_eq!(bank["attributes"]["name"], "Bank Portal");
        assert_eq!(bank["attributes"]["password"], "BankSecretPassword!88");
        assert_eq!(
            bank["attributes"]["totp"],
            "otpauth://totp/Bank:alice?secret=ABCDEF"
        );
        let secrets = bank["attributes"]["secret_fields"].as_array().unwrap();
        assert!(secrets.contains(&json!("password")));
        assert!(secrets.contains(&json!("totp")));
        assert!(secrets.contains(&json!("notes")));

        let card = &artifacts[1]["artifact"];
        assert_eq!(card["attributes"]["card_number"], "5500000000000004");
        assert_eq!(card["attributes"]["card_code"], "321");
    }
}

#[test]
fn legacy_type0_enc_string_marks_unauthenticated() {
    let dir = tempdir().unwrap();
    let data_path = dir.path().join("data.json");
    let pw = "Legacy-Type0-Pass!";
    let email = "legacy@example.test";
    let kdf = KdfParams::Pbkdf2Sha256 { iterations: 500 };
    let user_enc = [0x81u8; 32];
    let user_mac = [0x82u8; 32];
    let wrapped_key = wrap_user_key(pw, email, &kdf, &user_enc, &user_mac);

    let doc = json!({
        "global_account_accounts": {
            "u-legacy": { "email": email }
        },
        "user_u-legacy_kdfConfig_kdfConfig": { "kdfType": 0, "iterations": 500 },
        "user_u-legacy_crypto_userKey": wrapped_key,
        "user_u-legacy_ciphers_ciphers": {
            "c-legacy": {
                "id": "c-legacy",
                "type": 1,
                "name": encrypt_enc_string_type0(b"Old Account", &user_enc, &[0x11; 16]),
                "login": {
                    "username": encrypt_enc_string_type0(b"olduser", &user_enc, &[0x12; 16]),
                    "password": encrypt_enc_string_type0(b"OldPass123", &user_enc, &[0x13; 16])
                }
            }
        }
    });
    fs::write(&data_path, serde_json::to_vec(&doc).unwrap()).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-type0",
            "config": {"bitwardenPassword": pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-type0",
            "staged_path": data_path,
            "metadata": {"source_path": "/home/alice/.config/Bitwarden/data.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 1);
    let entry = &artifacts[0]["artifact"];
    assert_eq!(entry["attributes"]["decryption_state"], "decrypted");
    assert_eq!(entry["attributes"]["decryption_authenticated"], false);
    assert_eq!(entry["attributes"]["password"], "OldPass123");
}

#[test]
fn email_override_recovers_vault_when_email_omitted_from_data_json() {
    let dir = tempdir().unwrap();
    let data_path = dir.path().join("data.json");
    let pw = "Email-Override-Pass!";
    let kdf = KdfParams::Pbkdf2Sha256 { iterations: 1000 };
    let doc = build_modern_data_json(
        "uid-no-email",
        None,
        pw,
        &kdf,
        &[0x15; 32],
        &[0x25; 32],
    );
    fs::write(&data_path, serde_json::to_vec(&doc).unwrap()).unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-email-override",
            "config": {
                "bitwardenPassword": pw,
                "bitwardenEmail": "alice@example.test"
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-email-override",
            "staged_path": data_path,
            "metadata": {"source_path": "Bitwarden/data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(pw));
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["password"],
        "BastionP@ssw0rd!2026"
    );
}

#[test]
fn wrong_password_and_tampered_mac_fail_closed() {
    let dir = tempdir().unwrap();
    let data_path = dir.path().join("data.json");
    let right_pw = "Correct-Master-Password!";
    let wrong_pw = "Wrong-Master-Password-Sentinel!";
    let kdf = KdfParams::Pbkdf2Sha256 { iterations: 500 };
    let user_enc = [0x31u8; 32];
    let user_mac = [0x32u8; 32];

    let doc = build_modern_data_json(
        "uid-wrong-pw",
        Some("alice@example.test"),
        right_pw,
        &kdf,
        &user_enc,
        &user_mac,
    );
    fs::write(&data_path, serde_json::to_vec(&doc).unwrap()).unwrap();

    // 1. Wrong password
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-wrong-pw",
            "config": {"bitwardenPassword": wrong_pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-wrong-pw",
            "staged_path": data_path,
            "metadata": {"source_path": "/home/alice/.config/Bitwarden/data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(wrong_pw));
    assert!(!stdout.contains("BastionP@ssw0rd!2026"));
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["decryption_authenticated"],
        false
    );
    assert_eq!(artifacts[0]["artifact"]["sensitivity"], "restricted");
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "DECRYPTION_FAILED");

    // 2. Tampered MAC on a cipher field inside data.json (right password, tampered cipher MAC)
    let mut tampered = doc.clone();
    let password_enc = tampered["user_uid-wrong-pw_ciphers_ciphers"]["cipher-001-login"]["login"]
        ["password"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut chars: Vec<char> = password_enc.chars().collect();
    let last_idx = chars.len() - 2;
    chars[last_idx] = if chars[last_idx] == 'A' { 'B' } else { 'A' };
    let tampered_enc: String = chars.into_iter().collect();
    tampered["user_uid-wrong-pw_ciphers_ciphers"]["cipher-001-login"]["login"]["password"] =
        json!(tampered_enc);

    let tampered_path = dir.path().join("tampered_data.json");
    fs::write(&tampered_path, serde_json::to_vec(&tampered).unwrap()).unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-tamper-mac",
            "config": {"bitwardenPassword": right_pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-tamper-mac",
            "staged_path": tampered_path,
            "metadata": {"source_path": "/home/alice/.config/Bitwarden/data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(right_pw));
    assert!(!stdout.contains("BastionP@ssw0rd!2026"));
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "DECRYPTION_FAILED");
    let fail_art = frames
        .iter()
        .find(|f| {
            f["type"] == "artifact"
                && f["artifact"]["attributes"]["decryption_state"] == "decryption_failed"
        })
        .unwrap();
    assert_eq!(fail_art["artifact"]["sensitivity"], "restricted");
}

#[test]
fn dos_kdf_bounds_are_rejected() {
    let dir = tempdir().unwrap();
    let cases = [
        (
            "pbkdf2-too-high",
            json!({
                "encrypted": true,
                "passwordProtected": true,
                "salt": "salt",
                "kdfType": 0,
                "kdfIterations": 5_000_001,
                "data": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }),
        ),
        (
            "pbkdf2-zero",
            json!({
                "encrypted": true,
                "passwordProtected": true,
                "salt": "salt",
                "kdfType": 0,
                "kdfIterations": 0,
                "data": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }),
        ),
        (
            "argon2-mem-too-high",
            json!({
                "encrypted": true,
                "passwordProtected": true,
                "salt": "salt",
                "kdfType": 1,
                "kdfIterations": 3,
                "kdfMemory": 513,
                "kdfParallelism": 4,
                "data": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }),
        ),
        (
            "argon2-iters-too-high",
            json!({
                "encrypted": true,
                "passwordProtected": true,
                "salt": "salt",
                "kdfType": 1,
                "kdfIterations": 101,
                "kdfMemory": 64,
                "kdfParallelism": 4,
                "data": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }),
        ),
        (
            "argon2-parallelism-too-high",
            json!({
                "encrypted": true,
                "passwordProtected": true,
                "salt": "salt",
                "kdfType": 1,
                "kdfIterations": 3,
                "kdfMemory": 64,
                "kdfParallelism": 17,
                "data": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }),
        ),
    ];

    for (name, doc) in cases {
        let path = dir.path().join(format!("bitwarden_{name}.json"));
        fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        let (frames, _, stderr) = run_worker(&[
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": format!("run-{name}"),
                "config": {"bitwardenPassword": "pw"}
            }),
            json!({
                "type": "input",
                "input_id": format!("in-{name}"),
                "staged_path": path,
                "metadata": {"source_path": format!("bitwarden_{name}.json")}
            }),
            json!({"type": "finish"}),
        ]);
        assert!(stderr.is_empty());
        let err = frames.iter().find(|f| f["type"] == "error").unwrap();
        assert_eq!(err["code"], "WORK_FACTOR_LIMIT", "case {name} failed");
        assert!(frames.iter().all(|f| f["type"] != "artifact"));
    }
}

#[test]
fn missing_password_emits_secret_required_metadata() {
    let dir = tempdir().unwrap();

    // 1. Desktop data.json without password -> shows kdf_type, kdf_iterations, cipher_count
    let data_path = dir.path().join("data.json");
    let kdf = KdfParams::Pbkdf2Sha256 { iterations: 600000 };
    let doc = build_modern_data_json(
        "uid-meta",
        Some("meta@example.test"),
        "unused-pw",
        &KdfParams::Pbkdf2Sha256 { iterations: 100 },
        &[0x11; 32],
        &[0x22; 32],
    );
    let mut doc = doc;
    doc["user_uid-meta_kdfConfig_kdfConfig"]["iterations"] = json!(600000);
    fs::write(&data_path, serde_json::to_vec(&doc).unwrap()).unwrap();

    // 2. Encrypted export without password
    let export_path = dir.path().join("bitwarden_encrypted_export_2026.json");
    let export_doc = json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": "random-salt",
        "kdfType": 1,
        "kdfIterations": 3,
        "kdfMemory": 64,
        "kdfParallelism": 4,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "data": "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    });
    fs::write(&export_path, serde_json::to_vec(&export_doc).unwrap()).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-meta",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-data",
            "staged_path": data_path,
            "metadata": {"source_path": "/home/alice/.config/Bitwarden/data.json"}
        }),
        json!({
            "type": "input",
            "input_id": "in-export",
            "staged_path": export_path,
            "metadata": {"source_path": "/home/alice/bitwarden_encrypted_export_2026.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(frames.iter().all(|f| f["type"] != "error"));

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    let data_art = &artifacts[0]["artifact"];
    assert_eq!(data_art["type"], "vault.entry");
    assert_eq!(data_art["sensitivity"], "restricted");
    assert_eq!(data_art["attributes"]["decryption_state"], "secret_required");
    assert_eq!(data_art["attributes"]["kdf_type"], kdf.kdf_type_name());
    assert_eq!(data_art["attributes"]["kdf_iterations"], 600000);
    assert_eq!(data_art["attributes"]["cipher_count"], 3);
    assert_eq!(data_art["attributes"]["secret_fields"], json!([]));

    let exp_art = &artifacts[1]["artifact"];
    assert_eq!(exp_art["sensitivity"], "restricted");
    assert_eq!(exp_art["attributes"]["decryption_state"], "secret_required");
    assert_eq!(exp_art["attributes"]["kdf_type"], "argon2id");
    assert_eq!(exp_art["attributes"]["kdf_iterations"], 3);
    assert_eq!(exp_art["attributes"]["kdf_memory_mib"], 64);
    assert_eq!(exp_art["attributes"]["kdf_parallelism"], 4);
    assert_eq!(exp_art["attributes"]["cipher_count"], Value::Null);
}

#[cfg(unix)]
#[test]
fn symlink_inputs_are_rejected() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let target = dir.path().join("real_data.json");
    let link = dir.path().join("data.json");
    fs::write(&target, b"{}").unwrap();
    symlink(&target, &link).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-sym",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-sym",
            "staged_path": link,
            "metadata": {"source_path": "/home/alice/.config/Bitwarden/data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "INPUT_LIMIT");
}

#[test]
fn cancellation_stops_recovery_cleanly() {
    let dir = tempdir().unwrap();
    let data_path = dir.path().join("data.json");
    let doc = build_modern_data_json(
        "uid-cancel",
        Some("alice@example.test"),
        "pw",
        &KdfParams::Pbkdf2Sha256 { iterations: 100 },
        &[0x11; 32],
        &[0x22; 32],
    );
    fs::write(&data_path, serde_json::to_vec(&doc).unwrap()).unwrap();

    // Direct library cancellation test
    let config = RecoveryConfig::from_json(&json!({"bitwardenPassword": "pw"})).unwrap();
    let mut meta = Map::new();
    meta.insert(
        "source_path".into(),
        json!("/home/alice/.config/Bitwarden/data.json"),
    );
    let input = InputMessage {
        input_id: "in-cancel".into(),
        object_id: None,
        staged_path: data_path.clone(),
        companions: vec![],
        metadata: meta,
    };
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &config, cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");
    assert!(sink.artifacts.is_empty());

    // Protocol Cancel command before Input
    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel-proto",
            "config": {"bitwardenPassword": "pw"}
        }),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "in-after-cancel",
            "staged_path": data_path,
            "metadata": {"source_path": "/home/alice/.config/Bitwarden/data.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "CANCELLED");
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
}

#[test]
fn protocol_validation_and_secret_non_reflection() {
    let secret_sentinel = "DO-NOT-REFLECT-BITWARDEN-PW-99999";

    // 1. Invalid protocol + invalid config with secret sentinel + input before valid start
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v999",
            "run_id": "run-bad-proto",
            "config": {"bitwardenPassword": secret_sentinel}
        }),
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad-cfg",
            "config": {
                "bitwardenPassword": secret_sentinel,
                "bogusKey": "bad"
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-no-start",
            "staged_path": Path::new("/nonexistent/data.json"),
            "metadata": {"source_path": "Bitwarden/data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(secret_sentinel));
    assert!(!stderr.contains(secret_sentinel));
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[1]["type"], "error");
    assert_eq!(frames[1]["code"], "INVALID_CONFIG");
    assert_eq!(frames[2]["type"], "error");
    assert_eq!(frames[2]["code"], "INVALID_CONFIG");

    // 2. Duplicate input_id rejection and ready capabilities check
    let dir = tempdir().unwrap();
    let export_path = dir.path().join("bitwarden_export_plain.json");
    let plain_export = json!({
        "encrypted": false,
        "items": [
            {
                "id": "plain-1",
                "type": 1,
                "name": "Plain Entry",
                "login": {
                    "username": "u",
                    "password": "p"
                }
            }
        ]
    });
    fs::write(&export_path, serde_json::to_vec(&plain_export).unwrap()).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-dup",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "same-id",
            "staged_path": export_path,
            "metadata": {"source_path": "bitwarden_export_plain.json"}
        }),
        json!({
            "type": "input",
            "input_id": "same-id",
            "staged_path": export_path,
            "metadata": {"source_path": "bitwarden_export_plain.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["authenticated_vault_decryption"], true);
    assert_eq!(frames[0]["capabilities"]["pbkdf2_sha256"], true);
    assert_eq!(frames[0]["capabilities"]["argon2id"], true);
    assert_eq!(frames[0]["capabilities"]["persistent_key_material"], false);

    let dup_err = frames
        .iter()
        .find(|f| f["type"] == "error" && f["code"] == "PROTOCOL_ERROR")
        .unwrap();
    assert_eq!(dup_err["input_id"], "same-id");

    // Ensure atomic ordering flag is used in tests
    let flag = AtomicBool::new(false);
    flag.store(true, Ordering::Relaxed);
    assert!(flag.load(Ordering::Relaxed));
}

#[test]
fn encrypted_export_tampered_mac_and_unsupported_account_restricted_export() {
    let dir = tempdir().unwrap();
    let pw = "Export-Mac-Test-Password!";
    let salt = "SaltForMacTest";
    let kdf = KdfParams::Pbkdf2Sha256 { iterations: 500 };

    let mk = derive_master_key(pw.as_bytes(), salt.as_bytes(), &kdf).unwrap();
    let stretched = stretch_master_key(&mk);
    let validation = encrypt_enc_string_type2(
        b"00000000-0000-0000-0000-000000000001",
        &stretched.enc_key,
        stretched.mac_key.as_ref().unwrap(),
        &[0x11; 16],
    );
    let inner = json!({"encrypted": false, "items": []});
    let enc_data = encrypt_enc_string_type2(
        serde_json::to_string(&inner).unwrap().as_bytes(),
        &stretched.enc_key,
        stretched.mac_key.as_ref().unwrap(),
        &[0x12; 16],
    );

    // 1. Tamper encKeyValidation_DO_NOT_EDIT MAC
    let mut bad_val_chars: Vec<char> = validation.chars().collect();
    let pos = bad_val_chars.len() - 2;
    bad_val_chars[pos] = if bad_val_chars[pos] == 'A' { 'B' } else { 'A' };
    let bad_val: String = bad_val_chars.into_iter().collect();

    let tampered_val_path = dir.path().join("bitwarden_encrypted_export_badval.json");
    fs::write(
        &tampered_val_path,
        serde_json::to_vec(&json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": salt,
            "kdfType": 0,
            "kdfIterations": 500,
            "encKeyValidation_DO_NOT_EDIT": bad_val,
            "data": enc_data
        }))
        .unwrap(),
    )
    .unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-exp-badval",
            "config": {"bitwardenPassword": pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-exp-badval",
            "staged_path": tampered_val_path,
            "metadata": {"source_path": "bitwarden_encrypted_export_badval.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!stdout.contains(pw));
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "DECRYPTION_FAILED");

    // 2. Tamper data MAC (valid encKeyValidation_DO_NOT_EDIT)
    let mut bad_data_chars: Vec<char> = enc_data.chars().collect();
    let dpos = bad_data_chars.len() - 2;
    bad_data_chars[dpos] = if bad_data_chars[dpos] == 'A' { 'B' } else { 'A' };
    let bad_data: String = bad_data_chars.into_iter().collect();

    let tampered_data_path = dir.path().join("bitwarden_encrypted_export_baddata.json");
    fs::write(
        &tampered_data_path,
        serde_json::to_vec(&json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": salt,
            "kdfType": 0,
            "kdfIterations": 500,
            "encKeyValidation_DO_NOT_EDIT": validation,
            "data": bad_data
        }))
        .unwrap(),
    )
    .unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-exp-baddata",
            "config": {"bitwardenPassword": pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-exp-baddata",
            "staged_path": tampered_data_path,
            "metadata": {"source_path": "bitwarden_encrypted_export_baddata.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!stdout.contains(pw));
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "DECRYPTION_FAILED");

    // 3. Account-restricted encrypted export (passwordProtected: false) -> UNSUPPORTED_BITWARDEN_VAULT
    let acct_restricted_path = dir.path().join("bitwarden_encrypted_export_acct.json");
    fs::write(
        &acct_restricted_path,
        serde_json::to_vec(&json!({
            "encrypted": true,
            "passwordProtected": false,
            "encKeyValidation_DO_NOT_EDIT": validation,
            "items": []
        }))
        .unwrap(),
    )
    .unwrap();

    let (frames, _, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-exp-acct",
            "config": {"bitwardenPassword": pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-exp-acct",
            "staged_path": acct_restricted_path,
            "metadata": {"source_path": "bitwarden_encrypted_export_acct.json"}
        }),
        json!({"type": "finish"}),
    ]);
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "UNSUPPORTED_BITWARDEN_VAULT");
}

#[test]
fn oversized_input_and_invalid_context_are_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("data.json");
    fs::write(&path, vec![b' '; 2048]).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-limits",
            "config": {"maxInputBytes": 512}
        }),
        json!({
            "type": "input",
            "input_id": "in-too-big",
            "staged_path": path,
            "metadata": {"source_path": "Bitwarden/data.json"}
        }),
        json!({
            "type": "input",
            "input_id": "in-bad-path",
            "staged_path": path,
            "metadata": {"source_path": "/a/b/c/d/data.json"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let errs: Vec<&Value> = frames.iter().filter(|f| f["type"] == "error").collect();
    assert_eq!(errs.len(), 2);
    assert_eq!(errs[0]["code"], "INPUT_LIMIT");
    assert_eq!(errs[1]["code"], "INVALID_CONTEXT");
}
