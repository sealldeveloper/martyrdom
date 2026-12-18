use base64::{Engine as _, engine::general_purpose::STANDARD};
use martyrdom_authenticator_backup_recovery::{
    CollectingSink, InputMessage, PLUGIN_ID, PluginError, RecoveryConfig,
    crypto::{
        aes_256_gcm_encrypt_combined, argon2id_derive_key, crypto_secretbox_seal, pbkdf2_sha1_key,
        pbkdf2_sha256_key, scrypt_derive, xchacha20_poly1305_encrypt,
    },
    recover_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-authenticator-backup-recovery"))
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
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "stderr: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

fn input_message(input_id: &str, staged_path: &Path, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: input_id.to_owned(),
        object_id: None,
        staged_path: staged_path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

fn sample_aegis_db_json() -> Value {
    json!({
        "version": 3,
        "entries": [
            {
                "type": "totp",
                "uuid": "11111111-1111-4111-8111-111111111111",
                "name": "alice@corp.test",
                "issuer": "GitHub",
                "note": "Primary engineering MFA",
                "info": {
                    "secret": "JBSWY3DPEHPK3PXP",
                    "algo": "SHA1",
                    "digits": 6,
                    "period": 30
                }
            },
            {
                "type": "hotp",
                "uuid": "22222222-2222-4222-8222-222222222222",
                "name": "yubikey-backup",
                "issuer": "CorpVPN",
                "note": "",
                "info": {
                    "secret": "GEZDGNBVGY3TQOJQ",
                    "algo": "SHA256",
                    "digits": 8,
                    "counter": 17
                }
            },
            {
                "type": "steam",
                "uuid": "33333333-3333-4333-8333-333333333333",
                "name": "alice_gamer",
                "issuer": "Steam",
                "note": "Steam Guard",
                "info": {
                    "secret": "KRUGS4ZANFZSAYJA",
                    "algo": "SHA1",
                    "digits": 5,
                    "period": 30
                }
            },
            {
                "type": "yandex",
                "uuid": "44444444-4444-4444-8444-444444444444",
                "name": "alice@yandex.test",
                "issuer": "Yandex",
                "note": "Yandex OTP",
                "info": {
                    "secret": "MFRGGZDFMZTWQ2LK",
                    "algo": "SHA256",
                    "digits": 8,
                    "period": 30
                }
            }
        ]
    })
}

fn build_aegis_plaintext() -> Vec<u8> {
    serde_json::to_vec_pretty(&json!({
        "version": 1,
        "header": {
            "slots": null,
            "params": null
        },
        "db": sample_aegis_db_json()
    }))
    .unwrap()
}

fn build_aegis_encrypted(password: &str, n: usize, r: usize, p: usize) -> Vec<u8> {
    let salt = [0x11u8; 32];
    let master_key = [0x22u8; 32];
    let key_nonce = [0x33u8; 12];
    let db_nonce = [0x44u8; 12];

    let mut slot_key = [0u8; 32];
    scrypt_derive(password.as_bytes(), &salt, n, r, p, &mut slot_key, None).unwrap();

    let wrapped = aes_256_gcm_encrypt_combined(&slot_key, &key_nonce, &master_key).unwrap();
    let wrapped_ct = &wrapped[..wrapped.len() - 16];
    let wrapped_tag = &wrapped[wrapped.len() - 16..];

    let db_plain = serde_json::to_vec(&sample_aegis_db_json()).unwrap();
    let db_enc = aes_256_gcm_encrypt_combined(&master_key, &db_nonce, &db_plain).unwrap();
    let db_ct = &db_enc[..db_enc.len() - 16];
    let db_tag = &db_enc[db_enc.len() - 16..];

    serde_json::to_vec_pretty(&json!({
        "version": 1,
        "header": {
            "slots": [
                {
                    "type": 2,
                    "uuid": "bio-slot-1"
                },
                {
                    "type": 1,
                    "uuid": "pw-slot-1",
                    "key": hex::encode(wrapped_ct),
                    "key_params": {
                        "nonce": hex::encode(key_nonce),
                        "tag": hex::encode(wrapped_tag)
                    },
                    "n": n,
                    "r": r,
                    "p": p,
                    "salt": hex::encode(salt),
                    "repaired": true
                }
            ],
            "params": {
                "nonce": hex::encode(db_nonce),
                "tag": hex::encode(db_tag)
            }
        },
        "db": STANDARD.encode(db_ct)
    }))
    .unwrap()
}

fn build_2fas_plaintext() -> Vec<u8> {
    serde_json::to_vec_pretty(&json!({
        "services": [
            {
                "name": "AWS",
                "secret": "NBSWY3DPEB3W64TMMQ",
                "otp": {
                    "issuer": "Amazon Web Services",
                    "account": "root@prod.test",
                    "tokenType": "TOTP",
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 30
                }
            }
        ],
        "groups": [],
        "schemaVersion": 4,
        "appOrigin": "android"
    }))
    .unwrap()
}

fn build_2fas_encrypted(password: &str) -> Vec<u8> {
    let services_json = serde_json::to_vec(&json!([
        {
            "name": "Cloudflare",
            "secret": "ORSXG5A=",
            "otp": {
                "issuer": "Cloudflare",
                "account": "ops@example.test",
                "tokenType": "TOTP",
                "algorithm": "SHA256",
                "digits": 8,
                "period": 30
            }
        },
        {
            "name": "HardwareToken",
            "secret": "MZXW6YTBOI",
            "otp": {
                "issuer": "CorpHW",
                "account": "token-01",
                "tokenType": "HOTP",
                "algorithm": "SHA1",
                "digits": 6,
                "counter": 9
            }
        }
    ]))
    .unwrap();

    let salt = [0x55u8; 32];
    let iv = [0x66u8; 12];
    let key = pbkdf2_sha256_key(password.as_bytes(), &salt, 10_000).unwrap();
    let ct_with_tag = aes_256_gcm_encrypt_combined(&key, &iv, &services_json).unwrap();
    let services_encrypted = format!(
        "{}:{}:{}",
        STANDARD.encode(&ct_with_tag),
        STANDARD.encode(salt),
        STANDARD.encode(iv)
    );

    serde_json::to_vec_pretty(&json!({
        "services": [],
        "groups": [],
        "schemaVersion": 4,
        "appOrigin": "ios",
        "servicesEncrypted": services_encrypted
    }))
    .unwrap()
}

fn build_andotp_v2(password: &str, iterations: u32) -> Vec<u8> {
    let entries_json = serde_json::to_vec(&json!([
        {
            "secret": "JBSWY3DPEHPK3PXP",
            "issuer": "GitLab",
            "label": "dev@corp.test",
            "digits": 6,
            "type": "TOTP",
            "algorithm": "SHA1",
            "period": 30,
            "tags": ["work", "git"]
        },
        {
            "secret": "KRSXG5CTMVRXEZLU",
            "issuer": "Steam",
            "label": "steam_user",
            "digits": 5,
            "type": "STEAM",
            "algorithm": "SHA1",
            "period": 30,
            "tags": []
        }
    ]))
    .unwrap();

    let salt = [0x77u8; 12];
    let iv = [0x88u8; 12];
    let key = pbkdf2_sha1_key(password.as_bytes(), &salt, iterations).unwrap();
    let ct_with_tag = aes_256_gcm_encrypt_combined(&key, &iv, &entries_json).unwrap();

    let mut out = Vec::with_capacity(4 + 12 + 12 + ct_with_tag.len());
    out.extend_from_slice(&iterations.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct_with_tag);
    out
}

fn build_andotp_v1(password: &str) -> Vec<u8> {
    let entries_json = serde_json::to_vec(&json!([
        {
            "secret": "NB2HI4DTHIXS653XO4",
            "issuer": "LegacyCorp",
            "label": "legacy@corp.test",
            "digits": 6,
            "type": "TOTP",
            "algorithm": "SHA1",
            "period": 30,
            "tags": ["legacy"]
        }
    ]))
    .unwrap();

    let iv = [0x99u8; 12]; // 0x99999999 > 5_000_000 so it exercises v1 detection directly!
    let mut key = [0u8; 32];
    key.copy_from_slice(&Sha256::digest(password.as_bytes()));
    let ct_with_tag = aes_256_gcm_encrypt_combined(&key, &iv, &entries_json).unwrap();

    let mut out = Vec::with_capacity(12 + ct_with_tag.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct_with_tag);
    out
}

fn build_ente_encrypted(password: &str, use_xchacha: bool) -> Vec<u8> {
    let salt = [0xabu8; 16];
    let nonce = [0xcdu8; 24];
    let mem_limit: u64 = 64 * 1024; // 64 KiB for fast tests
    let ops_limit: u32 = 2;

    let plaintext = concat!(
        "otpauth://totp/Proton:alice%40proton.test?secret=JBSWY3DPEHPK3PXP&issuer=Proton&algorithm=SHA1&digits=6&period=30\n",
        "otpauth://hotp/SSH-Bastion:ops?secret=MZXW6YTBOI&issuer=SSH-Bastion&algorithm=SHA256&digits=8&counter=5\n"
    );

    let key = argon2id_derive_key(password.as_bytes(), &salt, mem_limit, ops_limit, 1).unwrap();
    let ct = if use_xchacha {
        xchacha20_poly1305_encrypt(plaintext.as_bytes(), &nonce, &key, &[])
    } else {
        crypto_secretbox_seal(plaintext.as_bytes(), &nonce, &key)
    };

    serde_json::to_vec_pretty(&json!({
        "version": 1,
        "kdfParams": {
            "memLimit": mem_limit,
            "opsLimit": ops_limit,
            "salt": STANDARD.encode(salt)
        },
        "nonce": STANDARD.encode(nonce),
        "encryptedData": STANDARD.encode(ct)
    }))
    .unwrap()
}

fn write_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_pb_bytes(buf: &mut Vec<u8>, field_num: u64, data: &[u8]) {
    write_varint(buf, (field_num << 3) | 2);
    write_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn write_pb_varint(buf: &mut Vec<u8>, field_num: u64, val: u64) {
    write_varint(buf, field_num << 3);
    write_varint(buf, val);
}

fn build_google_migration_uri() -> String {
    // Entry 1: TOTP, SHA256, 8 digits, secret bytes -> Base32 "JBSWY3DPEHPK3PXP"
    let mut entry1 = Vec::new();
    write_pb_bytes(
        &mut entry1,
        1,
        &[0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef],
    );
    write_pb_bytes(&mut entry1, 2, b"Google:alice@gmail.test");
    write_pb_bytes(&mut entry1, 3, b"Google");
    write_pb_varint(&mut entry1, 4, 2); // SHA256
    write_pb_varint(&mut entry1, 5, 2); // EIGHT (8)
    write_pb_varint(&mut entry1, 6, 2); // TOTP

    // Entry 2: HOTP, SHA1, 6 digits, counter=42, secret b"foobar" -> Base32 "MZXW6YTBOI"
    let mut entry2 = Vec::new();
    write_pb_bytes(&mut entry2, 1, b"foobar");
    write_pb_bytes(&mut entry2, 2, b"vault-admin");
    write_pb_bytes(&mut entry2, 3, b"CorpVault");
    write_pb_varint(&mut entry2, 4, 1); // SHA1
    write_pb_varint(&mut entry2, 5, 1); // SIX (6)
    write_pb_varint(&mut entry2, 6, 1); // HOTP
    write_pb_varint(&mut entry2, 7, 42); // counter

    let mut payload = Vec::new();
    write_pb_bytes(&mut payload, 1, &entry1);
    write_pb_bytes(&mut payload, 1, &entry2);
    write_pb_varint(&mut payload, 2, 1); // version = 1
    write_pb_varint(&mut payload, 3, 1); // batch_size = 1
    write_pb_varint(&mut payload, 4, 0); // batch_index = 0

    let b64 = STANDARD.encode(&payload);
    let url_encoded = b64
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    format!("otpauth-migration://offline?data={url_encoded}")
}

#[test]
fn aegis_plaintext_and_encrypted_roundtrips_and_zero_leak() {
    let dir = tempdir().unwrap();

    // 1. Plaintext Aegis
    let plain_path = dir.path().join("aegis-backup-plain.json");
    fs::write(&plain_path, build_aegis_plaintext()).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "aegis-1", "config": {}}),
        json!({
            "type": "input",
            "input_id": "aegis-plain",
            "staged_path": plain_path,
            "metadata": {"source_path": "Users/alice/Downloads/aegis-backup-2026.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 4);
    assert_eq!(artifacts[0]["artifact"]["type"], "auth.totp_entry");
    assert_eq!(artifacts[0]["artifact"]["category"], "credential-access");
    assert_eq!(artifacts[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["app"], "Aegis");
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["decryption_status"],
        "plaintext"
    );
    assert_eq!(artifacts[0]["artifact"]["attributes"]["otp_type"], "totp");
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["secret"],
        "JBSWY3DPEHPK3PXP"
    );
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["secret_fields"],
        json!(["secret"])
    );
    assert_eq!(artifacts[1]["artifact"]["attributes"]["otp_type"], "hotp");
    assert_eq!(artifacts[1]["artifact"]["attributes"]["counter"], 17);
    assert_eq!(artifacts[2]["artifact"]["attributes"]["otp_type"], "steam");
    assert_eq!(artifacts[2]["artifact"]["attributes"]["digits"], 5);
    assert_eq!(artifacts[3]["artifact"]["attributes"]["otp_type"], "yandex");
    assert_eq!(artifacts[0]["artifact"]["provenance"]["parser"], PLUGIN_ID);

    // 2. Encrypted Aegis: correct password, wrong password, missing password
    let vault_pw = "Aegis-Master-Passphrase-98765!";
    let wrong_pw = "Wrong-Aegis-Passphrase-00000!";
    let enc_path = dir.path().join("aegis-backup-enc.json");
    fs::write(&enc_path, build_aegis_encrypted(vault_pw, 1024, 8, 1)).unwrap();

    // 2a. Missing password -> locked inventory-only, zero secrets
    let (frames, stdout, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "aegis-lock", "config": {}}),
        json!({
            "type": "input",
            "input_id": "aegis-locked",
            "staged_path": enc_path,
            "metadata": {"source_path": "Backup/aegis-backup-20260401.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!stdout.contains("JBSWY3DPEHPK3PXP"));
    let locked_arts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(locked_arts.len(), 1);
    assert_eq!(locked_arts[0]["artifact"]["sensitivity"], "private");
    assert_eq!(
        locked_arts[0]["artifact"]["attributes"]["decryption_status"],
        "locked"
    );
    assert!(locked_arts[0]["artifact"]["attributes"].get("secret").is_none());
    let kdf = locked_arts[0]["artifact"]["attributes"]["kdf_summary"]
        .as_str()
        .unwrap();
    assert!(kdf.contains("scrypt(n=1024, r=8, p=1)"));
    assert!(kdf.contains("slots=2 (password_slots=1)"));

    // 2b. Wrong password -> wrong_password artifact + DECRYPTION_FAILED, zero leak
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "aegis-wrong",
            "config": {"authenticatorPassword": wrong_pw}
        }),
        json!({
            "type": "input",
            "input_id": "aegis-wrong",
            "staged_path": enc_path,
            "metadata": {"source_path": "Backup/aegis-backup-20260401.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(wrong_pw));
    assert!(!stdout.contains("JBSWY3DPEHPK3PXP"));
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "private");
    assert_eq!(
        art["artifact"]["attributes"]["decryption_status"],
        "wrong_password"
    );
    assert!(art["artifact"]["attributes"].get("secret").is_none());
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "DECRYPTION_FAILED");

    // 2c. Correct password -> decrypted entries, zero password reflection
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "aegis-ok",
            "config": {"authenticatorPassword": vault_pw}
        }),
        json!({
            "type": "input",
            "input_id": "aegis-ok",
            "staged_path": enc_path,
            "metadata": {"source_path": "Backup/aegis-backup-20260401.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(vault_pw));
    let dec_arts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(dec_arts.len(), 4);
    assert_eq!(
        dec_arts[0]["artifact"]["attributes"]["decryption_status"],
        "decrypted"
    );
    assert_eq!(
        dec_arts[0]["artifact"]["attributes"]["secret"],
        "JBSWY3DPEHPK3PXP"
    );
    assert_eq!(dec_arts[0]["artifact"]["sensitivity"], "secret");
}

#[test]
fn twofas_plaintext_and_encrypted_roundtrip() {
    let dir = tempdir().unwrap();

    // Plaintext 2FAS
    let plain_path = dir.path().join("export.2fas");
    fs::write(&plain_path, build_2fas_plaintext()).unwrap();
    let cfg = RecoveryConfig::from_json(&json!({})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input_message("2fas-p", &plain_path, "Downloads/export.2fas"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts[0].attributes["app"], "2FAS");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "plaintext");
    assert_eq!(sink.artifacts[0].attributes["issuer"], "Amazon Web Services");
    assert_eq!(sink.artifacts[0].attributes["account_name"], "root@prod.test");
    assert_eq!(sink.artifacts[0].attributes["secret"], "NBSWY3DPEB3W64TMMQ");

    // Encrypted 2FAS
    let pw = "2FAS-Backup-Passphrase#2026";
    let enc_path = dir.path().join("encrypted.2fas");
    fs::write(&enc_path, build_2fas_encrypted(pw)).unwrap();

    // Locked
    let mut locked_sink = CollectingSink::default();
    let stats = recover_input(
        &input_message("2fas-l", &enc_path, "Downloads/encrypted.2fas"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut locked_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 0);
    assert_eq!(locked_sink.artifacts[0].sensitivity, "private");
    assert_eq!(locked_sink.artifacts[0].attributes["decryption_status"], "locked");
    assert!(locked_sink.artifacts[0].attributes.get("secret").is_none());

    // Decrypted
    let cfg_pw = RecoveryConfig::from_json(&json!({"authenticatorPassword": pw})).unwrap();
    let mut dec_sink = CollectingSink::default();
    let stats = recover_input(
        &input_message("2fas-d", &enc_path, "Downloads/encrypted.2fas"),
        &cfg_pw,
        Arc::new(AtomicBool::new(false)),
        &mut dec_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(dec_sink.artifacts[0].attributes["decryption_status"], "decrypted");
    assert_eq!(dec_sink.artifacts[0].attributes["issuer"], "Cloudflare");
    assert_eq!(dec_sink.artifacts[0].attributes["algorithm"], "SHA256");
    assert_eq!(dec_sink.artifacts[0].attributes["digits"], 8);
    assert_eq!(dec_sink.artifacts[0].attributes["secret"], "ORSXG5A=");
    assert_eq!(dec_sink.artifacts[1].attributes["otp_type"], "hotp");
    assert_eq!(dec_sink.artifacts[1].attributes["counter"], 9);
}

#[test]
fn andotp_v2_and_v1_roundtrip_and_locked() {
    let dir = tempdir().unwrap();
    let pw = "andOTP-Vault-Secret-42!";

    // v2
    let v2_path = dir.path().join("otp_accounts_2026.json.aes");
    fs::write(&v2_path, build_andotp_v2(pw, 1000)).unwrap();

    // Locked v2
    let cfg_none = RecoveryConfig::from_json(&json!({})).unwrap();
    let mut locked_sink = CollectingSink::default();
    recover_input(
        &input_message("andotp-l", &v2_path, "Backups/otp_accounts_2026.json.aes"),
        &cfg_none,
        Arc::new(AtomicBool::new(false)),
        &mut locked_sink,
    )
    .unwrap();
    assert_eq!(locked_sink.artifacts.len(), 1);
    assert_eq!(locked_sink.artifacts[0].attributes["app"], "andOTP");
    assert_eq!(locked_sink.artifacts[0].attributes["decryption_status"], "locked");
    assert!(
        locked_sink.artifacts[0].attributes["kdf_summary"]
            .as_str()
            .unwrap()
            .contains("iterations=1000")
    );

    // Decrypted v2
    let cfg_pw = RecoveryConfig::from_json(&json!({"authenticatorPassword": pw})).unwrap();
    let mut dec_sink = CollectingSink::default();
    let stats = recover_input(
        &input_message("andotp-v2", &v2_path, "Backups/otp_accounts_2026.json.aes"),
        &cfg_pw,
        Arc::new(AtomicBool::new(false)),
        &mut dec_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(dec_sink.artifacts[0].attributes["app"], "andOTP");
    assert_eq!(dec_sink.artifacts[0].attributes["issuer"], "GitLab");
    assert_eq!(dec_sink.artifacts[0].attributes["account_name"], "dev@corp.test");
    assert_eq!(dec_sink.artifacts[0].attributes["note"], "tags: work, git");
    assert_eq!(dec_sink.artifacts[1].attributes["otp_type"], "steam");
    assert_eq!(dec_sink.artifacts[1].attributes["digits"], 5);

    // Decrypted v1
    let v1_path = dir.path().join("legacy_accounts.json.aes");
    fs::write(&v1_path, build_andotp_v1(pw)).unwrap();
    let mut v1_sink = CollectingSink::default();
    let stats = recover_input(
        &input_message("andotp-v1", &v1_path, "Backups/legacy_accounts.json.aes"),
        &cfg_pw,
        Arc::new(AtomicBool::new(false)),
        &mut v1_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(v1_sink.artifacts[0].attributes["issuer"], "LegacyCorp");
    assert_eq!(v1_sink.artifacts[0].attributes["secret"], "NB2HI4DTHIXS653XO4");
}

#[test]
fn ente_auth_encrypted_and_plaintext_roundtrip() {
    let dir = tempdir().unwrap();
    let pw = "Ente-Argon2id-Passphrase!2026";

    // Encrypted XSalsa20-Poly1305 (crypto_secretbox)
    let xsalsa_path = dir.path().join("ente_auth_backup.json");
    fs::write(&xsalsa_path, build_ente_encrypted(pw, false)).unwrap();
    let cfg_pw = RecoveryConfig::from_json(&json!({"authenticatorPassword": pw})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input_message("ente-xsalsa", &xsalsa_path, "Exports/ente_auth_backup.json"),
        &cfg_pw,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(sink.artifacts[0].attributes["app"], "Ente Auth");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "decrypted");
    assert_eq!(sink.artifacts[0].attributes["issuer"], "Proton");
    assert_eq!(sink.artifacts[0].attributes["account_name"], "alice@proton.test");
    assert_eq!(sink.artifacts[0].attributes["secret"], "JBSWY3DPEHPK3PXP");
    assert!(
        sink.artifacts[0].attributes["kdf_summary"]
            .as_str()
            .unwrap()
            .contains("xsalsa20-poly1305")
    );
    assert_eq!(sink.artifacts[1].attributes["otp_type"], "hotp");
    assert_eq!(sink.artifacts[1].attributes["counter"], 5);

    // Encrypted XChaCha20-Poly1305
    let xchacha_path = dir.path().join("ente_auth_xchacha.json");
    fs::write(&xchacha_path, build_ente_encrypted(pw, true)).unwrap();
    let mut xc_sink = CollectingSink::default();
    let stats = recover_input(
        &input_message("ente-xchacha", &xchacha_path, "Exports/ente_auth_xchacha.json"),
        &cfg_pw,
        Arc::new(AtomicBool::new(false)),
        &mut xc_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert!(
        xc_sink.artifacts[0].attributes["kdf_summary"]
            .as_str()
            .unwrap()
            .contains("xchacha20-poly1305")
    );

    // Plaintext otpauth:// export
    let plain_path = dir.path().join("ente_auth_export.txt");
    fs::write(
        &plain_path,
        "# Ente Auth plaintext export\n\notpauth://totp/Fastmail:bob%40fastmail.test?secret=GEZDGNBVGY3TQOJQ&issuer=Fastmail&digits=6&period=30\n",
    )
    .unwrap();
    let cfg_none = RecoveryConfig::from_json(&json!({})).unwrap();
    let mut p_sink = CollectingSink::default();
    let stats = recover_input(
        &input_message("ente-plain", &plain_path, "Exports/ente_auth_export.txt"),
        &cfg_none,
        Arc::new(AtomicBool::new(false)),
        &mut p_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(p_sink.artifacts[0].attributes["app"], "Ente Auth");
    assert_eq!(p_sink.artifacts[0].attributes["decryption_status"], "plaintext");
    assert_eq!(p_sink.artifacts[0].attributes["issuer"], "Fastmail");
    assert_eq!(p_sink.artifacts[0].attributes["account_name"], "bob@fastmail.test");
}

#[test]
fn google_authenticator_migration_protobuf_base32() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("otpauth_migration.txt");
    fs::write(&path, format!("{}\n", build_google_migration_uri())).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "gauth-1", "config": {}}),
        json!({
            "type": "input",
            "input_id": "gauth-1",
            "staged_path": path,
            "metadata": {"source_path": "otpauth_migration.txt"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    let arts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(arts.len(), 2);

    assert_eq!(arts[0]["artifact"]["attributes"]["app"], "Google Authenticator");
    assert_eq!(arts[0]["artifact"]["attributes"]["otp_type"], "totp");
    assert_eq!(arts[0]["artifact"]["attributes"]["issuer"], "Google");
    assert_eq!(arts[0]["artifact"]["attributes"]["account_name"], "alice@gmail.test");
    assert_eq!(arts[0]["artifact"]["attributes"]["secret"], "JBSWY3DPEHPK3PXP");
    assert_eq!(arts[0]["artifact"]["attributes"]["algorithm"], "SHA256");
    assert_eq!(arts[0]["artifact"]["attributes"]["digits"], 8);
    assert_eq!(arts[0]["artifact"]["attributes"]["period"], 30);
    assert_eq!(arts[0]["artifact"]["sensitivity"], "secret");

    assert_eq!(arts[1]["artifact"]["attributes"]["app"], "Google Authenticator");
    assert_eq!(arts[1]["artifact"]["attributes"]["otp_type"], "hotp");
    assert_eq!(arts[1]["artifact"]["attributes"]["issuer"], "CorpVault");
    assert_eq!(arts[1]["artifact"]["attributes"]["account_name"], "vault-admin");
    assert_eq!(arts[1]["artifact"]["attributes"]["secret"], "MZXW6YTBOI");
    assert_eq!(arts[1]["artifact"]["attributes"]["algorithm"], "SHA1");
    assert_eq!(arts[1]["artifact"]["attributes"]["digits"], 6);
    assert_eq!(arts[1]["artifact"]["attributes"]["counter"], 42);
}

#[test]
fn security_bounds_symlink_rejection_and_cancellation() {
    let dir = tempdir().unwrap();

    // 1. Symlink rejection
    #[cfg(unix)]
    {
        let target = dir.path().join("real-aegis.json");
        fs::write(&target, build_aegis_plaintext()).unwrap();
        let link = dir.path().join("aegis-link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let cfg = RecoveryConfig::from_json(&json!({})).unwrap();
        let mut sink = CollectingSink::default();
        let err = recover_input(
            &input_message("sym-1", &link, "aegis-link.json"),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(err.code(), "INPUT_LIMIT");
        assert!(sink.artifacts.is_empty());
    }

    // 2. Cancellation
    let plain_path = dir.path().join("aegis-cancel.json");
    fs::write(&plain_path, build_aegis_plaintext()).unwrap();
    let cancelled = Arc::new(AtomicBool::new(true));
    let cfg = RecoveryConfig::from_json(&json!({})).unwrap();
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &input_message("cancel-1", &plain_path, "aegis-cancel.json"),
        &cfg,
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");

    // 3. Protocol-level cancel frame
    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "cancel-run", "config": {}}),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "cancel-in",
            "staged_path": plain_path,
            "metadata": {"source_path": "aegis-cancel.json"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "CANCELLED");
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);

    // 4. Over-bound KDF work factor (Ente Auth memLimit > 256 MiB)
    let dos_ente = dir.path().join("ente_auth_dos.json");
    fs::write(
        &dos_ente,
        serde_json::to_vec(&json!({
            "version": 1,
            "kdfParams": {
                "memLimit": 512u64 * 1024 * 1024,
                "opsLimit": 3,
                "salt": STANDARD.encode([0x11u8; 16])
            },
            "nonce": STANDARD.encode([0x22u8; 24]),
            "encryptedData": STANDARD.encode([0x33u8; 32])
        }))
        .unwrap(),
    )
    .unwrap();
    let mut dos_sink = CollectingSink::default();
    let err = recover_input(
        &input_message("dos-1", &dos_ente, "ente_auth_dos.json"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut dos_sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "KDF_WORK_FACTOR_LIMIT");

    // 5. Over-bound scrypt N (> 2^20) on Aegis
    let dos_aegis = dir.path().join("aegis-dos.json");
    fs::write(
        &dos_aegis,
        serde_json::to_vec(&json!({
            "version": 1,
            "header": {
                "slots": [{
                    "type": 1,
                    "n": 1u64 << 21,
                    "r": 8,
                    "p": 1,
                    "salt": hex::encode([0x11u8; 32]),
                    "key": hex::encode([0x22u8; 32]),
                    "key_params": {
                        "nonce": hex::encode([0x33u8; 12]),
                        "tag": hex::encode([0x44u8; 16])
                    }
                }],
                "params": {
                    "nonce": hex::encode([0x55u8; 12]),
                    "tag": hex::encode([0x66u8; 16])
                }
            },
            "db": STANDARD.encode([0x77u8; 32])
        }))
        .unwrap(),
    )
    .unwrap();
    let cfg_pw = RecoveryConfig::from_json(&json!({"authenticatorPassword": "test"})).unwrap();
    let err = recover_input(
        &input_message("dos-aegis", &dos_aegis, "aegis-dos.json"),
        &cfg_pw,
        Arc::new(AtomicBool::new(false)),
        &mut dos_sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "KDF_WORK_FACTOR_LIMIT");

    // 6. Verify Ordering::Relaxed smoke check for cooperative cancel flag
    let flag = Arc::new(AtomicBool::new(false));
    flag.store(true, Ordering::Relaxed);
    assert!(flag.load(Ordering::Relaxed));

    // 7. Subprocess invalid config allowlist rejection with zero secret reflection
    let secret_sentinel = "NeverReflectThisUnknownConfigSecret!999";
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "bad-cfg",
            "config": {"bogusOption": secret_sentinel}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(secret_sentinel));
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "INVALID_CONFIG");

    // 8. Wrong passwords on 2FAS, andOTP, and Ente Auth emit wrong_password + DECRYPTION_FAILED with zero leaks
    let wrong_pw = "DefinitelyWrongAuthenticatorPass#000";
    let cfg_wrong = RecoveryConfig::from_json(&json!({"authenticatorPassword": wrong_pw})).unwrap();

    let enc_2fas = dir.path().join("wrong.2fas");
    fs::write(&enc_2fas, build_2fas_encrypted("Real2FasPass")).unwrap();
    let mut s1 = CollectingSink::default();
    let e1 = recover_input(
        &input_message("w-2fas", &enc_2fas, "wrong.2fas"),
        &cfg_wrong,
        Arc::new(AtomicBool::new(false)),
        &mut s1,
    )
    .unwrap_err();
    assert_eq!(e1.code(), "DECRYPTION_FAILED");
    assert!(!e1.to_string().contains(wrong_pw));
    assert_eq!(s1.artifacts[0].attributes["decryption_status"], "wrong_password");
    assert!(s1.artifacts[0].attributes.get("secret").is_none());

    let enc_andotp = dir.path().join("wrong.json.aes");
    fs::write(&enc_andotp, build_andotp_v2("RealAndOtpPass", 1000)).unwrap();
    let mut s2 = CollectingSink::default();
    let e2 = recover_input(
        &input_message("w-andotp", &enc_andotp, "wrong.json.aes"),
        &cfg_wrong,
        Arc::new(AtomicBool::new(false)),
        &mut s2,
    )
    .unwrap_err();
    assert_eq!(e2.code(), "DECRYPTION_FAILED");
    assert_eq!(s2.artifacts[0].attributes["decryption_status"], "wrong_password");
    assert!(s2.artifacts[0].attributes.get("secret").is_none());

    let enc_ente = dir.path().join("ente_auth_wrong.json");
    fs::write(&enc_ente, build_ente_encrypted("RealEntePass", false)).unwrap();
    let mut s3 = CollectingSink::default();
    let e3 = recover_input(
        &input_message("w-ente", &enc_ente, "ente_auth_wrong.json"),
        &cfg_wrong,
        Arc::new(AtomicBool::new(false)),
        &mut s3,
    )
    .unwrap_err();
    assert_eq!(e3.code(), "DECRYPTION_FAILED");
    assert_eq!(s3.artifacts[0].attributes["decryption_status"], "wrong_password");
    assert!(s3.artifacts[0].attributes.get("secret").is_none());
}
