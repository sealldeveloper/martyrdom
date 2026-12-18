use aes::{
    Aes128, Aes256,
    cipher::{BlockEncrypt, KeyInit as AesKeyInit, generic_array::GenericArray},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use blowfish::Blowfish;
use cbc::cipher::{
    BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use hmac::{Hmac, Mac};
use martyrdom_terminal_sftp_credentials_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig, recover_input,
};
use martyrdom_windows_dpapi::derive_dpapi_prekeys_from_password;
use md5::{Digest as _, Md5};
use pbkdf2::pbkdf2_hmac;
use rc4::{Key as Rc4Key, Rc4, StreamCipher, consts::U16, consts::U32};
use serde_json::{Map, Value, json};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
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

const SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";
const WIN_USER: &str = "AliceAdmin";
const GUID_A: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const MASTER_KEY_A_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";
const DPAPI_USER_PASS: &str = "AliceSyntheticPass#2026";
const DPAPI_PREKEY_HEX: &str = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";

const SECURECRT_KEY1: [u8; 16] = [
    0x24, 0xA6, 0x3D, 0xDE, 0x5B, 0xD3, 0xB3, 0x82, 0x9C, 0x7E, 0x06, 0xF4, 0x08, 0x16, 0xAA, 0x07,
];
const SECURECRT_KEY2: [u8; 16] = [
    0x5F, 0xB0, 0x45, 0xA2, 0x94, 0x17, 0xD9, 0x16, 0xC6, 0xC6, 0xA2, 0xFF, 0x06, 0x41, 0x82, 0xB7,
];
const COREFTP_KEY: [u8; 16] = *b"hdfzpysvpzimorhk";
const FLASHFXP_KEY: &[u8] = b"yA36zA48dEhfrvghGRg57h5UlDv3";

// ---------- Independent Synthetic Fixture Encryptors ----------

fn encrypt_securecrt_v2_02(password: &str, passphrase: &str) -> String {
    let pw = password.as_bytes();
    let digest = Sha256::digest(pw);
    let mut pt = Vec::new();
    pt.extend_from_slice(&(pw.len() as u32).to_le_bytes());
    pt.extend_from_slice(pw);
    pt.extend_from_slice(&digest);
    // Pad to 16-byte boundary with deterministic non-zero bytes (like SecureCRT random padding).
    let rem = pt.len() % 16;
    if rem != 0 {
        for i in 0..(16 - rem) {
            pt.push(0xA0u8.wrapping_add(i as u8));
        }
    }
    let key = Sha256::digest(passphrase.as_bytes());
    let iv = [0u8; 16];
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&pt);
    format!("02:{}", hex::encode(ct))
}

fn encrypt_securecrt_legacy_u(password: &str) -> String {
    let mut pt: Vec<u8> = password
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    pt.extend_from_slice(&[0u8, 0u8]);
    while !pt.len().is_multiple_of(8) {
        pt.push(0x55);
    }
    let iv = [0u8; 8];
    let inner = cbc::Encryptor::<Blowfish>::new_from_slices(&SECURECRT_KEY2, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&pt);
    let mut wrapped = Vec::with_capacity(inner.len() + 8);
    wrapped.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    wrapped.extend_from_slice(&inner);
    wrapped.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    let outer = cbc::Encryptor::<Blowfish>::new_from_slices(&SECURECRT_KEY1, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&wrapped);
    format!("u{}", hex::encode(outer))
}

fn encrypt_xshell_v50(password: &str) -> String {
    let key = Md5::digest(b"!X@s#h$e%l^l&");
    let mut ct = password.as_bytes().to_vec();
    let mut cipher = Rc4::<U16>::new(Rc4Key::<U16>::from_slice(&key));
    cipher.apply_keystream(&mut ct);
    ct.extend_from_slice(&Sha256::digest(password.as_bytes()));
    BASE64.encode(ct)
}

fn encrypt_xshell_sha256_key(password: &str, key_material: &str) -> String {
    let key = Sha256::digest(key_material.as_bytes());
    let mut ct = password.as_bytes().to_vec();
    let mut cipher = Rc4::<U32>::new(Rc4Key::<U32>::from_slice(&key));
    cipher.apply_keystream(&mut ct);
    ct.extend_from_slice(&Sha256::digest(password.as_bytes()));
    BASE64.encode(ct)
}

fn encrypt_royalts_rts1(plaintext: &[u8], password: &str, iterations: u32) -> String {
    let salt = [0x27u8; 16];
    let iv = [0x91u8; 16];
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha1>(password.as_bytes(), &salt, iterations, &mut key);
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut header = Vec::new();
    header.extend_from_slice(b"RTS1");
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&iv);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    mac.update(&header);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();
    let mut blob = header;
    blob.extend_from_slice(&tag);
    blob.extend_from_slice(&ct);
    BASE64.encode(blob)
}

fn encrypt_coreftp_pw(password: &str, pkcs7: bool) -> String {
    let mut buf = password.as_bytes().to_vec();
    if pkcs7 {
        let pad = 16 - (buf.len() % 16);
        buf.extend(std::iter::repeat_n(pad as u8, pad));
    } else {
        let rem = buf.len() % 16;
        if rem != 0 {
            buf.extend(std::iter::repeat_n(0u8, 16 - rem));
        } else if buf.is_empty() {
            buf.extend([0u8; 16]);
        }
    }
    let cipher = Aes128::new_from_slice(&COREFTP_KEY).unwrap();
    for block in buf.chunks_exact_mut(16) {
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
    }
    hex::encode(buf)
}

fn encrypt_flashfxp_pass(password: &str, seed: u8) -> String {
    let mut out = Vec::with_capacity(password.len() + 1);
    out.push(seed);
    for (i, &b) in password.as_bytes().iter().enumerate() {
        let prev = *out.last().unwrap();
        let next = b.wrapping_add(prev) ^ FLASHFXP_KEY[i % FLASHFXP_KEY.len()];
        out.push(next);
    }
    hex::encode(out)
}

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

fn build_synthetic_dpapi_blob(guid: &str, master_key: &[u8; 64], plaintext: &[u8], seed: u8) -> Vec<u8> {
    let mk_sha1 = Sha1::digest(master_key);
    let salt = [seed; 32];
    let hmac_salt = [seed.wrapping_add(1); 32];

    let session_key = hmac_sha512(&mk_sha1, &salt);
    let iv = [0u8; 16];
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&session_key[..32], &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut blob = Vec::new();
    blob.extend(1u32.to_le_bytes());
    blob.extend(hex::decode("d08c9ddf0115d1118c7a00c04fc297eb").unwrap());
    let to_sign_start = blob.len();
    blob.extend(1u32.to_le_bytes());
    blob.extend(guid_to_mixed_endian(guid));
    blob.extend(0u32.to_le_bytes());
    blob.extend(2u32.to_le_bytes());
    blob.extend([0u8, 0u8]);
    blob.extend(0x6610u32.to_le_bytes());
    blob.extend(256u32.to_le_bytes());
    blob.extend((salt.len() as u32).to_le_bytes());
    blob.extend(salt);
    blob.extend(0u32.to_le_bytes());
    blob.extend(0x800eu32.to_le_bytes());
    blob.extend(512u32.to_le_bytes());
    blob.extend((hmac_salt.len() as u32).to_le_bytes());
    blob.extend(hmac_salt);
    blob.extend((ciphertext.len() as u32).to_le_bytes());
    blob.extend(&ciphertext);

    let mut sign_msg = hmac_salt.to_vec();
    sign_msg.extend_from_slice(&blob[to_sign_start..]);
    let signature = hmac_sha512(&mk_sha1, &sign_msg);
    blob.extend((signature.len() as u32).to_le_bytes());
    blob.extend(signature);
    blob
}

fn build_svn_simple(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        out.push_str(&format!("K {}\n{}\nV {}\n{}\n", k.len(), k, v.len(), v));
    }
    out.push_str("END\n");
    out
}

fn master_key_a() -> [u8; 64] {
    hex::decode(MASTER_KEY_A_HEX).unwrap().try_into().unwrap()
}

fn make_input(id: &str, staged_path: &Path, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path: staged_path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-terminal-sftp-credentials-recovery"))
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

// ---------- Tests ----------

#[test]
fn securecrt_v2_default_custom_tamper_and_legacy_blowfish() {
    let dir = tempdir().unwrap();

    // 1. Default empty passphrase V2 02:
    let default_pw = "ScrtDefault#2026!";
    let v2_default = encrypt_securecrt_v2_02(default_pw, "");
    let ini_default = format!(
        "S:\"Hostname\"=bastion.corp.local\nS:\"Username\"=opsadmin\nD:\"[SSH2] Port\"=000008ae\nS:\"Protocol Name\"=SSH2\nS:\"Password V2\"={v2_default}\n"
    );
    let p1 = dir.path().join("bastion.ini");
    fs::write(&p1, ini_default).unwrap();

    let cfg_empty = RecoveryConfig::default();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("scrt-1", &p1, "C:/Users/Alice/AppData/Roaming/VanDyke/Config/Sessions/bastion.ini"),
        &cfg_empty,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "remote.saved_session");
    assert_eq!(a.category, "credential-access");
    assert_eq!(a.sensitivity, "secret");
    assert_eq!(a.attributes["client"], "SecureCRT");
    assert_eq!(a.attributes["session_name"], "bastion");
    assert_eq!(a.attributes["protocol"], "SSH2");
    assert_eq!(a.attributes["host"], "bastion.corp.local");
    assert_eq!(a.attributes["port"], 2222);
    assert_eq!(a.attributes["username"], "opsadmin");
    assert_eq!(a.attributes["password"], default_pw);
    assert_eq!(a.attributes["secret_fields"], json!(["password"]));
    assert_eq!(a.attributes["decryption_status"], "decrypted");
    assert_eq!(a.attributes["decryption_authenticated"], true);
    assert_eq!(a.attributes["has_saved_password"], true);

    // 2. Custom passphrase V2 02: locked without passphrase, decrypted with correct, failed with wrong
    let custom_pw = "ScrtCustomSecret!99";
    let custom_passphrase = "ConfigMasterPass#42";
    let v2_custom = encrypt_securecrt_v2_02(custom_pw, custom_passphrase);
    let p2 = dir.path().join("vault-edge.ini");
    fs::write(
        &p2,
        format!(
            "S:\"Hostname\"=10.20.30.40\nS:\"Username\"=neteng\nD:\"[SSH2] Port\"=00000016\nS:\"Protocol Name\"=SSH2\nS:\"Password V2\"={v2_custom}\n"
        ),
    )
    .unwrap();

    // Locked without passphrase
    let mut sink_locked = CollectingSink::default();
    recover_input(
        &make_input("scrt-2a", &p2, "C:/Users/Alice/AppData/Roaming/SecureCRT/Config/Sessions/vault-edge.ini"),
        &cfg_empty,
        Arc::new(AtomicBool::new(false)),
        &mut sink_locked,
    )
    .unwrap();
    let al = &sink_locked.artifacts[0];
    assert_eq!(al.sensitivity, "private");
    assert_eq!(al.attributes["decryption_status"], "locked");
    assert_eq!(al.attributes["has_saved_password"], true);
    assert!(al.attributes.get("password").is_none());

    // Decrypted with custom passphrase
    let cfg_custom =
        RecoveryConfig::from_json(&json!({"securecrtPassphrase": custom_passphrase})).unwrap();
    let mut sink_ok = CollectingSink::default();
    recover_input(
        &make_input("scrt-2b", &p2, "C:/Users/Alice/AppData/Roaming/SecureCRT/Config/Sessions/vault-edge.ini"),
        &cfg_custom,
        Arc::new(AtomicBool::new(false)),
        &mut sink_ok,
    )
    .unwrap();
    assert_eq!(sink_ok.artifacts[0].sensitivity, "secret");
    assert_eq!(sink_ok.artifacts[0].attributes["password"], custom_pw);
    assert_eq!(sink_ok.artifacts[0].attributes["decryption_status"], "decrypted");

    // Wrong passphrase -> decryption_failed and no secret leak
    let wrong_pass = "WrongPassphraseSentinelXYZ";
    let cfg_wrong =
        RecoveryConfig::from_json(&json!({"securecrtPassphrase": wrong_pass})).unwrap();
    let mut sink_bad = CollectingSink::default();
    let stats_bad = recover_input(
        &make_input("scrt-2c", &p2, "C:/Users/Alice/AppData/Roaming/SecureCRT/Config/Sessions/vault-edge.ini"),
        &cfg_wrong,
        Arc::new(AtomicBool::new(false)),
        &mut sink_bad,
    )
    .unwrap();
    assert_eq!(stats_bad.warnings, 1);
    assert_eq!(sink_bad.artifacts[0].sensitivity, "private");
    assert_eq!(sink_bad.artifacts[0].attributes["decryption_status"], "decryption_failed");
    let serialized = serde_json::to_string(&sink_bad.artifacts[0]).unwrap();
    assert!(!serialized.contains(wrong_pass));
    assert!(!serialized.contains(custom_pw));

    // 3. Tampered SHA-256 ciphertext must fail verification
    let mut tampered = v2_default.clone();
    let last_char = tampered.pop().unwrap();
    tampered.push(if last_char == 'a' { 'b' } else { 'a' });
    let p_tamper = dir.path().join("tampered.ini");
    fs::write(
        &p_tamper,
        format!("S:\"Hostname\"=tamper.local\nS:\"Password V2\"={tampered}\n"),
    )
    .unwrap();
    let mut sink_tamper = CollectingSink::default();
    recover_input(
        &make_input("scrt-3", &p_tamper, "C:/Users/Alice/AppData/Roaming/VanDyke/Config/Sessions/tampered.ini"),
        &cfg_empty,
        Arc::new(AtomicBool::new(false)),
        &mut sink_tamper,
    )
    .unwrap();
    assert_eq!(sink_tamper.artifacts[0].sensitivity, "private");
    assert!(sink_tamper.artifacts[0].attributes.get("password").is_none());

    // 4. Legacy Blowfish-CBC u<hex> (with UTF-16LE BOM file!)
    let legacy_pw = "LegacyBlowfish!77";
    let legacy_enc = encrypt_securecrt_legacy_u(legacy_pw);
    let legacy_text = format!(
        "S:\"Hostname\"=legacy-gw.internal\nS:\"Username\"=root\nD:\"[SSH2] Port\"=00000016\nS:\"Protocol Name\"=SSH2\nS:\"Password\"={legacy_enc}\n"
    );
    let mut utf16le = vec![0xFF, 0xFE];
    for u in legacy_text.encode_utf16() {
        utf16le.extend_from_slice(&u.to_le_bytes());
    }
    let p_legacy = dir.path().join("legacy-gw.ini");
    fs::write(&p_legacy, utf16le).unwrap();
    let mut sink_legacy = CollectingSink::default();
    recover_input(
        &make_input("scrt-4", &p_legacy, "C:/Users/Alice/AppData/Roaming/VanDyke/Config/Sessions/legacy-gw.ini"),
        &cfg_empty,
        Arc::new(AtomicBool::new(false)),
        &mut sink_legacy,
    )
    .unwrap();
    let a_leg = &sink_legacy.artifacts[0];
    assert_eq!(a_leg.sensitivity, "secret");
    assert_eq!(a_leg.attributes["password"], legacy_pw);
    assert_eq!(a_leg.attributes["decryption_status"], "decrypted");
    assert_eq!(a_leg.attributes["decryption_method"], "securecrt_legacy_blowfish_cbc");
    assert_eq!(a_leg.attributes["port"], 22);
}

#[test]
fn xshell_and_xftp_v50_v51_v6_v7_and_locked_modes() {
    let dir = tempdir().unwrap();

    // v5.0 static MD5 key
    let pw50 = "Xsh50Pass!#1";
    let enc50 = encrypt_xshell_v50(pw50);
    let p50 = dir.path().join("prod50.xsh");
    fs::write(
        &p50,
        format!(
            "[SessionInfo]\nVersion=5.0\n[CONNECTION]\nHost=app50.local\nPort=22\nProtocol=SSH\n[CONNECTION:AUTHENTICATION]\nUserName=deploy\nPassword={enc50}\nUserKey=id_ed25519\n"
        ),
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    recover_input(
        &make_input("xsh-50", &p50, "C:/Users/Alice/Documents/NetSarang/Xshell/Sessions/prod50.xsh"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "secret");
    assert_eq!(sink.artifacts[0].attributes["client"], "Xshell");
    assert_eq!(sink.artifacts[0].attributes["password"], pw50);
    assert_eq!(sink.artifacts[0].attributes["decryption_method"], "xshell_v50_rc4_md5");
    assert_eq!(sink.artifacts[0].attributes["user_key"], "id_ed25519");

    // v5.1 SID key (locked without SID, decrypted with SID)
    let pw51 = "Xsh51SidPass$2";
    let enc51 = encrypt_xshell_sha256_key(pw51, SID);
    let p51 = dir.path().join("db51.xsh");
    fs::write(
        &p51,
        format!(
            "[SessionInfo]\nVersion=5.1\n[CONNECTION]\nHost=db51.local\nPort=2200\nProtocol=SSH\n[CONNECTION:AUTHENTICATION]\nUserName=dba\nPassword={enc51}\n"
        ),
    )
    .unwrap();

    let mut sink_locked = CollectingSink::default();
    recover_input(
        &make_input("xsh-51-lock", &p51, "db51.xsh"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_locked,
    )
    .unwrap();
    assert_eq!(sink_locked.artifacts[0].sensitivity, "private");
    assert_eq!(sink_locked.artifacts[0].attributes["decryption_status"], "locked");
    assert_eq!(sink_locked.artifacts[0].attributes["has_saved_password"], true);

    let cfg_sid = RecoveryConfig::from_json(&json!({"windowsUserSid": SID})).unwrap();
    let mut sink51 = CollectingSink::default();
    recover_input(
        &make_input("xsh-51-ok", &p51, "db51.xsh"),
        &cfg_sid,
        Arc::new(AtomicBool::new(false)),
        &mut sink51,
    )
    .unwrap();
    assert_eq!(sink51.artifacts[0].sensitivity, "secret");
    assert_eq!(sink51.artifacts[0].attributes["password"], pw51);
    assert_eq!(sink51.artifacts[0].attributes["decryption_method"], "xshell_v51_rc4_sha256_sid");

    // v6.0 username + SID
    let pw6 = "Xsh6UserSid!3";
    let enc6 = encrypt_xshell_sha256_key(pw6, &format!("{WIN_USER}{SID}"));
    let p6 = dir.path().join("web6.xsh");
    fs::write(
        &p6,
        format!(
            "[SessionInfo]\nVersion=6.0\n[CONNECTION]\nHost=web6.local\nPort=22\nProtocol=SSH\n[CONNECTION:AUTHENTICATION]\nUserName=www\nPassword={enc6}\n"
        ),
    )
    .unwrap();

    let cfg_user_sid = RecoveryConfig::from_json(&json!({
        "windowsUsername": WIN_USER,
        "windowsUserSid": SID
    }))
    .unwrap();
    let mut sink6 = CollectingSink::default();
    recover_input(
        &make_input("xsh-6", &p6, "web6.xsh"),
        &cfg_user_sid,
        Arc::new(AtomicBool::new(false)),
        &mut sink6,
    )
    .unwrap();
    assert_eq!(sink6.artifacts[0].sensitivity, "secret");
    assert_eq!(sink6.artifacts[0].attributes["password"], pw6);
    assert_eq!(sink6.artifacts[0].attributes["decryption_method"], "xshell_v6_rc4_sha256_user_sid");

    // v7.0.0110 reversed username + SID as Xftp (.xfp)
    let pw7 = "Xftp7RevPass@4";
    let rev_user: String = WIN_USER.chars().rev().collect();
    let enc7 = encrypt_xshell_sha256_key(pw7, &format!("{rev_user}{SID}"));
    let p7 = dir.path().join("uploads.xfp");
    fs::write(
        &p7,
        format!(
            "[SessionInfo]\nVersion=7.0.0110\n[CONNECTION]\nHost=sftp7.local\nPort=22\nProtocol=SFTP\n[CONNECTION:AUTHENTICATION]\nUserName=transfer\nPassword={enc7}\n"
        ),
    )
    .unwrap();
    let mut sink7 = CollectingSink::default();
    recover_input(
        &make_input("xfp-7", &p7, "uploads.xfp"),
        &cfg_user_sid,
        Arc::new(AtomicBool::new(false)),
        &mut sink7,
    )
    .unwrap();
    assert_eq!(sink7.artifacts[0].sensitivity, "secret");
    assert_eq!(sink7.artifacts[0].attributes["client"], "Xftp");
    assert_eq!(sink7.artifacts[0].attributes["protocol"], "SFTP");
    assert_eq!(sink7.artifacts[0].attributes["password"], pw7);
    assert_eq!(
        sink7.artifacts[0].attributes["decryption_method"],
        "xshell_v7_rc4_sha256_rev_user_sid"
    );
}

#[test]
fn royalts_xml_plaintext_encrypted_locked_and_dtd_rejected() {
    let dir = tempdir().unwrap();
    let doc_pass = "RoyalMaster#2026";
    let ssh_pw = "RoyalSshSecret!1";
    let rdp_pw = "RoyalRdpSecret!2";
    let enc_ssh_pw = encrypt_royalts_rts1(ssh_pw.as_bytes(), doc_pass, 1000);

    let rtsx = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<RoyalDocument>
  <Name>OpsVault</Name>
  <RoyalFolder>
    <Name>Production</Name>
    <RoyalSSHConnection>
      <Name>CoreRouter</Name>
      <URI>router.prod.local</URI>
      <Port>2222</Port>
      <Username>netops</Username>
      <Password Encrypted="true">{enc_ssh_pw}</Password>
    </RoyalSSHConnection>
    <RoyalRDPConnection>
      <Name>JumpBox</Name>
      <URI>jump.prod.local:3390</URI>
      <Username>CORP\alice</Username>
      <Password>{rdp_pw}</Password>
    </RoyalRDPConnection>
    <RoyalCredential>
      <Name>SharedAdmin</Name>
      <Username>svc_admin</Username>
    </RoyalCredential>
  </RoyalFolder>
</RoyalDocument>"#
    );
    let p = dir.path().join("ops.rtsz");
    fs::write(&p, rtsx).unwrap();

    // Without royaltsPassword: SSH is locked, RDP is plaintext, Credential has no password
    let mut sink_locked = CollectingSink::default();
    recover_input(
        &make_input("rts-1", &p, "C:/Users/Alice/Documents/ops.rtsz"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_locked,
    )
    .unwrap();
    assert_eq!(sink_locked.artifacts.len(), 3);
    assert_eq!(sink_locked.artifacts[0].attributes["client"], "Royal TS");
    assert_eq!(sink_locked.artifacts[0].attributes["session_name"], "CoreRouter");
    assert_eq!(sink_locked.artifacts[0].attributes["folder_path"], "Production");
    assert_eq!(sink_locked.artifacts[0].attributes["decryption_status"], "locked");
    assert_eq!(sink_locked.artifacts[0].sensitivity, "private");
    assert_eq!(sink_locked.artifacts[1].attributes["port"], 3390);
    assert_eq!(sink_locked.artifacts[1].attributes["decryption_status"], "plaintext");
    assert_eq!(sink_locked.artifacts[1].attributes["password"], rdp_pw);
    assert_eq!(sink_locked.artifacts[2].attributes["decryption_status"], "no_password");

    // With royaltsPassword: SSH decrypts with authentication
    let cfg = RecoveryConfig::from_json(&json!({"royaltsPassword": doc_pass})).unwrap();
    let mut sink_ok = CollectingSink::default();
    recover_input(
        &make_input("rts-2", &p, "C:/Users/Alice/Documents/ops.rtsz"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink_ok,
    )
    .unwrap();
    assert_eq!(sink_ok.artifacts[0].sensitivity, "secret");
    assert_eq!(sink_ok.artifacts[0].attributes["password"], ssh_pw);
    assert_eq!(sink_ok.artifacts[0].attributes["decryption_status"], "decrypted");
    assert_eq!(sink_ok.artifacts[0].attributes["decryption_authenticated"], true);

    // Full encrypted RoyalDocument round-trip
    let inner_xml = r#"<RoyalDocument><RoyalSSHConnection><Name>HiddenNode</Name><URI>10.0.0.9</URI><Port>22</Port><Username>sec</Username><Password>InnerPlain!9</Password></RoyalSSHConnection></RoyalDocument>"#;
    let enc_doc_b64 = encrypt_royalts_rts1(inner_xml.as_bytes(), doc_pass, 1000);
    let p_enc = dir.path().join("vault.rtsx");
    fs::write(
        &p_enc,
        format!("<RoyalEncryptedDocument><Name>Vault</Name><EncryptedData>{enc_doc_b64}</EncryptedData></RoyalEncryptedDocument>"),
    )
    .unwrap();

    let mut sink_doc_locked = CollectingSink::default();
    recover_input(
        &make_input("rts-3a", &p_enc, "vault.rtsx"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_doc_locked,
    )
    .unwrap();
    assert_eq!(sink_doc_locked.artifacts[0].attributes["decryption_status"], "locked");
    assert_eq!(sink_doc_locked.artifacts[0].sensitivity, "private");

    let mut sink_doc_ok = CollectingSink::default();
    recover_input(
        &make_input("rts-3b", &p_enc, "vault.rtsx"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink_doc_ok,
    )
    .unwrap();
    assert_eq!(sink_doc_ok.artifacts[0].attributes["session_name"], "HiddenNode");
    assert_eq!(sink_doc_ok.artifacts[0].attributes["password"], "InnerPlain!9");

    // DTD rejected strictly
    let p_dtd = dir.path().join("evil.rtsx");
    fs::write(
        &p_dtd,
        r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "bad">]><RoyalDocument/>"#,
    )
    .unwrap();
    let err = recover_input(
        &make_input("rts-dtd", &p_dtd, "evil.rtsx"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed));
}

#[test]
fn coreftp_aes128_ecb_and_flashfxp_sites_dat_roundtrip() {
    let dir = tempdir().unwrap();

    // CoreFTP sites.idx (both zero-padded and PKCS#7 padded)
    let core_pw1 = "CoreFtpZeroPad#1";
    let core_pw2 = "CoreFtpPkcs7!2";
    let p_core = dir.path().join("sites.idx");
    fs::write(
        &p_core,
        format!(
            "[BackupSFTP]\nHost=sftp.backup.local\nPort=22\nUser=bkup\nSSH=1\nPW={}\n\n[LegacyFTP]\nHost=ftp.archive.local\nPort=21\nUser=archiver\nPW={}\n",
            encrypt_coreftp_pw(core_pw1, false),
            encrypt_coreftp_pw(core_pw2, true),
        ),
    )
    .unwrap();
    let mut sink_core = CollectingSink::default();
    let stats_core = recover_input(
        &make_input("core-1", &p_core, "C:/Users/Alice/AppData/Roaming/CoreFTP/sites.idx"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_core,
    )
    .unwrap();
    assert_eq!(stats_core.recovered, 2);
    assert_eq!(sink_core.artifacts[0].attributes["client"], "CoreFTP");
    assert_eq!(sink_core.artifacts[0].attributes["protocol"], "SFTP");
    assert_eq!(sink_core.artifacts[0].attributes["password"], core_pw1);
    assert_eq!(sink_core.artifacts[0].attributes["decryption_method"], "coreftp_aes128_ecb");
    assert_eq!(sink_core.artifacts[1].attributes["password"], core_pw2);

    // FlashFXP Sites.dat (with STX folder separator)
    let fxp_pw = "FlashFxpSecret@2026";
    let p_fxp = dir.path().join("Sites.dat");
    fs::write(
        &p_fxp,
        format!(
            "[Clients\u{0002}MediaServer]\nHost=media.example.org\nPort=21\nUser=publisher\nPass={}\nSSL=1\n",
            encrypt_flashfxp_pass(fxp_pw, 0x7E)
        ),
    )
    .unwrap();
    let mut sink_fxp = CollectingSink::default();
    let stats_fxp = recover_input(
        &make_input("fxp-1", &p_fxp, "C:/Users/Alice/AppData/Roaming/FlashFXP/5/Sites.dat"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_fxp,
    )
    .unwrap();
    assert_eq!(stats_fxp.recovered, 1);
    let a = &sink_fxp.artifacts[0];
    assert_eq!(a.attributes["client"], "FlashFXP");
    assert_eq!(a.attributes["session_name"], "MediaServer");
    assert_eq!(a.attributes["folder_path"], "Clients");
    assert_eq!(a.attributes["protocol"], "FTPS");
    assert_eq!(a.attributes["host"], "media.example.org");
    assert_eq!(a.attributes["username"], "publisher");
    assert_eq!(a.attributes["password"], fxp_pw);
    assert_eq!(a.attributes["decryption_method"], "flashfxp_xor_rolling");
}

#[test]
fn subversion_svn_simple_plaintext_and_wincrypt_dpapi_roundtrip() {
    let dir = tempdir().unwrap();

    // 1. Plaintext `simple`
    let svn_plain_pw = "SvnPlainPass#88";
    let p_plain = dir.path().join("d3b07384d113edec49eaa6238ad5ff00");
    fs::write(
        &p_plain,
        build_svn_simple(&[
            ("passtype", "simple"),
            ("password", svn_plain_pw),
            ("svn:realmstring", "<https://svn.corp.local:443> Corp Repo"),
            ("username", "alice"),
        ]),
    )
    .unwrap();
    let mut sink_plain = CollectingSink::default();
    recover_input(
        &make_input(
            "svn-plain",
            &p_plain,
            "C:/Users/Alice/AppData/Roaming/Subversion/auth/svn.simple/d3b07384d113edec49eaa6238ad5ff00",
        ),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_plain,
    )
    .unwrap();
    let ap = &sink_plain.artifacts[0];
    assert_eq!(ap.artifact_type, "app.credential");
    assert_eq!(ap.category, "credential-access");
    assert_eq!(ap.sensitivity, "secret");
    assert_eq!(ap.attributes["client"], "Subversion");
    assert_eq!(ap.attributes["credential_kind"], "svn_simple_plaintext");
    assert_eq!(ap.attributes["target_url"], "<https://svn.corp.local:443> Corp Repo");
    assert_eq!(ap.attributes["username"], "alice");
    assert_eq!(ap.attributes["secret"], svn_plain_pw);
    assert_eq!(ap.attributes["secret_fields"], json!(["secret"]));
    assert_eq!(ap.attributes["decryption_status"], "plaintext");

    // 2. DPAPI `wincrypt` with staged same-user masterkey companion
    let mk = master_key_a();
    let prekeys = derive_dpapi_prekeys_from_password(DPAPI_USER_PASS, SID).unwrap();
    let mk_bytes = build_synthetic_masterkey(GUID_A, &prekeys.local, &mk);
    let mk_path = dir.path().join(GUID_A);
    fs::write(&mk_path, mk_bytes).unwrap();

    let svn_dpapi_pw = "TortoiseSvnDpapiSecret!2026";
    let dpapi_blob = build_synthetic_dpapi_blob(GUID_A, &mk, svn_dpapi_pw.as_bytes(), 0x55);
    let dpapi_b64 = BASE64.encode(&dpapi_blob);
    let p_win = dir.path().join("c157a79031e1c40f85931829bc5fc552");
    fs::write(
        &p_win,
        build_svn_simple(&[
            ("passtype", "wincrypt"),
            ("password", &dpapi_b64),
            ("svn:realmstring", "<https://svn.internal:8443> Release Trunk"),
            ("username", "alice.dev"),
        ]),
    )
    .unwrap();

    let source_svn = "C:/Users/Alice/AppData/Roaming/Subversion/auth/svn.simple/c157a79031e1c40f85931829bc5fc552";
    let comp_source_alice = format!(
        "C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_A}"
    );
    let mut meta = Map::new();
    meta.insert("source_path".into(), Value::String(source_svn.into()));
    meta.insert(
        "companion_source_paths".into(),
        json!({ GUID_A: comp_source_alice }),
    );
    let input_win = InputMessage {
        input_id: "svn-win".into(),
        object_id: None,
        staged_path: p_win.clone(),
        companions: vec![mk_path.clone()],
        metadata: meta,
    };

    // Locked mode (no DPAPI unlock material)
    let mut sink_locked = CollectingSink::default();
    recover_input(
        &input_win,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_locked,
    )
    .unwrap();
    let al = &sink_locked.artifacts[0];
    assert_eq!(al.artifact_type, "app.credential");
    assert_eq!(al.sensitivity, "private");
    assert_eq!(al.attributes["decryption_status"], "locked");
    assert_eq!(al.attributes["master_key_guid"], GUID_A);
    assert!(al.attributes.get("secret").is_none());

    // Unlocked with dpapiPassword
    let cfg_pw = RecoveryConfig::from_json(&json!({"dpapiPassword": DPAPI_USER_PASS})).unwrap();
    let mut sink_ok = CollectingSink::default();
    let stats_ok = recover_input(
        &input_win,
        &cfg_pw,
        Arc::new(AtomicBool::new(false)),
        &mut sink_ok,
    )
    .unwrap();
    assert_eq!(stats_ok.recovered, 1);
    let aok = &sink_ok.artifacts[0];
    assert_eq!(aok.sensitivity, "secret");
    assert_eq!(aok.attributes["decryption_status"], "decrypted");
    assert_eq!(aok.attributes["decryption_authenticated"], true);
    assert_eq!(aok.attributes["master_key_guid"], GUID_A);
    assert_eq!(aok.attributes["secret"], svn_dpapi_pw);
    assert_eq!(aok.attributes["secret_fields"], json!(["secret"]));

    // Cross-user masterkey companion (Bob's Protect folder for Alice's svn.simple) must remain locked
    let mut meta_bob = Map::new();
    meta_bob.insert("source_path".into(), Value::String(source_svn.into()));
    meta_bob.insert(
        "companion_source_paths".into(),
        json!({ GUID_A: format!("C:/Users/Bob/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_A}") }),
    );
    let input_cross = InputMessage {
        input_id: "svn-cross".into(),
        object_id: None,
        staged_path: p_win,
        companions: vec![mk_path],
        metadata: meta_bob,
    };
    let mut sink_cross = CollectingSink::default();
    recover_input(
        &input_cross,
        &cfg_pw,
        Arc::new(AtomicBool::new(false)),
        &mut sink_cross,
    )
    .unwrap();
    assert_eq!(sink_cross.artifacts[0].sensitivity, "private");
    assert_eq!(sink_cross.artifacts[0].attributes["decryption_status"], "locked");
}

#[test]
fn config_allowlist_no_secret_leak_symlink_and_cancellation() {
    let dir = tempdir().unwrap();

    // Valid full config + Debug redaction
    let sentinel = "SUPER-SECRET-SENTINEL-999";
    let valid = RecoveryConfig::from_json(&json!({
        "securecrtPassphrase": sentinel,
        "windowsUsername": WIN_USER,
        "windowsUserSid": SID,
        "royaltsPassword": sentinel,
        "dpapiPassword": sentinel,
        "dpapiNtHashHex": "aa".repeat(16),
        "dpapiPrekeyHex": DPAPI_PREKEY_HEX,
        "maxInputBytes": 65536,
        "maxRecords": 100
    }))
    .unwrap();
    let dbg = format!("{valid:?}");
    assert!(!dbg.contains(sentinel));
    assert!(!dbg.contains(DPAPI_PREKEY_HEX));

    // Rejected configs never reflect secret values
    for bad in [
        json!({"unknownKey": sentinel}),
        json!({"securecrtPassphrase": ""}),
        json!({"securecrtPassphrase": format!("{sentinel}\0")}),
        json!({"royaltsPassword": format!("{sentinel}\0")}),
        json!({"dpapiPassword": format!("{sentinel}\0")}),
        json!({"dpapiNtHashHex": sentinel}),
        json!({"dpapiPrekeyHex": sentinel}),
        json!({"windowsUserSid": "not-a-sid"}),
        json!({"maxInputBytes": 0}),
        json!({"maxRecords": 0}),
    ] {
        let err = RecoveryConfig::from_json(&bad).unwrap_err();
        assert!(matches!(err, PluginError::InvalidConfig));
        assert!(!err.to_string().contains(sentinel));
    }

    // Symlink rejection
    #[cfg(unix)]
    {
        let target = dir.path().join("real.xsh");
        fs::write(&target, "[CONNECTION]\nHost=example.com\n").unwrap();
        let link = dir.path().join("link.xsh");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = recover_input(
            &make_input("sym-1", &link, "link.xsh"),
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut CollectingSink::default(),
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::InputLimit));
    }

    // Cancellation stops before reading/parsing
    let file = dir.path().join("cancel.xsh");
    fs::write(&file, "[CONNECTION]\nHost=example.com\n").unwrap();
    let cancelled = Arc::new(AtomicBool::new(true));
    cancelled.store(true, Ordering::Relaxed);
    let err = recover_input(
        &make_input("cancel-1", &file, "cancel.xsh"),
        &RecoveryConfig::default(),
        cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
}

#[test]
fn subprocess_jsonl_protocol_end_to_end() {
    let dir = tempdir().unwrap();

    // Prepare SecureCRT, Xshell v7, CoreFTP, FlashFXP, and Subversion files
    let scrt_path = dir.path().join("gw.ini");
    fs::write(
        &scrt_path,
        format!(
            "S:\"Hostname\"=gw.example.com\nS:\"Username\"=admin\nD:\"[SSH2] Port\"=00000016\nS:\"Protocol Name\"=SSH2\nS:\"Password V2\"={}\n",
            encrypt_securecrt_v2_02("SubprocScrt#1", "")
        ),
    )
    .unwrap();

    let rev_user: String = WIN_USER.chars().rev().collect();
    let xsh_path = dir.path().join("jump.xsh");
    fs::write(
        &xsh_path,
        format!(
            "[SessionInfo]\nVersion=7.0.0120\n[CONNECTION]\nHost=jump.example.com\nPort=22\nProtocol=SSH\n[CONNECTION:AUTHENTICATION]\nUserName=ops\nPassword={}\n",
            encrypt_xshell_sha256_key("SubprocXsh#2", &format!("{rev_user}{SID}"))
        ),
    )
    .unwrap();

    let fxp_path = dir.path().join("Sites.dat");
    fs::write(
        &fxp_path,
        format!(
            "[ReleaseFTP]\nHost=ftp.example.com\nPort=21\nUser=rel\nPass={}\n",
            encrypt_flashfxp_pass("SubprocFxp#3", 0x3A)
        ),
    )
    .unwrap();

    let svn_path = dir.path().join("aabbccdd");
    fs::write(
        &svn_path,
        build_svn_simple(&[
            ("passtype", "simple"),
            ("password", "SubprocSvn#4"),
            ("svn:realmstring", "<https://svn.example.com:443> Repo"),
            ("username", "dev"),
        ]),
    )
    .unwrap();

    let messages = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-e2e-1",
            "config": {
                "windowsUsername": WIN_USER,
                "windowsUserSid": SID
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-scrt",
            "staged_path": scrt_path,
            "metadata": { "source_path": "C:/Users/Alice/AppData/Roaming/VanDyke/Config/Sessions/gw.ini" }
        }),
        json!({
            "type": "input",
            "input_id": "in-xsh",
            "staged_path": xsh_path,
            "metadata": { "source_path": "jump.xsh" }
        }),
        json!({
            "type": "input",
            "input_id": "in-fxp",
            "staged_path": fxp_path,
            "metadata": { "source_path": "Sites.dat" }
        }),
        json!({
            "type": "input",
            "input_id": "in-svn",
            "staged_path": svn_path,
            "metadata": { "source_path": "C:/Users/Alice/AppData/Roaming/Subversion/auth/svn.simple/aabbccdd" }
        }),
        json!({ "type": "finish" }),
    ];

    let (frames, _stdout, stderr) = run_worker(&messages);
    assert!(stderr.is_empty(), "expected empty stderr, got: {stderr}");
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["authenticated_recovery"], true);

    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(artifacts.len(), 4);

    assert_eq!(artifacts[0]["artifact"]["attributes"]["client"], "SecureCRT");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["password"], "SubprocScrt#1");
    assert_eq!(artifacts[1]["artifact"]["attributes"]["client"], "Xshell");
    assert_eq!(artifacts[1]["artifact"]["attributes"]["password"], "SubprocXsh#2");
    assert_eq!(artifacts[2]["artifact"]["attributes"]["client"], "FlashFXP");
    assert_eq!(artifacts[2]["artifact"]["attributes"]["password"], "SubprocFxp#3");
    assert_eq!(artifacts[3]["artifact"]["type"], "app.credential");
    assert_eq!(artifacts[3]["artifact"]["attributes"]["client"], "Subversion");
    assert_eq!(artifacts[3]["artifact"]["attributes"]["secret"], "SubprocSvn#4");

    let completes: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "complete")
        .collect();
    assert_eq!(completes.len(), 4);
    for c in completes {
        assert_eq!(c["stats"]["recovered"], 1);
        assert_eq!(c["stats"]["warnings"], 0);
    }

    // Verify invalid start config returns INVALID_CONFIG without leaking secret sentinel
    let bad_sentinel = "DO-NOT-ECHO-THIS-SECRET";
    let (bad_frames, bad_stdout, bad_stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad",
            "config": { "bogusKey": bad_sentinel }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(bad_stderr.is_empty());
    assert!(!bad_stdout.contains(bad_sentinel));
    assert_eq!(bad_frames[0]["type"], "error");
    assert_eq!(bad_frames[0]["code"], "INVALID_CONFIG");
}

#[test]
fn smartftp_dpapi_and_royalts_kdf_limit_and_prekey_unlock() {
    let dir = tempdir().unwrap();

    // 1. Subversion wincrypt unlocked via dpapiPrekeyHex + SmartFTP DPAPI hex round-trip
    let mk = master_key_a();
    let prekey: [u8; 20] = hex::decode(DPAPI_PREKEY_HEX).unwrap().try_into().unwrap();
    let mk_bytes = build_synthetic_masterkey(GUID_A, &prekey, &mk);
    let mk_path = dir.path().join(GUID_A);
    fs::write(&mk_path, mk_bytes).unwrap();

    let smart_pw = "SmartFtpDpapi!2026";
    let utf16_pw: Vec<u8> = smart_pw
        .encode_utf16()
        .chain(std::iter::once(0u16))
        .flat_map(u16::to_le_bytes)
        .collect();
    let blob_hex = hex::encode(build_synthetic_dpapi_blob(GUID_A, &mk, &utf16_pw, 0x61));
    let smart_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<FavoriteItem>
  <Name>EdgeSFTP</Name>
  <Host>edge.smartftp.local</Host>
  <Port>22</Port>
  <Protocol>4</Protocol>
  <Username>ops</Username>
  <Password>{blob_hex}</Password>
</FavoriteItem>"#
    );
    let p_smart = dir.path().join("edge.xml");
    fs::write(&p_smart, smart_xml).unwrap();

    let mut meta = Map::new();
    meta.insert(
        "source_path".into(),
        Value::String("C:/Users/Alice/AppData/Roaming/SmartFTP/Client 2.0/Favorites/edge.xml".into()),
    );
    meta.insert(
        "companion_source_paths".into(),
        json!({ GUID_A: format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_A}") }),
    );
    let input = InputMessage {
        input_id: "smart-1".into(),
        object_id: None,
        staged_path: p_smart,
        companions: vec![mk_path],
        metadata: meta,
    };

    let cfg_prekey = RecoveryConfig::from_json(&json!({"dpapiPrekeyHex": DPAPI_PREKEY_HEX})).unwrap();
    let mut sink = CollectingSink::default();
    recover_input(&input, &cfg_prekey, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    assert_eq!(sink.artifacts[0].attributes["client"], "SmartFTP");
    assert_eq!(sink.artifacts[0].attributes["protocol"], "SFTP");
    assert_eq!(sink.artifacts[0].attributes["password"], smart_pw);
    assert_eq!(sink.artifacts[0].attributes["master_key_guid"], GUID_A);
    assert_eq!(sink.artifacts[0].sensitivity, "secret");

    // 2. Royal TS excessive PBKDF2 iteration count triggers KdfLimit
    let p_kdf = dir.path().join("dos.rtsx");
    fs::write(
        &p_kdf,
        r#"<RoyalDocument><RoyalSSHConnection><Name>Dos</Name><Password Encrypted="true" Salt="AAAAAAAAAAAAAAAAAAAAAA==" IV="AAAAAAAAAAAAAAAAAAAAAA==" Iterations="9999999">AAAAAAAAAAAAAAAAAAAAAA==</Password></RoyalSSHConnection></RoyalDocument>"#,
    )
    .unwrap();
    let cfg_rts = RecoveryConfig::from_json(&json!({"royaltsPassword": "pw"})).unwrap();
    let err = recover_input(
        &make_input("rts-kdf", &p_kdf, "dos.rtsx"),
        &cfg_rts,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::KdfLimit));

    // 3. Subprocess cancel frame returns CANCELLED cleanly
    let cancel_file = dir.path().join("c.xsh");
    fs::write(&cancel_file, "[CONNECTION]\nHost=cancel.local\n").unwrap();
    let (frames, _stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel",
            "config": {}
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "in-cancel",
            "staged_path": cancel_file,
            "metadata": { "source_path": "c.xsh" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(stderr.is_empty());
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "CANCELLED"));
    assert!(frames.iter().any(|f| f["type"] == "complete" && f["stats"]["cancelled"] == true));
}
