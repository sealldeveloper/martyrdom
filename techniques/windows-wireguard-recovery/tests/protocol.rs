use aes::Aes256;
use cbc::cipher::{
    BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::tempdir;

const GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const GUID_BYTES: [u8; 16] = [
    0x33, 0xf1, 0x9f, 0x5e, 0xe3, 0x40, 0xbe, 0x4a, 0x8a, 0x2e, 0x2b, 0x4e, 0x62, 0xbd, 0x0c, 0xc6,
];
const DPAPI_PROVIDER_GUID: [u8; 16] = [
    0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb,
];
const PREKEY_HEX: &str = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";
const MASTER_KEY_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";

const PRIV_KEY: &str = "gM3h5s8wP5T2k6Y7b8N9q0R1t2V3w4X5y6Z7a8B9c0E=";
const PUB_KEY_1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const PUB_KEY_2: &str = "//////////////////////////////////////////8=";
const PSK_1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn hmac_sha512(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

fn derive_mk(prekey: &[u8], salt: &[u8], rounds: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 1u32;
    while out.len() < n {
        let mut first = salt.to_vec();
        first.extend(counter.to_be_bytes());
        counter += 1;
        let mut block = hmac_sha512(prekey, &first);
        for _ in 1..rounds {
            let actual = hmac_sha512(prekey, &block);
            for (a, b) in block.iter_mut().zip(&actual) {
                *a ^= *b;
            }
        }
        out.extend(block);
    }
    out.truncate(n);
    out
}

fn build_masterkey(guid: &str) -> Vec<u8> {
    let prekey = hex::decode(PREKEY_HEX).unwrap();
    let master = hex::decode(MASTER_KEY_HEX).unwrap();
    let salt = [0x31u8; 16];
    let hmac_salt = [0x42u8; 16];
    let first = hmac_sha512(&prekey, &hmac_salt);
    let stored = hmac_sha512(&first, &master);
    let mut clear = hmac_salt.to_vec();
    clear.extend(stored);
    clear.extend(master);
    assert_eq!(clear.len() % 16, 0);
    let derived = derive_mk(&prekey, &salt, 8000, 48);
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..])
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&clear);
    let mut sub = Vec::new();
    sub.extend(2u32.to_le_bytes());
    sub.extend(salt);
    sub.extend(8000u32.to_le_bytes());
    sub.extend(0x800eu32.to_le_bytes());
    sub.extend(0x6610u32.to_le_bytes());
    sub.extend(ciphertext);
    let mut file = vec![0u8; 128];
    file[0..4].copy_from_slice(&2u32.to_le_bytes());
    let utf = guid
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    file[12..12 + utf.len()].copy_from_slice(&utf);
    file[96..104].copy_from_slice(&(sub.len() as u64).to_le_bytes());
    file.extend(sub);
    file
}

fn encrypt_dpapi_blob(plaintext: &[u8]) -> Vec<u8> {
    let master_key = hex::decode(MASTER_KEY_HEX).unwrap();
    let key_hash = Sha1::digest(&master_key);
    let salt = [0x55u8; 32];
    let hmac_salt = [0x66u8; 32];
    let session_key = hmac_sha512(&key_hash, &salt);
    let iv = [0u8; 16];
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&session_key[..32], &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut blob = Vec::new();
    blob.extend_from_slice(&1u32.to_le_bytes()); // version
    blob.extend_from_slice(&DPAPI_PROVIDER_GUID);
    blob.extend_from_slice(&1u32.to_le_bytes()); // mk_version
    blob.extend_from_slice(&GUID_BYTES);
    blob.extend_from_slice(&0u32.to_le_bytes()); // flags
    blob.extend_from_slice(&2u32.to_le_bytes()); // desc_len (UTF-16LE NUL)
    blob.extend_from_slice(&[0u8, 0u8]);
    blob.extend_from_slice(&0x6610u32.to_le_bytes()); // CALG_AES_256
    blob.extend_from_slice(&256u32.to_le_bytes());
    blob.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&0u32.to_le_bytes()); // hmac_key len
    blob.extend_from_slice(&0x800eu32.to_le_bytes()); // CALG_SHA_512
    blob.extend_from_slice(&512u32.to_le_bytes());
    blob.extend_from_slice(&(hmac_salt.len() as u32).to_le_bytes());
    blob.extend_from_slice(&hmac_salt);
    blob.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    blob.extend_from_slice(&ciphertext);

    let mut sign_msg = hmac_salt.to_vec();
    sign_msg.extend_from_slice(&blob[20..]);
    let sign = hmac_sha512(&key_hash, &sign_msg);
    blob.extend_from_slice(&(sign.len() as u32).to_le_bytes());
    blob.extend_from_slice(&sign);
    blob
}

fn multi_peer_conf() -> String {
    format!(
        "# Corporate tunnel\n\
        [Interface]\n\
        PrivateKey = {PRIV_KEY}\n\
        Address = 10.66.66.2/32, fd42:42:42::2/128\n\
        ListenPort = 51820\n\
        DNS = 1.1.1.1, 8.8.8.8\n\
        MTU = 1420\n\
        \n\
        [Peer]\n\
        PublicKey = {PUB_KEY_1}\n\
        PresharedKey = {PSK_1}\n\
        Endpoint = vpn-east.example.net:51820\n\
        AllowedIPs = 10.66.66.0/24, 192.168.10.0/24\n\
        PersistentKeepalive = 25\n\
        \n\
        [Peer]\n\
        PublicKey = {PUB_KEY_2}\n\
        Endpoint = [2001:db8::1]:51820\n\
        AllowedIPs = ::/0\n"
    )
}

fn single_peer_no_psk_conf() -> String {
    format!(
        "[Interface]\n\
        PrivateKey = {PRIV_KEY}\n\
        Address = 10.0.0.2/24\n\
        \n\
        [Peer]\n\
        PublicKey = {PUB_KEY_1}\n\
        AllowedIPs = 0.0.0.0/0\n"
    )
}

fn build_fixture(root: &Path, filename: &str, conf_bytes: &[u8]) -> (PathBuf, PathBuf, Vec<u8>) {
    let conf_path = root
        .join("Program Files/WireGuard/Data/Configurations")
        .join(filename);
    let masterkey_path = root
        .join("Windows/System32/Microsoft/Protect/S-1-5-18/User")
        .join(GUID);
    fs::create_dir_all(conf_path.parent().unwrap()).unwrap();
    fs::create_dir_all(masterkey_path.parent().unwrap()).unwrap();
    let blob = encrypt_dpapi_blob(conf_bytes);
    fs::write(&conf_path, &blob).unwrap();
    fs::write(&masterkey_path, build_masterkey(GUID)).unwrap();
    (conf_path, masterkey_path, blob)
}

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-wireguard-recovery"))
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
    assert!(output.status.success(), "{stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (frames, stdout, stderr)
}

#[test]
fn authenticated_end_to_end_multi_peer_recovery_emits_secret_vpn_config() {
    let t = tempdir().unwrap();
    let (conf, mk, blob) = build_fixture(t.path(), "corp-vpn.conf.dpapi", multi_peer_conf().as_bytes());
    let expected_sha256 = format!("{:x}", Sha256::digest(&blob));
    let source = "C:/Program Files/WireGuard/Data/Configurations/corp-vpn.conf.dpapi";
    let master_source = format!("C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/{GUID}");

    let (frames, stdout, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({
            "type":"input",
            "input_id":"wg-1",
            "staged_path":conf,
            "companions":[mk],
            "metadata":{"source_path":source,"companion_source_paths":{(GUID):master_source}}
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["authenticated_recovery"], true);
    assert_eq!(frames[0]["capabilities"]["persistent_masterkey_bytes"], false);

    let artifact_frame = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    let artifact = &artifact_frame["artifact"];
    assert_eq!(artifact["type"], "network.vpn_config");
    assert_eq!(artifact["category"], "network");
    assert_eq!(artifact["sensitivity"], "secret");

    let attrs = &artifact["attributes"];
    assert_eq!(attrs["vpn_client"], "wireguard");
    assert_eq!(attrs["tunnel_name"], "corp-vpn");
    assert_eq!(attrs["address"], json!(["10.66.66.2/32", "fd42:42:42::2/128"]));
    assert_eq!(attrs["listen_port"], 51820);
    assert_eq!(attrs["dns"], json!(["1.1.1.1", "8.8.8.8"]));
    assert_eq!(attrs["mtu"], 1420);
    assert_eq!(attrs["private_key"], PRIV_KEY);
    assert_eq!(attrs["peer_count"], 2);
    assert_eq!(
        attrs["peers"],
        json!([
            {
                "public_key": PUB_KEY_1,
                "endpoint": "vpn-east.example.net:51820",
                "allowed_ips": ["10.66.66.0/24", "192.168.10.0/24"],
                "persistent_keepalive": 25,
                "has_preshared_key": true
            },
            {
                "public_key": PUB_KEY_2,
                "endpoint": "[2001:db8::1]:51820",
                "allowed_ips": ["::/0"],
                "persistent_keepalive": null,
                "has_preshared_key": false
            }
        ])
    );
    assert_eq!(
        attrs["preshared_keys"],
        json!([{"peer_index": 0, "preshared_key": PSK_1}])
    );
    assert_eq!(
        attrs["secret_fields"],
        json!(["private_key", "preshared_keys"])
    );
    assert_eq!(attrs["decryption_state"], "recovered");
    assert_eq!(attrs["decryption_authenticated"], true);
    assert_eq!(attrs["masterkey_guid"], GUID);

    let prov = &artifact["provenance"];
    assert_eq!(prov["source"], source);
    assert_eq!(prov["input_id"], "wg-1");
    assert_eq!(prov["parser"], "org.martyrdom.windows.wireguard-recovery");
    assert_eq!(prov["sha256"], expected_sha256);

    assert!(!stdout.contains(PREKEY_HEX));
    assert!(!stdout.contains(MASTER_KEY_HEX));
    assert!(stderr.is_empty());
}

#[test]
fn shallow_triage_path_without_preshared_key_lists_only_private_key_in_secret_fields() {
    let t = tempdir().unwrap();
    let conf = t.path().join("wg0.conf.dpapi");
    let mk = t.path().join(GUID);
    fs::write(&conf, encrypt_dpapi_blob(single_peer_no_psk_conf().as_bytes())).unwrap();
    fs::write(&mk, build_masterkey(GUID)).unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r2","config":{"dpapiSystemUserKeyHex":PREKEY_HEX}}),
        json!({
            "type":"input",
            "input_id":"wg-2",
            "staged_path":conf,
            "companions":[mk],
            "metadata":{
                "source_path":"wg0.conf.dpapi",
                "companion_source_paths":[format!("Windows/System32/Microsoft/Protect/S-1-5-18/User/{GUID}")]
            }
        }),
        json!({"type":"finish"}),
    ]);

    let artifact = &frames.iter().find(|f| f["type"] == "artifact").unwrap()["artifact"];
    assert_eq!(artifact["attributes"]["tunnel_name"], "wg0");
    assert_eq!(artifact["attributes"]["secret_fields"], json!(["private_key"]));
    assert!(artifact["attributes"].get("preshared_keys").is_none());
    assert_eq!(artifact["attributes"]["peers"][0]["has_preshared_key"], false);
    assert!(!stdout.contains(PREKEY_HEX));
    assert!(!stdout.contains(MASTER_KEY_HEX));
}

#[test]
fn wrong_key_missing_masterkey_and_tampered_ciphertext_fail_closed_without_secret() {
    let t = tempdir().unwrap();
    let (conf, mk, mut blob) = build_fixture(t.path(), "corp.conf.dpapi", multi_peer_conf().as_bytes());
    let source = "C:/Program Files/WireGuard/Data/Configurations/corp.conf.dpapi";
    let master_source = format!("C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/{GUID}");

    // 1. Wrong key -> DPAPI_LOCKED
    let wrong_key = "11".repeat(20);
    let (frames, stdout, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":wrong_key}}),
        json!({"type":"input","input_id":"i1","staged_path":conf,"companions":[mk],"metadata":{"source_path":source,"companion_source_paths":{(GUID):master_source}}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "DPAPI_LOCKED"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
    assert!(!stdout.contains(PRIV_KEY));
    assert!(!stdout.contains(PSK_1));
    assert!(!stdout.contains(&wrong_key));
    assert!(stderr.is_empty());

    // 2. Missing masterkey -> MASTERKEY_MISSING
    let (frames, stdout, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"i2","staged_path":conf,"companions":[],"metadata":{"source_path":source,"companion_source_paths":{}}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "MASTERKEY_MISSING"));
    assert!(!stdout.contains(PRIV_KEY));

    // 3. Tampered ciphertext/signature -> DPAPI_LOCKED
    let tampered_path = t.path().join("tampered.conf.dpapi");
    *blob.last_mut().unwrap() ^= 0x01;
    fs::write(&tampered_path, &blob).unwrap();
    let (frames, stdout, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"i3","staged_path":tampered_path,"companions":[mk],"metadata":{"source_path":source,"companion_source_paths":{(GUID):master_source}}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "DPAPI_LOCKED"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
    assert!(!stdout.contains(PRIV_KEY));
}

#[test]
fn malformed_decrypted_ini_fails_closed_without_reflecting_plaintext() {
    let t = tempdir().unwrap();
    let bad_ini = format!("[Interface]\nPrivateKey = {PRIV_KEY}\n# missing peer section\n");
    let (conf, mk, _) = build_fixture(t.path(), "broken.conf.dpapi", bad_ini.as_bytes());
    let source = "C:/Program Files/WireGuard/Data/Configurations/broken.conf.dpapi";
    let master_source = format!("C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/{GUID}");

    let (frames, stdout, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"i","staged_path":conf,"companions":[mk],"metadata":{"source_path":source,"companion_source_paths":{(GUID):master_source}}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "MALFORMED_WIREGUARD_CONFIG"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
    assert!(!stdout.contains(PRIV_KEY));
    assert!(stderr.is_empty());
}

#[test]
fn ambiguous_companions_and_symlinks_fail_closed() {
    let t = tempdir().unwrap();
    let (conf, mk, _) = build_fixture(t.path(), "corp.conf.dpapi", multi_peer_conf().as_bytes());
    let mk2 = t.path().join("mk_copy");
    fs::write(&mk2, build_masterkey(GUID)).unwrap();
    let source = "C:/Program Files/WireGuard/Data/Configurations/corp.conf.dpapi";
    let master_source = format!("C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/{GUID}");

    // Duplicate matching masterkeys -> INVALID_CONTEXT
    let (frames, stdout, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({
            "type":"input",
            "input_id":"dup",
            "staged_path":conf,
            "companions":[mk, mk2],
            "metadata":{"source_path":source,"companion_source_paths":[master_source, master_source]}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "INVALID_CONTEXT"));
    assert!(!stdout.contains(PRIV_KEY));

    // Mismatched GUID inside masterkey file -> INVALID_CONTEXT
    let wrong_guid_mk = t.path().join("wrong_guid_mk");
    fs::write(&wrong_guid_mk, build_masterkey("00000000-0000-0000-0000-000000000099")).unwrap();
    let (frames, stdout, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({
            "type":"input",
            "input_id":"mismatch",
            "staged_path":conf,
            "companions":[wrong_guid_mk],
            "metadata":{"source_path":source,"companion_source_paths":[master_source]}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "INVALID_CONTEXT"));
    assert!(!stdout.contains(PRIV_KEY));

    // Partial hive pair (SYSTEM without SECURITY) -> INVALID_CONTEXT
    let fake_system = t.path().join("SYSTEM");
    fs::write(&fake_system, b"not-a-hive").unwrap();
    let (frames, stdout, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{}}),
        json!({
            "type":"input",
            "input_id":"partial-hive",
            "staged_path":conf,
            "companions":[mk, fake_system],
            "metadata":{
                "source_path":source,
                "companion_source_paths":{
                    (GUID): master_source,
                    "SYSTEM": "C:/Windows/System32/config/SYSTEM"
                }
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "INVALID_CONTEXT"));
    assert!(!stdout.contains(PRIV_KEY));

    // Symlinked input file and symlinked masterkey companion -> INVALID_CONTEXT
    #[cfg(unix)]
    {
        let link = t.path().join("link.conf.dpapi");
        std::os::unix::fs::symlink(&conf, &link).unwrap();
        let (frames, stdout, _) = run_worker(&[
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
            json!({
                "type":"input",
                "input_id":"sym",
                "staged_path":link,
                "companions":[mk],
                "metadata":{"source_path":source,"companion_source_paths":{(GUID):master_source}}
            }),
            json!({"type":"finish"}),
        ]);
        assert!(frames.iter().any(|f| f["code"] == "INVALID_CONTEXT"));
        assert!(!stdout.contains(PRIV_KEY));

        let mk_link = t.path().join("mk_link");
        std::os::unix::fs::symlink(&mk, &mk_link).unwrap();
        let (frames, stdout, _) = run_worker(&[
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
            json!({
                "type":"input",
                "input_id":"sym-mk",
                "staged_path":conf,
                "companions":[mk_link],
                "metadata":{"source_path":source,"companion_source_paths":[master_source]}
            }),
            json!({"type":"finish"}),
        ]);
        assert!(frames.iter().any(|f| f["code"] == "INVALID_CONTEXT"));
        assert!(!stdout.contains(PRIV_KEY));
    }
}

#[test]
fn cancel_command_aborts_processing_cleanly() {
    let t = tempdir().unwrap();
    let (conf, mk, _) = build_fixture(t.path(), "corp.conf.dpapi", multi_peer_conf().as_bytes());
    let source = "C:/Program Files/WireGuard/Data/Configurations/corp.conf.dpapi";
    let master_source = format!("C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/{GUID}");

    let (frames, stdout, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled-1",
            "staged_path":conf,
            "companions":[mk],
            "metadata":{"source_path":source,"companion_source_paths":{(GUID):master_source}}
        }),
        json!({"type":"finish"}),
    ]);

    assert!(frames.iter().any(|f| f["code"] == "CANCELLED"));
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
    assert!(!stdout.contains(PRIV_KEY));
}

#[test]
fn invalid_config_is_not_reflected_and_manifest_is_bounded() {
    let sentinel = "do-not-reflect-wireguard-secret";
    let (frames, stdout, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPassword":sentinel,"badKey":true}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(sentinel));
    assert!(!stderr.contains(sentinel));

    let manifest: Value = serde_json::from_slice(
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["network.vpn_config"]));
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["maximumBytes"].as_u64().unwrap() <= 1024 * 1024)
    );
}
