use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::AtomicBool,
    },
};

use martyrdom_telegram_tdata_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::{
        CryptoError, KdfVariant, account_data_name, aes256_ige_decrypt, aes256_ige_encrypt,
        decrypt_local, derive_passcode_key, encode_tdf, encrypt_local, parse_tdf,
        write_null_qbytearray, write_qbytearray, write_qstring,
    },
    parsers::{
        DBI_MTP_AUTHORIZATION, DBI_MTP_AUTHORIZATION_LEGACY, parse_account_key_file,
        parse_map_file, parse_settings_file,
    },
    recover_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

const TEST_VERSION: u32 = 4_016_008;
const TEST_USER_ID: u64 = 5_123_456_789;
const TEST_MAIN_DC: i32 = 2;

fn deterministic_key(seed: u8) -> [u8; 256] {
    let mut key = [0u8; 256];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = seed.wrapping_add((i as u8).wrapping_mul(13)).wrapping_add(7);
    }
    key
}

fn build_key_datas_tdf(
    passcode: &str,
    variant: KdfVariant,
    local_key: &[u8; 256],
    accounts: &[u32],
    main_account: Option<u32>,
) -> Vec<u8> {
    let salt = [0x5Au8; 32];
    let pass_key = derive_passcode_key(passcode.as_bytes(), &salt, variant).unwrap();
    let key_encrypted = encrypt_local(local_key, &pass_key, 0x11).unwrap();

    let mut info_plain = Vec::new();
    info_plain.extend_from_slice(&(accounts.len() as u32).to_be_bytes());
    for &idx in accounts {
        info_plain.extend_from_slice(&idx.to_be_bytes());
    }
    if let Some(main_idx) = main_account {
        info_plain.extend_from_slice(&main_idx.to_be_bytes());
    }
    let info_encrypted = encrypt_local(&info_plain, local_key, 0x22).unwrap();

    let mut payload = Vec::new();
    write_qbytearray(&mut payload, &salt);
    write_qbytearray(&mut payload, &key_encrypted);
    write_qbytearray(&mut payload, &info_encrypted);
    encode_tdf(TEST_VERSION, &payload).unwrap()
}

fn build_account_key_tdf(
    local_key: &[u8; 256],
    user_id: u64,
    main_dc: i32,
    dc_keys: &[(i32, [u8; 256])],
) -> Vec<u8> {
    let mut auth = Vec::new();
    // Modern 64-bit user ID sentinel (-1, -1)
    auth.extend_from_slice(&(-1i32).to_be_bytes());
    auth.extend_from_slice(&(-1i32).to_be_bytes());
    auth.extend_from_slice(&user_id.to_be_bytes());
    auth.extend_from_slice(&main_dc.to_be_bytes());
    auth.extend_from_slice(&(dc_keys.len() as u32).to_be_bytes());
    for (dc_id, key) in dc_keys {
        auth.extend_from_slice(&dc_id.to_be_bytes());
        auth.extend_from_slice(key);
    }
    // keys_to_destroy_count = 0
    auth.extend_from_slice(&0u32.to_be_bytes());

    let mut stream = Vec::new();
    stream.extend_from_slice(&DBI_MTP_AUTHORIZATION.to_be_bytes());
    write_qbytearray(&mut stream, &auth);

    let encrypted = encrypt_local(&stream, local_key, 0x33).unwrap();
    let mut payload = Vec::new();
    write_qbytearray(&mut payload, &encrypted);
    encode_tdf(TEST_VERSION, &payload).unwrap()
}

fn build_map_tdf(local_key: &[u8; 256], include_unknown_tag: bool) -> Vec<u8> {
    let mut stream = Vec::new();
    // lskDraft (0x01): 2 drafts
    stream.extend_from_slice(&0x01u32.to_be_bytes());
    stream.extend_from_slice(&2u32.to_be_bytes());
    stream.extend_from_slice(&0x0102030405060708u64.to_be_bytes());
    stream.extend_from_slice(&1001u64.to_be_bytes());
    stream.extend_from_slice(&0x1112131415161718u64.to_be_bytes());
    stream.extend_from_slice(&1002u64.to_be_bytes());
    // lskSelfSerialized (0x02): 12 bytes
    stream.extend_from_slice(&0x02u32.to_be_bytes());
    write_qbytearray(&mut stream, &[0xAB; 12]);
    // lskLocations (0x05): single u64 file key
    stream.extend_from_slice(&0x05u32.to_be_bytes());
    stream.extend_from_slice(&0xCAFEBABE12345678u64.to_be_bytes());
    // lskStickersKeys (0x11): 4 * u64
    stream.extend_from_slice(&0x11u32.to_be_bytes());
    for i in 1u64..=4 {
        stream.extend_from_slice(&i.to_be_bytes());
    }
    if include_unknown_tag {
        stream.extend_from_slice(&0x00FFu32.to_be_bytes());
        stream.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    let encrypted = encrypt_local(&stream, local_key, 0x44).unwrap();
    let mut payload = Vec::new();
    write_null_qbytearray(&mut payload);
    write_null_qbytearray(&mut payload);
    write_qbytearray(&mut payload, &encrypted);
    encode_tdf(TEST_VERSION, &payload).unwrap()
}

fn build_settings_tdf(include_unknown_id: bool) -> Vec<u8> {
    let salt = [0x3Cu8; 32];
    let default_key =
        derive_passcode_key(b"", &salt, KdfVariant::TdesktopPbkdf2Sha512).unwrap();

    let mut stream = Vec::new();
    // dbiAutoStart = 0x01 -> false
    stream.extend_from_slice(&0x01u32.to_be_bytes());
    stream.extend_from_slice(&0i32.to_be_bytes());
    // dbiAutoUpdate = 0x06 -> true
    stream.extend_from_slice(&0x06u32.to_be_bytes());
    stream.extend_from_slice(&1i32.to_be_bytes());
    // dbiAutoLock = 0x2A -> 600s
    stream.extend_from_slice(&0x2Au32.to_be_bytes());
    stream.extend_from_slice(&600i32.to_be_bytes());
    // dbiLangFile = 0x2D -> "en"
    stream.extend_from_slice(&0x2Du32.to_be_bytes());
    write_qstring(&mut stream, "en");
    // dbiDownloadPath = 0x2F -> QString + bookmark QByteArray
    stream.extend_from_slice(&0x2Fu32.to_be_bytes());
    write_qstring(&mut stream, "/home/analyst/Downloads/Telegram Desktop");
    write_qbytearray(&mut stream, &[]);
    // dbiConnectionType = 0x34 -> SOCKS5 proxy with credentials (password must NEVER be emitted!)
    stream.extend_from_slice(&0x34u32.to_be_bytes());
    stream.extend_from_slice(&2i32.to_be_bytes());
    write_qstring(&mut stream, "127.0.0.1");
    stream.extend_from_slice(&1080i32.to_be_bytes());
    write_qstring(&mut stream, "proxy-user");
    write_qstring(&mut stream, "SUPER-SECRET-PROXY-PASS");
    // dbiApplicationSettings = 0x35 -> 32B blob
    stream.extend_from_slice(&0x35u32.to_be_bytes());
    write_qbytearray(&mut stream, &[0x77; 32]);

    if include_unknown_id {
        stream.extend_from_slice(&0x0099u32.to_be_bytes());
        stream.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    }

    let encrypted = encrypt_local(&stream, &default_key, 0x55).unwrap();
    let mut payload = Vec::new();
    write_qbytearray(&mut payload, &salt);
    write_qbytearray(&mut payload, &encrypted);
    encode_tdf(TEST_VERSION, &payload).unwrap()
}

struct SyntheticFixture {
    key_datas_path: PathBuf,
    companions: Vec<PathBuf>,
    metadata: Map<String, Value>,
    dc2_key: [u8; 256],
    dc4_key: [u8; 256],
}

fn write_synthetic_tdata(
    root: &Path,
    passcode: &str,
    variant: KdfVariant,
) -> SyntheticFixture {
    let local_key = deterministic_key(0x10);
    let dc2_key = deterministic_key(0x20);
    let dc4_key = deterministic_key(0x40);
    let acct_name = account_data_name(0);
    assert_eq!(acct_name, "D877F783D5D3EF8C");

    let key_datas_path = root.join("key_datas");
    let acct_key_path = root.join(format!("{acct_name}s"));
    let acct_dir = root.join(&acct_name);
    fs::create_dir_all(&acct_dir).unwrap();
    let map0_path = acct_dir.join("map0");
    let settings0_path = root.join("settings0");

    fs::write(
        &key_datas_path,
        build_key_datas_tdf(passcode, variant, &local_key, &[0], Some(0)),
    )
    .unwrap();
    fs::write(
        &acct_key_path,
        build_account_key_tdf(&local_key, TEST_USER_ID, TEST_MAIN_DC, &[(2, dc2_key), (4, dc4_key)]),
    )
    .unwrap();
    fs::write(&map0_path, build_map_tdf(&local_key, true)).unwrap();
    fs::write(&settings0_path, build_settings_tdf(true)).unwrap();

    let src_root = "C:/Users/alice/AppData/Roaming/Telegram Desktop/tdata";
    let mut companion_sources = Map::new();
    companion_sources.insert(
        format!("{acct_name}s"),
        json!(format!("{src_root}/{acct_name}s")),
    );
    companion_sources.insert(
        format!("{acct_name}/map0"),
        json!(format!("{src_root}/{acct_name}/map0")),
    );
    companion_sources.insert("settings0".into(), json!(format!("{src_root}/settings0")));

    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(format!("{src_root}/key_datas")));
    metadata.insert(
        "companion_source_paths".into(),
        Value::Object(companion_sources),
    );

    SyntheticFixture {
        key_datas_path,
        companions: vec![acct_key_path, map0_path, settings0_path],
        metadata,
        dc2_key,
        dc4_key,
    }
}

#[test]
fn aes256_ige_known_answer_vectors_and_roundtrip() {
    // 1. NIST FIPS-197 Appendix C.3 single-block AES-256 KAT (zero IV -> IGE equals ECB).
    let key: [u8; 32] =
        hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .unwrap()
            .try_into()
            .unwrap();
    let zero_iv = [0u8; 32];
    let pt_fips = hex::decode("00112233445566778899aabbccddeeff").unwrap();
    let ct_fips = hex::decode("8ea2b7ca516745bfeafc49904b496089").unwrap();

    assert_eq!(aes256_ige_encrypt(&pt_fips, &key, &zero_iv).unwrap(), ct_fips);
    assert_eq!(
        aes256_ige_decrypt(&ct_fips, &key, &zero_iv).unwrap().as_slice(),
        pt_fips.as_slice()
    );

    // 2. Two-block non-zero-IV AES-256-IGE KAT verified against OpenSSL.
    let iv: [u8; 32] =
        hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .unwrap()
            .try_into()
            .unwrap();
    let pt_2blk =
        hex::decode("00112233445566778899aabbccddeeff ffeeddccbbaa99887766554433221100".replace(' ', ""))
            .unwrap();
    let ct_2blk =
        hex::decode("68f07915956f5244b3f6903843b4e44e 32cdbf8d6979b3c0139382a6f288886d".replace(' ', ""))
            .unwrap();

    assert_eq!(aes256_ige_encrypt(&pt_2blk, &key, &iv).unwrap(), ct_2blk);
    assert_eq!(
        aes256_ige_decrypt(&ct_2blk, &key, &iv).unwrap().as_slice(),
        pt_2blk.as_slice()
    );

    // 3. Multi-block (8 blocks) roundtrip + invalid length rejection.
    let multi: Vec<u8> = (0u8..128).map(|i| i.wrapping_mul(37)).collect();
    let enc = aes256_ige_encrypt(&multi, &key, &iv).unwrap();
    assert_ne!(enc, multi);
    let dec = aes256_ige_decrypt(&enc, &key, &iv).unwrap();
    assert_eq!(dec.as_slice(), multi.as_slice());

    assert_eq!(
        aes256_ige_decrypt(&[0u8; 15], &key, &iv).unwrap_err(),
        CryptoError::InvalidBlockLength
    );
    assert_eq!(
        aes256_ige_encrypt(&[], &key, &iv).unwrap_err(),
        CryptoError::InvalidBlockLength
    );
}

#[test]
fn tdf_container_verifies_md5_and_rejects_tampering() {
    let payload = b"telegram-tdata-payload-bytes";
    let encoded = encode_tdf(TEST_VERSION, payload).unwrap();
    let parsed = parse_tdf(&encoded).unwrap();
    assert_eq!(parsed.version, TEST_VERSION);
    assert_eq!(parsed.payload, payload);

    // Tamper payload byte
    let mut bad_payload = encoded.clone();
    bad_payload[10] ^= 0x01;
    assert_eq!(
        parse_tdf(&bad_payload).unwrap_err(),
        CryptoError::TdfIntegrityFailed
    );

    // Tamper version byte
    let mut bad_version = encoded.clone();
    bad_version[4] ^= 0x01;
    assert_eq!(
        parse_tdf(&bad_version).unwrap_err(),
        CryptoError::TdfIntegrityFailed
    );

    // Tamper trailing MD5 byte
    let mut bad_md5 = encoded.clone();
    let last = bad_md5.len() - 1;
    bad_md5[last] ^= 0x80;
    assert_eq!(
        parse_tdf(&bad_md5).unwrap_err(),
        CryptoError::TdfIntegrityFailed
    );

    // Tamper magic
    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        parse_tdf(&bad_magic).unwrap_err(),
        CryptoError::MalformedTdf
    );

    // Truncated below 24 bytes
    assert_eq!(
        parse_tdf(&encoded[..23]).unwrap_err(),
        CryptoError::MalformedTdf
    );
}

#[test]
fn account_data_name_matches_telegram_desktop() {
    assert_eq!(account_data_name(0), "D877F783D5D3EF8C");
    assert_eq!(account_data_name(1), "A7FDF864FBC10B77");
    assert_eq!(account_data_name(2), "F8806DD0C461824F");
}

#[test]
fn decrypt_local_rejects_wrong_key_and_tampered_ciphertext() {
    let key = deterministic_key(0x01);
    let wrong_key = deterministic_key(0x02);
    let encrypted = encrypt_local(b"secret telegram block", &key, 0x7F).unwrap();
    assert_eq!(
        decrypt_local(&encrypted, &key).unwrap().as_slice(),
        b"secret telegram block"
    );
    assert_eq!(
        decrypt_local(&encrypted, &wrong_key).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    let mut tampered = encrypted.clone();
    tampered[20] ^= 0x01;
    assert_eq!(
        decrypt_local(&tampered, &key).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn full_recovery_empty_passcode_withholds_auth_keys_by_default() {
    let dir = tempdir().unwrap();
    let fx = write_synthetic_tdata(dir.path(), "", KdfVariant::TdesktopPbkdf2Sha512);
    let input = InputMessage {
        input_id: "inp-empty".into(),
        object_id: None,
        staged_path: fx.key_datas_path,
        companions: fx.companions,
        metadata: fx.metadata,
    };
    let config = RecoveryConfig::from_json(&json!({})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 1);
    assert_eq!(sink.artifacts.len(), 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "chat.telegram_tdata");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["decryption_state"], "decrypted");
    assert_eq!(art.attributes["tdf_version"], TEST_VERSION);
    assert_eq!(art.attributes["passcode_required"], false);
    assert_eq!(art.attributes["auth_keys_recovered"], false);
    assert_eq!(art.attributes["kdf_method"], "tdesktop_pbkdf2_sha512");
    assert_eq!(art.attributes["account_count"], 1);
    assert_eq!(art.attributes["account_data_names"], json!(["D877F783D5D3EF8C"]));

    // Raw auth keys and secret_fields MUST be absent when telegramRecoverAuthKeys is false
    assert!(art.attributes.get("auth_keys").is_none());
    assert!(art.attributes.get("secret_fields").is_none());

    let serialized = serde_json::to_string(art).unwrap();
    assert!(!serialized.contains(&hex::encode(fx.dc2_key)));
    assert!(!serialized.contains(&hex::encode(fx.dc4_key)));
    // Proxy password must NEVER leak either!
    assert!(!serialized.contains("SUPER-SECRET-PROXY-PASS"));

    // Verify account metadata, fingerprints, map inventory, and settings
    let acct = &art.attributes["accounts"][0];
    assert_eq!(acct["user_id"], TEST_USER_ID);
    assert_eq!(acct["main_dc_id"], TEST_MAIN_DC);
    assert_eq!(acct["dc_ids"], json!([2, 4]));
    assert_eq!(
        acct["dc_key_fingerprints"][0]["key_sha256"],
        hex::encode(Sha256::digest(fx.dc2_key))
    );

    let map = &art.attributes["maps"][0];
    assert_eq!(map["drafts_count"], 2);
    assert_eq!(map["has_self_serialized"], true);
    assert_eq!(map["locations_key_present"], true);
    assert_eq!(map["file_keys_count"], 5);
    assert_eq!(map["unknown_tag"], "0xff");

    let settings = &art.attributes["settings"];
    assert_eq!(settings["auto_start"], false);
    assert_eq!(settings["auto_update"], true);
    assert_eq!(settings["auto_lock_seconds"], 600);
    assert_eq!(settings["lang_file"], "en");
    assert_eq!(
        settings["download_path"],
        "/home/analyst/Downloads/Telegram Desktop"
    );
    assert_eq!(settings["proxy"]["host"], "127.0.0.1");
    assert_eq!(settings["proxy"]["port"], 1080);
    assert_eq!(settings["proxy"]["has_credentials"], true);
    assert_eq!(settings["unknown_setting_ids"], json!(["0x99"]));
}

#[test]
fn full_recovery_custom_passcode_and_opt_in_auth_keys_classified_as_secret() {
    for variant in [
        KdfVariant::TdesktopPbkdf2Sha512,
        KdfVariant::DirectPbkdf2Sha512,
        KdfVariant::LegacyPbkdf2Sha1,
    ] {
        let dir = tempdir().unwrap();
        let passcode = "correct-horse-battery-telegram";
        let fx = write_synthetic_tdata(dir.path(), passcode, variant);
        let input = InputMessage {
            input_id: "inp-pass".into(),
            object_id: None,
            staged_path: fx.key_datas_path,
            companions: fx.companions,
            metadata: fx.metadata,
        };
        let config = RecoveryConfig::from_json(&json!({
            "telegramPasscode": passcode,
            "telegramRecoverAuthKeys": true
        }))
        .unwrap();
        let mut sink = CollectingSink::default();
        let stats =
            recover_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();

        assert_eq!(stats.recovered, 1);
        let art = &sink.artifacts[0];
        assert_eq!(art.sensitivity, "secret");
        assert_eq!(art.attributes["decryption_state"], "decrypted");
        assert_eq!(art.attributes["passcode_required"], true);
        assert_eq!(art.attributes["auth_keys_recovered"], true);
        assert_eq!(art.attributes["kdf_method"], variant.as_str());
        assert_eq!(art.attributes["secret_fields"], json!(["auth_keys"]));

        let auth_keys = art.attributes["auth_keys"].as_array().unwrap();
        assert_eq!(auth_keys.len(), 2);
        assert_eq!(auth_keys[0]["dc_id"], 2);
        assert_eq!(auth_keys[0]["auth_key_hex"], hex::encode(fx.dc2_key));
        assert_eq!(auth_keys[1]["dc_id"], 4);
        assert_eq!(auth_keys[1]["auth_key_hex"], hex::encode(fx.dc4_key));

        // Passcode must NEVER appear in emitted artifact!
        let serialized = serde_json::to_string(art).unwrap();
        assert!(!serialized.contains(passcode));
    }
}

#[test]
fn locked_key_datas_emits_secret_required_and_wrong_passcode_emits_decryption_failed() {
    let dir = tempdir().unwrap();
    let fx = write_synthetic_tdata(
        dir.path(),
        "real-passcode-99",
        KdfVariant::TdesktopPbkdf2Sha512,
    );

    // 1. No passcode -> secret_required
    let input = InputMessage {
        input_id: "inp-locked".into(),
        object_id: None,
        staged_path: fx.key_datas_path.clone(),
        companions: fx.companions.clone(),
        metadata: fx.metadata.clone(),
    };
    let config_no_pass = RecoveryConfig::from_json(&json!({})).unwrap();
    let mut sink1 = CollectingSink::default();
    let stats1 = recover_input(
        &input,
        &config_no_pass,
        Arc::new(AtomicBool::new(false)),
        &mut sink1,
    )
    .unwrap();
    assert_eq!(stats1.artifacts, 1);
    assert_eq!(stats1.recovered, 0);
    let art1 = &sink1.artifacts[0];
    assert_eq!(art1.attributes["decryption_state"], "secret_required");
    assert_eq!(art1.attributes["tdf_version"], TEST_VERSION);
    assert_eq!(art1.sensitivity, "private");
    assert!(art1.attributes.get("auth_keys").is_none());
    assert!(art1.attributes.get("secret_fields").is_none());
    assert!(art1.attributes.get("accounts").is_none());

    // 2. Wrong passcode -> decryption_failed
    let config_wrong = RecoveryConfig::from_json(&json!({
        "telegramPasscode": "wrong-passcode-00",
        "telegramRecoverAuthKeys": true
    }))
    .unwrap();
    let mut sink2 = CollectingSink::default();
    let stats2 = recover_input(
        &input,
        &config_wrong,
        Arc::new(AtomicBool::new(false)),
        &mut sink2,
    )
    .unwrap();
    assert_eq!(stats2.artifacts, 1);
    assert_eq!(stats2.recovered, 0);
    let art2 = &sink2.artifacts[0];
    assert_eq!(art2.attributes["decryption_state"], "decryption_failed");
    assert_eq!(art2.attributes["tdf_version"], TEST_VERSION);
    assert_eq!(art2.sensitivity, "private");
    assert!(art2.attributes.get("auth_keys").is_none());
    assert!(!serde_json::to_string(art2).unwrap().contains("wrong-passcode-00"));
}

#[test]
fn parses_legacy_account_key_block_and_single_qbytearray_map_and_local_key_settings() {
    let local_key = deterministic_key(0x66);
    let dc1_key = deterministic_key(0x88);

    // Legacy 0x02 block with 32-bit user_id
    let mut auth = Vec::new();
    auth.extend_from_slice(&424242i32.to_be_bytes());
    auth.extend_from_slice(&1i32.to_be_bytes());
    auth.extend_from_slice(&1u32.to_be_bytes());
    auth.extend_from_slice(&1i32.to_be_bytes());
    auth.extend_from_slice(&dc1_key);

    let mut stream = Vec::new();
    stream.extend_from_slice(&DBI_MTP_AUTHORIZATION_LEGACY.to_be_bytes());
    stream.extend_from_slice(&auth);
    let enc = encrypt_local(&stream, &local_key, 0x09).unwrap();
    let mut payload = Vec::new();
    write_qbytearray(&mut payload, &enc);
    let tdf = encode_tdf(1_000_000, &payload).unwrap();

    let parsed = parse_account_key_file(&tdf, &local_key).unwrap();
    assert_eq!(parsed.block_id, DBI_MTP_AUTHORIZATION_LEGACY);
    assert_eq!(parsed.user_id, 424242);
    assert_eq!(parsed.main_dc_id, 1);
    assert_eq!(parsed.dc_keys.len(), 1);
    assert_eq!(parsed.dc_keys[0].auth_key.as_ref(), &dc1_key);

    // Single-QByteArray map encrypted directly with local_key
    let mut map_stream = Vec::new();
    map_stream.extend_from_slice(&0x03u32.to_be_bytes()); // lskDraftPosition
    map_stream.extend_from_slice(&1u32.to_be_bytes());
    map_stream.extend_from_slice(&1u64.to_be_bytes());
    map_stream.extend_from_slice(&2u64.to_be_bytes());
    let map_enc = encrypt_local(&map_stream, &local_key, 0x10).unwrap();
    let mut map_payload = Vec::new();
    write_qbytearray(&mut map_payload, &map_enc);
    let map_tdf = encode_tdf(TEST_VERSION, &map_payload).unwrap();
    let map = parse_map_file(&map_tdf, &local_key, None, "D877F783D5D3EF8C", "D877F783D5D3EF8C/maps").unwrap();
    assert_eq!(map.draft_positions_count, 1);

    // Settings encrypted directly with local_key (1 QByteArray)
    let mut s_stream = Vec::new();
    s_stream.extend_from_slice(&0x2Au32.to_be_bytes());
    s_stream.extend_from_slice(&120i32.to_be_bytes());
    let s_enc = encrypt_local(&s_stream, &local_key, 0x12).unwrap();
    let mut s_payload = Vec::new();
    write_qbytearray(&mut s_payload, &s_enc);
    let s_tdf = encode_tdf(TEST_VERSION, &s_payload).unwrap();
    let settings = parse_settings_file(&s_tdf, Some(&local_key), "settingss").unwrap();
    assert_eq!(settings.auto_lock_seconds, Some(120));
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_foreign_companions_and_cancellation() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let fx = write_synthetic_tdata(dir.path(), "", KdfVariant::TdesktopPbkdf2Sha512);
    let config = RecoveryConfig::default();

    // 1. Primary symlink rejected
    let link_key_datas = dir.path().join("link_key_datas");
    symlink(&fx.key_datas_path, &link_key_datas).unwrap();
    let input_sym_primary = InputMessage {
        input_id: "sym1".into(),
        object_id: None,
        staged_path: link_key_datas,
        companions: vec![],
        metadata: fx.metadata.clone(),
    };
    let mut sink = CollectingSink::default();
    assert!(matches!(
        recover_input(
            &input_sym_primary,
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::InvalidContext)
    ));

    // 2. Companion file symlink rejected
    let link_settings = dir.path().join("settings1");
    symlink(&fx.companions[2], &link_settings).unwrap();
    let mut sym_meta = fx.metadata.clone();
    sym_meta.insert(
        "companion_source_paths".into(),
        json!({
            "settings1": "C:/Users/alice/AppData/Roaming/Telegram Desktop/tdata/settings1"
        }),
    );
    let input_sym_comp = InputMessage {
        input_id: "sym2".into(),
        object_id: None,
        staged_path: fx.key_datas_path.clone(),
        companions: vec![link_settings],
        metadata: sym_meta,
    };
    assert!(matches!(
        recover_input(
            &input_sym_comp,
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::InvalidContext)
    ));

    // 3. Companion from a DIFFERENT tdata directory rejected
    let mut foreign_meta = fx.metadata.clone();
    foreign_meta.insert(
        "companion_source_paths".into(),
        json!({
            "settings0": "C:/Users/bob/AppData/Roaming/Telegram Desktop/tdata/settings0"
        }),
    );
    let input_foreign = InputMessage {
        input_id: "foreign".into(),
        object_id: None,
        staged_path: fx.key_datas_path.clone(),
        companions: vec![fx.companions[2].clone()],
        metadata: foreign_meta,
    };
    assert!(matches!(
        recover_input(
            &input_foreign,
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::InvalidContext)
    ));

    // 4. Pre-cancelled returns Cancelled immediately
    let input_cancel = InputMessage {
        input_id: "cancel".into(),
        object_id: None,
        staged_path: fx.key_datas_path,
        companions: fx.companions,
        metadata: fx.metadata,
    };
    assert!(matches!(
        recover_input(
            &input_cancel,
            &config,
            Arc::new(AtomicBool::new(true)),
            &mut sink
        ),
        Err(PluginError::Cancelled)
    ));
}
