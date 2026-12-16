use aes::{
    Aes256,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use martyrdom_windows_efs_recovery::{CollectingSink, InputMessage, RecoveryConfig, recover_input};
use rand_chacha::ChaCha12Rng;
use rsa::{
    PrivateKey, PublicKey,
    rand_core::SeedableRng,
    pkcs8::{EncodePrivateKey, LineEnding},
};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;

struct SyntheticEfsFixture {
    efs_attribute: Vec<u8>,
    private_key_pkcs8_pem: String,
    encrypted_data: [u8; 512],
    expected_plaintext: &'static [u8],
    logical_size: u64,
    thumbprint: Vec<u8>,
}

fn fixture() -> SyntheticEfsFixture {
    let mut rng = ChaCha12Rng::from_seed([0x45; 32]);
    let key = PrivateKey::new(&mut rng, 2048).unwrap();
    let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let fek = [0x42; 32];
    let mut raw = vec![0u8; 48];
    raw[0..4].copy_from_slice(&32u32.to_le_bytes());
    raw[4..8].copy_from_slice(&32u32.to_le_bytes());
    raw[8..12].copy_from_slice(&0x6610u32.to_le_bytes());
    raw[16..].copy_from_slice(&fek);
    let mut enc = PublicKey::from(&key)
        .pkcs1v15_encrypt_with_rng(&mut rng, &raw)
        .unwrap();
    enc.reverse();
    let thumb = vec![0x11; 20];
    let ddf = 0x4c;
    let cur = ddf + 4;
    let cred = cur + 20;
    let cert = cred + 28;
    let ta = cert + 20;
    let fa = ta + 20;
    let dl = fa + enc.len() - cur;
    let mut m = vec![0u8; cur + dl];
    let n = m.len() as u32;
    m[0..4].copy_from_slice(&n.to_le_bytes());
    m[8..12].copy_from_slice(&2u32.to_le_bytes());
    m[0x40..0x44].copy_from_slice(&(ddf as u32).to_le_bytes());
    m[ddf..ddf + 4].copy_from_slice(&1u32.to_le_bytes());
    m[cur..cur + 4].copy_from_slice(&(dl as u32).to_le_bytes());
    m[cur + 4..cur + 8].copy_from_slice(&20u32.to_le_bytes());
    m[cur + 8..cur + 12].copy_from_slice(&(enc.len() as u32).to_le_bytes());
    m[cur + 12..cur + 16].copy_from_slice(&((fa - cur) as u32).to_le_bytes());
    m[cred..cred + 4].copy_from_slice(&((fa - cred) as u32).to_le_bytes());
    m[cred + 8..cred + 12].copy_from_slice(&3u32.to_le_bytes());
    m[cred + 12..cred + 16].copy_from_slice(&20u32.to_le_bytes());
    m[cred + 16..cred + 20].copy_from_slice(&28u32.to_le_bytes());
    m[cert..cert + 4].copy_from_slice(&20u32.to_le_bytes());
    m[cert + 4..cert + 8].copy_from_slice(&20u32.to_le_bytes());
    m[ta..fa].copy_from_slice(&thumb);
    m[fa..].copy_from_slice(&enc);
    let mut p = [0u8; 512];
    p[..17].copy_from_slice(b"validated-content");
    let a = u64::from_le_bytes(p[..8].try_into().unwrap()) ^ 0x5816657be9161312;
    let b = u64::from_le_bytes(p[8..16].try_into().unwrap()) ^ 0x1989adbe44918961;
    p[..8].copy_from_slice(&a.to_le_bytes());
    p[8..16].copy_from_slice(&b.to_le_bytes());
    let c = Aes256::new_from_slice(&fek).unwrap();
    let mut prev = [0u8; 16];
    for block in p.chunks_exact_mut(16) {
        for (i, x) in block.iter_mut().enumerate() {
            *x ^= prev[i]
        }
        c.encrypt_block(GenericArray::from_mut_slice(block));
        prev.copy_from_slice(block)
    }
    SyntheticEfsFixture {
        efs_attribute: m,
        private_key_pkcs8_pem: pem,
        encrypted_data: p,
        expected_plaintext: b"validated-content",
        logical_size: 17,
        thumbprint: thumb,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn export_fixture(directory: &Path) {
    let fixture = fixture();
    fs::create_dir_all(directory).unwrap();
    fs::write(directory.join("encrypted-data.bin"), fixture.encrypted_data).unwrap();
    fs::write(directory.join("$EFS"), &fixture.efs_attribute).unwrap();
    fs::write(
        directory.join("private-key.pkcs8.pem"),
        fixture.private_key_pkcs8_pem.as_bytes(),
    )
    .unwrap();
    fs::write(
        directory.join("expected-plaintext.bin"),
        fixture.expected_plaintext,
    )
    .unwrap();
    let manifest = json!({
        "logicalSize": fixture.logical_size,
        "thumbprintHex": hex::encode(&fixture.thumbprint),
        "files": {
            "$EFS": {
                "bytes": fixture.efs_attribute.len(),
                "sha256": sha256_hex(&fixture.efs_attribute),
            },
            "encrypted-data.bin": {
                "bytes": fixture.encrypted_data.len(),
                "sha256": sha256_hex(&fixture.encrypted_data),
            },
            "expected-plaintext.bin": {
                "bytes": fixture.expected_plaintext.len(),
                "sha256": sha256_hex(fixture.expected_plaintext),
            },
            "private-key.pkcs8.pem": {
                "bytes": fixture.private_key_pkcs8_pem.len(),
                "sha256": sha256_hex(fixture.private_key_pkcs8_pem.as_bytes()),
            },
        },
    });
    fs::write(
        directory.join("fixture.json"),
        format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()),
    )
    .unwrap();
}

#[test]
fn fixture_is_reproducible() {
    let first = fixture();
    let second = fixture();
    assert_eq!(first.private_key_pkcs8_pem, second.private_key_pkcs8_pem);
    assert_eq!(first.efs_attribute, second.efs_attribute);
    assert_eq!(first.encrypted_data, second.encrypted_data);
}

#[test]
#[ignore = "writes the deterministic coordinator payload fixture named by MARTYRDOM_EXPORT_EFS_FIXTURE_DIR"]
fn export_deterministic_fixture() {
    let directory = env::var_os("MARTYRDOM_EXPORT_EFS_FIXTURE_DIR")
        .expect("set MARTYRDOM_EXPORT_EFS_FIXTURE_DIR");
    export_fixture(Path::new(&directory));
}

#[test]
fn worker_uses_per_input_size_and_preserves_original_filename() {
    let fixture = fixture();
    let t = tempdir().unwrap();
    let data = t.path().join("staged.bin");
    let efs = t.path().join("$EFS");
    let out = t.path().join("out");
    fs::write(&data, fixture.encrypted_data).unwrap();
    fs::write(&efs, &fixture.efs_attribute).unwrap();
    fs::create_dir(&out).unwrap();
    let cfg = RecoveryConfig::from_json(
        &json!({"privateKeyPkcs8Pem":&fixture.private_key_pkcs8_pem,"outputDirectory":out,"thumbprintHex":hex::encode(&fixture.thumbprint)}),
    )
    .unwrap();
    let mut metadata = Map::new();
    metadata.insert("logical_size".into(), json!(fixture.logical_size));
    metadata.insert(
        "source_path".into(),
        json!("Users/alice/Documents/report final.txt"),
    );
    let input = InputMessage {
        input_id: "one".into(),
        object_id: None,
        staged_path: data,
        companions: vec![efs],
        metadata,
    };
    let mut sink = CollectingSink::default();
    let stats = recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    assert_eq!(stats.derived_files, 1);
    assert_eq!(stats.plaintext_bytes, fixture.logical_size);
    assert_eq!(sink.artifacts[0].sensitivity, "restricted");
    assert_eq!(sink.derived_files[0].relationship, "decrypted_copy");
    assert_eq!(sink.derived_files[0].name, "report_final.txt");
    assert_eq!(
        fs::read(&sink.derived_files[0].path).unwrap(),
        fixture.expected_plaintext
    );
    let wire = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!wire.contains("PRIVATE KEY"));
    assert!(!wire.contains(&hex::encode([0x42; 32])));
}

#[test]
fn config_logical_size_is_only_a_fallback() {
    let fixture = fixture();
    let t = tempdir().unwrap();
    let data = t.path().join("document.txt");
    let efs = t.path().join("$EFS");
    let out = t.path().join("out");
    fs::write(&data, fixture.encrypted_data).unwrap();
    fs::write(&efs, &fixture.efs_attribute).unwrap();
    fs::create_dir(&out).unwrap();
    let cfg=RecoveryConfig::from_json(&json!({"privateKeyPkcs8Pem":&fixture.private_key_pkcs8_pem,"outputDirectory":out,"logicalSize":fixture.logical_size,"thumbprintHex":hex::encode(&fixture.thumbprint)})).unwrap();
    let input = InputMessage {
        input_id: "fallback".into(),
        object_id: None,
        staged_path: data,
        companions: vec![efs],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    assert_eq!(sink.derived_files[0].name, "document.txt");
}

#[test]
fn missing_or_malformed_per_input_size_fails_closed() {
    let fixture = fixture();
    let t = tempdir().unwrap();
    let data = t.path().join("document.txt");
    let efs = t.path().join("$EFS");
    let out = t.path().join("out");
    fs::write(&data, fixture.encrypted_data).unwrap();
    fs::write(&efs, &fixture.efs_attribute).unwrap();
    fs::create_dir(&out).unwrap();
    let cfg = RecoveryConfig::from_json(
        &json!({"privateKeyPkcs8Pem":&fixture.private_key_pkcs8_pem,"outputDirectory":out,"thumbprintHex":hex::encode(&fixture.thumbprint)}),
    )
    .unwrap();
    for metadata in [
        Map::new(),
        Map::from_iter([("logical_size".into(), json!("17"))]),
    ] {
        let input = InputMessage {
            input_id: format!("bad-{}", metadata.len()),
            object_id: None,
            staged_path: data.clone(),
            companions: vec![efs.clone()],
            metadata,
        };
        let error = recover_input(
            &input,
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut CollectingSink::default(),
        )
        .unwrap_err();
        assert_eq!(error.code(), "UNSUPPORTED_INPUT");
    }
}

#[test]
fn companion_name_must_be_exact() {
    let fixture = fixture();
    let t = tempdir().unwrap();
    let data = t.path().join("document.txt");
    let efs = t.path().join("efs.bin");
    let out = t.path().join("out");
    fs::write(&data, fixture.encrypted_data).unwrap();
    fs::write(&efs, &fixture.efs_attribute).unwrap();
    fs::create_dir(&out).unwrap();
    let cfg = RecoveryConfig::from_json(
        &json!({"privateKeyPkcs8Pem":&fixture.private_key_pkcs8_pem,"outputDirectory":out,"thumbprintHex":hex::encode(&fixture.thumbprint)}),
    )
    .unwrap();
    let input = InputMessage {
        input_id: "wrong-companion".into(),
        object_id: None,
        staged_path: data,
        companions: vec![efs],
        metadata: Map::from_iter([("logical_size".into(), json!(17))]),
    };
    let error = recover_input(
        &input,
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "UNSUPPORTED_INPUT");
}
