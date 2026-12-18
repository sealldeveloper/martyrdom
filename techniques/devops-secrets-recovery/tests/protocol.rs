use aes::{
    Aes128, Aes256,
    cipher::{
        BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher,
        block_padding::{NoPadding, Pkcs7},
        generic_array::GenericArray,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hmac::{Hmac, Mac};
use martyrdom_devops_secrets_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig, recover_input,
};
use martyrdom_windows_dpapi::derive_dpapi_prekeys_from_password;
use pbkdf2::pbkdf2_hmac;
use serde_json::{Map, Value, json};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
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
const MASTER_KEY_A_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";
const USER_PASSWORD: &str = "AliceSyntheticPass#2026";
const JENKINS_MAGIC: &[u8] = b"::::MAGIC::::";

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-devops-secrets-recovery"))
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

// ---------------------------------------------------------------------------
// Synthetic Jenkins encryption helpers
// ---------------------------------------------------------------------------

fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = data.to_vec();
    out.extend(std::iter::repeat_n(pad as u8, pad));
    out
}

fn aes128_ecb_encrypt_pkcs7(key: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut buf = pkcs7_pad(plaintext);
    for chunk in buf.chunks_exact_mut(16) {
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
    }
    buf
}

fn jenkins_master_aes_key(master_key: &str) -> [u8; 16] {
    let digest = Sha256::digest(master_key.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

fn build_hudson_secret_ecb(master_key: &str, conf_key: &[u8; 16]) -> Vec<u8> {
    let aes_key = jenkins_master_aes_key(master_key);
    let mut plain = Vec::new();
    plain.extend_from_slice(conf_key);
    // Jenkins stores 256 random bytes before MAGIC; add extra bytes after the 16-byte key.
    plain.extend_from_slice(&[0x5Au8; 16]);
    plain.extend_from_slice(JENKINS_MAGIC);
    aes128_ecb_encrypt_pkcs7(&aes_key, &plain)
}

fn build_hudson_secret_v1_cbc(master_key: &str, conf_key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let aes_key = jenkins_master_aes_key(master_key);
    let mut plain = Vec::new();
    plain.extend_from_slice(conf_key);
    plain.extend_from_slice(JENKINS_MAGIC);
    let ct = cbc::Encryptor::<Aes128>::new_from_slices(&aes_key, iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(&plain);
    let mut payload = Vec::new();
    payload.push(0x01);
    payload.extend_from_slice(&(iv.len() as u32).to_be_bytes());
    payload.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    payload.extend_from_slice(iv);
    payload.extend_from_slice(&ct);
    payload
}

fn encrypt_jenkins_v1(conf_key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> String {
    let ct = cbc::Encryptor::<Aes128>::new_from_slices(conf_key, iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut payload = Vec::new();
    payload.push(0x01);
    payload.extend_from_slice(&16u32.to_be_bytes());
    payload.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    payload.extend_from_slice(iv);
    payload.extend_from_slice(&ct);
    format!("{{{}}}", BASE64.encode(payload))
}

fn encrypt_jenkins_v0(conf_key: &[u8; 16], plaintext: &[u8]) -> String {
    let mut with_magic = plaintext.to_vec();
    with_magic.extend_from_slice(JENKINS_MAGIC);
    let ct = aes128_ecb_encrypt_pkcs7(conf_key, &with_magic);
    format!("{{{}}}", BASE64.encode(ct))
}

// ---------------------------------------------------------------------------
// Synthetic Ansible Vault encryption helpers
// ---------------------------------------------------------------------------

fn encrypt_ansible_vault(
    version: &str,
    vault_id: Option<&str>,
    password: &str,
    salt: &[u8],
    plaintext: &[u8],
) -> String {
    let mut derived = [0u8; 80];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, 10_000, &mut derived);
    let cipher_key = &derived[0..32];
    let hmac_key = &derived[32..64];
    let iv = &derived[64..80];

    let mut ciphertext = pkcs7_pad(plaintext);
    let mut cipher = ctr::Ctr128BE::<Aes256>::new_from_slices(cipher_key, iv).unwrap();
    cipher.apply_keystream(&mut ciphertext);

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(hmac_key).unwrap();
    mac.update(&ciphertext);
    let digest = mac.finalize().into_bytes();

    let inner = format!(
        "{}\n{}\n{}",
        hex::encode(salt),
        hex::encode(digest),
        hex::encode(&ciphertext)
    );
    let outer_hex = hex::encode(inner.as_bytes());
    let header = match vault_id {
        Some(id) => format!("$ANSIBLE_VAULT;{version};AES256;{id}"),
        None => format!("$ANSIBLE_VAULT;{version};AES256"),
    };
    let wrapped: Vec<&str> = outer_hex
        .as_bytes()
        .chunks(80)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!("{header}\n{}\n", wrapped.join("\n"))
}

// ---------------------------------------------------------------------------
// Synthetic DPAPI & MS-NRBF (SSMS SqlStudio.bin) helpers
// ---------------------------------------------------------------------------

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

fn build_synthetic_dpapi_blob_b64(
    guid: &str,
    master_key: &[u8; 64],
    plaintext_password: &str,
    seed: u8,
) -> String {
    let plaintext: Vec<u8> = plaintext_password
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();

    let mk_sha1 = Sha1::digest(master_key);
    let salt = [seed; 32];
    let hmac_salt = [seed.wrapping_add(1); 32];

    let session_key = hmac_sha512(&mk_sha1, &salt);
    let iv = [0u8; 16];
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&session_key[..32], &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(&plaintext);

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

    BASE64.encode(blob)
}

fn nrbf_write_7bit_len(out: &mut Vec<u8>, mut len: usize) {
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn nrbf_write_lp_string(out: &mut Vec<u8>, s: &str) {
    nrbf_write_7bit_len(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn nrbf_write_object_string(out: &mut Vec<u8>, id: i32, s: &str) {
    out.push(0x06);
    out.extend_from_slice(&id.to_le_bytes());
    nrbf_write_lp_string(out, s);
}

fn build_synthetic_sqlstudio_bin(dpapi_b64_sql: &str, dpapi_b64_ad: &str) -> Vec<u8> {
    let mut out = Vec::new();
    // SerializedStreamHeader (0x00)
    out.push(0x00);
    out.extend_from_slice(&1i32.to_le_bytes()); // rootId
    out.extend_from_slice(&(-1i32).to_le_bytes()); // headerId
    out.extend_from_slice(&1i32.to_le_bytes()); // majorVersion
    out.extend_from_slice(&0i32.to_le_bytes()); // minorVersion

    // BinaryLibrary (0x0C)
    out.push(0x0C);
    out.extend_from_slice(&2i32.to_le_bytes());
    nrbf_write_lp_string(&mut out, "Microsoft.SqlServer.Management.UserSettings");

    // 1. ClassWithMembersAndTypes (0x05) for ServerConnectionItem (SQL Auth)
    out.push(0x05);
    out.extend_from_slice(&10i32.to_le_bytes()); // objectId
    nrbf_write_lp_string(&mut out, "ServerConnectionItem");
    out.extend_from_slice(&4i32.to_le_bytes()); // 4 members
    nrbf_write_lp_string(&mut out, "ServerName");
    nrbf_write_lp_string(&mut out, "UserName");
    nrbf_write_lp_string(&mut out, "AuthenticationType");
    nrbf_write_lp_string(&mut out, "EncryptedPassword");
    // MemberTypeInfo: String(1), String(1), Primitive(0)+Int32(8), String(1)
    out.extend_from_slice(&[1, 1, 0, 1]);
    out.push(8); // Int32 for Primitive
    out.extend_from_slice(&2i32.to_le_bytes()); // libraryId
    // Member values:
    nrbf_write_object_string(&mut out, 11, "prod-sql01.corp.local,1433");
    nrbf_write_object_string(&mut out, 12, "sa_reporting");
    out.extend_from_slice(&1i32.to_le_bytes()); // SqlPassword
    nrbf_write_object_string(&mut out, 13, dpapi_b64_sql);

    // 2. ClassWithId (0x01) referencing metadataId=10 (ActiveDirectoryPassword)
    out.push(0x01);
    out.extend_from_slice(&20i32.to_le_bytes());
    out.extend_from_slice(&10i32.to_le_bytes());
    nrbf_write_object_string(&mut out, 21, "az-warehouse.database.windows.net");
    nrbf_write_object_string(&mut out, 22, "dba@corp.example");
    out.extend_from_slice(&2i32.to_le_bytes()); // ActiveDirectoryPassword
    nrbf_write_object_string(&mut out, 23, dpapi_b64_ad);

    // 3. Sequential BinaryObjectString MRU entry (Windows Auth, no password)
    nrbf_write_object_string(&mut out, 30, "ServerName");
    nrbf_write_object_string(&mut out, 31, "WINSQL-DEV\\SQLEXPRESS");
    nrbf_write_object_string(&mut out, 32, "UserName");
    nrbf_write_object_string(&mut out, 33, "CORP\\alice");
    nrbf_write_object_string(&mut out, 34, "AuthenticationType");
    nrbf_write_object_string(&mut out, 35, "0");

    // MessageEnd (0x0B)
    out.push(0x0B);
    out
}

// ---------------------------------------------------------------------------
// 1. Jenkins Tests (v1 CBC + v0 ECB + locked + DTD + no master/conf key leak)
// ---------------------------------------------------------------------------

#[test]
fn jenkins_roundtrip_v1_cbc_and_v0_ecb_and_locked_and_dtd_and_no_key_leak() {
    let dir = tempdir().unwrap();
    let master_key_str = "8f4e2a9c1b7d0e3f5a6c8b2d4e9f1a3c5b7d9e1f3a5c7b9d1e3f5a7c9b1d3e5f";
    let conf_key: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01,
    ];
    let conf_key_hex = hex::encode(conf_key);

    let enc_pw_v1 = encrypt_jenkins_v1(&conf_key, &[0x10; 16], b"JenkinsDeployPass!2026");
    let enc_str_v0 = encrypt_jenkins_v0(&conf_key, b"ghp_LegacyJenkinsToken999");
    let enc_ssh_key = encrypt_jenkins_v1(
        &conf_key,
        &[0x20; 16],
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC_KEY_DATA\n-----END OPENSSH PRIVATE KEY-----",
    );
    let enc_ssh_pass_v0 = encrypt_jenkins_v0(&conf_key, b"SshPassphrase#7");
    let enc_aws_secret = encrypt_jenkins_v1(&conf_key, &[0x30; 16], b"wJalrXUtnFEMI/K7MDENG/bPxRfiCY");
    let enc_file_secret = encrypt_jenkins_v1(&conf_key, &[0x40; 16], b"secret-env-file-contents=true");

    let creds_xml = format!(
        r#"<?xml version='1.1' encoding='UTF-8'?>
<com.cloudbees.plugins.credentials.SystemCredentialsProvider plugin="credentials@1319">
  <domainCredentialsMap class="hudson.util.CopyOnWriteMap$Hash">
    <entry>
      <com.cloudbees.plugins.credentials.domains.Domain>
        <specifications/>
      </com.cloudbees.plugins.credentials.domains.Domain>
      <java.util.concurrent.CopyOnWriteArrayList>
        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
          <id>prod-db-creds</id>
          <description>Production DB service account</description>
          <username>svc_jenkins</username>
          <password>{enc_pw_v1}</password>
        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
        <org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>
          <id>github-legacy-pat</id>
          <description>Legacy GitHub token</description>
          <secret>{enc_str_v0}</secret>
        </org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>
        <com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey>
          <id>deploy-ssh-key</id>
          <description>Prod bastion SSH</description>
          <username>deploy</username>
          <passphrase>{enc_ssh_pass_v0}</passphrase>
          <privateKeySource class="com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey$DirectEntryPrivateKeySource">
            <privateKey>{enc_ssh_key}</privateKey>
          </privateKeySource>
        </com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey>
        <com.cloudbees.plugins.awscredentials.AWSCredentialsImpl>
          <id>aws-ci-deployer</id>
          <description>AWS CI role key</description>
          <accessKey>AKIAIOSFODNN7EXAMPLE</accessKey>
          <secretKey>{enc_aws_secret}</secretKey>
        </com.cloudbees.plugins.awscredentials.AWSCredentialsImpl>
        <org.jenkinsci.plugins.plaincredentials.impl.FileCredentialsImpl>
          <id>dotenv-prod</id>
          <description>Production .env file</description>
          <fileName>.env.prod</fileName>
          <secretBytes>{enc_file_secret}</secretBytes>
        </org.jenkinsci.plugins.plaincredentials.impl.FileCredentialsImpl>
      </java.util.concurrent.CopyOnWriteArrayList>
    </entry>
  </domainCredentialsMap>
</com.cloudbees.plugins.credentials.SystemCredentialsProvider>"#
    );

    let creds_path = dir.path().join("credentials.xml");
    let mk_path = dir.path().join("master.key");
    let hs_ecb_path = dir.path().join("hudson.util.Secret");
    let hs_cbc_path = dir.path().join("hudson_cbc.Secret");

    fs::write(&creds_path, &creds_xml).unwrap();
    fs::write(&mk_path, format!("{master_key_str}\n")).unwrap();
    fs::write(&hs_ecb_path, build_hudson_secret_ecb(master_key_str, &conf_key)).unwrap();
    fs::write(
        &hs_cbc_path,
        build_hudson_secret_v1_cbc(master_key_str, &conf_key, &[0x77; 16]),
    )
    .unwrap();

    // 1A. Decrypted mode (ECB hudson.util.Secret + v1 CBC and v0 ECB credentials)
    let (frames, stdout, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "j-1", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-j1",
            "staged_path": creds_path,
            "companions": [mk_path, hs_ecb_path],
            "metadata": {
                "source_path": "/var/lib/jenkins/credentials.xml",
                "companion_source_paths": [
                    "/var/lib/jenkins/secrets/master.key",
                    "/var/lib/jenkins/secrets/hudson.util.Secret"
                ]
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    // Must NEVER emit master.key or confidentiality_key!
    assert!(!stdout.contains(master_key_str));
    assert!(!stdout.contains(&conf_key_hex));
    assert!(!stdout.contains(&BASE64.encode(conf_key)));

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 6);

    // UsernamePasswordCredentialsImpl (v1 AES-128-CBC)
    let a0 = &artifacts[0]["artifact"];
    assert_eq!(a0["type"], "app.credential");
    assert_eq!(a0["category"], "credential-access");
    assert_eq!(a0["sensitivity"], "secret");
    assert_eq!(a0["attributes"]["client"], "Jenkins");
    assert_eq!(a0["attributes"]["decryption_status"], "decrypted");
    assert_eq!(a0["attributes"]["credential_kind"], "username_password");
    assert_eq!(a0["attributes"]["credential_id"], "prod-db-creds");
    assert_eq!(a0["attributes"]["description"], "Production DB service account");
    assert_eq!(a0["attributes"]["username"], "svc_jenkins");
    assert_eq!(a0["attributes"]["secret"], "JenkinsDeployPass!2026");
    assert_eq!(a0["attributes"]["secret_fields"], json!(["secret"]));
    assert_eq!(a0["attributes"]["decryption_method"], "jenkins_v1_aes128_cbc");

    // StringCredentialsImpl (legacy v0 AES-128-ECB)
    let a1 = &artifacts[1]["artifact"];
    assert_eq!(a1["sensitivity"], "secret");
    assert_eq!(a1["attributes"]["credential_id"], "github-legacy-pat");
    assert_eq!(a1["attributes"]["secret"], "ghp_LegacyJenkinsToken999");
    assert_eq!(a1["attributes"]["decryption_method"], "jenkins_v0_aes128_ecb");

    // BasicSSHUserPrivateKey (privateKey v1 + passphrase v0)
    let a2 = &artifacts[2]["artifact"];
    assert_eq!(a2["attributes"]["credential_kind"], "ssh_private_key");
    assert_eq!(a2["attributes"]["username"], "deploy");
    assert!(
        a2["attributes"]["secret"]
            .as_str()
            .unwrap()
            .contains("SYNTHETIC_KEY_DATA")
    );
    let a3 = &artifacts[3]["artifact"];
    assert_eq!(a3["attributes"]["credential_kind"], "ssh_private_key_passphrase");
    assert_eq!(a3["attributes"]["secret"], "SshPassphrase#7");

    // AWSCredentialsImpl
    let a4 = &artifacts[4]["artifact"];
    assert_eq!(a4["attributes"]["credential_kind"], "aws_credentials");
    assert_eq!(a4["attributes"]["username"], "AKIAIOSFODNN7EXAMPLE");
    assert_eq!(a4["attributes"]["secret"], "wJalrXUtnFEMI/K7MDENG/bPxRfiCY");

    // FileCredentialsImpl
    let a5 = &artifacts[5]["artifact"];
    assert_eq!(a5["attributes"]["credential_kind"], "secret_file");
    assert_eq!(a5["attributes"]["key_name"], ".env.prod");
    assert_eq!(a5["attributes"]["secret"], "secret-env-file-contents=true");

    // 1B. Modern v1 CBC-framed hudson.util.Secret also decrypts cleanly
    let (frames_cbc, stdout_cbc, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "j-cbc", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-jcbc",
            "staged_path": creds_path,
            "companions": [mk_path, hs_cbc_path],
            "metadata": {
                "source_path": "/var/lib/jenkins/credentials.xml",
                "companion_source_paths": [
                    "/var/lib/jenkins/secrets/master.key",
                    "/var/lib/jenkins/secrets/hudson.util.Secret"
                ]
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!stdout_cbc.contains(master_key_str));
    assert!(!stdout_cbc.contains(&conf_key_hex));
    let cbc_arts: Vec<&Value> = frames_cbc.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(cbc_arts.len(), 6);
    assert_eq!(cbc_arts[0]["artifact"]["attributes"]["secret"], "JenkinsDeployPass!2026");

    // 1C. Locked mode (no master.key / hudson.util.Secret): inventory metadata only, zero ciphertext leak
    let (locked_frames, locked_stdout, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "j-lock", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-jlock",
            "staged_path": creds_path,
            "metadata": {"source_path": "/var/lib/jenkins/credentials.xml"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!locked_stdout.contains(&enc_pw_v1));
    assert!(!locked_stdout.contains(&enc_str_v0));
    assert!(!locked_stdout.contains("JenkinsDeployPass!2026"));
    let locked_arts: Vec<&Value> = locked_frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(locked_arts.len(), 6);
    assert_eq!(locked_arts[0]["artifact"]["sensitivity"], "private");
    assert_eq!(locked_arts[0]["artifact"]["attributes"]["decryption_status"], "locked");
    assert_eq!(locked_arts[0]["artifact"]["attributes"]["credential_id"], "prod-db-creds");
    assert_eq!(locked_arts[0]["artifact"]["attributes"]["username"], "svc_jenkins");
    assert!(locked_arts[0]["artifact"]["attributes"].get("secret").is_none());
    assert!(locked_arts[0]["artifact"]["attributes"].get("secret_fields").is_none());

    // 1D. DTD / XXE payload MUST be rejected
    let dtd_path = dir.path().join("dtd_credentials.xml");
    fs::write(
        &dtd_path,
        r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<com.cloudbees.plugins.credentials.SystemCredentialsProvider>
  <domainCredentialsMap><entry><id>&xxe;</id></entry></domainCredentialsMap>
</com.cloudbees.plugins.credentials.SystemCredentialsProvider>"#,
    )
    .unwrap();
    let (dtd_frames, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "j-dtd", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-dtd",
            "staged_path": dtd_path,
            "metadata": {"source_path": "/var/lib/jenkins/credentials.xml"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(dtd_frames.iter().any(|f| f["code"] == "MALFORMED_INPUT"));
    assert!(!dtd_frames.iter().any(|f| f["type"] == "artifact"));

    // 1E. Non-Jenkins credentials.xml emits 0 artifacts cleanly
    let non_jenkins_path = dir.path().join("other_credentials.xml");
    fs::write(&non_jenkins_path, "<settings><profile>dev</profile></settings>").unwrap();
    let (nj_frames, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "j-nj", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-nj",
            "staged_path": non_jenkins_path,
            "metadata": {"source_path": "/app/credentials.xml"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!nj_frames.iter().any(|f| f["type"] == "artifact"));
    assert!(!nj_frames.iter().any(|f| f["type"] == "error"));

    // 1F. Primary input hudson.util.Secret NEVER emits master.key or confidentiality_key
    let (hs_frames, hs_out, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "j-hs", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-hs",
            "staged_path": hs_ecb_path,
            "companions": [mk_path],
            "metadata": {
                "source_path": "/var/lib/jenkins/secrets/hudson.util.Secret",
                "companion_source_paths": ["/var/lib/jenkins/secrets/master.key"]
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!hs_out.contains(master_key_str));
    assert!(!hs_out.contains(&conf_key_hex));
    assert!(!hs_out.contains(&BASE64.encode(conf_key)));
    assert!(!hs_frames.iter().any(|f| f["type"] == "artifact"));
}

// ---------------------------------------------------------------------------
// 2. Ansible Vault Tests (1.1 standalone + 1.2 inline YAML + tamper + wrong pw)
// ---------------------------------------------------------------------------

#[test]
fn ansible_vault_1_1_standalone_and_1_2_inline_and_hmac_tamper_and_wrong_password() {
    let dir = tempdir().unwrap();
    let vault_pw = "AnsibleVaultPass#2026!";

    // Standalone 1.1 vault
    let standalone_plain = "db_master_password: SuperSecretDb#99\napi_key: sk_live_synthetic_123\n";
    let standalone_vault = encrypt_ansible_vault(
        "1.1",
        None,
        vault_pw,
        &[0xA1; 32],
        standalone_plain.as_bytes(),
    );
    let standalone_path = dir.path().join("vault.yml");
    fs::write(&standalone_path, &standalone_vault).unwrap();

    // Inline YAML with 1.2 (!vault |) and 1.1 (!vault |-)
    let inline_v12 = encrypt_ansible_vault("1.2", Some("prod"), vault_pw, &[0xB2; 32], b"ProdInlineSecret!42");
    let inline_v11 = encrypt_ansible_vault("1.1", None, vault_pw, &[0xC3; 32], b"ApiTokenInline#88");
    let indented_v12: String = inline_v12
        .lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    let indented_v11: String = inline_v11
        .lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    let group_vars_yaml = format!(
        "---\napp_env: production\ndatabase:\n  host: db.internal\n  password: !vault |\n{indented_v12}\napi_token: !vault |-\n{indented_v11}\n"
    );
    let inline_path = dir.path().join("prod.yaml");
    fs::write(&inline_path, &group_vars_yaml).unwrap();

    // Tampered HMAC vault (flip 1 hex nibble in HMAC line inside outer hex)
    let mut tampered_vault = encrypt_ansible_vault("1.1", None, vault_pw, &[0xD4; 32], b"NeverDecryptTampered!");
    {
        let lines: Vec<String> = tampered_vault.lines().map(ToOwned::to_owned).collect();
        let outer_hex: String = lines[1..].concat();
        let mut inner = String::from_utf8(hex::decode(&outer_hex).unwrap()).unwrap();
        let mut parts: Vec<String> = inner.lines().map(ToOwned::to_owned).collect();
        // Flip first byte of HMAC
        let first_char = if parts[1].starts_with('0') { '1' } else { '0' };
        parts[1].replace_range(0..1, &first_char.to_string());
        inner = parts.join("\n");
        tampered_vault = format!("{}\n{}\n", lines[0], hex::encode(inner.as_bytes()));
    }
    let tampered_path = dir.path().join("tampered.vault");
    fs::write(&tampered_path, &tampered_vault).unwrap();

    // 2A. Decrypted standalone 1.1 + inline 1.2/1.1 + tampered HMAC rejection
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "av-1",
            "config": {"ansibleVaultPassword": vault_pw}
        }),
        json!({
            "type": "input",
            "input_id": "av-standalone",
            "staged_path": standalone_path,
            "metadata": {"source_path": "/srv/ansible/group_vars/all/vault.yml"}
        }),
        json!({
            "type": "input",
            "input_id": "av-inline",
            "staged_path": inline_path,
            "metadata": {"source_path": "/srv/ansible/group_vars/prod.yaml"}
        }),
        json!({
            "type": "input",
            "input_id": "av-tampered",
            "staged_path": tampered_path,
            "metadata": {"source_path": "/srv/ansible/tampered.vault"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(vault_pw));
    assert!(!stdout.contains("NeverDecryptTampered!"));

    let standalone_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "av-standalone")
        .unwrap();
    assert_eq!(standalone_art["artifact"]["type"], "app.credential");
    assert_eq!(standalone_art["artifact"]["sensitivity"], "secret");
    assert_eq!(standalone_art["artifact"]["attributes"]["client"], "Ansible Vault");
    assert_eq!(standalone_art["artifact"]["attributes"]["decryption_status"], "decrypted");
    assert_eq!(standalone_art["artifact"]["attributes"]["vault_version"], "1.1");
    assert_eq!(standalone_art["artifact"]["attributes"]["vault_id"], Value::Null);
    assert_eq!(standalone_art["artifact"]["attributes"]["secret"], standalone_plain);
    assert_eq!(standalone_art["artifact"]["attributes"]["secret_fields"], json!(["secret"]));

    let inline_arts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "av-inline")
        .collect();
    assert_eq!(inline_arts.len(), 2);
    assert_eq!(inline_arts[0]["artifact"]["attributes"]["key_name"], "database.password");
    assert_eq!(inline_arts[0]["artifact"]["attributes"]["vault_version"], "1.2");
    assert_eq!(inline_arts[0]["artifact"]["attributes"]["vault_id"], "prod");
    assert_eq!(inline_arts[0]["artifact"]["attributes"]["secret"], "ProdInlineSecret!42");
    assert_eq!(inline_arts[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(inline_arts[1]["artifact"]["attributes"]["key_name"], "api_token");
    assert_eq!(inline_arts[1]["artifact"]["attributes"]["vault_version"], "1.1");
    assert_eq!(inline_arts[1]["artifact"]["attributes"]["secret"], "ApiTokenInline#88");

    let tampered_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "av-tampered")
        .unwrap();
    assert_eq!(tampered_art["artifact"]["sensitivity"], "private");
    assert_eq!(tampered_art["artifact"]["attributes"]["decryption_status"], "decryption_failed");
    assert!(tampered_art["artifact"]["attributes"].get("secret").is_none());

    // 2B. Locked mode (no password) emits vault_version & vault_id without secret
    let (lock_frames, lock_out, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "av-lock", "config": {}}),
        json!({
            "type": "input",
            "input_id": "av-l1",
            "staged_path": inline_path,
            "metadata": {"source_path": "/srv/ansible/group_vars/prod.yaml"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!lock_out.contains("ProdInlineSecret!42"));
    let locked_inline: Vec<&Value> = lock_frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(locked_inline.len(), 2);
    assert_eq!(locked_inline[0]["artifact"]["sensitivity"], "private");
    assert_eq!(locked_inline[0]["artifact"]["attributes"]["decryption_status"], "locked");
    assert_eq!(locked_inline[0]["artifact"]["attributes"]["vault_id"], "prod");
    assert_eq!(locked_inline[0]["artifact"]["attributes"]["vault_version"], "1.2");
    assert!(locked_inline[0]["artifact"]["attributes"].get("secret").is_none());

    // 2C. Wrong password rejected without reflection
    let wrong_pw = "WrongAnsibleSentinelPassword!000";
    let (wrong_frames, wrong_out, wrong_err) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "av-wrong",
            "config": {"ansibleVaultPassword": wrong_pw}
        }),
        json!({
            "type": "input",
            "input_id": "av-w1",
            "staged_path": standalone_path,
            "metadata": {"source_path": "/srv/ansible/vault.yml"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(wrong_err.is_empty());
    assert!(!wrong_out.contains(wrong_pw));
    assert!(!wrong_out.contains("SuperSecretDb#99"));
    let w_art = wrong_frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(w_art["artifact"]["sensitivity"], "private");
    assert_eq!(w_art["artifact"]["attributes"]["decryption_status"], "decryption_failed");

    // 2D. Large > 16 KiB secret is cleanly bounded to <= 16 KiB
    let big_plain = "A".repeat(20 * 1024);
    let big_vault = encrypt_ansible_vault("1.1", None, vault_pw, &[0xE5; 32], big_plain.as_bytes());
    let big_path = dir.path().join("big.vault");
    fs::write(&big_path, big_vault).unwrap();
    let (big_frames, _, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "av-big",
            "config": {"ansibleVaultPassword": vault_pw}
        }),
        json!({
            "type": "input",
            "input_id": "av-b1",
            "staged_path": big_path,
            "metadata": {"source_path": "/srv/ansible/big.vault"}
        }),
        json!({"type": "finish"}),
    ]);
    let b_art = big_frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(b_art["artifact"]["attributes"]["secret"].as_str().unwrap().len(), 16 * 1024);
    assert_eq!(b_art["artifact"]["attributes"]["secret_truncated"], true);
}

// ---------------------------------------------------------------------------
// 3. SSMS SqlStudio.bin Tests (DPAPI round-trip + locked + cross-user guard)
// ---------------------------------------------------------------------------

#[test]
fn ssms_sqlstudio_dpapi_roundtrip_and_locked_mode() {
    let dir = tempdir().unwrap();
    let mk_a: [u8; 64] = hex::decode(MASTER_KEY_A_HEX).unwrap().try_into().unwrap();
    let derived = derive_dpapi_prekeys_from_password(USER_PASSWORD, SID).unwrap();
    let mk_file = build_synthetic_masterkey(GUID_A, &derived.local, &mk_a);

    let dpapi_sql = build_synthetic_dpapi_blob_b64(GUID_A, &mk_a, "SsmsSqlPass#2026!", 0x11);
    let dpapi_ad = build_synthetic_dpapi_blob_b64(GUID_A, &mk_a, "AzureAdSecret$99", 0x22);
    let bin_bytes = build_synthetic_sqlstudio_bin(&dpapi_sql, &dpapi_ad);

    let studio_path = dir.path().join("SqlStudio.bin");
    let mk_path = dir.path().join(GUID_A);
    fs::write(&studio_path, &bin_bytes).unwrap();
    fs::write(&mk_path, &mk_file).unwrap();

    let source = "C:/Users/Alice/AppData/Roaming/Microsoft/SQL Server Management Studio/19.0/SqlStudio.bin";
    let mk_source = format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_A}");

    // 3A. Decrypted with dpapiPassword
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "ssms-1",
            "config": {"dpapiPassword": USER_PASSWORD}
        }),
        json!({
            "type": "input",
            "input_id": "in-ssms",
            "staged_path": studio_path,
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
    assert_eq!(artifacts.len(), 3);

    let c0 = &artifacts[0]["artifact"];
    assert_eq!(c0["type"], "db.saved_connection");
    assert_eq!(c0["category"], "credential-access");
    assert_eq!(c0["sensitivity"], "secret");
    assert_eq!(c0["attributes"]["client"], "SSMS");
    assert_eq!(c0["attributes"]["decryption_status"], "decrypted");
    assert_eq!(c0["attributes"]["host"], "prod-sql01.corp.local,1433");
    assert_eq!(c0["attributes"]["username"], "sa_reporting");
    assert_eq!(c0["attributes"]["auth_type"], "SqlPassword");
    assert_eq!(c0["attributes"]["password"], "SsmsSqlPass#2026!");
    assert_eq!(c0["attributes"]["secret_fields"], json!(["password"]));
    assert_eq!(c0["attributes"]["has_saved_password"], true);
    assert_eq!(c0["attributes"]["master_key_guid"], GUID_A);

    let c1 = &artifacts[1]["artifact"];
    assert_eq!(c1["sensitivity"], "secret");
    assert_eq!(c1["attributes"]["host"], "az-warehouse.database.windows.net");
    assert_eq!(c1["attributes"]["auth_type"], "ActiveDirectoryPassword");
    assert_eq!(c1["attributes"]["password"], "AzureAdSecret$99");

    let c2 = &artifacts[2]["artifact"];
    assert_eq!(c2["sensitivity"], "private");
    assert_eq!(c2["attributes"]["host"], "WINSQL-DEV\\SQLEXPRESS");
    assert_eq!(c2["attributes"]["auth_type"], "WindowsAuthentication");
    assert_eq!(c2["attributes"]["decryption_status"], "no_password");
    assert_eq!(c2["attributes"]["has_saved_password"], false);
    assert!(c2["attributes"].get("password").is_none());

    // 3B. Locked mode (no DPAPI config) & cross-user companion rejection
    let (lock_frames, lock_out, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "ssms-lock", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-ssms-l",
            "staged_path": studio_path,
            "metadata": {"source_path": source}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!lock_out.contains("SsmsSqlPass#2026!"));
    assert!(!lock_out.contains(&dpapi_sql));
    let lock_arts: Vec<&Value> = lock_frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(lock_arts.len(), 3);
    assert_eq!(lock_arts[0]["artifact"]["sensitivity"], "private");
    assert_eq!(lock_arts[0]["artifact"]["attributes"]["decryption_status"], "locked");
    assert_eq!(lock_arts[0]["artifact"]["attributes"]["master_key_guid"], GUID_A);
    assert_eq!(lock_arts[0]["artifact"]["attributes"]["has_saved_password"], true);
    assert!(lock_arts[0]["artifact"]["attributes"].get("password").is_none());
    assert!(lock_arts[0]["artifact"]["attributes"].get("secret_fields").is_none());

    // Cross-user Protect companion (Bob != Alice) must NOT unlock Alice's SqlStudio.bin
    let (cross_frames, cross_out, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "ssms-cross",
            "config": {"dpapiPassword": USER_PASSWORD}
        }),
        json!({
            "type": "input",
            "input_id": "in-ssms-x",
            "staged_path": studio_path,
            "companions": [mk_path],
            "metadata": {
                "source_path": source,
                "companion_source_paths": [format!("C:/Users/Bob/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_A}")]
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!cross_out.contains("SsmsSqlPass#2026!"));
    let x0 = cross_frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(x0["artifact"]["attributes"]["decryption_status"], "locked");

    // 3C. Unlock via dpapiPrekeyHex + wrong dpapiPassword rejection + symlinked masterkey rejection
    let prekey_hex = hex::encode(&*derived.local);
    let (pk_frames, pk_out, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "ssms-pk",
            "config": {"dpapiPrekeyHex": prekey_hex}
        }),
        json!({
            "type": "input",
            "input_id": "in-ssms-pk",
            "staged_path": studio_path,
            "companions": [mk_path],
            "metadata": {
                "source_path": source,
                "companion_source_paths": {(GUID_A): mk_source}
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!pk_out.contains(&prekey_hex));
    let pk0 = pk_frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(pk0["artifact"]["attributes"]["password"], "SsmsSqlPass#2026!");

    let wrong_dpapi_pw = "WrongDpapiPassSentinel!88";
    let (bad_frames, bad_out, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "ssms-bad",
            "config": {"dpapiPassword": wrong_dpapi_pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-ssms-bad",
            "staged_path": studio_path,
            "companions": [mk_path],
            "metadata": {
                "source_path": source,
                "companion_source_paths": {(GUID_A): mk_source}
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(!bad_out.contains(wrong_dpapi_pw));
    assert!(!bad_out.contains("SsmsSqlPass#2026!"));
    let b0 = bad_frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(b0["artifact"]["attributes"]["decryption_status"], "decryption_failed");

    #[cfg(unix)]
    {
        let sym_mk = dir.path().join("sym_mk");
        std::os::unix::fs::symlink(&mk_path, &sym_mk).unwrap();
        let (sym_mk_frames, sym_mk_out, _) = run_worker(&[
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "ssms-sym-mk",
                "config": {"dpapiPassword": USER_PASSWORD}
            }),
            json!({
                "type": "input",
                "input_id": "in-ssms-sym-mk",
                "staged_path": studio_path,
                "companions": [sym_mk],
                "metadata": {
                    "source_path": source,
                    "companion_source_paths": [mk_source]
                }
            }),
            json!({"type": "finish"}),
        ]);
        assert!(sym_mk_frames.iter().any(|f| f["code"] == "UNSUPPORTED_INPUT"));
        assert!(!sym_mk_out.contains("SsmsSqlPass#2026!"));
    }
}

// ---------------------------------------------------------------------------
// 4. Terraform State Tests (sensitive outputs + resource secrets)
// ---------------------------------------------------------------------------

#[test]
fn terraform_state_extracts_sensitive_outputs_and_resource_secrets() {
    let dir = tempdir().unwrap();
    let tfstate = json!({
        "version": 4,
        "terraform_version": "1.8.2",
        "serial": 42,
        "lineage": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
        "outputs": {
            "public_endpoint": {
                "value": "https://api.corp.example",
                "type": "string",
                "sensitive": false
            },
            "db_connection_uri": {
                "value": "postgres://admin:TfOutputSecret!1@db.corp.example:5432/prod",
                "type": "string",
                "sensitive": true
            }
        },
        "resources": [
            {
                "mode": "managed",
                "type": "aws_db_instance",
                "name": "primary",
                "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
                "instances": [
                    {
                        "attributes": {
                            "id": "db-primary-01",
                            "username": "rds_admin",
                            "password": "RdsMasterPassword!99",
                            "password_length": 20,
                            "secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:db"
                        },
                        "sensitive_attributes": [
                            [{"type": "get_attr", "value": "password"}]
                        ]
                    }
                ]
            },
            {
                "module": "module.storage",
                "mode": "managed",
                "type": "azurerm_storage_account",
                "name": "logs",
                "provider": "provider[\"registry.terraform.io/hashicorp/azurerm\"]",
                "instances": [
                    {
                        "index_key": "eu",
                        "attributes": {
                            "primary_access_key": "AzPrimaryAccessKeySynthetic==",
                            "primary_connection_string": "DefaultEndpointsProtocol=https;AccountKey=SyntheticKey==",
                            "sas_token": "?sv=2022-11-02&sig=SyntheticSasSig"
                        }
                    }
                ]
            },
            {
                "mode": "managed",
                "type": "kubernetes_secret",
                "name": "app_cfg",
                "provider": "provider[\"registry.terraform.io/hashicorp/kubernetes\"]",
                "instances": [
                    {
                        "attributes": {
                            "data": {
                                "client_secret": "OAuthClientSecret#55",
                                "kubeconfig": "apiVersion: v1\nkind: Config\n"
                            }
                        },
                        "sensitive_attributes": [
                            [{"type": "get_attr", "value": "data"}]
                        ]
                    }
                ]
            }
        ]
    });

    let tf_path = dir.path().join("terraform.tfstate");
    fs::write(&tf_path, serde_json::to_vec_pretty(&tfstate).unwrap()).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "tf-1", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-tf",
            "staged_path": tf_path,
            "metadata": {"source_path": "/srv/infra/prod/terraform.tfstate"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    // 1 sensitive output + 1 rds password + 3 azure storage secrets + 2 k8s secrets = 7
    assert_eq!(artifacts.len(), 7);

    // Every Terraform artifact is reveal-gated `app.credential`
    for a in &artifacts {
        let art = &a["artifact"];
        assert_eq!(art["type"], "app.credential");
        assert_eq!(art["category"], "credential-access");
        assert_eq!(art["sensitivity"], "secret");
        assert_eq!(art["attributes"]["client"], "Terraform");
        assert_eq!(art["attributes"]["decryption_status"], "plaintext");
        assert_eq!(art["attributes"]["secret_fields"], json!(["secret"]));
        assert_eq!(art["attributes"]["terraform_version"], "1.8.2");
        assert_eq!(art["attributes"]["state_serial"], 42);
    }

    // Verify public_endpoint, password_length, secret_arn were NOT falsely emitted
    assert!(!artifacts.iter().any(|a| a["artifact"]["attributes"]["key_name"] == "public_endpoint"));
    assert!(!artifacts.iter().any(|a| a["artifact"]["attributes"]["key_name"] == "password_length"));
    assert!(!artifacts.iter().any(|a| a["artifact"]["attributes"]["key_name"] == "secret_arn"));

    // Verify specific entries
    let out_art = artifacts
        .iter()
        .find(|a| a["artifact"]["attributes"]["resource_address"] == "output.db_connection_uri")
        .unwrap();
    assert_eq!(
        out_art["artifact"]["attributes"]["secret"],
        "postgres://admin:TfOutputSecret!1@db.corp.example:5432/prod"
    );

    let rds_art = artifacts
        .iter()
        .find(|a| a["artifact"]["attributes"]["resource_address"] == "aws_db_instance.primary")
        .unwrap();
    assert_eq!(rds_art["artifact"]["attributes"]["username"], "rds_admin");
    assert_eq!(rds_art["artifact"]["attributes"]["attribute_path"], "password");
    assert_eq!(rds_art["artifact"]["attributes"]["secret"], "RdsMasterPassword!99");

    let az_sas = artifacts
        .iter()
        .find(|a| a["artifact"]["attributes"]["attribute_path"] == "sas_token")
        .unwrap();
    assert_eq!(
        az_sas["artifact"]["attributes"]["resource_address"],
        "module.storage.azurerm_storage_account.logs[\"eu\"]"
    );
    assert_eq!(
        az_sas["artifact"]["attributes"]["secret"],
        "?sv=2022-11-02&sig=SyntheticSasSig"
    );
}

// ---------------------------------------------------------------------------
// 5. Security, Symlinks, Config Strictness, Cancellation & Manifest Tests
// ---------------------------------------------------------------------------

#[test]
fn rejects_symlinks_invalid_config_and_handles_cancellation_and_manifest() {
    let dir = tempdir().unwrap();
    let tf_path = dir.path().join("terraform.tfstate");
    fs::write(
        &tf_path,
        r#"{"version":4,"terraform_version":"1.8.0","serial":1,"outputs":{},"resources":[]}"#,
    )
    .unwrap();

    // 5A. Symlink rejection on primary file AND Jenkins/DPAPI companions
    #[cfg(unix)]
    {
        let sym_tf = dir.path().join("link_terraform.tfstate");
        std::os::unix::fs::symlink(&tf_path, &sym_tf).unwrap();
        let (sym_frames, _, _) = run_worker(&[
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "sym-1", "config": {}}),
            json!({
                "type": "input",
                "input_id": "i-sym",
                "staged_path": sym_tf,
                "metadata": {"source_path": "/srv/terraform.tfstate"}
            }),
            json!({"type": "finish"}),
        ]);
        assert!(sym_frames.iter().any(|f| f["code"] == "UNSUPPORTED_INPUT"));

        // Symlinked Jenkins master.key companion rejected
        let creds_path = dir.path().join("credentials.xml");
        fs::write(
            &creds_path,
            "<com.cloudbees.plugins.credentials.SystemCredentialsProvider/>",
        )
        .unwrap();
        let real_mk = dir.path().join("real_master.key");
        fs::write(&real_mk, "0123456789abcdef").unwrap();
        let link_mk = dir.path().join("master.key");
        std::os::unix::fs::symlink(&real_mk, &link_mk).unwrap();

        let (j_sym_frames, _, _) = run_worker(&[
            json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "sym-2", "config": {}}),
            json!({
                "type": "input",
                "input_id": "i-jsym",
                "staged_path": creds_path,
                "companions": [link_mk],
                "metadata": {
                    "source_path": "/var/lib/jenkins/credentials.xml",
                    "companion_source_paths": ["/var/lib/jenkins/secrets/master.key"]
                }
            }),
            json!({"type": "finish"}),
        ]);
        assert!(j_sym_frames.iter().any(|f| f["code"] == "UNSUPPORTED_INPUT"));
    }

    // 5B. Strict config allowlist + zero secret reflection
    let sentinel = "DO-NOT-ECHO-SECRET-SENTINEL-999";
    for bad in [
        json!({"unknownConfigField": sentinel}),
        json!({"ansibleVaultPassword": format!("{sentinel}\0")}),
        json!({"dpapiPrekeyHex": sentinel}),
        json!({"dpapiNtHashHex": sentinel}),
        json!({"maxInputBytes": 0}),
        json!({"maxRecords": 0}),
    ] {
        let err = RecoveryConfig::from_json(&bad).err().unwrap();
        assert!(!err.to_string().contains(sentinel));
    }

    let (err_frames, err_out, err_stderr) = run_worker(&[
        json!({"type": "input", "input_id": "early", "staged_path": tf_path}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v999", "run_id": "bad-proto", "config": {}}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "bad-cfg", "config": {"dpapiPrekeyHex": sentinel}}),
        json!({"type": "finish"}),
    ]);
    assert!(err_stderr.is_empty());
    assert!(!err_out.contains(sentinel));
    assert_eq!(err_frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(err_frames[1]["code"], "PROTOCOL_ERROR");
    assert_eq!(err_frames[2]["code"], "INVALID_CONFIG");

    // 5C. Direct library & protocol cancellation
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!("/srv/terraform.tfstate"));
    let input = InputMessage {
        input_id: "cancel-lib".into(),
        object_id: None,
        staged_path: tf_path.clone(),
        companions: Vec::new(),
        metadata,
    };
    let config = RecoveryConfig::default();
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &config, cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    let (cancel_frames, _, _) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-c", "config": {}}),
        json!({"type": "cancel"}),
        json!({"type": "input", "input_id": "i-c", "staged_path": tf_path, "metadata": {"source_path": "/srv/terraform.tfstate"}}),
        json!({"type": "finish"}),
    ]);
    assert!(cancel_frames.iter().any(|f| f["code"] == "CANCELLED"));
    let complete = cancel_frames
        .iter()
        .find(|f| f["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);

    // 5D. Manifest check
    let manifest: Value = serde_json::from_slice(
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.dev.devops-secrets-recovery");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["app.credential", "db.saved_connection"]));
    assert_eq!(manifest["limits"]["memoryMb"], 256);
    assert_eq!(manifest["limits"]["timeoutSeconds"], 300);
    assert_eq!(manifest["limits"]["maxOutputMb"], 32);
}
