use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cbc::cipher::{
    BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use hmac::{Hmac, Mac};
use martyrdom_cli_credentials_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    mobaxterm::encrypt_syskey_rolling,
    recover_input,
};
use martyrdom_windows_dpapi::derive_dpapi_prekeys_from_password;
use serde_json::{Map, Value, json};
use sha1::{Digest as _, Sha1};
use sha2::Sha512;
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;

const GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

fn invoke(frames: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-cli-credentials-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for frame in frames {
            serde_json::to_writer(&mut stdin, frame).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "worker exited non-zero: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let parsed: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (parsed, stdout, stderr)
}

fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    m.update(msg);
    m.finalize().into_bytes().into()
}

fn ms_derive_sha512(prekey: &[u8], salt: &[u8], rounds: u32, n: usize) -> Vec<u8> {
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
        out.extend_from_slice(&block);
    }
    out.truncate(n);
    out
}

fn guid_to_mixed_endian(guid: &str) -> [u8; 16] {
    let hex_only: String = guid.chars().filter(|c| *c != '-').collect();
    let raw = hex::decode(&hex_only).unwrap();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
    out[4..6].copy_from_slice(&[raw[5], raw[4]]);
    out[6..8].copy_from_slice(&[raw[7], raw[6]]);
    out[8..16].copy_from_slice(&raw[8..16]);
    out
}

fn build_masterkey_file(guid: &str, prekey: &[u8; 20], master_key: &[u8; 64]) -> Vec<u8> {
    let salt = [0x31u8; 16];
    let hmac_salt = [0x42u8; 16];
    let first = hmac_sha512(prekey, &hmac_salt);
    let stored = hmac_sha512(&first, master_key);
    let mut clear = Vec::with_capacity(144);
    clear.extend_from_slice(&hmac_salt);
    clear.extend_from_slice(&stored);
    clear.extend_from_slice(master_key);

    let derived = ms_derive_sha512(prekey, &salt, 100, 48);
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..])
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&clear);

    let mut sub = Vec::new();
    sub.extend_from_slice(&2u32.to_le_bytes());
    sub.extend_from_slice(&salt);
    sub.extend_from_slice(&100u32.to_le_bytes());
    sub.extend_from_slice(&0x800eu32.to_le_bytes());
    sub.extend_from_slice(&0x6610u32.to_le_bytes());
    sub.extend_from_slice(&ciphertext);

    let mut file = vec![0u8; 128];
    file[0..4].copy_from_slice(&2u32.to_le_bytes());
    let utf16: Vec<u8> = guid.encode_utf16().flat_map(u16::to_le_bytes).collect();
    file[12..12 + utf16.len()].copy_from_slice(&utf16);
    file[96..104].copy_from_slice(&(sub.len() as u64).to_le_bytes());
    file.extend_from_slice(&sub);
    file
}

fn build_classic_dpapi_blob(guid: &str, master_key: &[u8; 64], plaintext: &[u8]) -> Vec<u8> {
    let provider_guid = hex::decode("d08c9ddf0115d1118c7a00c04fc297eb").unwrap();
    let mk_guid_bytes = guid_to_mixed_endian(guid);
    let salt = [0x55u8; 32];
    let hmac2 = [0x66u8; 32];

    let mk_sha1 = Sha1::digest(master_key);
    let session_key_full = hmac_sha512(&mk_sha1, &salt);
    let aes_key = &session_key_full[..32];
    let iv = [0u8; 16];

    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(aes_key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut blob = Vec::new();
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&provider_guid);
    let sign_start = blob.len();
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&mk_guid_bytes);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&2u32.to_le_bytes());
    blob.extend_from_slice(&[0u8, 0u8]);
    blob.extend_from_slice(&0x6610u32.to_le_bytes());
    blob.extend_from_slice(&256u32.to_le_bytes());
    blob.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&0x800eu32.to_le_bytes());
    blob.extend_from_slice(&512u32.to_le_bytes());
    blob.extend_from_slice(&(hmac2.len() as u32).to_le_bytes());
    blob.extend_from_slice(&hmac2);
    blob.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    blob.extend_from_slice(&ciphertext);

    let mut sign_msg = Vec::with_capacity(hmac2.len() + (blob.len() - sign_start));
    sign_msg.extend_from_slice(&hmac2);
    sign_msg.extend_from_slice(&blob[sign_start..]);
    let signature = hmac_sha512(&mk_sha1, &sign_msg);
    blob.extend_from_slice(&(signature.len() as u32).to_le_bytes());
    blob.extend_from_slice(&signature);
    blob
}

fn encrypt_moba_master_pw(master_password: &str, plaintext: &str) -> String {
    let digest = Sha512::digest(master_password.as_bytes());
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(&digest[..32], &digest[32..48])
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
    BASE64_STANDARD.encode(&ct)
}

#[test]
fn dpapi_msal_decrypt_secret_required_wrong_key_and_cross_user() {
    let dir = tempdir().unwrap();
    let password = "SyntheticDpapiPassword!2026";
    let prekeys = derive_dpapi_prekeys_from_password(password, SID).unwrap();
    let master_key = [0xA5u8; 64];

    let msal_payload = json!({
        "Account": {
            "acct-1": {
                "home_account_id": "1111.2222",
                "environment": "login.microsoftonline.com",
                "realm": "contoso-tenant-id",
                "username": "alice@contoso.test",
                "authority_type": "MSSTS"
            }
        },
        "AccessToken": {
            "at-1": {
                "credential_type": "AccessToken",
                "home_account_id": "1111.2222",
                "environment": "login.microsoftonline.com",
                "realm": "contoso-tenant-id",
                "client_id": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
                "target": "https://management.core.windows.net//.default",
                "expires_on": "1767225600",
                "cached_at": "1767222000",
                "secret": "eyJhbGciOiJSUzI1NiJ9.synthetic-access-token"
            }
        },
        "RefreshToken": {
            "rt-1": {
                "credential_type": "RefreshToken",
                "home_account_id": "1111.2222",
                "environment": "login.microsoftonline.com",
                "client_id": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
                "secret": "0.AXsA-synthetic-refresh-token"
            }
        },
        "IdToken": {
            "id-1": {
                "credential_type": "IdToken",
                "home_account_id": "1111.2222",
                "environment": "login.microsoftonline.com",
                "realm": "contoso-tenant-id",
                "client_id": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
                "secret": "eyJhbGciOiJSUzI1NiJ9.synthetic-id-token"
            }
        }
    });

    let blob = build_classic_dpapi_blob(GUID, &master_key, msal_payload.to_string().as_bytes());
    let mk_file = build_masterkey_file(GUID, &prekeys.local, &master_key);

    let cache_path = dir.path().join("msal_token_cache.bin");
    let mk_path = dir.path().join(GUID);
    fs::write(&cache_path, &blob).unwrap();
    fs::write(&mk_path, &mk_file).unwrap();

    // 1. Authenticated decryption with dpapiPassword
    let (frames, stdout, stderr) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{"dpapiPassword":password}}),
        json!({
            "type":"input","input_id":"msal-ok","staged_path":cache_path,
            "companions":[mk_path],
            "metadata":{
                "source_path":"C:/Users/Alice/.azure/msal_token_cache.bin",
                "companion_source_paths":{(GUID):format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID}")}
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(password), "start config password must never be reflected");
    assert_eq!(frames[0]["type"], "ready");
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);
    for a in &artifacts {
        assert_eq!(a["artifact"]["type"], "app.credential");
        assert_eq!(a["artifact"]["sensitivity"], "secret");
        assert_eq!(a["artifact"]["attributes"]["app"], "azure_cli");
        assert_eq!(a["artifact"]["attributes"]["username"], "alice@contoso.test");
        assert_eq!(a["artifact"]["attributes"]["realm"], "contoso-tenant-id");
        assert_eq!(a["artifact"]["attributes"]["decryption_state"], "recovered");
        assert_eq!(a["artifact"]["attributes"]["decryption_authenticated"], true);
        assert_eq!(a["artifact"]["attributes"]["masterkey_guid"], GUID);
        assert_eq!(a["artifact"]["attributes"]["secret_fields"], json!(["secret"]));
    }
    let at = artifacts
        .iter()
        .find(|a| a["artifact"]["attributes"]["credential_kind"] == "msal_access_token")
        .unwrap();
    assert_eq!(
        at["artifact"]["attributes"]["secret"],
        "eyJhbGciOiJSUzI1NiJ9.synthetic-access-token"
    );
    assert_eq!(
        at["artifact"]["attributes"]["target"],
        "https://management.core.windows.net//.default"
    );
    assert_eq!(at["artifact"]["attributes"]["expires_on"], "1767225600");

    // 2. Missing DPAPI key material -> secret_required with masterkey_guid
    let (frames_locked, stdout_locked, stderr_locked) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r2","config":{}}),
        json!({
            "type":"input","input_id":"msal-locked","staged_path":cache_path,
            "companions":[],
            "metadata":{"source_path":"C:/Users/Alice/.azure/msal_token_cache.bin"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr_locked.is_empty());
    assert!(!stdout_locked.contains("synthetic-access-token"));
    let locked_art = frames_locked.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(locked_art["artifact"]["sensitivity"], "private");
    assert_eq!(locked_art["artifact"]["attributes"]["decryption_state"], "secret_required");
    assert_eq!(locked_art["artifact"]["attributes"]["masterkey_guid"], GUID);

    // 3. Wrong DPAPI key -> decryption_failed, no secret leaked
    let (frames_wrong, stdout_wrong, _) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r3","config":{"dpapiPassword":"WrongPassword!999"}}),
        json!({
            "type":"input","input_id":"msal-wrong","staged_path":cache_path,
            "companions":[mk_path],
            "metadata":{
                "source_path":"C:/Users/Alice/.azure/msal_token_cache.bin",
                "companion_source_paths":{(GUID):format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID}")}
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(!stdout_wrong.contains("WrongPassword!999"));
    assert!(!stdout_wrong.contains("synthetic-access-token"));
    let wrong_art = frames_wrong.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(wrong_art["artifact"]["sensitivity"], "private");
    assert_eq!(wrong_art["artifact"]["attributes"]["decryption_state"], "decryption_failed");
    assert_eq!(wrong_art["artifact"]["attributes"]["masterkey_guid"], GUID);

    // 4. Cross-user companion rejected with INVALID_CONTEXT
    let (frames_xuser, _, _) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r4","config":{"dpapiPassword":password}}),
        json!({
            "type":"input","input_id":"msal-xuser","staged_path":cache_path,
            "companions":[mk_path],
            "metadata":{
                "source_path":"C:/Users/Bob/.azure/msal_token_cache.bin",
                "companion_source_paths":{(GUID):format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID}")}
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames_xuser[1]["type"], "error");
    assert_eq!(frames_xuser[1]["code"], "INVALID_CONTEXT");
}

#[test]
fn plaintext_msal_json_recovers_tokens() {
    let dir = tempdir().unwrap();
    let json_path = dir.path().join("msal_token_cache.json");
    let body = json!({
        "Account": {
            "a1": {
                "home_account_id": "u1.t1",
                "environment": "login.microsoftonline.com",
                "realm": "t1",
                "username": "dev@example.test"
            }
        },
        "AccessToken": {
            "tok1": {
                "home_account_id": "u1.t1",
                "client_id": "client-abc",
                "target": "https://graph.microsoft.com/.default",
                "expires_on": "1767225600",
                "secret": "plaintext-msal-jwt"
            }
        }
    });
    fs::write(&json_path, body.to_string()).unwrap();

    let (frames, _, stderr) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-msal-json","config":{}}),
        json!({"type":"input","input_id":"mj-1","staged_path":json_path,"metadata":{"source_path":"/home/dev/.azure/msal_token_cache.json"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["attributes"]["decryption_state"], "plaintext");
    assert_eq!(art["artifact"]["attributes"]["username"], "dev@example.test");
    assert_eq!(art["artifact"]["attributes"]["secret"], "plaintext-msal-jwt");
    assert_eq!(art["artifact"]["sensitivity"], "secret");
}

#[test]
fn aws_credentials_and_config_recovery() {
    let dir = tempdir().unwrap();
    let creds_path = dir.path().join("credentials");
    let config_path = dir.path().join("config");

    fs::write(
        &creds_path,
        r#"
# Synthetic AWS credentials
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

[staging]
aws_access_key_id = ASIAIOSFODNN7EXAMPLE
aws_secret_access_key = syntheticSecretAccessKeyForStaging
aws_session_token = syntheticSessionTokenValue123
"#,
    )
    .unwrap();

    fs::write(
        &config_path,
        r#"
[default]
region = us-east-1
output = json

[profile prod]
region = eu-west-1
role_arn = arn:aws:iam::123456789012:role/AdminRole
source_profile = default
sso_start_url = https://corp.awsapps.com/start
sso_account_id = 123456789012
s3 =
    max_concurrent_requests = 20

[sso-session corp-sso]
sso_start_url = https://corp.awsapps.com/start
sso_region = us-east-1
"#,
    )
    .unwrap();

    let (frames, _, stderr) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-aws","config":{}}),
        json!({"type":"input","input_id":"aws-1","staged_path":creds_path,"metadata":{"source_path":"/home/alice/.aws/credentials"}}),
        json!({"type":"input","input_id":"aws-2","staged_path":config_path,"metadata":{"source_path":"/home/alice/.aws/config"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());

    let cred_arts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "aws-1")
        .collect();
    assert_eq!(cred_arts.len(), 2);
    assert_eq!(cred_arts[0]["artifact"]["attributes"]["profile_name"], "default");
    assert_eq!(cred_arts[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(
        cred_arts[0]["artifact"]["attributes"]["secret_fields"],
        json!(["aws_secret_access_key"])
    );
    assert_eq!(cred_arts[1]["artifact"]["attributes"]["profile_name"], "staging");
    assert_eq!(
        cred_arts[1]["artifact"]["attributes"]["secret_fields"],
        json!(["aws_secret_access_key", "aws_session_token"])
    );

    let cfg_arts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "aws-2")
        .collect();
    assert_eq!(cfg_arts.len(), 3);
    let prod = cfg_arts
        .iter()
        .find(|a| a["artifact"]["attributes"]["profile_name"] == "prod")
        .unwrap();
    assert_eq!(prod["artifact"]["sensitivity"], "private");
    assert_eq!(prod["artifact"]["attributes"]["region"], "eu-west-1");
    assert_eq!(
        prod["artifact"]["attributes"]["role_arn"],
        "arn:aws:iam::123456789012:role/AdminRole"
    );
    assert_eq!(
        prod["artifact"]["attributes"]["sso_start_url"],
        "https://corp.awsapps.com/start"
    );
    assert_eq!(prod["artifact"]["attributes"]["sso_account_id"], "123456789012");
}

#[test]
fn kubeconfig_yaml_recovery_and_secret_classification() {
    let dir = tempdir().unwrap();
    let kube_path = dir.path().join("config");
    fs::write(
        &kube_path,
        r#"apiVersion: v1
kind: Config
current-context: prod-admin
clusters:
  - name: prod-cluster
    cluster:
      server: https://k8s.prod.example:6443
      insecure-skip-tls-verify: false
  - name: orphan-cluster
    cluster:
      server: https://k8s.dev.example:6443
contexts:
  - name: prod-admin
    context:
      cluster: prod-cluster
      user: admin-user
      namespace: payments
users:
  - name: admin-user
    user:
      token: synthetic-k8s-bearer-token
      username: kube-admin
      password: synthetic-k8s-password
      client-certificate-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t
      client-key-data: LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t
"#,
    )
    .unwrap();

    let (frames, _, stderr) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-kube","config":{}}),
        json!({"type":"input","input_id":"k8s-1","staged_path":kube_path,"metadata":{"source_path":"/home/alice/.kube/config"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    let arts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(arts.len(), 2);

    let user_art = arts
        .iter()
        .find(|a| a["artifact"]["attributes"]["credential_kind"] == "kubeconfig_user")
        .unwrap();
    assert_eq!(user_art["artifact"]["sensitivity"], "secret");
    assert_eq!(user_art["artifact"]["attributes"]["current_context"], "prod-admin");
    assert_eq!(user_art["artifact"]["attributes"]["is_current_context"], true);
    assert_eq!(user_art["artifact"]["attributes"]["server"], "https://k8s.prod.example:6443");
    assert_eq!(user_art["artifact"]["attributes"]["namespace"], "payments");
    assert_eq!(user_art["artifact"]["attributes"]["token"], "synthetic-k8s-bearer-token");
    assert_eq!(user_art["artifact"]["attributes"]["password"], "synthetic-k8s-password");
    assert_eq!(
        user_art["artifact"]["attributes"]["secret_fields"],
        json!(["token", "password", "client_key_data"])
    );

    let cluster_art = arts
        .iter()
        .find(|a| a["artifact"]["attributes"]["credential_kind"] == "kubeconfig_cluster")
        .unwrap();
    assert_eq!(cluster_art["artifact"]["sensitivity"], "private");
    assert_eq!(cluster_art["artifact"]["attributes"]["cluster_name"], "orphan-cluster");
}

#[test]
fn git_credentials_recovery() {
    let dir = tempdir().unwrap();
    let git_path = dir.path().join(".git-credentials");
    fs::write(
        &git_path,
        r#"
# synthetic git credential store
https://alice:ghp_syntheticToken001@github.com
https://bob%40corp.test:p%40ss%3Aword@git.corp.test:8443/team/repo.git
http://readonly-user@git.internal.local/mirror
"#,
    )
    .unwrap();

    let (frames, _, stderr) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-git","config":{}}),
        json!({"type":"input","input_id":"git-1","staged_path":git_path,"metadata":{"source_path":"/home/alice/.git-credentials"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    let arts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(arts.len(), 3);

    assert_eq!(arts[0]["artifact"]["attributes"]["scheme"], "https");
    assert_eq!(arts[0]["artifact"]["attributes"]["host"], "github.com");
    assert_eq!(arts[0]["artifact"]["attributes"]["username"], "alice");
    assert_eq!(arts[0]["artifact"]["attributes"]["secret"], "ghp_syntheticToken001");
    assert_eq!(arts[0]["artifact"]["attributes"]["secret_fields"], json!(["secret"]));
    assert_eq!(arts[0]["artifact"]["sensitivity"], "secret");

    assert_eq!(arts[1]["artifact"]["attributes"]["host"], "git.corp.test");
    assert_eq!(arts[1]["artifact"]["attributes"]["port"], 8443);
    assert_eq!(arts[1]["artifact"]["attributes"]["username"], "bob@corp.test");
    assert_eq!(arts[1]["artifact"]["attributes"]["secret"], "p@ss:word");
    assert_eq!(arts[1]["artifact"]["attributes"]["path"], "/team/repo.git");

    assert_eq!(arts[2]["artifact"]["sensitivity"], "private");
    assert_eq!(arts[2]["artifact"]["attributes"]["decryption_state"], "no_password");
}

#[test]
fn mobaxterm_ini_sessions_and_password_modes() {
    let dir = tempdir().unwrap();
    let ini_path = dir.path().join("MobaXterm.ini");
    let syskey_ct = encrypt_syskey_rolling("ALICE@WORKSTATION01", "SysKeyPass!1");
    let master_ct = encrypt_moba_master_pw("MobaMaster!2026", "MasterPass!2");

    fs::write(
        &ini_path,
        format!(
            r#"[Misc]
SessionP=placeholder

[Bookmarks]
SubRep=
ImgNum=42
Prod SSH=#109#0%10.0.1.50%22%deploy%%-1%-1#MobaFont#0

[Bookmarks_1]
SubRep=Windows
ImgNum=41
DC01 RDP=#91#4%10.0.2.10%3389%CORP\admin%%0#MobaFont#0

[Passwords]
deploy@10.0.1.50={syskey_ct}

[Credentials]
CorpAdmin=admin:{master_ct}
"#
        ),
    )
    .unwrap();

    // 1. Without key material -> sessions recovered, passwords emit secret_required
    let (frames_locked, stdout_locked, stderr_locked) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-moba-1","config":{}}),
        json!({"type":"input","input_id":"m1","staged_path":ini_path,"metadata":{"source_path":"C:/Users/Alice/Documents/MobaXterm/MobaXterm.ini"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr_locked.is_empty());
    assert!(!stdout_locked.contains("SysKeyPass!1"));
    assert!(!stdout_locked.contains("MasterPass!2"));

    let sessions: Vec<&Value> = frames_locked
        .iter()
        .filter(|f| f["type"] == "artifact" && f["artifact"]["type"] == "remote.saved_session")
        .collect();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0]["artifact"]["attributes"]["protocol"], "SSH");
    assert_eq!(sessions[0]["artifact"]["attributes"]["host_name"], "10.0.1.50");
    assert_eq!(sessions[0]["artifact"]["attributes"]["port_number"], 22);
    assert_eq!(sessions[0]["artifact"]["attributes"]["user_name"], "deploy");
    assert_eq!(sessions[1]["artifact"]["attributes"]["protocol"], "RDP");
    assert_eq!(sessions[1]["artifact"]["attributes"]["folder"], "Windows");

    let locked_creds: Vec<&Value> = frames_locked
        .iter()
        .filter(|f| f["type"] == "artifact" && f["artifact"]["type"] == "app.credential")
        .collect();
    assert_eq!(locked_creds.len(), 2);
    assert_eq!(locked_creds[0]["artifact"]["attributes"]["decryption_state"], "secret_required");
    assert_eq!(locked_creds[1]["artifact"]["attributes"]["decryption_state"], "secret_required");

    // 2. With both mobaxtermSessionP and mobaxtermMasterPassword -> both decrypt cleanly
    let (frames_ok, stdout_ok, stderr_ok) = invoke(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-moba-2",
            "config":{
                "mobaxtermSessionP":"ALICE@WORKSTATION01",
                "mobaxtermMasterPassword":"MobaMaster!2026"
            }
        }),
        json!({"type":"input","input_id":"m2","staged_path":ini_path,"metadata":{"source_path":"C:/Users/Alice/Documents/MobaXterm/MobaXterm.ini"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr_ok.is_empty());
    assert!(!stdout_ok.contains("ALICE@WORKSTATION01"));
    assert!(!stdout_ok.contains("MobaMaster!2026"));

    let ok_creds: Vec<&Value> = frames_ok
        .iter()
        .filter(|f| f["type"] == "artifact" && f["artifact"]["type"] == "app.credential")
        .collect();
    assert_eq!(ok_creds.len(), 2);
    assert_eq!(ok_creds[0]["artifact"]["attributes"]["decryption_state"], "recovered");
    assert_eq!(ok_creds[0]["artifact"]["attributes"]["secret"], "SysKeyPass!1");
    assert_eq!(ok_creds[0]["artifact"]["attributes"]["secret_fields"], json!(["secret"]));
    assert_eq!(ok_creds[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(ok_creds[1]["artifact"]["attributes"]["decryption_state"], "recovered");
    assert_eq!(ok_creds[1]["artifact"]["attributes"]["secret"], "MasterPass!2");
    assert_eq!(ok_creds[1]["artifact"]["attributes"]["username"], "admin");
    assert_eq!(ok_creds[1]["artifact"]["sensitivity"], "secret");
}

#[test]
fn security_bounds_symlink_rejection_config_validation_and_cancellation() {
    let dir = tempdir().unwrap();
    let real_file = dir.path().join(".git-credentials");
    fs::write(&real_file, "https://alice:secret123@github.com\n").unwrap();

    #[cfg(unix)]
    {
        let link_path = dir.path().join("link-git-credentials");
        std::os::unix::fs::symlink(&real_file, &link_path).unwrap();
        let (frames, _, _) = invoke(&[
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-sym","config":{}}),
            json!({"type":"input","input_id":"sym-1","staged_path":link_path,"metadata":{"source_path":"/home/alice/.git-credentials"}}),
            json!({"type":"finish"}),
        ]);
        assert_eq!(frames[1]["type"], "error");
        assert_eq!(frames[1]["code"], "UNSUPPORTED_INPUT");
    }

    // Unknown config key rejected and never reflected
    let (frames_cfg, stdout_cfg, stderr_cfg) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-cfg","config":{"unknownKey":"topSecretValueXYZ"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr_cfg.is_empty());
    assert_eq!(frames_cfg[0]["type"], "error");
    assert_eq!(frames_cfg[0]["code"], "INVALID_CONFIG");
    assert!(!stdout_cfg.contains("topSecretValueXYZ"));

    // Oversized input rejected by maxInputBytes
    let (frames_lim, _, _) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-lim","config":{"maxInputBytes":10}}),
        json!({"type":"input","input_id":"lim-1","staged_path":real_file,"metadata":{"source_path":"/home/alice/.git-credentials"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames_lim[1]["type"], "error");
    assert_eq!(frames_lim[1]["code"], "INPUT_LIMIT");

    // Missing file does not leak staged path in error message
    let (frames_missing, stdout_missing, _) = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r-miss","config":{}}),
        json!({"type":"input","input_id":"miss-1","staged_path":"/nonexistent/secret-dir/.git-credentials","metadata":{"source_path":"/home/alice/.git-credentials"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames_missing[1]["type"], "error");
    assert_eq!(frames_missing[1]["code"], "IO_ERROR");
    assert!(!stdout_missing.contains("secret-dir"));

    // Cancellation stops recovery cleanly
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut meta = Map::new();
    meta.insert("source_path".into(), json!("/home/alice/.git-credentials"));
    let input = InputMessage {
        input_id: "cancel-1".into(),
        object_id: None,
        staged_path: real_file,
        companions: vec![],
        metadata: meta,
    };
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &RecoveryConfig::default(), cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
}
