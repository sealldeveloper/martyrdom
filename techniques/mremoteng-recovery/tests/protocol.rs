use aes::{Aes128, Aes256};
use aes_gcm::{
    AesGcm, KeyInit,
    aead::{Aead, Payload, consts::U16},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use martyrdom_mremoteng_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::{DEFAULT_MASTER_PASSWORD, PROTECTED_CANARY},
    recover_input,
};
use md5::{Digest as _, Md5};
use pbkdf2::pbkdf2_hmac;
use serde_json::{Map, Value, json};
use sha1::Sha1;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;

type Aes256Gcm16 = AesGcm<Aes256, U16>;

fn enc_gcm16(plaintext: &[u8], password: &str, seed: u8, iterations: u32) -> String {
    let salt = [seed; 16];
    let nonce = [seed.wrapping_add(1); 16];
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha1>(password.as_bytes(), &salt, iterations, &mut key);
    let cipher = Aes256Gcm16::new_from_slice(&key).unwrap();
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: &salt,
            },
        )
        .unwrap();
    let mut out = Vec::with_capacity(32 + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    BASE64.encode(out)
}

fn enc_legacy(plaintext: &[u8], password: &str, seed: u8) -> String {
    let iv = [seed; 16];
    let key = Md5::digest(password.as_bytes());
    let ct = cbc::Encryptor::<Aes128>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    BASE64.encode(out)
}

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-mremoteng-recovery"))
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

#[test]
fn modern_gcm_default_key_recovers_hierarchy_and_secrets() {
    let dir = tempdir().unwrap();
    let xml_path = dir.path().join("confCons.xml");

    let canary = enc_gcm16(PROTECTED_CANARY.as_bytes(), DEFAULT_MASTER_PASSWORD, 0x10, 1000);
    let rdp_pw = enc_gcm16(b"RdpDefaultPass!1", DEFAULT_MASTER_PASSWORD, 0x20, 1000);
    let ssh_pw = enc_gcm16(b"SshBastion#2", DEFAULT_MASTER_PASSWORD, 0x30, 1000);

    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<mrng:Connections Name="Connections" Export="False" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="False" Protected="{canary}" ConfVersion="2.6" xmlns:mrng="http://mremoteng.org">
  <Node Name="Production" Type="Container" Expanded="True">
    <Node Name="EU-West" Type="Container" Expanded="True">
      <Node Name="DC01" Type="Connection" Descr="Primary Domain Controller" Username="Administrator" Domain="CORP" Password="{rdp_pw}" Hostname="10.10.0.5" Protocol="RDP" Port="3389" PuttySession="" RDGatewayHostname="gw.corp.example" />
    </Node>
    <Node Name="Bastion" Type="Connection" Descr="Linux jump box" Username="ops" Domain="" Password="{ssh_pw}" Hostname="bastion.corp.example" Protocol="SSH2" Port="22" PuttySession="OpsProfile" RDGatewayHostname="" />
  </Node>
  <Node Name="WebConsole" Type="Connection" Descr="Status page" Username="" Domain="" Password="" Hostname="status.corp.example" Protocol="HTTPS" Port="443" />
</mrng:Connections>"#
    );
    fs::write(&xml_path, xml).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{}}),
        json!({
            "type":"input",
            "input_id":"in1",
            "staged_path":xml_path,
            "metadata":{"source_path":"C:/Users/alice/AppData/Roaming/mRemoteNG/confCons.xml"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);

    let dc01 = &artifacts[0]["artifact"];
    assert_eq!(dc01["type"], "remote.saved_session");
    assert_eq!(dc01["category"], "remote-access");
    assert_eq!(dc01["sensitivity"], "secret");
    assert_eq!(dc01["attributes"]["name"], "DC01");
    assert_eq!(dc01["attributes"]["hostname"], "10.10.0.5");
    assert_eq!(dc01["attributes"]["port"], 3389);
    assert_eq!(dc01["attributes"]["protocol"], "RDP");
    assert_eq!(dc01["attributes"]["username"], "Administrator");
    assert_eq!(dc01["attributes"]["domain"], "CORP");
    assert_eq!(dc01["attributes"]["description"], "Primary Domain Controller");
    assert_eq!(dc01["attributes"]["rd_gateway_hostname"], "gw.corp.example");
    assert_eq!(dc01["attributes"]["folder_path"], "Production/EU-West");
    assert_eq!(dc01["attributes"]["password"], "RdpDefaultPass!1");
    assert_eq!(dc01["attributes"]["secret_fields"], json!(["password"]));
    assert_eq!(dc01["attributes"]["decryption_state"], "decrypted");
    assert_eq!(dc01["attributes"]["decryption_method"], "mremoteng_aes256_gcm");
    assert_eq!(dc01["attributes"]["decryption_authenticated"], true);
    assert_eq!(dc01["attributes"]["canary_verified"], true);
    assert_eq!(dc01["attributes"]["password_source"], "default_static_key");

    let bastion = &artifacts[1]["artifact"];
    assert_eq!(bastion["sensitivity"], "secret");
    assert_eq!(bastion["attributes"]["folder_path"], "Production");
    assert_eq!(bastion["attributes"]["putty_session"], "OpsProfile");
    assert_eq!(bastion["attributes"]["protocol"], "SSH2");
    assert_eq!(bastion["attributes"]["port"], 22);
    assert_eq!(bastion["attributes"]["password"], "SshBastion#2");

    let web = &artifacts[2]["artifact"];
    assert_eq!(web["sensitivity"], "private");
    assert_eq!(web["attributes"]["folder_path"], Value::Null);
    assert_eq!(web["attributes"]["decryption_state"], "no_password");
    assert!(web["attributes"].get("password").is_none());
    assert!(web["attributes"].get("secret_fields").is_none());

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 3);
    assert_eq!(complete["stats"]["recovered"], 2);
    assert_eq!(complete["stats"]["warnings"], 0);
}

#[test]
fn modern_gcm_custom_password_and_full_file_encryption() {
    let dir = tempdir().unwrap();
    let master = "CustomVaultMaster#987";

    // Case 1: per-node encryption with custom master password.
    let per_node_path = dir.path().join("confCons_custom.xml");
    let canary = enc_gcm16(PROTECTED_CANARY.as_bytes(), master, 0x41, 1500);
    let pw = enc_gcm16(b"VncSecret42", master, 0x42, 1500);
    let per_node_xml = format!(
        r#"<Connections Name="Connections" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1500" FullFileEncryption="False" Protected="{canary}" ConfVersion="2.7">
  <Node Name="VNC-Lab" Type="Connection" Hostname="192.168.50.10" Port="5900" Protocol="VNC" Username="vnc" Password="{pw}" />
</Connections>"#
    );
    fs::write(&per_node_path, per_node_xml).unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r2","config":{"mremotengMasterPassword":master}}),
        json!({"type":"input","input_id":"c1","staged_path":per_node_path,"metadata":{"source_path":"Users/bob/mRemoteNG/confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!stdout.contains(master));
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "secret");
    assert_eq!(art["artifact"]["attributes"]["password"], "VncSecret42");
    assert_eq!(
        art["artifact"]["attributes"]["password_source"],
        "supplied_master_password"
    );

    // Case 2: FullFileEncryption="true" with sibling <Node> elements and custom master password.
    let ffe_path = dir.path().join("confCons_ffe.xml");
    let inner_pw1 = enc_gcm16(b"InnerTelnetPass!", master, 0x51, 1200);
    let inner_pw2 = enc_gcm16(b"InnerHttpPass!", master, 0x52, 1200);
    let inner_fragment = format!(
        r#"<Node Name="NetOps" Type="Container">
  <Node Name="Switch01" Type="Connection" Hostname="10.0.0.1" Port="23" Protocol="Telnet" Username="netadmin" Password="{inner_pw1}" />
</Node>
<Node Name="Portal" Type="Connection" Hostname="intranet.local" Port="80" Protocol="HTTP" Username="viewer" Password="{inner_pw2}" />"#
    );
    let ffe_canary = enc_gcm16(PROTECTED_CANARY.as_bytes(), master, 0x50, 1200);
    let ffe_body = enc_gcm16(inner_fragment.as_bytes(), master, 0x55, 1200);
    let ffe_xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<mrng:Connections Name="VaultRoot" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1200" FullFileEncryption="True" Protected="{ffe_canary}" ConfVersion="2.6" xmlns:mrng="http://mremoteng.org">{ffe_body}</mrng:Connections>"#
    );
    fs::write(&ffe_path, ffe_xml).unwrap();

    let (frames2, stdout2, stderr2) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r3","config":{"mremotengMasterPassword":master}}),
        json!({"type":"input","input_id":"ffe1","staged_path":ffe_path,"metadata":{"source_path":"Users/bob/mRemoteNG/confCons_ffe.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr2.is_empty());
    assert!(!stdout2.contains(master));
    let arts2: Vec<&Value> = frames2.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(arts2.len(), 2);
    assert_eq!(arts2[0]["artifact"]["attributes"]["name"], "Switch01");
    assert_eq!(arts2[0]["artifact"]["attributes"]["folder_path"], "NetOps");
    assert_eq!(
        arts2[0]["artifact"]["attributes"]["full_file_encryption"],
        true
    );
    assert_eq!(
        arts2[0]["artifact"]["attributes"]["password"],
        "InnerTelnetPass!"
    );
    assert_eq!(arts2[1]["artifact"]["attributes"]["name"], "Portal");
    assert_eq!(
        arts2[1]["artifact"]["attributes"]["password"],
        "InnerHttpPass!"
    );

    // Case 3: FullFileEncryption="true" without custom password -> secret_required container artifact.
    let (frames3, stdout3, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r4","config":{}}),
        json!({"type":"input","input_id":"ffe2","staged_path":ffe_path,"metadata":{"source_path":"Users/bob/mRemoteNG/confCons_ffe.xml"}}),
        json!({"type":"finish"}),
    ]);
    let arts3: Vec<&Value> = frames3.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(arts3.len(), 1);
    assert_eq!(arts3[0]["artifact"]["sensitivity"], "private");
    assert_eq!(
        arts3[0]["artifact"]["attributes"]["decryption_state"],
        "secret_required"
    );
    assert_eq!(
        arts3[0]["artifact"]["attributes"]["full_file_encryption"],
        true
    );
    assert!(!stdout3.contains("InnerTelnetPass!"));

    // Case 4: FullFileEncryption="true" with default "mR3m" key and wrapped <Connections>.
    let ffe_default_path = dir.path().join("confCons_ffe_default.xml");
    let inner_pw_def = enc_gcm16(b"DefaultFfeSecret!", DEFAULT_MASTER_PASSWORD, 0x58, 1000);
    let inner_doc = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><Connections><Node Name="WrappedHost" Type="Connection" Hostname="wrap.local" Port="3389" Protocol="RDP" Username="admin" Password="{inner_pw_def}" /></Connections>"#
    );
    let ffe_def_canary = enc_gcm16(PROTECTED_CANARY.as_bytes(), DEFAULT_MASTER_PASSWORD, 0x59, 1000);
    let ffe_def_body = enc_gcm16(inner_doc.as_bytes(), DEFAULT_MASTER_PASSWORD, 0x5a, 1000);
    fs::write(
        &ffe_default_path,
        format!(
            r#"<Connections EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="True" Protected="{ffe_def_canary}" ConfVersion="2.6">{ffe_def_body}</Connections>"#
        ),
    )
    .unwrap();
    let (frames4, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r5","config":{}}),
        json!({"type":"input","input_id":"ffe3","staged_path":ffe_default_path,"metadata":{"source_path":"Users/bob/mRemoteNG/confCons_ffe_default.xml"}}),
        json!({"type":"finish"}),
    ]);
    let art4 = frames4.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art4["artifact"]["sensitivity"], "secret");
    assert_eq!(art4["artifact"]["attributes"]["name"], "WrappedHost");
    assert_eq!(
        art4["artifact"]["attributes"]["password"],
        "DefaultFfeSecret!"
    );

    // Case 5: FullFileEncryption="true" with tampered outer GCM tag -> decryption_failed.
    let mut raw_body = BASE64.decode(&ffe_def_body).unwrap();
    let last = raw_body.len() - 1;
    raw_body[last] ^= 0x80;
    let tampered_body = BASE64.encode(raw_body);
    let ffe_tampered_path = dir.path().join("confCons_ffe_tampered.xml");
    fs::write(
        &ffe_tampered_path,
        format!(
            r#"<Connections EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="True" Protected="{ffe_def_canary}" ConfVersion="2.6">{tampered_body}</Connections>"#
        ),
    )
    .unwrap();
    let (frames5, stdout5, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r6","config":{}}),
        json!({"type":"input","input_id":"ffe4","staged_path":ffe_tampered_path,"metadata":{"source_path":"Users/bob/mRemoteNG/confCons_ffe_tampered.xml"}}),
        json!({"type":"finish"}),
    ]);
    let art5 = frames5.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art5["artifact"]["sensitivity"], "private");
    assert_eq!(
        art5["artifact"]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert!(!stdout5.contains("DefaultFfeSecret!"));

    // Case 6: FullFileEncryption="true" containing DTD inside decrypted inner XML -> rejected.
    let ffe_dtd_path = dir.path().join("confCons_ffe_dtd.xml");
    let dtd_inner = r#"<!DOCTYPE Connections [<!ENTITY e "x">]><Node Name="&e;" Type="Connection"/>"#;
    let dtd_body = enc_gcm16(dtd_inner.as_bytes(), DEFAULT_MASTER_PASSWORD, 0x5c, 1000);
    fs::write(
        &ffe_dtd_path,
        format!(
            r#"<Connections EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="True" Protected="{ffe_def_canary}" ConfVersion="2.6">{dtd_body}</Connections>"#
        ),
    )
    .unwrap();
    let (frames6, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r7","config":{}}),
        json!({"type":"input","input_id":"ffe5","staged_path":ffe_dtd_path,"metadata":{"source_path":"Users/bob/mRemoteNG/confCons_ffe_dtd.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames6
            .iter()
            .any(|f| f["code"] == "MALFORMED_MREMOTENG_XML")
    );
}

#[test]
fn unsupported_cipher_emits_metadata_without_password() {
    let dir = tempdir().unwrap();
    let xml_path = dir.path().join("confCons_twofish.xml");
    fs::write(
        &xml_path,
        r#"<Connections EncryptionEngine="Twofish" BlockCipherMode="EAX" KdfIterations="1000" ConfVersion="2.6">
  <Node Name="TwofishNode" Type="Connection" Hostname="tf.local" Port="22" Protocol="SSH2" Username="admin" Password="ZmFrZQ==" />
</Connections>"#,
    )
    .unwrap();
    let (frames, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"u1","config":{}}),
        json!({"type":"input","input_id":"ui1","staged_path":xml_path,"metadata":{"source_path":"confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "private");
    assert_eq!(
        art["artifact"]["attributes"]["decryption_state"],
        "unsupported_cipher"
    );
    assert_eq!(art["artifact"]["attributes"]["encryption_engine"], "Twofish");
    assert_eq!(art["artifact"]["attributes"]["block_cipher_mode"], "EAX");
    assert!(art["artifact"]["attributes"].get("password").is_none());
}

#[test]
fn legacy_aes128_cbc_default_and_custom_and_unverified() {
    let dir = tempdir().unwrap();

    // Legacy v2.5 with default "mR3m" key + Protected canary.
    let legacy_default_path = dir.path().join("confCons_v25.xml");
    let canary = enc_legacy(PROTECTED_CANARY.as_bytes(), DEFAULT_MASTER_PASSWORD, 0x61);
    let pw = enc_legacy(b"OldRdpPass2018", DEFAULT_MASTER_PASSWORD, 0x62);
    let xml = format!(
        r#"<Connections Name="Connections" ConfVersion="2.5" Protected="{canary}" FullFileEncryption="False">
  <Node Name="LegacySrv" Type="Connection" Hostname="10.1.1.10" Port="3389" Protocol="RDP" Username="admin" Domain="OLD" Password="{pw}" />
</Connections>"#
    );
    fs::write(&legacy_default_path, xml).unwrap();

    let (frames, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"l1","config":{}}),
        json!({"type":"input","input_id":"li1","staged_path":legacy_default_path,"metadata":{"source_path":"C:/mRemoteNG/confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "secret");
    assert_eq!(art["artifact"]["attributes"]["password"], "OldRdpPass2018");
    assert_eq!(
        art["artifact"]["attributes"]["decryption_method"],
        "mremoteng_legacy_aes128_cbc"
    );
    assert_eq!(art["artifact"]["attributes"]["canary_verified"], true);
    assert_eq!(
        art["artifact"]["attributes"]["decryption_authenticated"],
        false
    );

    // Legacy v2.5 with custom password.
    let legacy_custom_path = dir.path().join("confCons_v25_custom.xml");
    let custom_pw = "LegacyCustomMaster";
    let canary2 = enc_legacy(PROTECTED_CANARY.as_bytes(), custom_pw, 0x71);
    let pw2 = enc_legacy(b"CustomLegacySecret", custom_pw, 0x72);
    let xml2 = format!(
        r#"<Connections Name="Connections" ConfVersion="2.5" Protected="{canary2}">
  <Node Name="LegacyCustom" Type="Connection" Hostname="10.1.1.20" Port="22" Protocol="SSH2" Username="root" Password="{pw2}" />
</Connections>"#
    );
    fs::write(&legacy_custom_path, xml2).unwrap();

    let (frames2, stdout2, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"l2","config":{"mremotengMasterPassword":custom_pw}}),
        json!({"type":"input","input_id":"li2","staged_path":legacy_custom_path,"metadata":{"source_path":"C:/mRemoteNG/confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(!stdout2.contains(custom_pw));
    let art2 = frames2.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art2["artifact"]["sensitivity"], "secret");
    assert_eq!(
        art2["artifact"]["attributes"]["password"],
        "CustomLegacySecret"
    );
    assert_eq!(
        art2["artifact"]["attributes"]["decryption_method"],
        "mremoteng_legacy_aes128_cbc"
    );

    // Legacy v2.5 WITHOUT Protected canary (unverified default key).
    let legacy_nocanary_path = dir.path().join("confCons_v25_nocanary.xml");
    let pw3 = enc_legacy(b"UnverifiedLegacyPw", DEFAULT_MASTER_PASSWORD, 0x81);
    let xml3 = format!(
        r#"<Connections Name="Connections" ConfVersion="2.5">
  <Node Name="NoCanary" Type="Connection" Hostname="10.1.1.30" Port="3389" Protocol="RDP" Username="user" Password="{pw3}" />
</Connections>"#
    );
    fs::write(&legacy_nocanary_path, xml3).unwrap();
    let (frames3, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"l3","config":{}}),
        json!({"type":"input","input_id":"li3","staged_path":legacy_nocanary_path,"metadata":{"source_path":"C:/mRemoteNG/confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    let art3 = frames3.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art3["artifact"]["sensitivity"], "secret");
    assert_eq!(
        art3["artifact"]["attributes"]["password"],
        "UnverifiedLegacyPw"
    );
    assert_eq!(art3["artifact"]["attributes"]["canary_verified"], false);
    assert_eq!(
        art3["artifact"]["attributes"]["decryption_authenticated"],
        false
    );
}

#[test]
fn missing_custom_password_emits_metadata_with_secret_required() {
    let dir = tempdir().unwrap();
    let xml_path = dir.path().join("confCons.xml");
    let custom = "ActualVaultKey!55";
    let canary = enc_gcm16(PROTECTED_CANARY.as_bytes(), custom, 0x91, 1000);
    let pw = enc_gcm16(b"ShouldNotAppear", custom, 0x92, 1000);
    let xml = format!(
        r#"<Connections Name="Connections" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="False" Protected="{canary}" ConfVersion="2.6">
  <Node Name="Finance" Type="Container">
    <Node Name="ERP01" Type="Connection" Hostname="erp.corp.local" Port="3389" Protocol="RDP" Username="finadmin" Domain="CORP" Descr="ERP Host" Password="{pw}" />
  </Node>
</Connections>"#
    );
    fs::write(&xml_path, xml).unwrap();

    let (frames, stdout, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"s1","config":{}}),
        json!({"type":"input","input_id":"si1","staged_path":xml_path,"metadata":{"source_path":"Users/c/AppData/Roaming/mRemoteNG/confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(!stdout.contains("ShouldNotAppear"));
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "private");
    assert_eq!(
        art["artifact"]["attributes"]["decryption_state"],
        "secret_required"
    );
    assert_eq!(art["artifact"]["attributes"]["name"], "ERP01");
    assert_eq!(art["artifact"]["attributes"]["hostname"], "erp.corp.local");
    assert_eq!(art["artifact"]["attributes"]["username"], "finadmin");
    assert_eq!(art["artifact"]["attributes"]["folder_path"], "Finance");
    assert!(art["artifact"]["attributes"].get("password").is_none());
    assert!(art["artifact"]["attributes"].get("secret_fields").is_none());
}

#[test]
fn wrong_password_and_tampered_gcm_tag_fail_closed() {
    let dir = tempdir().unwrap();
    let xml_path = dir.path().join("confCons.xml");
    let right_pw = "CorrectVaultPass!";
    let wrong_pw = "WrongPasswordSentinelDoNotReflect";
    let canary = enc_gcm16(PROTECTED_CANARY.as_bytes(), right_pw, 0xa1, 1000);
    let valid_node_pw = enc_gcm16(b"ValidSecret1", right_pw, 0xa2, 1000);

    // Tamper the last byte of the second node's GCM tag.
    let mut tampered_raw = BASE64
        .decode(enc_gcm16(b"TamperedSecret2", right_pw, 0xa3, 1000))
        .unwrap();
    let idx = tampered_raw.len() - 1;
    tampered_raw[idx] ^= 0xff;
    let tampered_node_pw = BASE64.encode(tampered_raw);

    let xml = format!(
        r#"<Connections Name="Connections" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="False" Protected="{canary}" ConfVersion="2.6">
  <Node Name="GoodNode" Type="Connection" Hostname="good.local" Port="22" Protocol="SSH2" Username="u1" Password="{valid_node_pw}" />
  <Node Name="TamperedNode" Type="Connection" Hostname="bad.local" Port="22" Protocol="SSH2" Username="u2" Password="{tampered_node_pw}" />
</Connections>"#
    );
    fs::write(&xml_path, xml).unwrap();

    // 1) Wrong custom password -> both nodes fail closed with decryption_failed, secret never reflected.
    let (frames_wrong, stdout_wrong, stderr_wrong) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"w1","config":{"mremotengMasterPassword":wrong_pw}}),
        json!({"type":"input","input_id":"wi1","staged_path":xml_path,"metadata":{"source_path":"confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr_wrong.is_empty());
    assert!(!stdout_wrong.contains(wrong_pw));
    assert!(!stdout_wrong.contains("ValidSecret1"));
    assert!(!stdout_wrong.contains("TamperedSecret2"));
    let arts_wrong: Vec<&Value> = frames_wrong
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(arts_wrong.len(), 2);
    for art in arts_wrong {
        assert_eq!(art["artifact"]["sensitivity"], "private");
        assert_eq!(
            art["artifact"]["attributes"]["decryption_state"],
            "decryption_failed"
        );
        assert!(art["artifact"]["attributes"].get("password").is_none());
        assert!(art["artifact"]["attributes"].get("secret_fields").is_none());
    }

    // 2) Right password -> GoodNode decrypts, TamperedNode fails closed with decryption_failed.
    let (frames_right, stdout_right, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"w2","config":{"mremotengMasterPassword":right_pw}}),
        json!({"type":"input","input_id":"wi2","staged_path":xml_path,"metadata":{"source_path":"confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(!stdout_right.contains(right_pw));
    assert!(!stdout_right.contains("TamperedSecret2"));
    let arts_right: Vec<&Value> = frames_right
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(arts_right.len(), 2);
    assert_eq!(arts_right[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(
        arts_right[0]["artifact"]["attributes"]["password"],
        "ValidSecret1"
    );
    assert_eq!(arts_right[1]["artifact"]["sensitivity"], "private");
    assert_eq!(
        arts_right[1]["artifact"]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert!(
        arts_right[1]["artifact"]["attributes"]
            .get("password")
            .is_none()
    );
}

#[test]
fn rejects_excessive_kdf_dtd_symlink_and_respects_cancellation_and_redaction() {
    let dir = tempdir().unwrap();

    // 1) Excessive KdfIterations (DoS guard) -> KDF_LIMIT.
    let kdf_path = dir.path().join("confCons_dos.xml");
    fs::write(
        &kdf_path,
        r#"<Connections EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="5000000" ConfVersion="2.6"></Connections>"#,
    )
    .unwrap();
    let (frames_kdf, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"d1","config":{}}),
        json!({"type":"input","input_id":"kdf1","staged_path":kdf_path,"metadata":{"source_path":"confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames_kdf.iter().any(|f| f["code"] == "KDF_LIMIT"));

    // 2) DTD injection -> MALFORMED_MREMOTENG_XML.
    let dtd_path = dir.path().join("confCons_dtd.xml");
    fs::write(
        &dtd_path,
        r#"<?xml version="1.0"?><!DOCTYPE Connections [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Connections ConfVersion="2.6"><Node Name="&xxe;" Type="Connection"/></Connections>"#,
    )
    .unwrap();
    let (frames_dtd, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"d2","config":{}}),
        json!({"type":"input","input_id":"dtd1","staged_path":dtd_path,"metadata":{"source_path":"confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames_dtd
            .iter()
            .any(|f| f["code"] == "MALFORMED_MREMOTENG_XML")
    );

    // 3) Symlink rejection -> INPUT_LIMIT.
    #[cfg(unix)]
    {
        let target_path = dir.path().join("real_confCons.xml");
        fs::write(&target_path, r#"<Connections ConfVersion="2.6"></Connections>"#).unwrap();
        let link_path = dir.path().join("link_confCons.xml");
        std::os::unix::fs::symlink(&target_path, &link_path).unwrap();
        let (frames_sym, _, _) = run_worker(&[
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"d3","config":{}}),
            json!({"type":"input","input_id":"sym1","staged_path":link_path,"metadata":{"source_path":"confCons.xml"}}),
            json!({"type":"finish"}),
        ]);
        assert!(frames_sym.iter().any(|f| f["code"] == "INPUT_LIMIT"));
    }

    // 4) Secret non-reflection on invalid config.
    let sentinel = "secret-sentinel-never-echo-999";
    let (frames_cfg, stdout_cfg, stderr_cfg) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"d4","config":{"mremotengMasterPassword":format!("{sentinel}\0")}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames_cfg[0]["code"], "INVALID_CONFIG");
    assert!(!stdout_cfg.contains(sentinel));
    assert!(!stderr_cfg.contains(sentinel));

    // 5) Cancellation via library API and protocol cancel command.
    let valid_path = dir.path().join("confCons_cancel.xml");
    fs::write(
        &valid_path,
        r#"<Connections ConfVersion="2.6"><Node Name="Host" Type="Connection" Hostname="h.local"/></Connections>"#,
    )
    .unwrap();
    let cfg = RecoveryConfig::from_json(&json!({})).unwrap();
    let input = InputMessage {
        input_id: "cancel1".into(),
        object_id: None,
        staged_path: valid_path.clone(),
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &cfg, Arc::new(AtomicBool::new(true)), &mut sink)
        .err()
        .unwrap();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());

    let (frames_cancel, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"d5","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"c1","staged_path":valid_path,"metadata":{"source_path":"confCons.xml"}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames_cancel.iter().any(|f| f["code"] == "CANCELLED"));
    let complete = frames_cancel
        .iter()
        .find(|f| f["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
}

#[test]
fn manifest_is_valid_and_bounded() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let manifest: Value = serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.remote.mremoteng-recovery");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["remote.saved_session"]));
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["maximumBytes"].as_u64().unwrap() <= 33_554_432)
    );
}
