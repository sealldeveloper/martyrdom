use aes::Aes256;
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha512;
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use tempfile::tempdir;
const GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const PREKEY_HEX: &str = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";
const FIXTURE_USER: &str = "Alice";
const FIXTURE_SID: &str = "S-1-5-21-1";
const FIXTURE_VAULT: &str = "01234567-89ab-cdef-0123-456789abcdef";
const FIXTURE_RECORD: &str = "11111111-2222-3333-4444-555555555555.vcrd";
const FIXTURE_CREDENTIAL: &str = "0123456789ABCDEF";
const MASTER_KEY_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";
const CRED_FILE_HEX: &str = "01000000b60100000000000001000000d08c9ddf0115d1118c7a00c04fc297eb0100000033f19f5ee340be4a8a2e2b4e62bd0cc600000000020000000000106600000001000020000000aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899000000000e800000000200004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c0000000e2d6d8670704ca1daecd786fe94c133a68fd50708f3ed0ca7013b5e0bc5f61296b5a32b935d6b5404a2162bc26cf561cb7b45f58c7cc8d18305c9dd068860bd4f6cea89ea34db4acde8ebae4606ec1261e8006b104d96eb42975e0df1042aa1161e6c70af5530507238141080d7d7ea1f16a9609963b296143504a4af284826e1436641c74c6dc00d0b1731794887426fc4e4f4d440416c1874aaf34b6a74411d9ed966d73b6a8d05c8546329e7bb4222d2518ab8e2e7d8c47624ec64ecc8a0040000000e0585a675fef9ed63f72673bd9408684dc7fc86ad4926a76c432af933aeab68447e56860b1715cff46516cf38433a856b28a5d0653313a11664b98f2361e8cca";
const VPOL_FILE_HEX: &str = "01000000000000000000000000000000000000000a000000760070006f006c0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007601000001000000d08c9ddf0115d1118c7a00c04fc297eb0100000033f19f5ee340be4a8a2e2b4e62bd0cc6000000000200000000001066000000010000200000001122334455667788112233445566778811223344556677881122334455667788000000000e8000000002000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008000000065a02b0acc4ef1fb8f698d7e6c9214d19144177556a964a02b9c13445d8cb6b640779e5cf1e273f2f8ede6445631e12c28c81e907373f71b9d26ffca96bba17b5147feb3b70fb9ebe9aa4150a1ec63c1f4e7356e600ed1bb5c15b2f850b8f21b3fac4e658821cf41f8b779baa815284576fa06d4aa59509eb7541d331958e7ca4000000057da67b85c3f524f46e18fd82b0bcfedba543efe03877d8f7d81daef61e311df7f8509d7ee7cd25becdfac53fa47c20a4150417065518659c72f200da584e654";
const VCRD_FILE_HEX: &str = "0000000000000000000000000000000000000000000000000000d801000000000000000040000000570069006e0064006f007700730020005700650062002000500061007300730077006f00720064002000430072006500640065006e007400690061006c0000000c0000006400000078000000000000006400000000000000000000000000000000000000000000000000a500000001100000000f1e2d3c4b5a69788796a5b4c3d2e1f0d3183526451c5a94e61918a73ef697b98b4aeee92c9d96997727f81033c97368e2dc5fde038d14400f40259325c614d74e6309d7ee0b222a3f172b072b06118cb34acbb407d6a7d73c4f2d02034715c3ca8eea7993ab826edc8ddcf92bb9a9a3176e4af211ae8d18fbbe9a9574d01d67a98ec41b9e743d3ddf616db94c33c77a00a7abd0cffb59455947816dc11ff61c";
fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}
fn derive(prekey: &[u8], salt: &[u8], rounds: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 1u32;
    while out.len() < n {
        let mut first = salt.to_vec();
        first.extend(counter.to_be_bytes());
        counter += 1;
        let mut block = hmac(prekey, &first);
        for _ in 1..rounds {
            let actual = hmac(prekey, &block);
            for (a, b) in block.iter_mut().zip(&actual) {
                *a ^= *b
            }
        }
        out.extend(block)
    }
    out.truncate(n);
    out
}
fn vault_record() -> Vec<u8> {
    let mut record = hex::decode(VCRD_FILE_HEX).unwrap();
    record[..16].copy_from_slice(&[
        0x99, 0x54, 0xcd, 0x3c, 0xa8, 0x87, 0x10, 0x4b, 0xa2, 0x15, 0x60, 0x88, 0x88, 0xdd, 0x3b,
        0x55,
    ]);
    record
}

fn build_credential_manager_fixture(root: &std::path::Path) {
    let credentials = root
        .join("Users")
        .join(FIXTURE_USER)
        .join("AppData/Local/Microsoft/Credentials");
    let protect = root
        .join("Users")
        .join(FIXTURE_USER)
        .join("AppData/Roaming/Microsoft/Protect")
        .join(FIXTURE_SID);
    fs::create_dir_all(&credentials).unwrap();
    fs::create_dir_all(&protect).unwrap();
    fs::write(
        credentials.join(FIXTURE_CREDENTIAL),
        hex::decode(CRED_FILE_HEX).unwrap(),
    )
    .unwrap();
    fs::write(protect.join(GUID), masterkey()).unwrap();
}

fn build_vault_fixture(root: &std::path::Path) {
    let vault = root
        .join("Users")
        .join(FIXTURE_USER)
        .join("AppData/Local/Microsoft/Vault")
        .join(FIXTURE_VAULT);
    let protect = root
        .join("Users")
        .join(FIXTURE_USER)
        .join("AppData/Roaming/Microsoft/Protect")
        .join(FIXTURE_SID);
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&protect).unwrap();
    fs::write(
        vault.join("Policy.vpol"),
        hex::decode(VPOL_FILE_HEX).unwrap(),
    )
    .unwrap();
    fs::write(vault.join(FIXTURE_RECORD), vault_record()).unwrap();
    fs::write(protect.join(GUID), masterkey()).unwrap();
}

fn masterkey() -> Vec<u8> {
    let prekey = hex::decode(PREKEY_HEX).unwrap();
    let master = hex::decode(MASTER_KEY_HEX).unwrap();
    let salt = [0x31u8; 16];
    let hmac_salt = [0x42u8; 16];
    let first = hmac(&prekey, &hmac_salt);
    let stored = hmac(&first, &master);
    let mut clear = hmac_salt.to_vec();
    clear.extend(stored);
    clear.extend(master);
    let derived = derive(&prekey, &salt, 8000, 48);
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
    let utf = GUID
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    file[12..12 + utf.len()].copy_from_slice(&utf);
    file[96..104].copy_from_slice(&(sub.len() as u64).to_le_bytes());
    file.extend(sub);
    file
}
fn run(messages: &[Value]) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-credential-recovery"))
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
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    (
        stdout
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect(),
        stdout,
    )
}
#[test]
fn authenticated_end_to_end_recovery_is_restricted_and_classified() {
    let t = tempdir().unwrap();
    let cred = t.path().join("credential");
    let mk = t.path().join("masterkey");
    fs::write(&cred, hex::decode(CRED_FILE_HEX).unwrap()).unwrap();
    fs::write(&mk, masterkey()).unwrap();
    let source = "C:/Users/alice/AppData/Local/Microsoft/Credentials/0123456789ABCDEF";
    let master_source =
        format!("C:/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{GUID}");
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"i","staged_path":cred,"companions":[mk],"metadata":{"source_path":source,"companion_source_paths":{"masterkey":master_source}}}),
        json!({"type":"finish"}),
    ]);
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "os.account_credential");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifact["artifact"]["attributes"]["target"],
        "Domain:target=TERMSRV/fileserver01"
    );
    assert_eq!(artifact["artifact"]["attributes"]["username"], "CORP\\jdoe");
    assert_eq!(
        artifact["artifact"]["attributes"]["secret"],
        "S3cr3t-P@ssw0rd!"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["secret_fields"],
        json!(["secret"])
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["recovery_authenticated"],
        true
    );
    assert!(!stdout.contains(PREKEY_HEX));
    assert!(!stdout.contains(MASTER_KEY_HEX));
}
#[test]
fn deterministic_credential_manager_fixture_recovers_expected_account_credential() {
    let first = tempdir().unwrap();
    let second = tempdir().unwrap();
    build_credential_manager_fixture(first.path());
    build_credential_manager_fixture(second.path());

    let relative_credential = std::path::Path::new("Users")
        .join(FIXTURE_USER)
        .join("AppData/Local/Microsoft/Credentials")
        .join(FIXTURE_CREDENTIAL);
    let relative_masterkey = std::path::Path::new("Users")
        .join(FIXTURE_USER)
        .join("AppData/Roaming/Microsoft/Protect")
        .join(FIXTURE_SID)
        .join(GUID);
    for relative in [&relative_credential, &relative_masterkey] {
        assert_eq!(
            fs::read(first.path().join(relative)).unwrap(),
            fs::read(second.path().join(relative)).unwrap()
        );
    }

    let credential = first.path().join(&relative_credential);
    let masterkey = first.path().join(&relative_masterkey);
    let source = format!(
        "C:/Users/{FIXTURE_USER}/AppData/Local/Microsoft/Credentials/{FIXTURE_CREDENTIAL}"
    );
    let master_source = format!(
        "C:/Users/{FIXTURE_USER}/AppData/Roaming/Microsoft/Protect/{FIXTURE_SID}/{GUID}"
    );
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"fixture","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"credential-manager","staged_path":credential,"companions":[masterkey],"metadata":{"source_path":source,"companion_source_paths":{(GUID):master_source}}}),
        json!({"type":"finish"}),
    ]);
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 1);
    let artifact = artifacts[0];
    assert_eq!(artifact["artifact"]["type"], "os.account_credential");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifact["artifact"]["attributes"]["credential_kind"],
        "credential_manager"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["target"],
        "Domain:target=TERMSRV/fileserver01"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["username"],
        "CORP\\jdoe"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["secret"],
        "S3cr3t-P@ssw0rd!"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["masterkey_guid"],
        GUID
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["recovery_authenticated"],
        true
    );
    assert!(!stdout.contains(PREKEY_HEX));
    assert!(!stdout.contains(MASTER_KEY_HEX));
}

#[test]
fn cross_user_or_missing_masterkey_fails_without_secret() {
    let t = tempdir().unwrap();
    let cred = t.path().join("credential");
    let mk = t.path().join("masterkey");
    fs::write(&cred, hex::decode(CRED_FILE_HEX).unwrap()).unwrap();
    fs::write(&mk, masterkey()).unwrap();
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"i","staged_path":cred,"companions":[mk],"metadata":{"source_path":"C:/Users/alice/AppData/Local/Microsoft/Credentials/X","companion_source_paths":{"masterkey":format!("C:/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{GUID}")}}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "MASTERKEY_MISSING"));
    assert!(!stdout.contains("S3cr3t-P@ssw0rd!"));
}
#[test]
fn authenticated_web_vault_recovery_requires_same_vault_and_allowlisted_schema() {
    let t = tempdir().unwrap();
    let policy = t.path().join("Policy.vpol");
    let record = t.path().join("record.vcrd");
    let mk = t.path().join("masterkey");
    fs::write(&policy, hex::decode(VPOL_FILE_HEX).unwrap()).unwrap();
    fs::write(&record, vault_record()).unwrap();
    fs::write(&mk, masterkey()).unwrap();
    let policy_source = format!(
        "C:/Users/{FIXTURE_USER}/AppData/Local/Microsoft/Vault/{FIXTURE_VAULT}/Policy.vpol"
    );
    let record_source = format!(
        "C:/Users/{FIXTURE_USER}/AppData/Local/Microsoft/Vault/{FIXTURE_VAULT}/{FIXTURE_RECORD}"
    );
    let master_source =
        format!("C:/Users/{FIXTURE_USER}/AppData/Roaming/Microsoft/Protect/{FIXTURE_SID}/{GUID}");
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"i","staged_path":policy,"companions":[mk,record],"metadata":{"source_path":policy_source,"companion_source_paths":{"masterkey":master_source,"record.vcrd":record_source}}}),
        json!({"type":"finish"}),
    ]);
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["credential_kind"],
        "windows_vault_web_password"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["target"],
        "https://portal.example.com"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["username"],
        "alice@example.com"
    );
    assert_eq!(artifact["artifact"]["attributes"]["secret"], "V@ultP4ss!");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert!(!stdout.contains(PREKEY_HEX));
    assert!(!stdout.contains(MASTER_KEY_HEX));
}
#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_windows_credential_manager_fixture() {
    let destination = std::env::var_os("MARTYRDOM_EXPORT_WINDOWS_CREDENTIAL_MANAGER_FIXTURE")
        .expect(
            "set MARTYRDOM_EXPORT_WINDOWS_CREDENTIAL_MANAGER_FIXTURE to the destination directory",
        );
    let destination = std::path::PathBuf::from(destination);
    if destination.exists() {
        fs::remove_dir_all(&destination).unwrap();
    }
    build_credential_manager_fixture(&destination);
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_windows_vault_fixture() {
    let destination = std::env::var_os("MARTYRDOM_EXPORT_WINDOWS_CREDENTIAL_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_WINDOWS_CREDENTIAL_FIXTURE to the destination directory");
    let destination = std::path::PathBuf::from(destination);
    if destination.exists() {
        fs::remove_dir_all(&destination).unwrap();
    }
    build_vault_fixture(&destination);
}

#[test]
fn vault_rejects_unknown_schema_without_emitting_plaintext() {
    let t = tempdir().unwrap();
    let policy = t.path().join("Policy.vpol");
    let record = t.path().join("record.vcrd");
    let mk = t.path().join("masterkey");
    fs::write(&policy, hex::decode(VPOL_FILE_HEX).unwrap()).unwrap();
    fs::write(&record, hex::decode(VCRD_FILE_HEX).unwrap()).unwrap();
    fs::write(&mk, masterkey()).unwrap();
    let vault = "01234567-89ab-cdef-0123-456789abcdef";
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"i","staged_path":policy,"companions":[mk,record],"metadata":{"source_path":format!("C:/Users/alice/AppData/Local/Microsoft/Vault/{vault}/Policy.vpol"),"companion_source_paths":{"masterkey":format!("C:/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{GUID}"),"record.vcrd":format!("C:/Users/alice/AppData/Local/Microsoft/Vault/{vault}/11111111-2222-3333-4444-555555555555.vcrd")}}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "INVALID_VAULT"));
    assert!(!stdout.contains("V@ultP4ss!"));
}
#[test]
fn invalid_config_is_not_reflected_and_manifest_is_bounded() {
    let sentinel = "do-not-reflect";
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":sentinel}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(sentinel));
    let t = tempdir().unwrap();
    let cred = t.path().join("credential");
    let mk = t.path().join("masterkey");
    fs::write(&cred, hex::decode(CRED_FILE_HEX).unwrap()).unwrap();
    fs::write(&mk, masterkey()).unwrap();
    let (no_secret, no_secret_stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{}}),
        json!({"type":"input","input_id":"i","staged_path":cred,"companions":[mk],"metadata":{"source_path":"C:/Users/alice/AppData/Local/Microsoft/Credentials/0123456789ABCDEF","companion_source_paths":{"masterkey":format!("C:/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{GUID}")}}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(no_secret[0]["type"], "ready");
    assert!(
        no_secret
            .iter()
            .any(|f| f["code"] == "DPAPI_LOCKED" && f["recoverable"] == true)
    );
    assert!(!no_secret_stdout.contains("S3cr3t-P@ssw0rd!"));
    let manifest: Value = serde_json::from_slice(
        &fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["os.account_credential"]));
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["maximumBytes"].as_u64().unwrap() <= 16 * 1024 * 1024)
    );
}
