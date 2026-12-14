use aes::Aes256;
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha512;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::tempdir;
const GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const INTERFACE_GUID: &str = "{11111111-2222-3333-4444-555555555555}";
const PROFILE_GUID: &str = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}.xml";
const PREKEY_HEX: &str = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";
const MASTER_KEY_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";
const KEY_MATERIAL: &str = "01000000D08C9DDF0115D1118C7A00C04FC297EB0100000033F19F5EE340BE4A8A2E2B4E62BD0CC600000000020000000000106600000001000020000000DEADBEEFCAFEBABE0011223344556677DEADBEEFCAFEBABE0011223344556677000000000E8000000002000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000051E2C9E20723EF48230A95FCEBBA31AF8BC567EDABBBD958F6E42E4CCE9236C240000000538815E34921B886D09A9CEAD4024E596A73C9C3B53E37A4481D05D7097751049323C613F78C8BD0D8A3AAAB8BF9FBC966E87526245734D0C781DFE0214B1D70";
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
        let mut actual = hmac(prekey, &first);
        let mut block = actual.clone();
        for _ in 1..rounds {
            actual = hmac(prekey, &actual);
            for (a, b) in block.iter_mut().zip(&actual) {
                *a ^= *b
            }
        }
        out.extend(block)
    }
    out.truncate(n);
    out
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
    assert_eq!(clear.len() % 16, 0);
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
fn profile() -> String {
    format!(
        r#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>Lab</name><SSIDConfig><SSID><name>Lab SSID</name></SSID></SSIDConfig><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>{KEY_MATERIAL}</keyMaterial></sharedKey></security></MSM></WLANProfile>"#
    )
}
fn build_coordinator_fixture(root: &Path) -> (PathBuf, PathBuf) {
    let profile_path = root
        .join("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces")
        .join(INTERFACE_GUID)
        .join(PROFILE_GUID);
    let masterkey_path = root
        .join("Windows/System32/Microsoft/Protect/S-1-5-18/User")
        .join(GUID);
    fs::create_dir_all(profile_path.parent().unwrap()).unwrap();
    fs::create_dir_all(masterkey_path.parent().unwrap()).unwrap();
    fs::write(&profile_path, profile()).unwrap();
    fs::write(&masterkey_path, masterkey()).unwrap();
    (profile_path, masterkey_path)
}

fn run(messages: &[Value]) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-wifi-recovery"))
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
    let (xml, mk) = build_coordinator_fixture(t.path());
    let source = format!(
        "C:/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{INTERFACE_GUID}/{PROFILE_GUID}"
    );
    let master_source = format!("C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/{GUID}");
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":PREKEY_HEX}}),
        json!({"type":"input","input_id":"i","staged_path":xml,"companions":[mk],"metadata":{"source_path":source,"companion_source_paths":{(GUID):master_source}}}),
        json!({"type":"finish"}),
    ]);
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "network.wifi_secret");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifact["artifact"]["attributes"]["password"],
        "CorrectHorseBatteryStaple"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["secret_fields"],
        json!(["password"])
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["recovery_authenticated"],
        true
    );
    assert!(!stdout.contains(PREKEY_HEX));
    assert!(!stdout.contains(MASTER_KEY_HEX));
}

#[test]
#[ignore = "writes deterministic fixture bytes only when explicitly requested"]
fn export_deterministic_windows_wifi_recovery_fixture() {
    let destination = std::env::var_os("MARTYRDOM_EXPORT_WINDOWS_WIFI_RECOVERY_FIXTURE")
        .expect("set MARTYRDOM_EXPORT_WINDOWS_WIFI_RECOVERY_FIXTURE to the destination directory");
    let destination = PathBuf::from(destination);
    if destination.exists() {
        fs::remove_dir_all(&destination).unwrap();
    }
    build_coordinator_fixture(&destination);
}

#[test]
fn wrong_or_missing_masterkey_fails_without_secret() {
    let t = tempdir().unwrap();
    let xml = t.path().join("profile.xml");
    fs::write(&xml, profile()).unwrap();
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"dpapiPrekeyHex":"11".repeat(20)}}),
        json!({"type":"input","input_id":"i","staged_path":xml,"metadata":{"source_path":"C:/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/p.xml","companion_source_paths":{}}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "MASTERKEY_MISSING"));
    assert!(!stdout.contains("CorrectHorseBatteryStaple"));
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
    let manifest: Value = serde_json::from_slice(
        &fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["network.wifi_secret"]));
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["maximumBytes"].as_u64().unwrap() <= 1024 * 1024)
    );
}
