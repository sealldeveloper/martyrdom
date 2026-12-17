use aes::{Aes256, cipher::generic_array::GenericArray};
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use tempfile::tempdir;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-winscp-recovery"))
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
    assert!(output.status.success(), "worker failed: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

fn classic_encode_byte(b: u8) -> u8 {
    (!b ^ 0xA3) & 0xFF
}

fn make_classic_v2(user: &str, host: &str, pw: &str, skip: &[u8]) -> String {
    let combined = format!("{user}{host}{pw}");
    let bytes = combined.as_bytes();
    let mut raw = Vec::new();
    raw.push(classic_encode_byte(0xFF));
    raw.push(classic_encode_byte(0x00));
    raw.push(classic_encode_byte(bytes.len() as u8));
    raw.push(classic_encode_byte(skip.len() as u8));
    for &b in skip {
        raw.push(classic_encode_byte(b));
    }
    for &b in bytes {
        raw.push(classic_encode_byte(b));
    }
    raw.push(classic_encode_byte(0xEE));
    hex::encode_upper(raw)
}

fn make_classic_legacy(user: &str, host: &str, pw: &str, skip: &[u8]) -> String {
    let combined = format!("{user}{host}{pw}");
    let bytes = combined.as_bytes();
    let mut raw = Vec::new();
    raw.push(classic_encode_byte(bytes.len() as u8));
    raw.push(classic_encode_byte(skip.len() as u8));
    for &b in skip {
        raw.push(classic_encode_byte(b));
    }
    for &b in bytes {
        raw.push(classic_encode_byte(b));
    }
    hex::encode_upper(raw)
}

fn derive_key(master: &str, salt: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(master.as_bytes());
    h.finalize().into()
}

fn compute_mac(key: &[u8; 32], ciphertext: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(key);
    h.update(ciphertext);
    h.finalize().into()
}

fn make_master_verifier(master: &str, salt: [u8; 32], dummy: [u8; 32]) -> String {
    let key = derive_key(master, &salt);
    let mut block = dummy;
    let iv = [0u8; 16];
    cbc::Encryptor::<Aes256>::new(GenericArray::from_slice(&key), (&iv).into())
        .encrypt_padded_mut::<NoPadding>(&mut block, 32)
        .unwrap();
    let mac = compute_mac(&key, &block);
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&dummy);
    out.extend_from_slice(&mac);
    hex::encode_upper(out)
}

fn make_master_blob(master: &str, salt: [u8; 32], payload: &[u8]) -> String {
    let key = derive_key(master, &salt);
    let mut buf = payload.to_vec();
    let rem = buf.len() % 16;
    if rem != 0 {
        buf.resize(buf.len() + (16 - rem), 0);
    }
    let len = buf.len();
    let iv = [0u8; 16];
    cbc::Encryptor::<Aes256>::new(GenericArray::from_slice(&key), (&iv).into())
        .encrypt_padded_mut::<NoPadding>(&mut buf, len)
        .unwrap();
    let mac = compute_mac(&key, &buf);
    let mut out = Vec::with_capacity(32 + buf.len() + 32);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&mac);
    hex::encode_upper(out)
}

/// Minimal synthetic Windows Registry hive builder for integration tests.
fn build_minimal_ntuser(with_winscp: bool) -> Vec<u8> {
    enum Val {
        Sz(String),
        Dword(u32),
    }
    struct Node {
        name: String,
        values: Vec<(String, Val)>,
        subkeys: Vec<Node>,
    }
    struct Builder {
        cells: Vec<u8>,
    }
    impl Builder {
        fn alloc(&mut self, payload: &[u8]) -> u32 {
            let rel = (0x20 + self.cells.len()) as u32;
            let raw = 4 + payload.len();
            let padded = (raw + 7) & !7;
            self.cells.extend_from_slice(&(-(padded as i32)).to_le_bytes());
            self.cells.extend_from_slice(payload);
            self.cells.resize(self.cells.len() + (padded - raw), 0);
            rel
        }
        fn write_val(&mut self, name: &str, val: &Val) -> u32 {
            let (ty, sz, off) = match val {
                Val::Dword(n) => (4u32, 0x8000_0004u32, *n),
                Val::Sz(s) => {
                    let utf16: Vec<u8> = s
                        .encode_utf16()
                        .chain(std::iter::once(0u16))
                        .flat_map(u16::to_le_bytes)
                        .collect();
                    let d = self.alloc(&utf16);
                    (1u32, utf16.len() as u32, d)
                }
            };
            let nb = name.as_bytes();
            let mut vk = Vec::with_capacity(20 + nb.len());
            vk.extend_from_slice(b"vk");
            vk.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            vk.extend_from_slice(&sz.to_le_bytes());
            vk.extend_from_slice(&off.to_le_bytes());
            vk.extend_from_slice(&ty.to_le_bytes());
            vk.extend_from_slice(&1u16.to_le_bytes());
            vk.extend_from_slice(&0u16.to_le_bytes());
            vk.extend_from_slice(nb);
            self.alloc(&vk)
        }
        fn write_key(&mut self, node: &Node, parent: u32, is_root: bool) -> u32 {
            let nb = node.name.as_bytes();
            let flags: u16 = if is_root { 0x002C } else { 0x0020 };
            let ft: u64 = 134_129_466_000_000_000;
            let mut nk = Vec::with_capacity(76 + nb.len());
            nk.extend_from_slice(b"nk");
            nk.extend_from_slice(&flags.to_le_bytes());
            nk.extend_from_slice(&ft.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&parent.to_le_bytes());
            nk.extend_from_slice(&(node.subkeys.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&(node.values.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            nk.extend_from_slice(&0u16.to_le_bytes());
            nk.extend_from_slice(nb);
            let my_off = self.alloc(&nk);
            let pstart = (my_off as usize - 0x20) + 4;

            let subs: Vec<u32> = node
                .subkeys
                .iter()
                .map(|c| self.write_key(c, my_off, false))
                .collect();
            if !subs.is_empty() {
                let mut li = Vec::with_capacity(4 + subs.len() * 4);
                li.extend_from_slice(b"li");
                li.extend_from_slice(&(subs.len() as u16).to_le_bytes());
                for o in &subs {
                    li.extend_from_slice(&o.to_le_bytes());
                }
                let sub_off = self.alloc(&li);
                self.cells[pstart + 28..pstart + 32].copy_from_slice(&sub_off.to_le_bytes());
            }

            let vals: Vec<u32> = node
                .values
                .iter()
                .map(|(k, v)| self.write_val(k, v))
                .collect();
            if !vals.is_empty() {
                let mut vl = Vec::with_capacity(vals.len() * 4);
                for o in &vals {
                    vl.extend_from_slice(&o.to_le_bytes());
                }
                let val_off = self.alloc(&vl);
                self.cells[pstart + 40..pstart + 44].copy_from_slice(&val_off.to_le_bytes());
            }

            my_off
        }
    }

    let root = if with_winscp {
        let pw = make_classic_v2("reguser", "reg.example.test", "RegSecret#88", &[1, 2]);
        Node {
            name: "ROOT".into(),
            values: vec![],
            subkeys: vec![Node {
                name: "Software".into(),
                values: vec![],
                subkeys: vec![Node {
                    name: "Martin Prikryl".into(),
                    values: vec![],
                    subkeys: vec![Node {
                        name: "WinSCP 2".into(),
                        values: vec![],
                        subkeys: vec![Node {
                            name: "Sessions".into(),
                            values: vec![],
                            subkeys: vec![Node {
                                name: "Team%2FRegistry%20Host".into(),
                                values: vec![
                                    ("HostName".into(), Val::Sz("reg.example.test".into())),
                                    ("PortNumber".into(), Val::Dword(2200)),
                                    ("UserName".into(), Val::Sz("reguser".into())),
                                    ("FSProtocol".into(), Val::Dword(2)),
                                    ("Password".into(), Val::Sz(pw)),
                                ],
                                subkeys: vec![],
                            }],
                        }],
                    }],
                }],
            }],
        }
    } else {
        Node {
            name: "ROOT".into(),
            values: vec![],
            subkeys: vec![Node {
                name: "Software".into(),
                values: vec![],
                subkeys: vec![Node {
                    name: "Microsoft".into(),
                    values: vec![],
                    subkeys: vec![],
                }],
            }],
        }
    };

    let mut b = Builder { cells: Vec::new() };
    let root_off = b.write_key(&root, 0xFFFF_FFFF, true);
    let raw_hbin = 0x20 + b.cells.len();
    let hbin_size = ((raw_hbin + 4095) / 4096) * 4096;
    let free = hbin_size - raw_hbin;

    let mut hbin = Vec::with_capacity(hbin_size);
    hbin.extend_from_slice(b"hbin");
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&(hbin_size as u32).to_le_bytes());
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&134_129_466_000_000_000u64.to_le_bytes());
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&b.cells);
    if free >= 4 {
        hbin.extend_from_slice(&(free as i32).to_le_bytes());
    }
    hbin.resize(hbin_size, 0);

    let mut base = vec![0u8; 4096];
    base[0..4].copy_from_slice(b"regf");
    base[4..8].copy_from_slice(&1u32.to_le_bytes());
    base[8..12].copy_from_slice(&1u32.to_le_bytes());
    base[20..24].copy_from_slice(&1u32.to_le_bytes());
    base[24..28].copy_from_slice(&5u32.to_le_bytes());
    base[32..36].copy_from_slice(&1u32.to_le_bytes());
    base[36..40].copy_from_slice(&(root_off as i32).to_le_bytes());
    base[40..44].copy_from_slice(&(hbin_size as u32).to_le_bytes());
    base[44..48].copy_from_slice(&1u32.to_le_bytes());
    let mut xsum = 0u32;
    for chunk in base[..508].chunks_exact(4) {
        xsum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let checksum = match xsum {
        0 => 1,
        0xFFFF_FFFF => 0xFFFF_FFFE,
        v => v,
    };
    base[508..512].copy_from_slice(&checksum.to_le_bytes());
    base.extend_from_slice(&hbin);
    base
}

#[test]
fn multi_session_utf16le_ini_recovers_classic_legacy_and_plaintext() {
    let dir = tempdir().unwrap();
    let ini_path = dir.path().join("WinSCP.ini");

    let known_v2 = "A35C4F5E4D7E292F392E39243D312C3039723F33312C3D2F2FF6E7";
    let legacy = make_classic_legacy("ftpuser", "ftp.corp.test", "OldFtp99", &[7, 8]);
    let ini_text = format!(
        "[Configuration\\Security]\r\nUseMasterPassword=0\r\n\r\n\
         [Sessions\\Prod%2FSFTP%3A22]\r\nHostName=example.com\r\nPortNumber=22\r\nUserName=user\r\nFSProtocol=2\r\nProxyHost=proxy.corp.test\r\nTunnelHostName=bastion.corp.test\r\nLastUseTimestamp=2026-02-01T08:00:00Z\r\nPassword={known_v2}\r\n\r\n\
         [Sessions\\Archive%20FTP]\r\nHostName=ftp.corp.test\r\nPortNumber=21\r\nUserName=ftpuser\r\nFSProtocol=5\r\nPassword={legacy}\r\n\r\n\
         [Sessions\\Plain%20Session]\r\nHostName=plain.corp.test\r\nUserName=plain\r\nPasswordPlain=Clear%20Value\r\n"
    );
    let mut utf16 = vec![0xFFu8, 0xFEu8];
    for u in ini_text.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&ini_path, utf16).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{}}),
        json!({"type":"input","input_id":"i1","staged_path":ini_path,"metadata":{"source_path":"C:/Users/alice/WinSCP.ini"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "ready");

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);

    assert_eq!(artifacts[0]["artifact"]["type"], "remote.saved_session");
    assert_eq!(artifacts[0]["artifact"]["category"], "remote-access");
    assert_eq!(artifacts[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["session_name"], "Prod/SFTP:22");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["password"], "pass");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["proxy_host"], "proxy.corp.test");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["tunnel_host_name"], "bastion.corp.test");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["decryption_method"], "winscp_classic_obfuscation");
    assert_eq!(artifacts[0]["artifact"]["attributes"]["decryption_authenticated"], false);
    assert_eq!(artifacts[0]["artifact"]["attributes"]["secret_fields"], json!(["password"]));
    assert_eq!(artifacts[0]["artifact"]["timestamp"], "2026-02-01T08:00:00Z");

    assert_eq!(artifacts[1]["artifact"]["attributes"]["session_name"], "Archive FTP");
    assert_eq!(artifacts[1]["artifact"]["attributes"]["fs_protocol"], "FTP");
    assert_eq!(artifacts[1]["artifact"]["attributes"]["password"], "OldFtp99");

    assert_eq!(artifacts[2]["artifact"]["attributes"]["password"], "Clear Value");
    assert_eq!(artifacts[2]["artifact"]["attributes"]["decryption_method"], "plaintext");

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 3);
    assert_eq!(complete["stats"]["recovered"], 3);
}

#[test]
fn master_password_protocol_modes_and_secret_non_reflection() {
    let dir = tempdir().unwrap();
    let ini_path = dir.path().join("WinSCP.ini");
    let master = "SentinelMasterPhrase-9988";
    let wrong = "WrongMasterPhrase-7766";
    let secret = "RecoveredVaultSecret-5544";

    let verifier = make_master_verifier(master, [0x12; 32], [0x34; 32]);
    let enc_pw = make_master_blob(
        master,
        [0x56; 32],
        format!("opsbox.internal{secret}").as_bytes(),
    );
    let ini = format!(
        "[Configuration\\Security]\nUseMasterPassword=1\nMasterPasswordVerifier={verifier}\n\n\
         [Sessions\\Box]\nHostName=box.internal\nUserName=ops\nPassword={enc_pw}\n"
    );
    fs::write(&ini_path, ini).unwrap();

    // 1. Missing master password -> secret_required, no plaintext leaked
    let (frames_missing, stdout_missing, stderr_missing) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"m1","config":{}}),
        json!({"type":"input","input_id":"i1","staged_path":ini_path,"metadata":{"source_path":"WinSCP.ini"}}),
        json!({"type":"finish"}),
    ]);
    let art = frames_missing.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "private");
    assert_eq!(art["artifact"]["attributes"]["decryption_state"], "secret_required");
    assert!(art["artifact"]["attributes"].get("password").is_none());
    assert!(!stdout_missing.contains(secret));
    assert!(!stderr_missing.contains(secret));

    // 2. Wrong master password -> decryption_failed, neither wrong master nor plaintext leaked
    let (frames_wrong, stdout_wrong, stderr_wrong) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"m2","config":{"winscpMasterPassword":wrong}}),
        json!({"type":"input","input_id":"i2","staged_path":ini_path,"metadata":{"source_path":"WinSCP.ini"}}),
        json!({"type":"finish"}),
    ]);
    let art_w = frames_wrong.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art_w["artifact"]["sensitivity"], "private");
    assert_eq!(art_w["artifact"]["attributes"]["decryption_state"], "decryption_failed");
    assert!(art_w["artifact"]["attributes"].get("password").is_none());
    assert!(!stdout_wrong.contains(wrong));
    assert!(!stderr_wrong.contains(wrong));
    assert!(!stdout_wrong.contains(secret));

    // 3. Correct master password -> recovered, authenticated, master password NEVER reflected
    let (frames_ok, stdout_ok, stderr_ok) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"m3","config":{"winscpMasterPassword":master}}),
        json!({"type":"input","input_id":"i3","staged_path":ini_path,"metadata":{"source_path":"WinSCP.ini"}}),
        json!({"type":"finish"}),
    ]);
    let art_ok = frames_ok.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art_ok["artifact"]["sensitivity"], "secret");
    assert_eq!(art_ok["artifact"]["attributes"]["decryption_state"], "recovered");
    assert_eq!(
        art_ok["artifact"]["attributes"]["decryption_method"],
        "winscp_master_password_aes256_cbc"
    );
    assert_eq!(art_ok["artifact"]["attributes"]["decryption_authenticated"], true);
    assert_eq!(art_ok["artifact"]["attributes"]["password"], secret);
    assert_eq!(art_ok["artifact"]["attributes"]["secret_fields"], json!(["password"]));
    assert!(!stdout_ok.contains(master));
    assert!(!stderr_ok.contains(master));
}

#[test]
fn ntuser_without_and_with_winscp_key_via_protocol() {
    let dir = tempdir().unwrap();
    let empty_hive = dir.path().join("NTUSER_EMPTY.DAT");
    let winscp_hive = dir.path().join("NTUSER.DAT");
    fs::write(&empty_hive, build_minimal_ntuser(false)).unwrap();
    fs::write(&winscp_hive, build_minimal_ntuser(true)).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"h1","config":{}}),
        json!({"type":"input","input_id":"empty","staged_path":empty_hive,"metadata":{"source_path":"C:/Users/clean/NTUSER.DAT"}}),
        json!({"type":"input","input_id":"pop","staged_path":winscp_hive,"metadata":{"source_path":"C:/Users/alice/NTUSER.DAT"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!frames.iter().any(|f| f["type"] == "error"));

    let complete_empty = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "empty")
        .unwrap();
    assert_eq!(complete_empty["stats"]["artifacts"], 0);

    let art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "pop")
        .unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "secret");
    assert_eq!(art["artifact"]["attributes"]["session_name"], "Team/Registry Host");
    assert_eq!(art["artifact"]["attributes"]["password"], "RegSecret#88");
    assert_eq!(art["artifact"]["attributes"]["port_number"], 2200);
}

#[cfg(unix)]
#[test]
fn symlink_is_rejected_via_protocol() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().unwrap();
    let real = dir.path().join("real.ini");
    fs::write(&real, "[Sessions\\A]\nHostName=a.example\n").unwrap();
    let link = dir.path().join("WinSCP.ini");
    symlink(&real, &link).unwrap();

    let (frames, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"s1","config":{}}),
        json!({"type":"input","input_id":"sym","staged_path":link,"metadata":{"source_path":"WinSCP.ini"}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "UNSUPPORTED_INPUT"));
}

#[test]
fn invalid_config_does_not_reflect_secrets_and_cancel_stops_processing() {
    let sentinel = "never-reflect-this-secret";
    let (frames, stdout, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"c1","config":{"winscpMasterPassword":format!("{sentinel}\0bad")}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(sentinel));
    assert!(!stderr.contains(sentinel));

    let dir = tempdir().unwrap();
    let ini_path = dir.path().join("WinSCP.ini");
    fs::write(&ini_path, "[Sessions\\A]\nHostName=a.example\n").unwrap();
    let (cancel_frames, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"c2","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"after-cancel","staged_path":ini_path,"metadata":{"source_path":"WinSCP.ini"}}),
        json!({"type":"finish"}),
    ]);
    assert!(cancel_frames.iter().any(|f| f["type"] == "error" && f["code"] == "CANCELLED"));
    let complete = cancel_frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
    assert_eq!(complete["stats"]["artifacts"], 0);
}

#[test]
fn manifest_matches_security_bounds() {
    let manifest: Value = serde_json::from_slice(
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.remote.winscp-recovery");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["remote.saved_session"]));
    assert_eq!(manifest["limits"]["memoryMb"], 256);
    assert_eq!(manifest["limits"]["maxOutputMb"], 16);
}
