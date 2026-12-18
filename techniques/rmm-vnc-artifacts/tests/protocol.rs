use des::{
    Des,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use tempfile::tempdir;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-rmm-vnc-artifacts"))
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

fn vnc_encrypt_bytes(password: &str) -> Vec<u8> {
    let raw_key: [u8; 8] = [23, 82, 107, 6, 35, 78, 88, 7];
    let mut nist_key = [0u8; 8];
    for (d, &s) in nist_key.iter_mut().zip(raw_key.iter()) {
        *d = s.reverse_bits();
    }
    let cipher = Des::new(GenericArray::from_slice(&nist_key));
    let bytes = password.as_bytes();
    let total = if bytes.len() <= 8 { 8 } else { 16 };
    let mut buf = vec![0u8; total];
    let n = bytes.len().min(total);
    buf[..n].copy_from_slice(&bytes[..n]);
    for chunk in buf.chunks_exact_mut(8) {
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
    }
    buf
}

fn vnc_encrypt_hex(password: &str) -> String {
    hex::encode(vnc_encrypt_bytes(password))
}

enum Val {
    Sz(String),
    Dword(u32),
    Binary(Vec<u8>),
}

struct RegNode {
    name: String,
    values: Vec<(String, Val)>,
    subkeys: Vec<RegNode>,
}

fn build_synthetic_hive(root: &RegNode) -> Vec<u8> {
    struct Builder {
        cells: Vec<u8>,
    }
    impl Builder {
        fn alloc(&mut self, payload: &[u8]) -> u32 {
            let rel = (0x20 + self.cells.len()) as u32;
            let raw = 4 + payload.len();
            let padded = (raw + 7) & !7;
            self.cells
                .extend_from_slice(&(-(padded as i32)).to_le_bytes());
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
                Val::Binary(b) => {
                    let d = self.alloc(b);
                    (3u32, b.len() as u32, d)
                }
            };
            let nb = name.as_bytes();
            let mut vk = Vec::with_capacity(20 + nb.len());
            vk.extend_from_slice(b"vk");
            vk.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            vk.extend_from_slice(&sz.to_le_bytes());
            vk.extend_from_slice(&off.to_le_bytes());
            vk.extend_from_slice(&ty.to_le_bytes());
            vk.extend_from_slice(&0x0001u16.to_le_bytes());
            vk.extend_from_slice(&0u16.to_le_bytes());
            vk.extend_from_slice(nb);
            self.alloc(&vk)
        }
        fn write_key(&mut self, node: &RegNode, parent: u32, is_root: bool) -> u32 {
            let nb = node.name.as_bytes();
            let flags: u16 = if is_root { 0x002C } else { 0x0020 };
            let ts: u64 = 134_129_466_000_000_000;
            let mut nk = Vec::with_capacity(76 + nb.len());
            nk.extend_from_slice(b"nk");
            nk.extend_from_slice(&flags.to_le_bytes());
            nk.extend_from_slice(&ts.to_le_bytes());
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
            let my = self.alloc(&nk);
            let start = (my as usize - 0x20) + 4;

            let subs: Vec<u32> = node
                .subkeys
                .iter()
                .map(|c| self.write_key(c, my, false))
                .collect();
            if !subs.is_empty() {
                let mut li = Vec::with_capacity(4 + subs.len() * 4);
                li.extend_from_slice(b"li");
                li.extend_from_slice(&(subs.len() as u16).to_le_bytes());
                for off in &subs {
                    li.extend_from_slice(&off.to_le_bytes());
                }
                let lo = self.alloc(&li);
                self.cells[start + 28..start + 32].copy_from_slice(&lo.to_le_bytes());
            }

            let vals: Vec<u32> = node
                .values
                .iter()
                .map(|(k, v)| self.write_val(k, v))
                .collect();
            if !vals.is_empty() {
                let mut vl = Vec::with_capacity(vals.len() * 4);
                for off in &vals {
                    vl.extend_from_slice(&off.to_le_bytes());
                }
                let vo = self.alloc(&vl);
                self.cells[start + 40..start + 44].copy_from_slice(&vo.to_le_bytes());
            }
            my
        }
    }

    let mut b = Builder { cells: Vec::new() };
    let root_off = b.write_key(root, 0xFFFF_FFFF, true);
    let raw_len = 0x20 + b.cells.len();
    let hbin_size = raw_len.div_ceil(4096) * 4096;
    let free = hbin_size - raw_len;
    let ts: u64 = 134_129_466_000_000_000;

    let mut hbin = Vec::with_capacity(hbin_size);
    hbin.extend_from_slice(b"hbin");
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&(hbin_size as u32).to_le_bytes());
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&ts.to_le_bytes());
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
    base[12..20].copy_from_slice(&ts.to_le_bytes());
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
fn vnc_ini_and_ultravnc_ini_recovery_via_protocol() {
    let dir = tempdir().unwrap();

    // Known-answer VNC DES-ECB vector: "password" -> dbd83cfd727a1458
    let vnc_path = dir.path().join("corp-jump.vnc");
    fs::write(
        &vnc_path,
        "[Connection]\nHost=10.1.2.3:5900\nFriendlyName=Corp Jump\nPassword=dbd83cfd727a1458\n",
    )
    .unwrap();

    // UltraVNC 16-byte (8B+8B) password + 8-byte view-only password
    let uvnc_path = dir.path().join("ultravnc.ini");
    let pw16 = vnc_encrypt_hex("LongUltraSecret");
    let pw_vo = vnc_encrypt_hex("view123");
    fs::write(
        &uvnc_path,
        format!("[ultravnc]\npasswd={pw16}\npasswd2={pw_vo}\n[admin]\nPortNumber=5901\nFileTransferEnabled=1\n"),
    )
    .unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"v1","config":{}}),
        json!({"type":"input","input_id":"vnc1","staged_path":vnc_path,"metadata":{"source_path":"C:/Users/alice/Desktop/corp-jump.vnc"}}),
        json!({"type":"input","input_id":"uvnc1","staged_path":uvnc_path,"metadata":{"source_path":"C:/Program Files/uvnc bvba/UltraVNC/ultravnc.ini"}}),
        json!({"type":"finish"}),
    ]);

    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "ready");
    assert!(!frames.iter().any(|f| f["type"] == "error"));

    let art_vnc = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "vnc1")
        .unwrap();
    assert_eq!(art_vnc["artifact"]["type"], "remote.saved_session");
    assert_eq!(art_vnc["artifact"]["category"], "remote-access");
    assert_eq!(art_vnc["artifact"]["sensitivity"], "secret");
    assert_eq!(art_vnc["artifact"]["attributes"]["client"], "VNC");
    assert_eq!(art_vnc["artifact"]["attributes"]["host_name"], "10.1.2.3");
    assert_eq!(art_vnc["artifact"]["attributes"]["port_number"], 5900);
    assert_eq!(art_vnc["artifact"]["attributes"]["password"], "password");
    assert_eq!(
        art_vnc["artifact"]["attributes"]["secret_fields"],
        json!(["password"])
    );
    assert_eq!(
        art_vnc["artifact"]["attributes"]["decryption_method"],
        "vnc_fixed_des_ecb"
    );
    assert_eq!(
        art_vnc["artifact"]["attributes"]["decryption_authenticated"],
        false
    );

    let art_uvnc = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "uvnc1")
        .unwrap();
    assert_eq!(art_uvnc["artifact"]["sensitivity"], "secret");
    assert_eq!(art_uvnc["artifact"]["attributes"]["client"], "VNC");
    assert_eq!(art_uvnc["artifact"]["attributes"]["application"], "UltraVNC");
    assert_eq!(
        art_uvnc["artifact"]["attributes"]["password"],
        "LongUltraSecret"
    );
    assert_eq!(
        art_uvnc["artifact"]["attributes"]["view_only_password"],
        "view123"
    );
    assert_eq!(
        art_uvnc["artifact"]["attributes"]["secret_fields"],
        json!(["password", "view_only_password"])
    );
    assert_eq!(
        art_uvnc["artifact"]["attributes"]["decryption_method"],
        "vnc_fixed_des_ecb"
    );
    assert_eq!(
        art_uvnc["artifact"]["attributes"]["decryption_authenticated"],
        false
    );
}

#[test]
fn registry_ntuser_and_software_hives_via_protocol() {
    let dir = tempdir().unwrap();

    // 1. Clean NTUSER.DAT with no VNC keys -> completes cleanly with 0 artifacts
    let clean_ntuser = dir.path().join("NTUSER_CLEAN.DAT");
    let clean_tree = RegNode {
        name: "ROOT".into(),
        values: vec![],
        subkeys: vec![RegNode {
            name: "Software".into(),
            values: vec![],
            subkeys: vec![],
        }],
    };
    fs::write(&clean_ntuser, build_synthetic_hive(&clean_tree)).unwrap();

    // 2. Populated NTUSER.DAT with WinVNC3 + TightVNC Viewer History
    let pop_ntuser = dir.path().join("NTUSER.DAT");
    let pop_tree = RegNode {
        name: "ROOT".into(),
        values: vec![],
        subkeys: vec![RegNode {
            name: "Software".into(),
            values: vec![],
            subkeys: vec![
                RegNode {
                    name: "ORL".into(),
                    values: vec![],
                    subkeys: vec![RegNode {
                        name: "WinVNC3".into(),
                        values: vec![
                            (
                                "Password".into(),
                                Val::Binary(vnc_encrypt_bytes("VncUser!")),
                            ),
                            ("PortNumber".into(), Val::Dword(5900)),
                        ],
                        subkeys: vec![],
                    }],
                },
                RegNode {
                    name: "TightVNC".into(),
                    values: vec![],
                    subkeys: vec![RegNode {
                        name: "Viewer".into(),
                        values: vec![],
                        subkeys: vec![RegNode {
                            name: "History".into(),
                            values: vec![("0".into(), Val::Sz("10.9.8.7::5902".into()))],
                            subkeys: vec![],
                        }],
                    }],
                },
            ],
        }],
    };
    fs::write(&pop_ntuser, build_synthetic_hive(&pop_tree)).unwrap();

    // 3. Populated SOFTWARE hive with RealVNC\vncserver
    let software_hive = dir.path().join("SOFTWARE");
    let sw_tree = RegNode {
        name: "ROOT".into(),
        values: vec![],
        subkeys: vec![RegNode {
            name: "RealVNC".into(),
            values: vec![],
            subkeys: vec![RegNode {
                name: "vncserver".into(),
                values: vec![(
                    "Password".into(),
                    Val::Binary(vnc_encrypt_bytes("SrvPass#")),
                )],
                subkeys: vec![],
            }],
        }],
    };
    fs::write(&software_hive, build_synthetic_hive(&sw_tree)).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"reg1","config":{}}),
        json!({"type":"input","input_id":"clean","staged_path":clean_ntuser,"metadata":{"source_path":"C:/Users/clean/NTUSER.DAT"}}),
        json!({"type":"input","input_id":"ntuser","staged_path":pop_ntuser,"metadata":{"source_path":"C:/Users/alice/NTUSER.DAT"}}),
        json!({"type":"input","input_id":"sw","staged_path":software_hive,"metadata":{"source_path":"C:/Windows/System32/config/SOFTWARE"}}),
        json!({"type":"finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!frames.iter().any(|f| f["type"] == "error"));

    let comp_clean = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "clean")
        .unwrap();
    assert_eq!(comp_clean["stats"]["artifacts"], 0);

    let nt_arts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "ntuser")
        .collect();
    assert_eq!(nt_arts.len(), 2);
    assert_eq!(nt_arts[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(nt_arts[0]["artifact"]["attributes"]["password"], "VncUser!");
    assert_eq!(nt_arts[0]["artifact"]["attributes"]["client"], "VNC");
    assert_eq!(
        nt_arts[0]["artifact"]["attributes"]["decryption_method"],
        "vnc_fixed_des_ecb"
    );
    assert_eq!(
        nt_arts[0]["artifact"]["attributes"]["decryption_authenticated"],
        false
    );
    assert_eq!(nt_arts[1]["artifact"]["attributes"]["host_name"], "10.9.8.7");
    assert_eq!(nt_arts[1]["artifact"]["attributes"]["port_number"], 5902);

    let sw_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "sw")
        .unwrap();
    assert_eq!(sw_art["artifact"]["sensitivity"], "secret");
    assert_eq!(sw_art["artifact"]["attributes"]["password"], "SrvPass#");
    assert_eq!(sw_art["artifact"]["attributes"]["application"], "RealVNC");
}

#[test]
fn screenconnect_splashtop_and_meshagent_via_protocol() {
    let dir = tempdir().unwrap();

    let sc_cfg = dir.path().join("user.config");
    fs::write(
        &sc_cfg,
        r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <userSettings>
    <ScreenConnect.ClientServiceSettings>
      <setting name="ClientLaunchParameters" serializeAs="String">
        <value>?e=Access&amp;y=Guest&amp;h=relay.corp.test&amp;p=8041&amp;s=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee&amp;k=BgIAAACk&amp;t=WORKSTATION-01</value>
      </setting>
    </ScreenConnect.ClientServiceSettings>
  </userSettings>
</configuration>"#,
    )
    .unwrap();

    let sc_log = dir.path().join("ScreenConnect.ClientService.log");
    fs::write(
        &sc_log,
        "2026-01-25T11:00:00Z INFO Connected to relay ?h=relay.corp.test&p=8041&s=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n\
         2026-01-25T11:01:00Z INFO Host connected technician=ops@corp.test from 198.51.100.25\n",
    )
    .unwrap();

    let sp_log = dir.path().join("SPLog.txt");
    fs::write(
        &sp_log,
        "[2026-01-25 12:00:00.000] INFO Session started account=admin@msp.test device_id=SP-DEV-1 remote_ip=203.0.113.55\n\
         [2026-01-25 12:02:15.000] INFO FileTransfer download file=\"C:\\Temp\\archive.zip\"\n",
    )
    .unwrap();

    let ma_msh = dir.path().join("meshagent.msh");
    fs::write(
        &ma_msh,
        "MeshName=ProdFleet\nMeshID=0x11223344\nServerID=SRV-1\nMeshServer=wss://mesh.corp.test:443/agent.ashx\nNodeID=NODE-9\n",
    )
    .unwrap();

    let ma_log = dir.path().join("meshagent.log");
    fs::write(
        &ma_log,
        "[2026-01-25 13:00:00 PM] Connecting to wss://mesh.corp.test:443/agent.ashx MeshID=0x11223344 NodeID=NODE-9\n",
    )
    .unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"rmm1","config":{}}),
        json!({"type":"input","input_id":"sc_cfg","staged_path":sc_cfg,"metadata":{"source_path":"C:/ProgramData/ScreenConnect Client (1234abcd)/user.config"}}),
        json!({"type":"input","input_id":"sc_log","staged_path":sc_log,"metadata":{"source_path":"C:/ProgramData/ScreenConnect Client (1234abcd)/ScreenConnect.ClientService.log"}}),
        json!({"type":"input","input_id":"sp_log","staged_path":sp_log,"metadata":{"source_path":"C:/Program Files (x86)/Splashtop/Splashtop Remote/Server/log/SPLog.txt"}}),
        json!({"type":"input","input_id":"ma_msh","staged_path":ma_msh,"metadata":{"source_path":"C:/Program Files/Mesh Agent/meshagent.msh"}}),
        json!({"type":"input","input_id":"ma_log","staged_path":ma_log,"metadata":{"source_path":"C:/Program Files/Mesh Agent/meshagent.log"}}),
        json!({"type":"finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!frames.iter().any(|f| f["type"] == "error"));

    let sc_cfg_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "sc_cfg")
        .unwrap();
    assert_eq!(sc_cfg_art["artifact"]["type"], "remote.saved_session");
    assert_eq!(
        sc_cfg_art["artifact"]["attributes"]["relay_host"],
        "relay.corp.test"
    );
    assert_eq!(sc_cfg_art["artifact"]["attributes"]["relay_port"], 8041);
    assert_eq!(
        sc_cfg_art["artifact"]["attributes"]["instance_id"],
        "1234abcd"
    );

    let sc_log_arts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "sc_log")
        .collect();
    assert_eq!(sc_log_arts.len(), 2);
    assert_eq!(sc_log_arts[0]["artifact"]["type"], "remote.log_event");
    assert_eq!(
        sc_log_arts[1]["artifact"]["attributes"]["technician"],
        "ops@corp.test"
    );

    let sp_arts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "sp_log")
        .collect();
    assert_eq!(sp_arts.len(), 2);
    assert_eq!(sp_arts[0]["artifact"]["type"], "remote.log_event");
    assert_eq!(
        sp_arts[0]["artifact"]["attributes"]["remote_account"],
        "admin@msp.test"
    );
    assert_eq!(
        sp_arts[1]["artifact"]["attributes"]["file_path"],
        r"C:\Temp\archive.zip"
    );

    let ma_msh_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "ma_msh")
        .unwrap();
    assert_eq!(ma_msh_art["artifact"]["type"], "remote.saved_session");
    assert_eq!(
        ma_msh_art["artifact"]["attributes"]["mesh_server"],
        "wss://mesh.corp.test:443/agent.ashx"
    );
    assert_eq!(ma_msh_art["artifact"]["attributes"]["mesh_id"], "0x11223344");
    assert_eq!(ma_msh_art["artifact"]["attributes"]["node_id"], "NODE-9");

    let ma_log_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "ma_log")
        .unwrap();
    assert_eq!(ma_log_art["artifact"]["type"], "remote.log_event");
    assert_eq!(ma_log_art["artifact"]["attributes"]["node_id"], "NODE-9");
}

#[cfg(unix)]
#[test]
fn symlink_is_rejected_via_protocol() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().unwrap();
    let real = dir.path().join("real.vnc");
    fs::write(&real, "[Connection]\nHost=10.0.0.1\n").unwrap();
    let link = dir.path().join("link.vnc");
    symlink(&real, &link).unwrap();

    let (frames, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"sym1","config":{}}),
        json!({"type":"input","input_id":"sym","staged_path":link,"metadata":{"source_path":"link.vnc"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "UNSUPPORTED_INPUT")
    );
}

#[test]
fn secret_non_reflection_and_cancellation() {
    let sentinel = "SecretSentinelNeverReflect-987654";
    let (frames, stdout, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"sec1","config":{"secretKey":sentinel}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(sentinel));
    assert!(!stderr.contains(sentinel));

    // Malformed VNC password blob must not reflect raw secret sentinel in stdout/stderr
    let dir = tempdir().unwrap();
    let bad_vnc = dir.path().join("bad.vnc");
    fs::write(
        &bad_vnc,
        format!("[Connection]\nHost=10.0.0.9\nPassword={sentinel}\n"),
    )
    .unwrap();
    let (bad_frames, bad_stdout, bad_stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"sec2","config":{}}),
        json!({"type":"input","input_id":"bad1","staged_path":bad_vnc,"metadata":{"source_path":"bad.vnc"}}),
        json!({"type":"finish"}),
    ]);
    let art = bad_frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .unwrap();
    assert_eq!(art["artifact"]["sensitivity"], "private");
    assert_eq!(
        art["artifact"]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert!(!bad_stdout.contains(sentinel));
    assert!(!bad_stderr.contains(sentinel));

    // Cancellation stops processing cleanly
    let msh_path = dir.path().join("meshagent.msh");
    fs::write(&msh_path, "MeshName=CancelTest\nMeshID=0xAA\n").unwrap();
    let (cancel_frames, _, _) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"c1","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"after-cancel","staged_path":msh_path,"metadata":{"source_path":"meshagent.msh"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        cancel_frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "CANCELLED")
    );
    let complete = cancel_frames
        .iter()
        .find(|f| f["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
    assert_eq!(complete["stats"]["artifacts"], 0);
}

#[test]
fn protocol_error_handling_and_malformed_inputs() {
    let dir = tempdir().unwrap();

    // 1. Unsupported protocol + input before valid start
    let vnc_path = dir.path().join("sample.vnc");
    fs::write(&vnc_path, "[Connection]\nHost=10.0.0.1\n").unwrap();
    let (frames, _, stderr) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v99","run_id":"p1","config":{}}),
        json!({"type":"input","input_id":"before","staged_path":vnc_path,"metadata":{"source_path":"sample.vnc"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[1]["type"], "error");
    assert_eq!(frames[1]["code"], "INVALID_CONFIG");

    // 2. Malformed NTUSER.DAT (missing regf magic) and malformed user.config XML
    let bad_hive = dir.path().join("NTUSER.DAT");
    fs::write(&bad_hive, b"not a registry hive").unwrap();
    let bad_xml = dir.path().join("user.config");
    fs::write(&bad_xml, b"<configuration><unclosed>").unwrap();
    let (frames2, _, stderr2) = run_worker(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"p2","config":{}}),
        json!({"type":"input","input_id":"bh","staged_path":bad_hive,"metadata":{"source_path":"C:/Users/bob/NTUSER.DAT"}}),
        json!({"type":"input","input_id":"bx","staged_path":bad_xml,"metadata":{"source_path":"C:/ProgramData/ScreenConnect/user.config"}}),
        json!({"type":"finish"}),
    ]);
    assert!(stderr2.is_empty());
    assert!(
        frames2
            .iter()
            .any(|f| f["type"] == "error" && f["input_id"] == "bh" && f["code"] == "MALFORMED_INPUT")
    );
    assert!(
        frames2
            .iter()
            .any(|f| f["type"] == "error" && f["input_id"] == "bx" && f["code"] == "MALFORMED_INPUT")
    );
}

#[test]
fn manifest_matches_expected_contract() {
    let manifest: Value = serde_json::from_slice(
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.remote.rmm-vnc");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"],
        json!(["remote.log_event", "remote.saved_session"])
    );
    assert_eq!(manifest["limits"]["memoryMb"], 256);
    assert_eq!(manifest["limits"]["timeoutSeconds"], 300);
    assert_eq!(manifest["limits"]["maxOutputMb"], 32);
}
