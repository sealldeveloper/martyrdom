use aes::{
    Aes128, Aes256,
    cipher::{BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit, block_padding::Pkcs7, generic_array::GenericArray},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use blowfish::Blowfish;
use martyrdom_db_client_credentials::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig, recover_input,
};
use serde_json::{Value, json};
use sha1::{Digest as _, Sha1};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;

const DBEAVER_KEY: [u8; 16] = [
    0xba, 0xbb, 0x4a, 0x9f, 0x77, 0x4a, 0xb8, 0x53, 0xc9, 0x6c, 0x2d, 0x65, 0x3d, 0xfe, 0x54,
    0x4a,
];

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_martyrdom-db-client-credentials")
}

fn run_protocol(frames: &[Value]) -> (Vec<Value>, String, bool) {
    let mut child = Command::new(bin_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for f in frames {
            let line = serde_json::to_string(f).unwrap();
            writeln!(stdin, "{line}").unwrap();
        }
    }

    let output = child.wait_with_output().expect("wait plugin");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    let parsed: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonl frame"))
        .collect();
    (parsed, stderr, output.status.success())
}

fn cbc_encrypt_pkcs7(key: &[u8], iv: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; plain.len() + 16];
    buf[..plain.len()].copy_from_slice(plain);
    let enc = Aes128CbcEnc::new_from_slices(key, iv).unwrap();
    let ct_len = enc
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plain.len())
        .unwrap()
        .len();
    buf.truncate(ct_len);
    buf
}

fn encrypt_dbeaver(json_text: &str, iv: [u8; 16]) -> Vec<u8> {
    let ct = cbc_encrypt_pkcs7(&DBEAVER_KEY, &iv, json_text.as_bytes());
    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    out
}

fn encrypt_navicat_v12(plain: &str) -> String {
    hex::encode_upper(cbc_encrypt_pkcs7(b"libcckeylibcckey", b"libcciv libcciv ", plain.as_bytes()))
}

fn encrypt_navicat_v11(plain: &str) -> String {
    let digest = Sha1::digest(b"3DC5CA39");
    let cipher: Blowfish = Blowfish::new_from_slice(&digest).unwrap();
    let mut cv = [0xFFu8; 8];
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut cv));

    let bytes = plain.as_bytes();
    let full = bytes.len() / 8;
    let rem = bytes.len() % 8;
    let mut out = Vec::with_capacity(bytes.len());
    for chunk in bytes[..full * 8].chunks_exact(8) {
        let mut blk = [0u8; 8];
        for i in 0..8 {
            blk[i] = chunk[i] ^ cv[i];
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut blk));
        out.extend_from_slice(&blk);
        for i in 0..8 {
            cv[i] ^= blk[i];
        }
    }
    if rem > 0 {
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut cv));
        for i in 0..rem {
            out.push(bytes[full * 8 + i] ^ cv[i]);
        }
    }
    hex::encode_upper(out)
}

fn encrypt_heidisql(plain: &str, shift: u8) -> String {
    let shifted: Vec<u8> = plain.bytes().map(|b| b.wrapping_add(shift)).collect();
    format!("{}{:X}", hex::encode_upper(shifted), shift)
}

fn encrypt_pgadmin(plain: &str, master_password: &str, iv: [u8; 16]) -> String {
    let mut key = [b'}'; 32];
    let b = master_password.as_bytes();
    let take = b.len().min(32);
    key[..take].copy_from_slice(&b[..take]);
    let cipher = Aes256::new_from_slice(&key).unwrap();
    let mut shift_reg = iv;
    let mut out = Vec::with_capacity(16 + plain.len());
    out.extend_from_slice(&iv);
    for chunk in plain.as_bytes().chunks(16) {
        let mut ks = shift_reg;
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut ks));
        let mut ct_chunk = [0u8; 16];
        for i in 0..chunk.len() {
            let c = chunk[i] ^ ks[i];
            out.push(c);
            ct_chunk[i] = c;
        }
        if chunk.len() == 16 {
            shift_reg = ct_chunk;
        }
    }
    BASE64_STANDARD.encode(out)
}

enum RegVal {
    Sz(String),
    Dword(u32),
}

struct KeySpec {
    name: String,
    timestamp_filetime: u64,
    values: Vec<(String, RegVal)>,
    subkeys: Vec<KeySpec>,
}

impl KeySpec {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            timestamp_filetime: 134_129_466_000_000_000,
            values: Vec::new(),
            subkeys: Vec::new(),
        }
    }
}

fn build_synthetic_hive(root: &KeySpec) -> Vec<u8> {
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
        fn write_val(&mut self, name: &str, val: &RegVal) -> u32 {
            let (ty, sz, off) = match val {
                RegVal::Dword(n) => (4u32, 0x8000_0004u32, *n),
                RegVal::Sz(s) => {
                    let utf16: Vec<u8> = s
                        .encode_utf16()
                        .chain(std::iter::once(0u16))
                        .flat_map(u16::to_le_bytes)
                        .collect();
                    let data_off = self.alloc(&utf16);
                    (1u32, utf16.len() as u32, data_off)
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
        fn write_key(&mut self, spec: &KeySpec, parent: u32, is_root: bool) -> u32 {
            let nb = spec.name.as_bytes();
            let flags: u16 = if is_root { 0x002C } else { 0x0020 };
            let mut nk = Vec::with_capacity(76 + nb.len());
            nk.extend_from_slice(b"nk");
            nk.extend_from_slice(&flags.to_le_bytes());
            nk.extend_from_slice(&spec.timestamp_filetime.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&parent.to_le_bytes());
            nk.extend_from_slice(&(spec.subkeys.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&(spec.values.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&[0u8; 20]);
            nk.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            nk.extend_from_slice(&0u16.to_le_bytes());
            nk.extend_from_slice(nb);
            let me = self.alloc(&nk);
            let start = (me as usize - 0x20) + 4;
            let subs: Vec<u32> = spec.subkeys.iter().map(|c| self.write_key(c, me, false)).collect();
            if !subs.is_empty() {
                let mut li = Vec::with_capacity(4 + subs.len() * 4);
                li.extend_from_slice(b"li");
                li.extend_from_slice(&(subs.len() as u16).to_le_bytes());
                for o in &subs {
                    li.extend_from_slice(&o.to_le_bytes());
                }
                let lo = self.alloc(&li);
                self.cells[start + 28..start + 32].copy_from_slice(&lo.to_le_bytes());
            }
            let vals: Vec<u32> = spec.values.iter().map(|(k, v)| self.write_val(k, v)).collect();
            if !vals.is_empty() {
                let mut vl = Vec::with_capacity(vals.len() * 4);
                for o in &vals {
                    vl.extend_from_slice(&o.to_le_bytes());
                }
                let vo = self.alloc(&vl);
                self.cells[start + 40..start + 44].copy_from_slice(&vo.to_le_bytes());
            }
            me
        }
    }
    let mut b = Builder { cells: Vec::new() };
    let root_off = b.write_key(root, 0xFFFF_FFFF, true);
    let raw_hbin = 0x20 + b.cells.len();
    let hbin_sz = raw_hbin.div_ceil(4096) * 4096;
    let free = hbin_sz - raw_hbin;
    let mut hbin = Vec::with_capacity(hbin_sz);
    hbin.extend_from_slice(b"hbin");
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&(hbin_sz as u32).to_le_bytes());
    hbin.extend_from_slice(&[0u8; 8]);
    hbin.extend_from_slice(&root.timestamp_filetime.to_le_bytes());
    hbin.extend_from_slice(&0u32.to_le_bytes());
    hbin.extend_from_slice(&b.cells);
    if free >= 4 {
        hbin.extend_from_slice(&(free as i32).to_le_bytes());
    }
    hbin.resize(hbin_sz, 0);

    let mut base = vec![0u8; 4096];
    base[0..4].copy_from_slice(b"regf");
    base[4..8].copy_from_slice(&1u32.to_le_bytes());
    base[8..12].copy_from_slice(&1u32.to_le_bytes());
    base[12..20].copy_from_slice(&root.timestamp_filetime.to_le_bytes());
    base[20..24].copy_from_slice(&1u32.to_le_bytes());
    base[24..28].copy_from_slice(&5u32.to_le_bytes());
    base[32..36].copy_from_slice(&1u32.to_le_bytes());
    base[36..40].copy_from_slice(&(root_off as i32).to_le_bytes());
    base[40..44].copy_from_slice(&(hbin_sz as u32).to_le_bytes());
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
    let mut hive = Vec::with_capacity(4096 + hbin.len());
    hive.extend_from_slice(&base);
    hive.extend_from_slice(&hbin);
    hive
}

#[test]
fn end_to_end_jsonl_protocol_all_four_clients() {
    let dir = tempdir().unwrap();

    // 1. DBeaver credentials-config.json + data-sources.json
    let dbeaver_dir = dir.path().join("dbeaver");
    std::fs::create_dir_all(&dbeaver_dir).unwrap();
    let creds_path = dbeaver_dir.join("credentials-config.json");
    let ds_path = dbeaver_dir.join("data-sources.json");
    std::fs::write(
        &creds_path,
        encrypt_dbeaver(
            r##"{"mysql-1":{"#connection":{"user":"app_ro","password":"Dbeaver!Proto1"}}}"##,
            [0x19; 16],
        ),
    )
    .unwrap();
    std::fs::write(
        &ds_path,
        r#"{"connections":{"mysql-1":{"provider":"mysql","name":"Orders DB","save-password":true,"configuration":{"host":"orders.corp.test","port":"3306","database":"orders","url":"jdbc:mysql://orders.corp.test:3306/orders"}}}}"#,
    )
    .unwrap();

    // 2. Navicat .ncx (v12 + v11)
    let ncx_path = dir.path().join("connections.ncx");
    let ncx_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
        <Connections Ver="1.2">
          <Connection ConnectionName="NavV12" ConnType="MYSQL" Host="nav12.test" Port="3306" UserName="n12" Password="{}" SavePassword="true"/>
          <Connection ConnectionName="NavV11Fallback" ConnType="PGSQL" Host="nav11.test" Port="5432" UserName="n11" Password="{}" SavePassword="true"/>
        </Connections>"#,
        encrypt_navicat_v12("Nav12Proto!"),
        encrypt_navicat_v11("123456"),
    );
    std::fs::write(&ncx_path, ncx_xml).unwrap();

    // 3. HeidiSQL portable_settings.txt
    let heidi_path = dir.path().join("portable_settings.txt");
    std::fs::write(
        &heidi_path,
        format!(
            "Servers\\StagingDB\\Host<#>1<#>stage.corp.test\n\
             Servers\\StagingDB\\Port<#>3<#>5432\n\
             Servers\\StagingDB\\User<#>1<#>stage_u\n\
             Servers\\StagingDB\\NetType<#>3<#>8\n\
             Servers\\StagingDB\\Password<#>1<#>{}\n",
            encrypt_heidisql("HeidiProto#5", 5)
        ),
    )
    .unwrap();

    // 4. pgAdmin pgadmin4.db with WAL mode
    let pg_path = dir.path().join("pgadmin4.db");
    let mp = "PgProtoMaster!88";
    {
        let conn = rusqlite::Connection::open(&pg_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE user (id INTEGER PRIMARY KEY, username TEXT, email TEXT, masterpass_check TEXT);
             CREATE TABLE server (id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, host TEXT, port INTEGER, maintenance_db TEXT, username TEXT, ssl_mode TEXT, password TEXT, save_password INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO user VALUES (1, 'admin', 'admin@corp.test', ?1)",
            [encrypt_pgadmin("test", mp, [0x44; 16])],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO server VALUES (1, 1, 'Analytics PG', 'pg.corp.test', 5432, 'analytics', 'pg_ro', 'verify-full', ?1, 1)",
            [encrypt_pgadmin("PgWalSecret!9", mp, [0x66; 16])],
        )
        .unwrap();
        // Keep WAL file populated without checkpointing by disabling auto-checkpoint
        conn.execute_batch("PRAGMA wal_autocheckpoint = 0;").unwrap();
        conn.execute(
            "INSERT INTO server VALUES (2, 1, 'NoPass PG', 'pg2.corp.test', 5432, 'postgres', 'readonly', 'prefer', NULL, 0)",
            [],
        )
        .unwrap();
    }

    // 5. Benign NTUSER.DAT -> 0 artifacts
    let mut benign_root = KeySpec::new("ROOT");
    let mut sw = KeySpec::new("Software");
    sw.subkeys.push(KeySpec::new("Microsoft"));
    benign_root.subkeys.push(sw);
    let benign_hive = dir.path().join("NTUSER.DAT");
    std::fs::write(&benign_hive, build_synthetic_hive(&benign_root)).unwrap();

    // 6. Populated NTUSER.DAT with both Navicat and HeidiSQL keys
    let mut reg_nav = KeySpec::new("RegNavSrv");
    reg_nav.values.push(("Host".into(), RegVal::Sz("reg-nav.corp.test".into())));
    reg_nav.values.push(("Port".into(), RegVal::Dword(3306)));
    reg_nav.values.push(("UserName".into(), RegVal::Sz("regnav_u".into())));
    reg_nav.values.push(("Pwd".into(), RegVal::Sz(encrypt_navicat_v12("RegNavPass!2"))));
    let mut reg_nav_servers = KeySpec::new("Servers");
    reg_nav_servers.subkeys.push(reg_nav);
    let mut reg_nav_prod = KeySpec::new("Navicat");
    reg_nav_prod.subkeys.push(reg_nav_servers);
    let mut reg_ps = KeySpec::new("PremiumSoft");
    reg_ps.subkeys.push(reg_nav_prod);

    let mut reg_heidi = KeySpec::new("RegHeidiSrv");
    reg_heidi.values.push(("Host".into(), RegVal::Sz("reg-heidi.corp.test".into())));
    reg_heidi.values.push(("Port".into(), RegVal::Dword(5432)));
    reg_heidi.values.push(("User".into(), RegVal::Sz("regheidi_u".into())));
    reg_heidi.values.push(("NetType".into(), RegVal::Dword(8)));
    reg_heidi.values.push(("Password".into(), RegVal::Sz(encrypt_heidisql("RegHeidiPass!3", 4))));
    let mut reg_heidi_servers = KeySpec::new("Servers");
    reg_heidi_servers.subkeys.push(reg_heidi);
    let mut reg_heidi_app = KeySpec::new("HeidiSQL");
    reg_heidi_app.subkeys.push(reg_heidi_servers);

    let mut reg_sw = KeySpec::new("Software");
    reg_sw.subkeys.push(reg_ps);
    reg_sw.subkeys.push(reg_heidi_app);
    let mut reg_root = KeySpec::new("ROOT");
    reg_root.subkeys.push(reg_sw);
    let populated_hive = dir.path().join("NTUSER_POPULATED.DAT");
    std::fs::write(&populated_hive, build_synthetic_hive(&reg_root)).unwrap();

    let frames = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-e2e-1",
            "config": { "pgadminMasterPassword": mp }
        }),
        json!({
            "type": "input",
            "input_id": "in-dbeaver",
            "staged_path": creds_path,
            "companions": [ds_path],
            "metadata": { "path": "Users/alice/AppData/Roaming/DBeaverData/workspace6/General/.dbeaver/credentials-config.json" }
        }),
        json!({
            "type": "input",
            "input_id": "in-navicat",
            "staged_path": ncx_path,
            "metadata": { "path": "Users/alice/Documents/connections.ncx" }
        }),
        json!({
            "type": "input",
            "input_id": "in-heidisql",
            "staged_path": heidi_path,
            "metadata": { "path": "Users/alice/HeidiSQL/portable_settings.txt" }
        }),
        json!({
            "type": "input",
            "input_id": "in-pgadmin",
            "staged_path": pg_path,
            "metadata": { "path": "Users/alice/AppData/Roaming/pgAdmin/pgadmin4.db" }
        }),
        json!({
            "type": "input",
            "input_id": "in-benign-hive",
            "staged_path": benign_hive,
            "metadata": { "path": "Users/alice/NTUSER.DAT" }
        }),
        json!({
            "type": "input",
            "input_id": "in-populated-hive",
            "staged_path": populated_hive,
            "metadata": { "path": "Users/bob/NTUSER.DAT" }
        }),
        json!({ "type": "finish" }),
    ];

    let (out, stderr, ok) = run_protocol(&frames);
    assert!(ok, "stderr: {stderr}");
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_eq!(out[0]["type"], "ready");

    let artifacts: Vec<&Value> = out.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 8, "expected 8 artifacts total, got: {artifacts:#?}");

    // Check populated NTUSER.DAT (Navicat + HeidiSQL)
    let hive_arts: Vec<&&Value> = artifacts.iter().filter(|f| f["input_id"] == "in-populated-hive").collect();
    assert_eq!(hive_arts.len(), 2);
    assert!(hive_arts.iter().any(|f| f["artifact"]["attributes"]["client"] == "Navicat"
        && f["artifact"]["attributes"]["password"] == "RegNavPass!2"));
    assert!(hive_arts.iter().any(|f| f["artifact"]["attributes"]["client"] == "HeidiSQL"
        && f["artifact"]["attributes"]["password"] == "RegHeidiPass!3"));

    // Check DBeaver
    let dbeaver = artifacts.iter().find(|f| f["input_id"] == "in-dbeaver").unwrap();
    assert_eq!(dbeaver["artifact"]["type"], "db.saved_connection");
    assert_eq!(dbeaver["artifact"]["category"], "credential-access");
    assert_eq!(dbeaver["artifact"]["sensitivity"], "secret");
    assert_eq!(dbeaver["artifact"]["attributes"]["client"], "DBeaver");
    assert_eq!(dbeaver["artifact"]["attributes"]["password"], "Dbeaver!Proto1");
    assert_eq!(dbeaver["artifact"]["attributes"]["secret_fields"], json!(["password"]));

    // Check Navicat v12 and v11
    let navs: Vec<&&Value> = artifacts.iter().filter(|f| f["input_id"] == "in-navicat").collect();
    assert_eq!(navs.len(), 2);
    assert!(navs.iter().any(|f| f["artifact"]["attributes"]["password"] == "Nav12Proto!"
        && f["artifact"]["attributes"]["decryption_method"] == "navicat_v12_aes128_cbc"));
    assert!(navs.iter().any(|f| f["artifact"]["attributes"]["password"] == "123456"
        && f["artifact"]["attributes"]["decryption_method"] == "navicat_v11_blowfish"));

    // Check HeidiSQL
    let heidi = artifacts.iter().find(|f| f["input_id"] == "in-heidisql").unwrap();
    assert_eq!(heidi["artifact"]["attributes"]["client"], "HeidiSQL");
    assert_eq!(heidi["artifact"]["attributes"]["provider"], "postgresql");
    assert_eq!(heidi["artifact"]["attributes"]["password"], "HeidiProto#5");

    // Check pgAdmin (1 recovered secret + 1 no_password private)
    let pgs: Vec<&&Value> = artifacts.iter().filter(|f| f["input_id"] == "in-pgadmin").collect();
    assert_eq!(pgs.len(), 2);
    let pg_sec = pgs.iter().find(|f| f["artifact"]["attributes"]["name"] == "Analytics PG").unwrap();
    assert_eq!(pg_sec["artifact"]["sensitivity"], "secret");
    assert_eq!(pg_sec["artifact"]["attributes"]["password"], "PgWalSecret!9");
    assert_eq!(pg_sec["artifact"]["attributes"]["ssl_mode"], "verify-full");
    assert_eq!(pg_sec["artifact"]["attributes"]["maintenance_db"], "analytics");
    let pg_priv = pgs.iter().find(|f| f["artifact"]["attributes"]["name"] == "NoPass PG").unwrap();
    assert_eq!(pg_priv["artifact"]["sensitivity"], "private");
    assert_eq!(pg_priv["artifact"]["attributes"]["has_saved_password"], false);
    assert_eq!(pg_priv["artifact"]["attributes"]["decryption_state"], "no_password");

    // Check benign NTUSER.DAT completed cleanly with 0 artifacts and no error
    let benign_complete = out
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-benign-hive")
        .unwrap();
    assert_eq!(benign_complete["stats"]["artifacts"], 0);
    assert_eq!(benign_complete["stats"]["warnings"], 0);
}

#[test]
fn rejects_symlinks_and_dtd_xml() {
    let dir = tempdir().unwrap();

    #[cfg(unix)]
    {
        let real = dir.path().join("real_portable_settings.txt");
        std::fs::write(&real, "Servers\\A\\Host<#>1<#>db.test\n").unwrap();
        let link = dir.path().join("portable_settings.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let input = InputMessage {
            input_id: "sym-1".into(),
            object_id: None,
            staged_path: link,
            companions: vec![],
            metadata: Default::default(),
        };
        let mut sink = CollectingSink::default();
        let err = recover_input(
            &input,
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::UnsupportedInput));
    }

    // DTD / XXE payload in .ncx must be rejected cleanly
    let dtd_ncx = dir.path().join("evil.ncx");
    std::fs::write(
        &dtd_ncx,
        r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Connections Ver="1.2"><Connection ConnectionName="&xxe;" Host="h"/></Connections>"#,
    )
    .unwrap();
    let input = InputMessage {
        input_id: "dtd-1".into(),
        object_id: None,
        staged_path: dtd_ncx,
        companions: vec![],
        metadata: Default::default(),
    };
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed));
}

#[test]
fn secrets_are_never_reflected_on_errors_or_invalid_config() {
    let secret = "ULTRA_SENSITIVE_MASTER_PASSWORD_987654321";
    let dir = tempdir().unwrap();
    let malformed = dir.path().join("pgadmin4.db");
    std::fs::write(&malformed, b"not a sqlite database").unwrap();

    // Case 1: Invalid config alongside secret
    let (out1, err1, ok1) = run_protocol(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r1",
            "config": {
                "pgadminMasterPassword": secret,
                "unknownKey": true
            }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(ok1);
    let dumped1 = serde_json::to_string(&out1).unwrap();
    assert!(!dumped1.contains(secret));
    assert!(!err1.contains(secret));
    assert_eq!(out1[0]["type"], "error");
    assert_eq!(out1[0]["code"], "INVALID_CONFIG");

    // Case 2: Valid start with secret + malformed input
    let (out2, err2, ok2) = run_protocol(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r2",
            "config": { "pgadminMasterPassword": secret }
        }),
        json!({
            "type": "input",
            "input_id": "bad-pg",
            "staged_path": malformed,
            "metadata": { "path": "Users/u/pgadmin4.db" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(ok2);
    let dumped2 = serde_json::to_string(&out2).unwrap();
    assert!(!dumped2.contains(secret));
    assert!(!err2.contains(secret));
    assert!(out2.iter().any(|f| f["type"] == "error" && f["code"] == "MALFORMED_INPUT"));
}

#[test]
fn cancellation_and_protocol_errors_behave_cleanly() {
    let dir = tempdir().unwrap();
    let heidi = dir.path().join("portable_settings.txt");
    std::fs::write(&heidi, "Servers\\S1\\Host<#>1<#>db.test\n").unwrap();

    // Pre-cancelled AtomicBool
    let input = InputMessage {
        input_id: "cancel-1".into(),
        object_id: None,
        staged_path: heidi.clone(),
        companions: vec![],
        metadata: Default::default(),
    };
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    // Protocol error: wrong protocol + input before valid start
    let (out, _, ok) = run_protocol(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v999",
            "run_id": "bad-proto"
        }),
        json!({
            "type": "input",
            "input_id": "early-in",
            "staged_path": PathBuf::from(&heidi)
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(ok);
    assert_eq!(out[0]["type"], "error");
    assert_eq!(out[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(out[1]["type"], "error");
    assert_eq!(out[1]["code"], "INVALID_CONFIG");

    // Protocol cancel frame followed by input
    let (out_c, _, ok_c) = run_protocol(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "cancel-proto"
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "after-cancel",
            "staged_path": heidi
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(ok_c);
    assert!(out_c.iter().any(|f| f["type"] == "error" && f["code"] == "CANCELLED"));
    let complete = out_c.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
}
