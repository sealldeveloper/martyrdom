use base64::{Engine as _, engine::general_purpose};
use martyrdom_encrypted_notes_chat_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::{
        aes_256_cbc_encrypt_nopad, aes_256_cbc_encrypt_pkcs7, aes_ccm_encrypt, aes_gcm_encrypt,
        argon2id_derive, hmac_sha256, hmac_sha512_slices, pbkdf2_sha256, pbkdf2_sha512,
        xchacha20_poly1305_encrypt,
    },
    pst::{CryptMethod, crypt_cyclic, crypt_permute_encode},
    recover_input,
    session::{
        SQLCIPHER4_FAST_PBKDF2_ITER, SQLCIPHER4_HMAC_SALT_MASK, SQLCIPHER4_PAGE_SIZE,
        SQLCIPHER4_RESERVE_LEN, SQLCIPHER4_SALT_LEN,
    },
};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

fn make_input(id: &str, staged: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path: staged,
        companions: Vec::new(),
        metadata,
    }
}

// ---------------------------------------------------------------------------
// Synthetic Standard Notes Protocol 004 & 003 builders
// ---------------------------------------------------------------------------

fn build_standard_notes_004_backup(password: &str, title: &str, body: &str) -> Vec<u8> {
    let identifier = "alice@example.test";
    let pw_nonce = "nonce-forensic-004";
    let mem_bytes: u64 = 1024 * 1024; // 1 MiB for fast synthetic test (within 8 KiB..=256 MiB)
    let ops: u32 = 2;

    let seed = format!("{identifier}:{pw_nonce}");
    let salt_hash = Sha256::digest(seed.as_bytes());
    let derived = argon2id_derive(password.as_bytes(), &salt_hash[..16], mem_bytes, ops, 1, 64)
        .unwrap();
    let mut master_key = [0u8; 32];
    master_key.copy_from_slice(&derived[..32]);

    let item_key_raw = [0x5Au8; 32];
    let item_key_hex = hex::encode(item_key_raw);
    let uuid = "11111111-2222-3333-4444-555555555555";

    let key_nonce = [0x11u8; 24];
    let key_aad_b64 = general_purpose::STANDARD.encode(
        json!({"u": uuid, "v": "004"}).to_string().as_bytes(),
    );
    let enc_key_ct = xchacha20_poly1305_encrypt(
        item_key_hex.as_bytes(),
        &key_nonce,
        &master_key,
        key_aad_b64.as_bytes(),
    );
    let enc_item_key = format!(
        "004:{}:{}:{}",
        hex::encode(key_nonce),
        general_purpose::STANDARD.encode(enc_key_ct),
        key_aad_b64
    );

    let content_nonce = [0x22u8; 24];
    let content_aad_b64 = general_purpose::STANDARD.encode(
        json!({"u": uuid, "v": "004"}).to_string().as_bytes(),
    );
    let note_plain = json!({"title": title, "text": body}).to_string();
    let enc_content_ct = xchacha20_poly1305_encrypt(
        note_plain.as_bytes(),
        &content_nonce,
        &item_key_raw,
        content_aad_b64.as_bytes(),
    );
    let enc_content = format!(
        "004:{}:{}:{}",
        hex::encode(content_nonce),
        general_purpose::STANDARD.encode(enc_content_ct),
        content_aad_b64
    );

    let doc = json!({
        "version": "004",
        "keyParams": {
            "identifier": identifier,
            "pw_nonce": pw_nonce,
            "pw_mem_limit": mem_bytes,
            "pw_ops_limit": ops,
            "version": "004"
        },
        "items": [
            {
                "content_type": "Note",
                "uuid": uuid,
                "content": enc_content,
                "enc_item_key": enc_item_key,
                "created_at": "2024-03-01T10:00:00.000Z",
                "updated_at": "2024-03-02T15:30:00.000Z"
            }
        ]
    });
    serde_json::to_vec_pretty(&doc).unwrap()
}

fn build_standard_notes_003_backup(password: &str, title: &str, body: &str) -> Vec<u8> {
    let pw_salt = "legacy-salt-003";
    let pw_cost = 1000u32;
    let dk = pbkdf2_sha512(password.as_bytes(), pw_salt.as_bytes(), pw_cost, 96).unwrap();
    let mut mk = [0u8; 32];
    let mut ak = [0u8; 32];
    mk.copy_from_slice(&dk[32..64]);
    ak.copy_from_slice(&dk[64..96]);

    let item_ek = [0x33u8; 32];
    let item_ak = [0x44u8; 32];
    let mut item_key_full = [0u8; 64];
    item_key_full[..32].copy_from_slice(&item_ek);
    item_key_full[32..64].copy_from_slice(&item_ak);
    let item_key_hex = hex::encode(item_key_full);

    let uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    // Encrypt enc_item_key (5-part 003)
    let key_iv = [0xA1u8; 16];
    let key_ct = aes_256_cbc_encrypt_pkcs7(&mk, &key_iv, item_key_hex.as_bytes());
    let key_ct_b64 = general_purpose::STANDARD.encode(key_ct);
    let key_iv_hex = hex::encode(key_iv);
    let key_auth_str = format!("003:{uuid}:{key_iv_hex}:{key_ct_b64}");
    let key_hmac = hmac_sha256(&ak, key_auth_str.as_bytes()).unwrap();
    let enc_item_key = format!(
        "003:{}:{}:{}:{}",
        hex::encode(key_hmac),
        uuid,
        key_iv_hex,
        key_ct_b64
    );

    // Encrypt content (4-part with item-level auth_hash to exercise fallback path too)
    let content_iv = [0xB2u8; 16];
    let plain = json!({"title": title, "text": body}).to_string();
    let content_ct = aes_256_cbc_encrypt_pkcs7(&item_ek, &content_iv, plain.as_bytes());
    let content_ct_b64 = general_purpose::STANDARD.encode(content_ct);
    let content_iv_hex = hex::encode(content_iv);
    let content_auth_str = format!("003:{uuid}:{content_iv_hex}:{content_ct_b64}");
    let content_hmac = hmac_sha256(&item_ak, content_auth_str.as_bytes()).unwrap();
    let auth_hash = hex::encode(content_hmac);

    let doc = json!({
        "version": "003",
        "keyParams": {
            "identifier": "bob@example.test",
            "pw_salt": pw_salt,
            "pw_cost": pw_cost,
            "version": "003"
        },
        "items": [
            {
                "content_type": "Note",
                "uuid": uuid,
                "content": content_auth_str,
                "enc_item_key": enc_item_key,
                "auth_hash": auth_hash,
                "created_at": "2023-11-10T08:00:00.000Z",
                "updated_at": "2023-11-11T09:15:00.000Z"
            }
        ]
    });
    serde_json::to_vec_pretty(&doc).unwrap()
}

// ---------------------------------------------------------------------------
// Synthetic Joplin E2EE database.sqlite builder
// ---------------------------------------------------------------------------

fn encode_jed01_sjcl(
    method_code: &str,
    master_key_id: Option<&str>,
    key_material: &[u8],
    plaintext: &[u8],
    mode: &str,
    ks: u32,
    ts: u32,
    iter: u32,
    salt: &[u8],
    iv: &[u8],
) -> String {
    let key_len = (ks / 8) as usize;
    let tag_len = (ts / 8) as usize;
    let derived = pbkdf2_sha256(key_material, salt, iter, key_len).unwrap();
    let ct = match mode {
        "gcm" => aes_gcm_encrypt(&derived, iv, plaintext, b"", tag_len).unwrap(),
        "ccm" => aes_ccm_encrypt(&derived, iv, plaintext, b"", tag_len).unwrap(),
        _ => panic!("unsupported mode"),
    };
    let sjcl = json!({
        "iv": general_purpose::STANDARD.encode(iv),
        "v": 1,
        "iter": iter,
        "ks": ks,
        "ts": ts,
        "mode": mode,
        "adata": "",
        "cipher": "aes",
        "salt": general_purpose::STANDARD.encode(salt),
        "ct": general_purpose::STANDARD.encode(ct),
    })
    .to_string();
    let header = match master_key_id {
        Some(mk_id) => format!("{method_code}{mk_id}"),
        None => method_code.to_owned(),
    };
    format!("JED01{:06x}{}{}", header.len(), header, sjcl)
}

fn build_joplin_e2ee_db(dir: &Path, password: &str, use_wal: bool) -> PathBuf {
    let db_path = dir.join("database.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    if use_wal {
        conn.execute_batch("PRAGMA journal_mode = WAL;").unwrap();
    }
    conn.execute_batch(
        "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE master_keys (
             id TEXT PRIMARY KEY,
             created_time INT,
             updated_time INT,
             encryption_method INT,
             content TEXT,
             has_been_used INT
         );
         CREATE TABLE notes (
             id TEXT PRIMARY KEY,
             parent_id TEXT,
             title TEXT,
             body TEXT,
             created_time INT,
             updated_time INT,
             encryption_cipher_text TEXT,
             encryption_applied INT
         );",
    )
    .unwrap();

    let mk_id = "0123456789abcdef0123456789abcdef";
    let mk_secret = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f";

    // Master key encrypted with JED01 method 1a (AES-256-GCM)
    let mk_env = encode_jed01_sjcl(
        "1a",
        None,
        password.as_bytes(),
        mk_secret.as_bytes(),
        "gcm",
        256,
        128,
        1000,
        b"mk-salt-12345678",
        &[0x12u8; 12],
    );

    // Note 1 encrypted with AES-256-GCM (method 1a)
    let note1_plain = "Incident Timeline\n\nLateral movement observed at 14:22 UTC.\n\nid: note-gcm-01\nparent_id: folder-1\ntype_: 1";
    let note1_env = encode_jed01_sjcl(
        "1a",
        Some(mk_id),
        mk_secret.as_bytes(),
        note1_plain.as_bytes(),
        "gcm",
        256,
        128,
        500,
        b"n1-salt-12345678",
        &[0x34u8; 12],
    );

    // Note 2 encrypted with SJCL AES-128-CCM (method 1b / 16-byte IV + 64-bit tag)
    let note2_plain = "Recovery Checklist\n\nRotate compromised API tokens immediately.\n\nid: note-ccm-02\nparent_id: folder-1\ntype_: 1";
    let note2_env = encode_jed01_sjcl(
        "1b",
        Some(mk_id),
        mk_secret.as_bytes(),
        note2_plain.as_bytes(),
        "ccm",
        128,
        64,
        500,
        b"n2-salt-12345678",
        &[0x56u8; 16],
    );

    conn.execute(
        "INSERT INTO settings (key, value) VALUES ('encryption.activeMasterKeyId', ?1)",
        [mk_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO master_keys (id, created_time, updated_time, encryption_method, content, has_been_used)
         VALUES (?1, 1710000000000, 1710000000000, 5, ?2, 1)",
        [mk_id, &mk_env],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO notes (id, parent_id, title, body, created_time, updated_time, encryption_cipher_text, encryption_applied)
         VALUES ('note-gcm-01', 'folder-1', '', '', 1710000000000, 1710003600000, ?1, 1)",
        [&note1_env],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO notes (id, parent_id, title, body, created_time, updated_time, encryption_cipher_text, encryption_applied)
         VALUES ('note-ccm-02', 'folder-1', '', '', 1710000000000, 1710007200000, ?1, 1)",
        [&note2_env],
    )
    .unwrap();

    db_path
}

// ---------------------------------------------------------------------------
// Synthetic Session Desktop SQLCipher 4 Page-1 builder
// ---------------------------------------------------------------------------

fn build_sqlcipher4_db_page1(raw_key: &[u8; 32]) -> Vec<u8> {
    let salt = [0xABu8; SQLCIPHER4_SALT_LEN];
    let iv = [0xCDu8; 16];

    // Standard SQLCipher 4 Page-1 plaintext (bytes 16..4016 of SQLite page 1):
    // bytes 0..84 correspond to SQLite header bytes 16..100.
    let ct_len = SQLCIPHER4_PAGE_SIZE - SQLCIPHER4_SALT_LEN - SQLCIPHER4_RESERVE_LEN; // 4000
    let mut plaintext = vec![0u8; ct_len];
    // SQLite header offset 16..24 -> plaintext 0..8
    plaintext[0..2].copy_from_slice(&4096u16.to_be_bytes()); // page size 4096
    plaintext[2] = 1; // write version
    plaintext[3] = 1; // read version
    plaintext[4] = SQLCIPHER4_RESERVE_LEN as u8; // reserve space 80
    plaintext[5] = 64; // max embedded payload fraction
    plaintext[6] = 32; // min embedded payload fraction
    plaintext[7] = 32; // leaf payload fraction

    let ct = aes_256_cbc_encrypt_nopad(raw_key, &iv, &plaintext).unwrap();
    assert_eq!(ct.len(), ct_len);

    let mut hmac_salt = [0u8; SQLCIPHER4_SALT_LEN];
    for i in 0..SQLCIPHER4_SALT_LEN {
        hmac_salt[i] = salt[i] ^ SQLCIPHER4_HMAC_SALT_MASK;
    }
    let hmac_key = pbkdf2_sha512(raw_key, &hmac_salt, SQLCIPHER4_FAST_PBKDF2_ITER, 32).unwrap();
    let page_no_le = 1u32.to_le_bytes();
    let mac = hmac_sha512_slices(&hmac_key, &[&ct, &iv, &page_no_le]).unwrap();

    let mut page = Vec::with_capacity(SQLCIPHER4_PAGE_SIZE);
    page.extend_from_slice(&salt);
    page.extend_from_slice(&ct);
    page.extend_from_slice(&iv);
    page.extend_from_slice(&mac);
    assert_eq!(page.len(), SQLCIPHER4_PAGE_SIZE);
    page
}

// ---------------------------------------------------------------------------
// Synthetic Unicode Outlook PST builder (None / Permutable / Cyclic)
// ---------------------------------------------------------------------------

fn utf16le_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn build_synthetic_unicode_pst(
    crypt: CryptMethod,
    subject: &str,
    sender_name: &str,
    sender_email: &str,
    recipients: &str,
    body: &str,
    delivery_filetime: u64,
) -> Vec<u8> {
    // Build a Heap-on-Node (HN) Property Context (PC) block:
    // Allocations (1-based HIDs: hid = (idx << 5)):
    //   1 (0x0020): BTHHEADER (8 bytes)
    //   2 (0x0040): BTH leaf records (6 * 8 = 48 bytes)
    //   3 (0x0060): Subject UTF-16LE
    //   4 (0x0080): Sender Name UTF-16LE
    //   5 (0x00A0): Sender Email UTF-16LE
    //   6 (0x00C0): Recipients UTF-16LE
    //   7 (0x00E0): Delivery Time FILETIME (8 bytes)
    //   8 (0x0100): Body UTF-16LE
    let hid = |idx: u32| idx << 5;
    let bth_header: [u8; 8] = {
        let mut b = [0u8; 8];
        b[0] = 0xB5; // bType BTH
        b[1] = 2; // cbKey
        b[2] = 6; // cbEnt
        b[3] = 0; // bIdxLevels (leaf)
        b[4..8].copy_from_slice(&hid(2).to_le_bytes());
        b
    };

    let props: [(u16, u16, u32); 6] = [
        (0x0037, 0x001F, hid(3)),
        (0x0C1A, 0x001F, hid(4)),
        (0x0C1F, 0x001F, hid(5)),
        (0x0E04, 0x001F, hid(6)),
        (0x0E06, 0x0040, hid(7)),
        (0x1000, 0x001F, hid(8)),
    ];
    let mut bth_leaf = Vec::with_capacity(props.len() * 8);
    for (pid, ptype, hnid) in props {
        bth_leaf.extend_from_slice(&pid.to_le_bytes());
        bth_leaf.extend_from_slice(&ptype.to_le_bytes());
        bth_leaf.extend_from_slice(&hnid.to_le_bytes());
    }

    let allocs: Vec<Vec<u8>> = vec![
        bth_header.to_vec(),
        bth_leaf,
        utf16le_bytes(subject),
        utf16le_bytes(sender_name),
        utf16le_bytes(sender_email),
        utf16le_bytes(recipients),
        delivery_filetime.to_le_bytes().to_vec(),
        utf16le_bytes(body),
    ];

    let mut hn_block = vec![0u8; 12]; // HNHDR placeholder
    let mut offsets: Vec<u16> = Vec::with_capacity(allocs.len() + 1);
    for alloc in &allocs {
        offsets.push(hn_block.len() as u16);
        hn_block.extend_from_slice(alloc);
    }
    offsets.push(hn_block.len() as u16);

    let ib_hnpm = hn_block.len() as u16;
    // HNPAGEMAP: cAlloc (u16), cFree (u16), rgibAlloc[cAlloc + 1]
    hn_block.extend_from_slice(&(allocs.len() as u16).to_le_bytes());
    hn_block.extend_from_slice(&0u16.to_le_bytes());
    for off in &offsets {
        hn_block.extend_from_slice(&off.to_le_bytes());
    }

    // Fill HNHDR
    hn_block[0..2].copy_from_slice(&ib_hnpm.to_le_bytes());
    hn_block[2] = 0xEC; // HN_SIGNATURE
    hn_block[3] = 0xBC; // bClientSig = PC
    hn_block[4..8].copy_from_slice(&hid(1).to_le_bytes());

    let data_bid: u64 = 0x0000_0040; // even & bit 1 == 0 => external data block
    let data_cb = hn_block.len() as u16;
    match crypt {
        CryptMethod::None => {}
        CryptMethod::Permutable => crypt_permute_encode(&mut hn_block),
        CryptMethod::Cyclic => crypt_cyclic(&mut hn_block, data_bid as u32),
    }

    // File layout:
    //   0x0000..0x0400: Header (1024 bytes)
    //   0x0400..0x0600: BBT root leaf page (512 bytes)
    //   0x0600..0x0800: NBT root leaf page (512 bytes)
    //   0x0800..      : Encoded PC data block
    let bbt_ib: u64 = 0x0400;
    let nbt_ib: u64 = 0x0600;
    let data_ib: u64 = 0x0800;
    let file_eof: u64 = data_ib + hn_block.len() as u64;

    let mut pst = vec![0u8; file_eof as usize];
    // Header
    pst[0..4].copy_from_slice(b"!BDN");
    pst[8..10].copy_from_slice(b"SM");
    pst[10..12].copy_from_slice(&23u16.to_le_bytes()); // Unicode PST
    pst[184..192].copy_from_slice(&file_eof.to_le_bytes()); // ibFileEof
    pst[216..224].copy_from_slice(&0x0002u64.to_le_bytes()); // brefNBT.bid
    pst[224..232].copy_from_slice(&nbt_ib.to_le_bytes()); // brefNBT.ib
    pst[232..240].copy_from_slice(&0x0001u64.to_le_bytes()); // brefBBT.bid
    pst[240..248].copy_from_slice(&bbt_ib.to_le_bytes()); // brefBBT.ib
    pst[513] = match crypt {
        CryptMethod::None => 0x00,
        CryptMethod::Permutable => 0x01,
        CryptMethod::Cyclic => 0x02,
    };

    // BBT leaf page at 0x0400 (Unicode 24-byte BBTENTRY)
    let bbt_off = bbt_ib as usize;
    pst[bbt_off..bbt_off + 8].copy_from_slice(&data_bid.to_le_bytes());
    pst[bbt_off + 8..bbt_off + 16].copy_from_slice(&data_ib.to_le_bytes());
    pst[bbt_off + 16..bbt_off + 18].copy_from_slice(&data_cb.to_le_bytes());
    pst[bbt_off + 18..bbt_off + 20].copy_from_slice(&2u16.to_le_bytes());
    pst[bbt_off + 488] = 1; // cEnt
    pst[bbt_off + 489] = 20; // cEntMax
    pst[bbt_off + 490] = 24; // cbEnt
    pst[bbt_off + 491] = 0; // cLevel (leaf)
    pst[bbt_off + 496] = 0x80; // ptype BBT
    pst[bbt_off + 497] = 0x80;

    // NBT leaf page at 0x0600 (Unicode 32-byte NBTENTRY)
    let nbt_off = nbt_ib as usize;
    let msg_nid: u64 = 0x0020_0024; // low 5 bits = 0x04 (NID_TYPE_NORMAL_MESSAGE)
    pst[nbt_off..nbt_off + 8].copy_from_slice(&msg_nid.to_le_bytes());
    pst[nbt_off + 8..nbt_off + 16].copy_from_slice(&data_bid.to_le_bytes());
    pst[nbt_off + 16..nbt_off + 24].copy_from_slice(&0u64.to_le_bytes()); // bidSub
    pst[nbt_off + 24..nbt_off + 28].copy_from_slice(&0x0000_0122u32.to_le_bytes()); // nidParent
    pst[nbt_off + 488] = 1; // cEnt
    pst[nbt_off + 489] = 15; // cEntMax
    pst[nbt_off + 490] = 32; // cbEnt
    pst[nbt_off + 491] = 0; // cLevel (leaf)
    pst[nbt_off + 496] = 0x81; // ptype NBT
    pst[nbt_off + 497] = 0x81;

    // Data block at 0x0800
    pst[data_ib as usize..data_ib as usize + hn_block.len()].copy_from_slice(&hn_block);
    pst
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn standard_notes_004_roundtrip_wrong_and_missing_password() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("Standard Notes Backup - 2024.txt");
    let password = "correct-horse-battery-004";
    fs::write(
        &path,
        build_standard_notes_004_backup(
            password,
            "Vault Recovery Codes",
            "Backup key phrase: alpha-bravo-charlie",
        ),
    )
    .unwrap();

    // 1. Missing password -> locked inventory
    let cfg_locked = RecoveryConfig::from_json(&json!({})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("sn004-locked", path.clone(), "/Users/alice/Standard Notes Backup - 2024.txt"),
        &cfg_locked,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 0);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "office.note_entry");
    assert_eq!(art.category, "documents");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["app"], "Standard Notes");
    assert_eq!(art.attributes["decryption_status"], "locked");
    assert_eq!(art.attributes["item_count"], 1);
    assert_eq!(art.attributes["content_type"], "Note");
    assert!(art.attributes["body_text"].is_null());

    // 2. Wrong password -> DecryptionFailed + wrong_password artifact
    let cfg_wrong = RecoveryConfig::from_json(&json!({"notesPassword": "wrong-pass-004"})).unwrap();
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input("sn004-wrong", path.clone(), "/Users/alice/Standard Notes Backup - 2024.txt"),
        &cfg_wrong,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::DecryptionFailed));
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "wrong_password");
    assert!(!err.to_string().contains("wrong-pass-004"));

    // 3. Correct password -> decrypted secret artifact
    let cfg_ok = RecoveryConfig::from_json(&json!({"notesPassword": password})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("sn004-ok", path, "/Users/alice/Standard Notes Backup - 2024.txt"),
        &cfg_ok,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "secret");
    assert_eq!(art.attributes["decryption_status"], "decrypted");
    assert_eq!(art.attributes["protocol_version"], "004");
    assert_eq!(art.attributes["title"], "Vault Recovery Codes");
    assert_eq!(
        art.attributes["body_text"],
        "Backup key phrase: alpha-bravo-charlie"
    );
    assert_eq!(art.attributes["secret_fields"], json!(["body_text"]));
}

#[test]
fn standard_notes_003_roundtrip_wrong_and_missing_password() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("standard-notes-legacy.json");
    let password = "legacy-sn003-password";
    fs::write(
        &path,
        build_standard_notes_003_backup(password, "Legacy Note", "CBC + HMAC verified plaintext"),
    )
    .unwrap();

    // Missing password
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("sn003-locked", path.clone(), "/exports/standard-notes-legacy.json"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "locked");
    assert_eq!(sink.artifacts[0].attributes["protocol_version"], "003");

    // Wrong password
    let cfg_wrong = RecoveryConfig::from_json(&json!({"notesPassword": "bad-003-pw"})).unwrap();
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input("sn003-wrong", path.clone(), "/exports/standard-notes-legacy.json"),
        &cfg_wrong,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::DecryptionFailed));

    // Correct password
    let cfg_ok = RecoveryConfig::from_json(&json!({"notesPassword": password})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("sn003-ok", path, "/exports/standard-notes-legacy.json"),
        &cfg_ok,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "secret");
    assert_eq!(art.attributes["decryption_status"], "decrypted");
    assert_eq!(art.attributes["title"], "Legacy Note");
    assert_eq!(art.attributes["body_text"], "CBC + HMAC verified plaintext");
    assert_eq!(art.attributes["secret_fields"], json!(["body_text"]));
}

#[test]
fn joplin_e2ee_database_gcm_and_ccm_decrypt_and_wrong_password() {
    let dir = TempDir::new().unwrap();
    let password = "joplin-master-passphrase";
    let db_path = build_joplin_e2ee_db(dir.path(), password, true);

    // 1. Missing password -> locked notes
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input(
            "joplin-locked",
            db_path.clone(),
            "/Users/alice/.config/joplin-desktop/database.sqlite",
        ),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.recovered, 0);
    assert!(sink.artifacts.iter().all(|a| {
        a.attributes["app"] == "Joplin E2EE"
            && a.attributes["decryption_status"] == "locked"
            && a.sensitivity == "private"
    }));

    // 2. Wrong password -> DecryptionFailed
    let cfg_wrong = RecoveryConfig::from_json(&json!({"notesPassword": "wrong-joplin-pw"})).unwrap();
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input(
            "joplin-wrong",
            db_path.clone(),
            "/Users/alice/.config/joplin-desktop/database.sqlite",
        ),
        &cfg_wrong,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::DecryptionFailed));
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "wrong_password");

    // 3. Correct password -> decrypts both AES-256-GCM and SJCL AES-128-CCM notes
    let cfg_ok = RecoveryConfig::from_json(&json!({"notesPassword": password})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input(
            "joplin-ok",
            db_path,
            "/Users/alice/.config/joplin-desktop/database.sqlite",
        ),
        &cfg_ok,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.recovered, 2);

    let gcm_note = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["note_id"] == "note-gcm-01")
        .unwrap();
    assert_eq!(gcm_note.sensitivity, "secret");
    assert_eq!(gcm_note.attributes["title"], "Incident Timeline");
    assert_eq!(
        gcm_note.attributes["body_text"],
        "Lateral movement observed at 14:22 UTC."
    );
    assert_eq!(gcm_note.attributes["secret_fields"], json!(["body_text"]));

    let ccm_note = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["note_id"] == "note-ccm-02")
        .unwrap();
    assert_eq!(ccm_note.sensitivity, "secret");
    assert_eq!(ccm_note.attributes["title"], "Recovery Checklist");
    assert_eq!(
        ccm_note.attributes["body_text"],
        "Rotate compromised API tokens immediately."
    );
}

#[test]
fn session_desktop_config_and_sqlcipher4_page1_verification() {
    let dir = TempDir::new().unwrap();
    let session_dir = dir.path().join("Session");
    let sql_dir = session_dir.join("sql");
    fs::create_dir_all(&sql_dir).unwrap();

    let raw_key = [0x77u8; 32];
    let key_hex = hex::encode(raw_key);

    let config_path = session_dir.join("config.json");
    let config_json = json!({
        "key": key_hex,
        "openDevTools": false,
        "theme": "classic-dark",
        "mediaPermissions": true
    });
    fs::write(&config_path, serde_json::to_vec_pretty(&config_json).unwrap()).unwrap();

    let db_path = sql_dir.join("db.sqlite");
    fs::write(&db_path, build_sqlcipher4_db_page1(&raw_key)).unwrap();

    // 1. From config.json with staged sql/db.sqlite -> verified, zero key leak!
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("sess-cfg", config_path.clone(), "/Users/alice/.config/Session/config.json"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "chat.account");
    assert_eq!(art.category, "communications");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["app"], "Session Desktop");
    assert_eq!(art.attributes["decryption_status"], "verified");
    assert_eq!(art.attributes["has_plaintext_key"], true);
    assert_eq!(art.attributes["has_encrypted_key"], false);
    assert_eq!(art.attributes["sqlcipher_verified"], true);
    assert_eq!(art.attributes["open_dev_tools"], false);
    let serialized = serde_json::to_string(art).unwrap();
    assert!(
        !serialized.contains(&key_hex),
        "raw SQLCipher hex key must NEVER appear in emitted artifact"
    );

    // 2. EncryptedKey-only config + ephemeral sessionDbKeyHex override -> verified
    let enc_cfg_path = session_dir.join("config.json");
    fs::write(
        &enc_cfg_path,
        serde_json::to_vec(&json!({
            "encryptedKey": "763130deadbeef",
            "openDevTools": true
        }))
        .unwrap(),
    )
    .unwrap();
    let cfg_with_key = RecoveryConfig::from_json(&json!({"sessionDbKeyHex": key_hex})).unwrap();
    let mut sink = CollectingSink::default();
    recover_input(
        &make_input("sess-override", db_path.clone(), "/Users/alice/.config/Session/sql/db.sqlite"),
        &cfg_with_key,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "verified");
    assert_eq!(sink.artifacts[0].attributes["has_encrypted_key"], true);
    assert_eq!(sink.artifacts[0].attributes["sqlcipher_verified"], true);
    assert!(!serde_json::to_string(&sink.artifacts[0]).unwrap().contains(&key_hex));

    // 3. Wrong key -> wrong_key status, sqlcipher_verified = false
    let wrong_hex = "00".repeat(32);
    let cfg_bad = RecoveryConfig::from_json(&json!({"sessionDbKeyHex": wrong_hex})).unwrap();
    let mut sink = CollectingSink::default();
    recover_input(
        &make_input("sess-wrong", db_path, "/Users/alice/.config/Session/sql/db.sqlite"),
        &cfg_bad,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "wrong_key");
    assert_eq!(sink.artifacts[0].attributes["sqlcipher_verified"], false);
}

#[test]
fn outlook_pst_permutable_and_cyclic_deobfuscation() {
    let dir = TempDir::new().unwrap();
    // 2024-06-15T12:30:45Z
    let ft = 1_718_454_645u64 * 10_000_000 + 116_444_736_000_000_000;

    // 1. Permutable (0x01) Unicode PST
    let perm_path = dir.path().join("archive_perm.pst");
    fs::write(
        &perm_path,
        build_synthetic_unicode_pst(
            CryptMethod::Permutable,
            "Wire Transfer Instructions",
            "Carol Analyst",
            "carol@corp.test",
            "finance@corp.test",
            "Please verify invoice #4091 before disbursement.",
            ft,
        ),
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("pst-perm", perm_path, "/Users/carol/Outlook/archive_perm.pst"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "mail.message");
    assert_eq!(art.category, "communications");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["client"], "Outlook PST/OST");
    assert_eq!(art.attributes["store_format"], "pst_unicode");
    assert_eq!(art.attributes["crypt_method"], "permutable");
    assert_eq!(art.attributes["subject"], "Wire Transfer Instructions");
    assert_eq!(art.attributes["sender_name"], "Carol Analyst");
    assert_eq!(art.attributes["sender_email"], "carol@corp.test");
    assert_eq!(art.attributes["recipients"], "finance@corp.test");
    assert_eq!(
        art.attributes["body_preview"],
        "Please verify invoice #4091 before disbursement."
    );
    assert_eq!(art.timestamp.as_deref(), Some("2024-06-15T12:30:45Z"));

    // 2. Cyclic (0x02) OST
    let cyc_path = dir.path().join("mailbox_cyclic.ost");
    fs::write(
        &cyc_path,
        build_synthetic_unicode_pst(
            CryptMethod::Cyclic,
            "Board Briefing Q4",
            "Dave Director",
            "dave@corp.test",
            "exec@corp.test",
            "Cyclic obfuscated body recovered via exact MS-PST tables.",
            ft,
        ),
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("ost-cyc", cyc_path, "/Users/dave/Outlook/mailbox_cyclic.ost"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.attributes["store_format"], "ost");
    assert_eq!(art.attributes["crypt_method"], "cyclic");
    assert_eq!(art.attributes["subject"], "Board Briefing Q4");
    assert_eq!(art.attributes["sender_name"], "Dave Director");
    assert_eq!(art.attributes["sender_email"], "dave@corp.test");
    assert_eq!(art.attributes["recipients"], "exec@corp.test");
    assert_eq!(
        art.attributes["body_preview"],
        "Cyclic obfuscated body recovered via exact MS-PST tables."
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_handles_cancellation() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real_file = dir.path().join("real.txt");
    fs::write(&real_file, build_standard_notes_004_backup("pw", "t", "b")).unwrap();
    let link_file = dir.path().join("Standard Notes Backup - link.txt");
    symlink(&real_file, &link_file).unwrap();

    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input("symlink", link_file, "/tmp/Standard Notes Backup - link.txt"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::InputLimit));

    // Pre-cancelled flag
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input("cancelled", real_file, "/tmp/Standard Notes Backup - real.txt"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
}

#[test]
fn plugin_v1_jsonl_subprocess_end_to_end() {
    let dir = TempDir::new().unwrap();
    let password = "e2e-shared-notes-password";

    // Stage all 4 formats
    let sn_path = dir.path().join("Standard Notes Backup.txt");
    fs::write(
        &sn_path,
        build_standard_notes_004_backup(password, "E2E SN Note", "Decrypted over plugin/v1"),
    )
    .unwrap();

    let joplin_dir = dir.path().join("joplin-desktop");
    fs::create_dir_all(&joplin_dir).unwrap();
    let joplin_path = build_joplin_e2ee_db(&joplin_dir, password, false);

    let session_dir = dir.path().join("Session");
    let sql_dir = session_dir.join("sql");
    fs::create_dir_all(&sql_dir).unwrap();
    let sess_key = [0x99u8; 32];
    let sess_key_hex = hex::encode(sess_key);
    let sess_cfg_path = session_dir.join("config.json");
    fs::write(
        &sess_cfg_path,
        serde_json::to_vec(&json!({"key": sess_key_hex, "openDevTools": false})).unwrap(),
    )
    .unwrap();
    fs::write(sql_dir.join("db.sqlite"), build_sqlcipher4_db_page1(&sess_key)).unwrap();

    let ft = 1_718_454_645u64 * 10_000_000 + 116_444_736_000_000_000;
    let pst_path = dir.path().join("corp.pst");
    fs::write(
        &pst_path,
        build_synthetic_unicode_pst(
            CryptMethod::Cyclic,
            "E2E PST Subject",
            "Eve",
            "eve@corp.test",
            "team@corp.test",
            "E2E cyclic PST body",
            ft,
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-encrypted-notes-chat-recovery");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let frames = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-e2e-1",
            "config": {
                "notesPassword": password
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-sn",
            "staged_path": sn_path,
            "metadata": { "source_path": "/Users/a/Standard Notes Backup.txt" }
        }),
        json!({
            "type": "input",
            "input_id": "in-joplin",
            "staged_path": joplin_path,
            "metadata": { "source_path": "/Users/a/.config/joplin-desktop/database.sqlite" }
        }),
        json!({
            "type": "input",
            "input_id": "in-session",
            "staged_path": sess_cfg_path,
            "metadata": { "source_path": "/Users/a/.config/Session/config.json" }
        }),
        json!({
            "type": "input",
            "input_id": "in-pst",
            "staged_path": pst_path,
            "metadata": { "source_path": "/Users/a/Mail/corp.pst" }
        }),
        json!({ "type": "finish" }),
    ];

    {
        let stdin = child.stdin.as_mut().unwrap();
        for frame in &frames {
            writeln!(stdin, "{}", serde_json::to_string(frame).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        !stdout.contains(password),
        "passphrase must never appear in stdout frames"
    );
    assert!(
        !stdout.contains(&sess_key_hex),
        "Session SQLCipher key must never appear in stdout frames"
    );

    let parsed: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(parsed[0]["type"], "ready");
    let artifacts: Vec<&Value> = parsed
        .iter()
        .filter(|v| v["type"] == "artifact")
        .collect();
    // 1 Standard Notes + 2 Joplin + 1 Session + 1 PST = 5 artifacts
    assert_eq!(artifacts.len(), 5);

    let completes: Vec<&Value> = parsed
        .iter()
        .filter(|v| v["type"] == "complete")
        .collect();
    assert_eq!(completes.len(), 4);
    assert!(parsed.iter().all(|v| v["type"] != "error"));
}

#[test]
fn standard_notes_004_items_key_and_003_work_factor_limit() {
    let dir = TempDir::new().unwrap();
    let password = "items-key-hierarchy-pw";
    let identifier = "hier@example.test";
    let pw_nonce = "nonce-hier-004";
    let mem_bytes: u64 = 1024 * 1024;
    let ops: u32 = 2;

    let salt_hash = Sha256::digest(format!("{identifier}:{pw_nonce}").as_bytes());
    let derived =
        argon2id_derive(password.as_bytes(), &salt_hash[..16], mem_bytes, ops, 1, 64).unwrap();
    let mut master_key = [0u8; 32];
    master_key.copy_from_slice(&derived[..32]);

    // SN|ItemsKey item encrypted with master_key
    let items_key_uuid = "ik-1111-2222";
    let items_key_raw = [0x66u8; 32];
    let ik_nonce = [0x10u8; 24];
    let ik_aad = general_purpose::STANDARD.encode(b"{\"v\":\"004\"}");
    let ik_plain = json!({"itemsKey": hex::encode(items_key_raw), "version": "004"}).to_string();
    let ik_ct =
        xchacha20_poly1305_encrypt(ik_plain.as_bytes(), &ik_nonce, &master_key, ik_aad.as_bytes());
    let ik_content = format!(
        "004:{}:{}:{}",
        hex::encode(ik_nonce),
        general_purpose::STANDARD.encode(ik_ct),
        ik_aad
    );

    // Note item whose enc_item_key is wrapped with items_key_raw
    let note_uuid = "note-hier-1";
    let note_key = [0x77u8; 32];
    let nk_nonce = [0x11u8; 24];
    let nk_aad = general_purpose::STANDARD.encode(b"{\"u\":\"note-hier-1\",\"v\":\"004\"}");
    let nk_ct = xchacha20_poly1305_encrypt(
        hex::encode(note_key).as_bytes(),
        &nk_nonce,
        &items_key_raw,
        nk_aad.as_bytes(),
    );
    let enc_item_key = format!(
        "004:{}:{}:{}",
        hex::encode(nk_nonce),
        general_purpose::STANDARD.encode(nk_ct),
        nk_aad
    );
    let c_nonce = [0x12u8; 24];
    let c_ct = xchacha20_poly1305_encrypt(
        json!({"title": "Hierarchy Note", "text": "Unwrapped via SN|ItemsKey"})
            .to_string()
            .as_bytes(),
        &c_nonce,
        &note_key,
        nk_aad.as_bytes(),
    );
    let enc_content = format!(
        "004:{}:{}:{}",
        hex::encode(c_nonce),
        general_purpose::STANDARD.encode(c_ct),
        nk_aad
    );

    let doc = json!({
        "version": "004",
        "keyParams": {
            "identifier": identifier,
            "pw_nonce": pw_nonce,
            "pw_mem_limit": mem_bytes,
            "pw_ops_limit": ops,
            "version": "004"
        },
        "items": [
            {
                "content_type": "SN|ItemsKey",
                "uuid": items_key_uuid,
                "content": ik_content
            },
            {
                "content_type": "Note",
                "uuid": note_uuid,
                "items_key_id": items_key_uuid,
                "enc_item_key": enc_item_key,
                "content": enc_content
            }
        ]
    });
    let p = dir.path().join("standard-notes-hier.txt");
    fs::write(&p, serde_json::to_vec(&doc).unwrap()).unwrap();

    let cfg = RecoveryConfig::from_json(&json!({"notesPassword": password})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("sn-hier", p, "/exports/standard-notes-hier.txt"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    assert_eq!(sink.artifacts[0].attributes["title"], "Hierarchy Note");
    assert_eq!(
        sink.artifacts[0].attributes["body_text"],
        "Unwrapped via SN|ItemsKey"
    );

    // Oversized PBKDF2 cost in Standard Notes 003 -> WorkFactorLimit
    let dos_path = dir.path().join("standard-notes-dos.json");
    fs::write(
        &dos_path,
        serde_json::to_vec(&json!({
            "version": "003",
            "keyParams": {
                "pw_salt": "salt",
                "pw_cost": 99999999,
                "version": "003"
            },
            "items": [{
                "content_type": "Note",
                "uuid": "u1",
                "content": "003:u1:00:AA==",
                "enc_item_key": "003:00:u1:00:AA=="
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input("sn-dos", dos_path, "/exports/standard-notes-dos.json"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::WorkFactorLimit));
}

#[test]
fn outlook_pst_body_preview_bounded_to_16kib() {
    let dir = TempDir::new().unwrap();
    let ft = 1_718_454_645u64 * 10_000_000 + 116_444_736_000_000_000;
    let long_body = "A".repeat(20_000);
    let path = dir.path().join("long_body.pst");
    fs::write(
        &path,
        build_synthetic_unicode_pst(
            CryptMethod::Permutable,
            "Long Body Test",
            "Alice",
            "alice@corp.test",
            "bob@corp.test",
            &long_body,
            ft,
        ),
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    recover_input(
        &make_input("pst-long", path, "/mail/long_body.pst"),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let preview = sink.artifacts[0].attributes["body_preview"]
        .as_str()
        .unwrap();
    assert_eq!(preview.len(), 16 * 1024);
}
