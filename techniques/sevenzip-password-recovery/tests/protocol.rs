use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use aes::Aes256;
use aes::cipher::{BlockEncryptMut, KeyIvInit, generic_array::GenericArray};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use lzma_rust::{CountingWriter, LZMA2Options, LZMA2Writer, LZMAWriter};
use martyrdom_sevenzip_password_recovery::{Config, Error, Input, recover};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

// ---------- Independent synthetic 7-Zip (.7z) builder for tests ----------

#[derive(Clone, Copy)]
enum TestCodec {
    Copy,
    Lzma,
    Lzma2,
    Deflate,
    BZip2Unsupported,
}

struct TestFileSpec<'a> {
    name: &'a str,
    data: Option<&'a [u8]>, // None => empty stream (directory or empty file)
    is_empty_file: bool,
    mtime: Option<u64>,
    win_attributes: Option<u32>,
    crc_override: Option<Option<u32>>, // Some(None) => omit CRC; Some(Some(c)) => force CRC
}

struct TestArchiveOptions<'a> {
    codec: TestCodec,
    password: Option<&'a str>,
    kdf_power: u8,
    salt: &'a [u8],
    iv: &'a [u8],
    encrypt_header: bool,
    compress_header_lzma2: bool,
    files: Vec<TestFileSpec<'a>>,
}

fn push_7z_u64(buf: &mut Vec<u8>, v: u64) {
    let mut first = 0u8;
    let mut mask = 0x80u8;
    let mut tail = Vec::new();
    for i in 0..8 {
        if v < (1u64 << (7 * (i + 1))) {
            first |= (v >> (8 * i)) as u8;
            buf.push(first);
            buf.extend_from_slice(&tail);
            return;
        }
        first |= mask;
        mask >>= 1;
        tail.push(((v >> (8 * i)) & 0xFF) as u8);
    }
    buf.push(0xFF);
    buf.extend_from_slice(&tail);
}

fn encode_7zaes_props(power: u8, salt: &[u8], iv: &[u8]) -> Vec<u8> {
    assert!(salt.len() <= 16 && iv.len() <= 16);
    if salt.is_empty() && iv.is_empty() {
        return vec![power & 0x3F];
    }
    let has_salt = !salt.is_empty();
    let has_iv = !iv.is_empty();
    let b0 = (power & 0x3F)
        | if has_salt { 0x80 } else { 0 }
        | if has_iv { 0x40 } else { 0 };
    let salt_nib = if has_salt { (salt.len() - 1) as u8 } else { 0 };
    let iv_nib = if has_iv { (iv.len() - 1) as u8 } else { 0 };
    let b1 = (salt_nib << 4) | (iv_nib & 0x0F);
    let mut out = vec![b0, b1];
    out.extend_from_slice(salt);
    out.extend_from_slice(iv);
    out
}

fn encrypt_7zaes_bytes(plain: &[u8], password: &str, power: u8, salt: &[u8], iv_raw: &[u8]) -> Vec<u8> {
    let mut pw_utf16le = Vec::new();
    for unit in password.encode_utf16() {
        pw_utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let iterations = 1u64 << u32::from(power);
    let mut sha = Sha256::new();
    for counter in 0..iterations {
        if !salt.is_empty() {
            sha.update(salt);
        }
        sha.update(&pw_utf16le);
        sha.update(counter.to_le_bytes());
    }
    let key: [u8; 32] = sha.finalize().into();
    let mut iv = [0u8; 16];
    iv[..iv_raw.len()].copy_from_slice(iv_raw);

    let padded_len = plain.len().div_ceil(16) * 16;
    let mut ct = vec![0u8; padded_len];
    ct[..plain.len()].copy_from_slice(plain);
    let mut enc = cbc::Encryptor::<Aes256>::new((&key).into(), (&iv).into());
    for block in ct.chunks_exact_mut(16) {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    ct
}

fn compress_bytes(codec: TestCodec, plain: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    match codec {
        TestCodec::Copy => (vec![0x00], Vec::new(), plain.to_vec()),
        TestCodec::Lzma => {
            let mut opts = LZMA2Options::with_preset(1);
            opts.dict_size = 64 * 1024;
            let mut out = Vec::new();
            let props_byte = opts.get_props() as u8;
            {
                let mut w =
                    LZMAWriter::new_no_header(CountingWriter::new(&mut out), &opts, false).unwrap();
                w.write_all(plain).unwrap();
                w.finish().unwrap();
            }
            let mut props = vec![props_byte];
            props.extend_from_slice(&opts.dict_size.to_le_bytes());
            (vec![0x03, 0x01, 0x01], props, out)
        }
        TestCodec::Lzma2 => {
            // prop = 8 => (2 | 0) << (4 + 11) = 64 KiB
            let mut opts = LZMA2Options::with_preset(1);
            opts.dict_size = 64 * 1024;
            let mut out = Vec::new();
            {
                let mut w = LZMA2Writer::new(CountingWriter::new(&mut out), &opts);
                w.write_all(plain).unwrap();
                w.finish().unwrap();
            }
            (vec![0x21], vec![8u8], out)
        }
        TestCodec::Deflate => {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(plain).unwrap();
            let out = enc.finish().unwrap();
            (vec![0x04, 0x01, 0x08], Vec::new(), out)
        }
        TestCodec::BZip2Unsupported => (vec![0x04, 0x02, 0x02], Vec::new(), plain.to_vec()),
    }
}

fn push_coder(buf: &mut Vec<u8>, codec_id: &[u8], props: &[u8]) {
    let mut flags = codec_id.len() as u8;
    if !props.is_empty() {
        flags |= 0x20;
    }
    buf.push(flags);
    buf.extend_from_slice(codec_id);
    if !props.is_empty() {
        push_7z_u64(buf, props.len() as u64);
        buf.extend_from_slice(props);
    }
}

fn push_bit_vector(buf: &mut Vec<u8>, bits: &[bool]) {
    let mut byte = 0u8;
    for (i, &bit) in bits.iter().enumerate() {
        if bit {
            byte |= 0x80u8 >> (i % 8);
        }
        if i % 8 == 7 || i + 1 == bits.len() {
            buf.push(byte);
            byte = 0;
        }
    }
}

fn push_digests(buf: &mut Vec<u8>, crcs: &[Option<u32>]) {
    if crcs.iter().all(Option::is_some) {
        buf.push(1);
        for c in crcs {
            buf.extend_from_slice(&c.unwrap().to_le_bytes());
        }
    } else {
        buf.push(0);
        let bits: Vec<bool> = crcs.iter().map(Option::is_some).collect();
        push_bit_vector(buf, &bits);
        for c in crcs.iter().flatten() {
            buf.extend_from_slice(&c.to_le_bytes());
        }
    }
}

fn encode_streams_info_single_folder(
    pack_pos: u64,
    pack_size: u64,
    coders: &[(&[u8], &[u8], u64)], // ordered: [innermost_decompress (idx 0), outermost_aes (idx 1)]
    folder_crc: Option<u32>,
    substreams: &[(u64, Option<u32>)],
) -> Vec<u8> {
    let mut out = Vec::new();
    // kPackInfo
    out.push(0x06);
    push_7z_u64(&mut out, pack_pos);
    push_7z_u64(&mut out, 1);
    out.push(0x09); // kSize
    push_7z_u64(&mut out, pack_size);
    out.push(0x00); // kEnd PackInfo

    // kUnpackInfo
    out.push(0x07);
    out.push(0x0B); // kFolder
    push_7z_u64(&mut out, 1); // num_folders = 1
    out.push(0); // external = 0
    push_7z_u64(&mut out, coders.len() as u64);
    for (id, props, _) in coders {
        push_coder(&mut out, id, props);
    }
    // Bind pairs: outermost (idx k) feeds idx k-1.
    // For 2 coders [compress=0, aes=1]: bind pair (in_index=0, out_index=1).
    // Unbound in_index = 1 (aes reads packed stream), unbound out_index = 0 (compress outputs plaintext).
    for i in 1..coders.len() {
        push_7z_u64(&mut out, (i - 1) as u64); // in_index
        push_7z_u64(&mut out, i as u64); // out_index
    }
    // kCodersUnpackSize
    out.push(0x0C);
    for (_, _, unpack_size) in coders {
        push_7z_u64(&mut out, *unpack_size);
    }
    if let Some(crc) = folder_crc {
        out.push(0x0A); // kCRC
        push_digests(&mut out, &[Some(crc)]);
    }
    out.push(0x00); // kEnd UnpackInfo

    // kSubStreamsInfo (when multiple substreams OR single substream with explicit CRC and no folder CRC)
    if substreams.len() > 1 || (substreams.len() == 1 && folder_crc.is_none()) {
        out.push(0x08);
        if substreams.len() > 1 {
            out.push(0x0D); // kNumUnpackStream
            push_7z_u64(&mut out, substreams.len() as u64);
            out.push(0x09); // kSize (first n-1)
            for &(sz, _) in &substreams[..substreams.len() - 1] {
                push_7z_u64(&mut out, sz);
            }
        }
        let crcs: Vec<Option<u32>> = substreams.iter().map(|&(_, c)| c).collect();
        if crcs.iter().any(Option::is_some) {
            out.push(0x0A); // kCRC
            push_digests(&mut out, &crcs);
        }
        out.push(0x00); // kEnd SubStreamsInfo
    }

    out.push(0x00); // kEnd StreamsInfo
    out
}

fn build_synthetic_7z(opts: &TestArchiveOptions<'_>) -> Vec<u8> {
    // Concatenate non-empty file data into one solid folder.
    let mut folder_plain = Vec::new();
    let mut substreams = Vec::new();
    for f in &opts.files {
        if let Some(data) = f.data {
            folder_plain.extend_from_slice(data);
            let crc = match f.crc_override {
                Some(override_val) => override_val,
                None => Some(crc32fast::hash(data)),
            };
            substreams.push((data.len() as u64, crc));
        }
    }

    let (codec_id, codec_props, compressed) = compress_bytes(opts.codec, &folder_plain);
    let mut coders_storage: Vec<(Vec<u8>, Vec<u8>, u64)> =
        vec![(codec_id, codec_props, folder_plain.len() as u64)];

    let packed_data = if let Some(pw) = opts.password {
        let aes_props = encode_7zaes_props(opts.kdf_power, opts.salt, opts.iv);
        let ct = if opts.kdf_power <= 24 {
            encrypt_7zaes_bytes(&compressed, pw, opts.kdf_power, opts.salt, opts.iv)
        } else {
            // For testing KDF limit rejection (>24), supply dummy 16-byte aligned ciphertext.
            vec![0xAA; compressed.len().div_ceil(16).max(1) * 16]
        };
        coders_storage.push((
            vec![0x06, 0xF1, 0x07, 0x01],
            aes_props,
            compressed.len() as u64,
        ));
        ct
    } else {
        compressed
    };

    let coders_refs: Vec<(&[u8], &[u8], u64)> = coders_storage
        .iter()
        .map(|(id, p, sz)| (id.as_slice(), p.as_slice(), *sz))
        .collect();

    let folder_crc = if substreams.len() == 1 {
        substreams[0].1
    } else {
        Some(crc32fast::hash(&folder_plain))
    };

    // Build plain kHeader bytes.
    let mut header = vec![0x01]; // kHeader
    if !substreams.is_empty() {
        header.push(0x04); // kMainStreamsInfo
        header.extend_from_slice(&encode_streams_info_single_folder(
            0,
            packed_data.len() as u64,
            &coders_refs,
            folder_crc,
            &substreams,
        ));
    }

    // kFilesInfo
    header.push(0x05);
    push_7z_u64(&mut header, opts.files.len() as u64);

    // kEmptyStream / kEmptyFile
    let empty_streams: Vec<bool> = opts.files.iter().map(|f| f.data.is_none()).collect();
    if empty_streams.iter().any(|&b| b) {
        let mut prop = Vec::new();
        push_bit_vector(&mut prop, &empty_streams);
        header.push(0x0E);
        push_7z_u64(&mut header, prop.len() as u64);
        header.extend_from_slice(&prop);

        let empty_files: Vec<bool> = opts
            .files
            .iter()
            .filter(|f| f.data.is_none())
            .map(|f| f.is_empty_file)
            .collect();
        if empty_files.iter().any(|&b| b) {
            let mut ef_prop = Vec::new();
            push_bit_vector(&mut ef_prop, &empty_files);
            header.push(0x0F);
            push_7z_u64(&mut header, ef_prop.len() as u64);
            header.extend_from_slice(&ef_prop);
        }
    }

    // kName
    {
        let mut name_prop = vec![0u8]; // external = 0
        for f in &opts.files {
            for unit in f.name.encode_utf16() {
                name_prop.extend_from_slice(&unit.to_le_bytes());
            }
            name_prop.extend_from_slice(&[0u8, 0u8]);
        }
        header.push(0x11);
        push_7z_u64(&mut header, name_prop.len() as u64);
        header.extend_from_slice(&name_prop);
    }

    // kMTime
    if opts.files.iter().any(|f| f.mtime.is_some()) {
        let mut prop = Vec::new();
        let bits: Vec<bool> = opts.files.iter().map(|f| f.mtime.is_some()).collect();
        prop.push(0); // not all defined
        push_bit_vector(&mut prop, &bits);
        prop.push(0); // external = 0
        for f in &opts.files {
            if let Some(ft) = f.mtime {
                prop.extend_from_slice(&ft.to_le_bytes());
            }
        }
        header.push(0x14);
        push_7z_u64(&mut header, prop.len() as u64);
        header.extend_from_slice(&prop);
    }

    // kWinAttributes
    if opts.files.iter().any(|f| f.win_attributes.is_some()) {
        let mut prop = Vec::new();
        let bits: Vec<bool> = opts
            .files
            .iter()
            .map(|f| f.win_attributes.is_some())
            .collect();
        prop.push(0);
        push_bit_vector(&mut prop, &bits);
        prop.push(0);
        for f in &opts.files {
            if let Some(attr) = f.win_attributes {
                prop.extend_from_slice(&attr.to_le_bytes());
            }
        }
        header.push(0x15);
        push_7z_u64(&mut header, prop.len() as u64);
        header.extend_from_slice(&prop);
    }

    header.push(0x00); // kEnd FilesInfo
    header.push(0x00); // kEnd Header

    let mut body = Vec::new();
    body.extend_from_slice(&packed_data);

    let next_header = if opts.encrypt_header || opts.compress_header_lzma2 {
        let header_crc = crc32fast::hash(&header);
        let (hdr_codec_id, hdr_codec_props, hdr_stage1) = if opts.compress_header_lzma2 {
            compress_bytes(TestCodec::Lzma2, &header)
        } else {
            compress_bytes(TestCodec::Copy, &header)
        };
        let mut hdr_coders: Vec<(Vec<u8>, Vec<u8>, u64)> =
            vec![(hdr_codec_id, hdr_codec_props, header.len() as u64)];
        let hdr_packed = if opts.encrypt_header {
            let pw = opts.password.expect("encrypt_header requires password");
            let aes_props = encode_7zaes_props(opts.kdf_power, opts.salt, opts.iv);
            let ct = if opts.kdf_power <= 24 {
                encrypt_7zaes_bytes(&hdr_stage1, pw, opts.kdf_power, opts.salt, opts.iv)
            } else {
                vec![0xBB; hdr_stage1.len().div_ceil(16).max(1) * 16]
            };
            hdr_coders.push((
                vec![0x06, 0xF1, 0x07, 0x01],
                aes_props,
                hdr_stage1.len() as u64,
            ));
            ct
        } else {
            hdr_stage1
        };

        let hdr_pack_pos = body.len() as u64;
        body.extend_from_slice(&hdr_packed);

        let hdr_coder_refs: Vec<(&[u8], &[u8], u64)> = hdr_coders
            .iter()
            .map(|(id, p, sz)| (id.as_slice(), p.as_slice(), *sz))
            .collect();
        let mut enc_hdr = vec![0x17]; // kEncodedHeader
        enc_hdr.extend_from_slice(&encode_streams_info_single_folder(
            hdr_pack_pos,
            hdr_packed.len() as u64,
            &hdr_coder_refs,
            Some(header_crc),
            &[(header.len() as u64, Some(header_crc))],
        ));
        enc_hdr
    } else {
        header
    };

    let next_header_offset = body.len() as u64;
    let next_header_size = next_header.len() as u64;
    let next_header_crc = crc32fast::hash(&next_header);

    let mut start_header_tail = [0u8; 20];
    start_header_tail[0..8].copy_from_slice(&next_header_offset.to_le_bytes());
    start_header_tail[8..16].copy_from_slice(&next_header_size.to_le_bytes());
    start_header_tail[16..20].copy_from_slice(&next_header_crc.to_le_bytes());
    let start_header_crc = crc32fast::hash(&start_header_tail);

    let mut archive = Vec::with_capacity(32 + body.len() + next_header.len());
    archive.extend_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]); // Magic
    archive.push(0x00); // Major 0
    archive.push(0x04); // Minor 4
    archive.extend_from_slice(&start_header_crc.to_le_bytes());
    archive.extend_from_slice(&start_header_tail);
    archive.extend_from_slice(&body);
    archive.extend_from_slice(&next_header);
    archive
}

fn run_protocol(
    archive_path: &Path,
    config: Value,
    secret_check: Option<&str>,
) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-sevenzip-password-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "test-7z",
            "config": config,
        })
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "sevenz-1",
            "staged_path": archive_path,
            "metadata": {"source_path": "evidence/vault.7z"},
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "exit: {:?}, stderr: {:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    if let Some(secret) = secret_check {
        assert!(!stdout.contains(secret), "secret reflected in stdout");
        assert!(!stderr.contains(secret), "secret reflected in stderr");
    }
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();
    (frames, stderr)
}

// ---------- Tests ----------

#[test]
fn authenticated_7zaes_copy_recovery_and_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let archive_path = dir.path().join("copy.7z");
    let out = dir.path().join("output");
    fs::create_dir(&out).unwrap();

    // 2026-06-15T12:00:00Z = Unix 1781524800
    let mtime = (1_781_524_800u64 + 11_644_473_600u64) * 10_000_000;
    let bytes = build_synthetic_7z(&TestArchiveOptions {
        codec: TestCodec::Copy,
        password: Some("CopySecret!123"),
        kdf_power: 6,
        salt: &[1, 2, 3, 4],
        iv: &[10, 11, 12, 13, 14, 15, 16, 17],
        encrypt_header: false,
        compress_header_lzma2: false,
        files: vec![TestFileSpec {
            name: "folder\\credentials.txt",
            data: Some(b"sensitive 7z copy payload"),
            is_empty_file: false,
            mtime: Some(mtime),
            win_attributes: Some(0x20),
            crc_override: None,
        }],
    });
    fs::write(&archive_path, &bytes).unwrap();

    let (frames, _) = run_protocol(
        &archive_path,
        json!({"password": "CopySecret!123", "outputDirectory": out}),
        Some("CopySecret!123"),
    );

    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames.iter().find(|v| v["type"] == "artifact").unwrap();
    let derived = frames.iter().find(|v| v["type"] == "derived_file").unwrap();
    let complete = frames.last().unwrap();

    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifact["artifact"]["attributes"]["archive_format"],
        "7z"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["encryption"],
        "7z-aes256-sha256"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["authentication"],
        "verified"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["compression_method"],
        "copy"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["header_encrypted"],
        false
    );
    assert_eq!(artifact["artifact"]["attributes"]["kdf_cycles_power"], 6);
    assert_eq!(
        artifact["artifact"]["attributes"]["mtime"],
        "2026-06-15T12:00:00Z"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["member_path"],
        "folder/credentials.txt"
    );
    assert_eq!(derived["relationship"], "decrypted_archive_member");
    let target = Path::new(derived["path"].as_str().unwrap());
    assert_eq!(fs::read(target).unwrap(), b"sensitive 7z copy payload");
    assert_eq!(complete["stats"]["derived_files"], 1);
    assert_eq!(complete["stats"]["bytes_extracted"], 25);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = fs::metadata(target).unwrap().permissions().mode() & 0o777;
        let dir_mode = fs::metadata(target.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o400);
        assert_eq!(dir_mode, 0o700);
    }
}

#[test]
fn authenticated_7zaes_lzma_lzma2_and_deflate_codecs() {
    for (codec, label) in [
        (TestCodec::Lzma, "lzma"),
        (TestCodec::Lzma2, "lzma2"),
        (TestCodec::Deflate, "deflate"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join(format!("{label}.7z"));
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();

        let payload = format!("Forensic {label} payload repeated! ").repeat(64);
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec,
            password: Some("CodecPass99"),
            kdf_power: 5,
            salt: &[9, 8, 7, 6],
            iv: &[0x55; 16],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "docs/report.txt",
                data: Some(payload.as_bytes()),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();

        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "CodecPass99", "outputDirectory": out}),
            Some("CodecPass99"),
        );
        let artifact = frames.iter().find(|v| v["type"] == "artifact").unwrap();
        let derived = frames.iter().find(|v| v["type"] == "derived_file").unwrap();
        assert_eq!(artifact["artifact"]["attributes"]["compression_method"], label);
        assert_eq!(
            fs::read(derived["path"].as_str().unwrap()).unwrap(),
            payload.as_bytes()
        );
    }
}

#[test]
fn authenticated_encrypted_header_solid_archive_with_dirs_and_empty_files() {
    let dir = tempfile::tempdir().unwrap();
    let archive_path = dir.path().join("mhe.7z");
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();

    let payload1 = b"First solid member secret content!";
    let payload2 = b"Second solid member secret content with more bytes 0123456789!";

    let bytes = build_synthetic_7z(&TestArchiveOptions {
        codec: TestCodec::Lzma2,
        password: Some("HeaderSecret#42"),
        kdf_power: 7,
        salt: &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        iv: &[0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18],
        encrypt_header: true,
        compress_header_lzma2: true,
        files: vec![
            TestFileSpec {
                name: "case",
                data: None,
                is_empty_file: false, // directory
                mtime: None,
                win_attributes: Some(0x10),
                crc_override: None,
            },
            TestFileSpec {
                name: "case/empty.txt",
                data: None,
                is_empty_file: true,
                mtime: None,
                win_attributes: Some(0x20),
                crc_override: None,
            },
            TestFileSpec {
                name: "case/first.txt",
                data: Some(payload1),
                is_empty_file: false,
                mtime: None,
                win_attributes: Some(0x20),
                crc_override: None,
            },
            TestFileSpec {
                name: "case/nested/second.bin",
                data: Some(payload2),
                is_empty_file: false,
                mtime: None,
                win_attributes: Some(0x20),
                crc_override: None,
            },
        ],
    });
    fs::write(&archive_path, &bytes).unwrap();

    let (frames, _) = run_protocol(
        &archive_path,
        json!({"password": "HeaderSecret#42", "outputDirectory": out}),
        Some("HeaderSecret#42"),
    );

    let artifacts: Vec<&Value> = frames.iter().filter(|v| v["type"] == "artifact").collect();
    let deriveds: Vec<&Value> = frames
        .iter()
        .filter(|v| v["type"] == "derived_file")
        .collect();
    assert_eq!(artifacts.len(), 2);
    assert_eq!(deriveds.len(), 2);

    assert_eq!(artifacts[0]["artifact"]["attributes"]["header_encrypted"], true);
    assert_eq!(artifacts[0]["artifact"]["attributes"]["member_path"], "case/first.txt");
    assert_eq!(
        fs::read(deriveds[0]["path"].as_str().unwrap()).unwrap(),
        payload1
    );
    assert!(
        deriveds[0]["relative_path"]
            .as_str()
            .unwrap()
            .ends_with("/00000002-first.txt")
    );

    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["member_path"],
        "case/nested/second.bin"
    );
    assert_eq!(
        fs::read(deriveds[1]["path"].as_str().unwrap()).unwrap(),
        payload2
    );
    assert!(
        deriveds[1]["relative_path"]
            .as_str()
            .unwrap()
            .ends_with("/00000003-second.bin")
    );
}

#[test]
fn secret_required_state_only_for_encrypted_and_plain_headers() {
    for encrypt_header in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("locked.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();

        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Lzma2,
            password: Some("SecretNotProvided"),
            kdf_power: 12,
            salt: &[1, 2, 3, 4],
            iv: &[5, 6, 7, 8],
            encrypt_header,
            compress_header_lzma2: true,
            files: vec![TestFileSpec {
                name: "secret.txt",
                data: Some(b"locked data"),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();

        // No password supplied in config.
        let (frames, _) = run_protocol(&archive_path, json!({}), None);
        let artifacts: Vec<&Value> = frames.iter().filter(|v| v["type"] == "artifact").collect();
        let deriveds: Vec<&Value> = frames
            .iter()
            .filter(|v| v["type"] == "derived_file")
            .collect();
        assert_eq!(artifacts.len(), 1);
        assert_eq!(deriveds.len(), 0);
        let attrs = &artifacts[0]["artifact"]["attributes"];
        assert_eq!(artifacts[0]["artifact"]["sensitivity"], "restricted");
        assert_eq!(attrs["decryption_state"], "secret_required");
        assert_eq!(attrs["materialized"], false);
        assert_eq!(attrs["header_encrypted"], encrypt_header);
        assert_eq!(attrs["kdf_cycles_power"], 12);
        if !encrypt_header {
            assert_eq!(attrs["member_count"], 1);
            assert_eq!(attrs["encrypted_folder_count"], 1);
        }
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1);
        assert_eq!(frames.last().unwrap()["stats"]["derived_files"], 0);
    }
}

#[test]
fn wrong_password_and_partial_solid_crc_mismatch_leave_zero_files() {
    // 1. Wrong password on encrypted header -> AUTHENTICATION_FAILED, zero files.
    {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("enc_hdr.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Lzma2,
            password: Some("RightPass"),
            kdf_power: 5,
            salt: &[],
            iv: &[1, 2, 3, 4],
            encrypt_header: true,
            compress_header_lzma2: true,
            files: vec![TestFileSpec {
                name: "a.txt",
                data: Some(b"secret"),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();

        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "WrongPassSecret", "outputDirectory": out}),
            Some("WrongPassSecret"),
        );
        assert!(
            frames
                .iter()
                .any(|v| v["type"] == "error" && v["code"] == "AUTHENTICATION_FAILED")
        );
        assert!(!frames.iter().any(|v| v["type"] == "artifact" || v["type"] == "derived_file"));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    // 2. Wrong password on plain header + Copy -> CRC fails -> AUTHENTICATION_FAILED, zero files.
    {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("plain_copy.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Copy,
            password: Some("RightPass"),
            kdf_power: 5,
            salt: &[],
            iv: &[],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "a.txt",
                data: Some(b"secret data bytes"),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();

        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "WrongPassword123", "outputDirectory": out}),
            Some("WrongPassword123"),
        );
        assert!(
            frames
                .iter()
                .any(|v| v["type"] == "error" && v["code"] == "AUTHENTICATION_FAILED")
        );
        assert!(!frames.iter().any(|v| v["type"] == "derived_file"));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    // 3. Solid archive: file 1 valid CRC, file 2 bad CRC -> cleanup removes file 1 too!
    {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("bad_crc_second.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Copy,
            password: Some("SolidPass"),
            kdf_power: 4,
            salt: &[1, 2],
            iv: &[3, 4],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![
                TestFileSpec {
                    name: "ok.txt",
                    data: Some(b"valid first member"),
                    is_empty_file: false,
                    mtime: None,
                    win_attributes: None,
                    crc_override: None,
                },
                TestFileSpec {
                    name: "tampered.txt",
                    data: Some(b"second member with tampered crc"),
                    is_empty_file: false,
                    mtime: None,
                    win_attributes: None,
                    crc_override: Some(Some(0xDEAD_BEEF)),
                },
            ],
        });
        fs::write(&archive_path, &bytes).unwrap();

        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "SolidPass", "outputDirectory": out}),
            Some("SolidPass"),
        );
        assert!(
            frames
                .iter()
                .any(|v| v["type"] == "error" && v["code"] == "AUTHENTICATION_FAILED")
        );
        assert!(!frames.iter().any(|v| v["type"] == "artifact" || v["type"] == "derived_file"));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    // 4. Missing CRC32 fails closed.
    {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("no_crc.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Copy,
            password: Some("Pass"),
            kdf_power: 4,
            salt: &[],
            iv: &[],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "uncrc.txt",
                data: Some(b"no crc declared"),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: Some(None),
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();

        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "Pass", "outputDirectory": out}),
            Some("Pass"),
        );
        assert!(
            frames
                .iter()
                .any(|v| v["type"] == "error" && v["code"] == "AUTHENTICATION_FAILED")
        );
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }
}

#[test]
fn rejects_zip_bomb_ratio_and_kdf_work_factor_limit() {
    // 1. Zip bomb: 2 MiB of zeros compresses via LZMA2 to < 1 KiB (> 2000:1 ratio > 200:1 cap).
    {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("bomb.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Lzma2,
            password: Some("BombPass"),
            kdf_power: 4,
            salt: &[],
            iv: &[1; 8],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "zeros.bin",
                data: Some(&zeros),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();

        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "BombPass", "outputDirectory": out}),
            Some("BombPass"),
        );
        assert!(
            frames
                .iter()
                .any(|v| v["type"] == "error" && v["code"] == "RECOVERY_LIMIT")
        );
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    // 2. KDF cycles power > 24 DoS cap.
    {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("kdf_dos.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Copy,
            password: Some("Pass"),
            kdf_power: 25,
            salt: &[],
            iv: &[],
            encrypt_header: true,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "x.txt",
                data: Some(b"abc"),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();

        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "Pass", "outputDirectory": out}),
            Some("Pass"),
        );
        assert!(
            frames
                .iter()
                .any(|v| v["type"] == "error" && v["code"] == "RECOVERY_LIMIT")
        );
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }
}

#[test]
fn rejects_path_traversal_symlinks_unsupported_codec_and_header_crc_corruption() {
    // 1. Path traversal member name.
    {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("traversal.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Copy,
            password: Some("Pass"),
            kdf_power: 4,
            salt: &[],
            iv: &[],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "../escape.txt",
                data: Some(b"bad"),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();
        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "Pass", "outputDirectory": out}),
            Some("Pass"),
        );
        assert!(frames.iter().any(|v| v["code"] == "INVALID_INPUT"));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    // 2. Unix symlink member & Windows reparse point member.
    for attr in [0o120777u32 << 16, 0x0000_0400u32] {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("symlink_member.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Copy,
            password: Some("Pass"),
            kdf_power: 4,
            salt: &[],
            iv: &[],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "link.txt",
                data: Some(b"/etc/passwd"),
                is_empty_file: false,
                mtime: None,
                win_attributes: Some(attr),
                crc_override: None,
            }],
        });
        fs::write(&archive_path, &bytes).unwrap();
        let (frames, _) = run_protocol(
            &archive_path,
            json!({"password": "Pass", "outputDirectory": out}),
            Some("Pass"),
        );
        assert!(frames.iter().any(|v| v["code"] == "UNSUPPORTED_ARCHIVE"));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    // 3. Unsupported BZip2 codec + unencrypted archive.
    {
        let dir = tempfile::tempdir().unwrap();
        let bzip_path = dir.path().join("bzip2.7z");
        let clear_path = dir.path().join("clear.7z");
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();

        fs::write(
            &bzip_path,
            build_synthetic_7z(&TestArchiveOptions {
                codec: TestCodec::BZip2Unsupported,
                password: Some("Pass"),
                kdf_power: 4,
                salt: &[],
                iv: &[],
                encrypt_header: false,
                compress_header_lzma2: false,
                files: vec![TestFileSpec {
                    name: "a.txt",
                    data: Some(b"hello"),
                    is_empty_file: false,
                    mtime: None,
                    win_attributes: None,
                    crc_override: None,
                }],
            }),
        )
        .unwrap();
        let (frames, _) = run_protocol(
            &bzip_path,
            json!({"password": "Pass", "outputDirectory": out}),
            Some("Pass"),
        );
        assert!(frames.iter().any(|v| v["code"] == "UNSUPPORTED_ARCHIVE"));

        fs::write(
            &clear_path,
            build_synthetic_7z(&TestArchiveOptions {
                codec: TestCodec::Copy,
                password: None,
                kdf_power: 0,
                salt: &[],
                iv: &[],
                encrypt_header: false,
                compress_header_lzma2: false,
                files: vec![TestFileSpec {
                    name: "plain.txt",
                    data: Some(b"clear"),
                    is_empty_file: false,
                    mtime: None,
                    win_attributes: None,
                    crc_override: None,
                }],
            }),
        )
        .unwrap();
        let (frames, _) = run_protocol(
            &clear_path,
            json!({"password": "Pass", "outputDirectory": out}),
            Some("Pass"),
        );
        assert!(frames.iter().any(|v| v["code"] == "UNSUPPORTED_ARCHIVE"));
    }

    // 4. Tampered StartHeaderCRC and NextHeaderCRC.
    {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let valid = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Copy,
            password: Some("Pass"),
            kdf_power: 4,
            salt: &[],
            iv: &[],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "ok.txt",
                data: Some(b"data"),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });

        // Flip bit in StartHeaderCRC (byte 8)
        let mut bad_start = valid.clone();
        bad_start[8] ^= 0x01;
        let p1 = dir.path().join("bad_start.7z");
        fs::write(&p1, &bad_start).unwrap();
        let (frames, _) = run_protocol(
            &p1,
            json!({"password": "Pass", "outputDirectory": out}),
            Some("Pass"),
        );
        assert!(frames.iter().any(|v| v["code"] == "INVALID_INPUT"));

        // Flip bit in NextHeader last byte (breaks NextHeaderCRC)
        let mut bad_next = valid;
        *bad_next.last_mut().unwrap() ^= 0x01;
        let p2 = dir.path().join("bad_next.7z");
        fs::write(&p2, &bad_next).unwrap();
        let (frames, _) = run_protocol(
            &p2,
            json!({"password": "Pass", "outputDirectory": out}),
            Some("Pass"),
        );
        assert!(frames.iter().any(|v| v["code"] == "INVALID_INPUT"));
    }

    // 5. Symlink staged_path and symlink outputDirectory rejected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let real_archive = dir.path().join("real.7z");
        let link_archive = dir.path().join("link.7z");
        let real_out = dir.path().join("real_out");
        let link_out = dir.path().join("link_out");
        fs::create_dir(&real_out).unwrap();
        let bytes = build_synthetic_7z(&TestArchiveOptions {
            codec: TestCodec::Copy,
            password: Some("Pass"),
            kdf_power: 4,
            salt: &[],
            iv: &[],
            encrypt_header: false,
            compress_header_lzma2: false,
            files: vec![TestFileSpec {
                name: "ok.txt",
                data: Some(b"data"),
                is_empty_file: false,
                mtime: None,
                win_attributes: None,
                crc_override: None,
            }],
        });
        fs::write(&real_archive, &bytes).unwrap();
        symlink(&real_archive, &link_archive).unwrap();
        symlink(&real_out, &link_out).unwrap();

        let (frames1, _) = run_protocol(
            &link_archive,
            json!({"password": "Pass", "outputDirectory": real_out}),
            Some("Pass"),
        );
        assert!(frames1.iter().any(|v| v["code"] == "INVALID_INPUT"));

        let (frames2, _) = run_protocol(
            &real_archive,
            json!({"password": "Pass", "outputDirectory": link_out}),
            Some("Pass"),
        );
        assert!(
            frames2
                .iter()
                .any(|v| v["code"] == "INVALID_OUTPUT_DIRECTORY")
        );
    }
}

#[test]
fn cooperative_cancellation_and_secret_non_reflection() {
    let dir = tempfile::tempdir().unwrap();
    let archive_path = dir.path().join("cancel.7z");
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();

    let secret = "UltraSecretNeverReflectMe_987654";
    let bytes = build_synthetic_7z(&TestArchiveOptions {
        codec: TestCodec::Copy,
        password: Some(secret),
        kdf_power: 14,
        salt: &[1, 2, 3, 4],
        iv: &[5, 6, 7, 8],
        encrypt_header: false,
        compress_header_lzma2: false,
        files: vec![TestFileSpec {
            name: "doc.txt",
            data: Some(b"classified"),
            is_empty_file: false,
            mtime: None,
            win_attributes: None,
            crc_override: None,
        }],
    });
    fs::write(&archive_path, &bytes).unwrap();

    // Direct library cancellation check.
    let cfg = Config::from_json(json!({"password": secret, "outputDirectory": out})).unwrap();
    let input = Input {
        input_id: "cancel-1".into(),
        object_id: None,
        staged_path: archive_path.clone(),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!("evidence/cancel.7z"))]),
    };
    let cancel = Arc::new(AtomicBool::new(true));
    assert_eq!(recover(&input, &cfg, &cancel).err(), Some(Error::Cancelled));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);

    // Invalid config containing the secret must never reflect the secret.
    let (frames, _) = run_protocol(
        &archive_path,
        json!({"password": secret, "outputDirectory": "relative/not-abs"}),
        Some(secret),
    );
    assert!(frames.iter().any(|v| v["code"] == "INVALID_CONFIG"));

    // Protocol-level cancel frame before input.
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-sevenzip-password-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "cancel-run",
            "config": {"password": secret, "outputDirectory": out},
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type": "cancel"})).unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "c-1",
            "staged_path": archive_path,
            "metadata": {"source_path": "evidence/cancel.7z"},
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains(secret));
    let frames: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(frames.iter().any(|v| v["code"] == "CANCELLED"));
    assert!(frames.iter().any(|v| v["type"] == "complete" && v["stats"]["cancelled"] == true));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}

#[test]
fn compressed_unencrypted_header_with_encrypted_data() {
    let dir = tempfile::tempdir().unwrap();
    let archive_path = dir.path().join("lzma2_hdr_enc_data.7z");
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();

    let payload = b"data behind compressed unencrypted header";
    let bytes = build_synthetic_7z(&TestArchiveOptions {
        codec: TestCodec::Lzma2,
        password: Some("DataOnlyPass!"),
        kdf_power: 6,
        salt: &[0xAA, 0xBB],
        iv: &[0xCC, 0xDD, 0xEE, 0xFF],
        encrypt_header: false,
        compress_header_lzma2: true,
        files: vec![TestFileSpec {
            name: "evidence/note.txt",
            data: Some(payload),
            is_empty_file: false,
            mtime: None,
            win_attributes: None,
            crc_override: None,
        }],
    });
    fs::write(&archive_path, &bytes).unwrap();

    // Without password -> secret_required with header_encrypted: false and member_count: 1.
    let (state_frames, _) = run_protocol(&archive_path, json!({}), None);
    let state_art = state_frames.iter().find(|v| v["type"] == "artifact").unwrap();
    assert_eq!(state_art["artifact"]["attributes"]["decryption_state"], "secret_required");
    assert_eq!(state_art["artifact"]["attributes"]["header_encrypted"], false);
    assert_eq!(state_art["artifact"]["attributes"]["member_count"], 1);
    assert!(!state_frames.iter().any(|v| v["type"] == "derived_file"));

    // With password -> extracts cleanly.
    let (frames, _) = run_protocol(
        &archive_path,
        json!({"password": "DataOnlyPass!", "outputDirectory": out}),
        Some("DataOnlyPass!"),
    );
    let art = frames.iter().find(|v| v["type"] == "artifact").unwrap();
    let derived = frames.iter().find(|v| v["type"] == "derived_file").unwrap();
    assert_eq!(art["artifact"]["attributes"]["header_encrypted"], false);
    assert_eq!(fs::read(derived["path"].as_str().unwrap()).unwrap(), payload);
}

#[test]
fn mid_kdf_cooperative_cancellation_stops_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let archive_path = dir.path().join("slow_kdf.7z");
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();

    // kdf_power = 18 (~262K SHA-256 iterations): fast to build, cancelled mid-KDF.
    let bytes = build_synthetic_7z(&TestArchiveOptions {
        codec: TestCodec::Copy,
        password: Some("CancelMe"),
        kdf_power: 18,
        salt: &[1, 2, 3, 4],
        iv: &[5, 6, 7, 8],
        encrypt_header: true,
        compress_header_lzma2: false,
        files: vec![TestFileSpec {
            name: "a.txt",
            data: Some(b"payload"),
            is_empty_file: false,
            mtime: None,
            win_attributes: None,
            crc_override: None,
        }],
    });
    fs::write(&archive_path, &bytes).unwrap();

    let cfg = Config::from_json(json!({"password": "CancelMe", "outputDirectory": out})).unwrap();
    let input = Input {
        input_id: "mid-kdf".into(),
        object_id: None,
        staged_path: archive_path,
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!("evidence/slow.7z"))]),
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bg = cancel.clone();
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(5));
        cancel_bg.store(true, Ordering::Relaxed);
    });
    let res = recover(&input, &cfg, &cancel);
    handle.join().unwrap();
    assert_eq!(res.err(), Some(Error::Cancelled));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}
