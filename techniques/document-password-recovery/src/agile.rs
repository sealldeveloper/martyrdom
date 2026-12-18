//! Strict ECMA-376 Agile OOXML (MS-OFFCRYPTO 2.3.4.10 - 2.3.4.15) decryption
//! with mandatory data-integrity HMAC authentication before exposing plaintext.

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use constant_time_eq::constant_time_eq;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{
    io::{Cursor, Read},
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

const ENCRYPTION_NS: &str = "http://schemas.microsoft.com/office/2006/encryption";
const PASSWORD_KEY_NS: &str = "http://schemas.microsoft.com/office/2006/keyEncryptor/password";

const MAX_ENCRYPTION_INFO_BYTES: usize = 64 * 1024;
const MAX_SPIN_COUNT: u32 = 10_000_000;
const SEGMENT_BYTES: usize = 4096;

const VERIFIER_HASH_INPUT_BLOCK_KEY: [u8; 8] = [0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79];
const VERIFIER_HASH_VALUE_BLOCK_KEY: [u8; 8] = [0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e];
const ENCRYPTED_KEY_VALUE_BLOCK_KEY: [u8; 8] = [0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6];
const HMAC_KEY_BLOCK_KEY: [u8; 8] = [0x5f, 0xb2, 0xad, 0x01, 0x0c, 0xb9, 0xe1, 0xf6];
const HMAC_VALUE_BLOCK_KEY: [u8; 8] = [0xa0, 0x67, 0x7f, 0x02, 0xb2, 0x2c, 0x84, 0x33];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn parse(name: &str) -> Result<Self, &'static str> {
        match name {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA384" => Ok(Self::Sha384),
            "SHA512" => Ok(Self::Sha512),
            _ => Err("unsupported Agile hash algorithm"),
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn hash(self, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Sha1 => {
                let mut h = Sha1::new();
                for p in parts {
                    h.update(p);
                }
                Zeroizing::new(h.finalize().to_vec())
            }
            Self::Sha256 => {
                let mut h = Sha256::new();
                for p in parts {
                    h.update(p);
                }
                Zeroizing::new(h.finalize().to_vec())
            }
            Self::Sha384 => {
                let mut h = Sha384::new();
                for p in parts {
                    h.update(p);
                }
                Zeroizing::new(h.finalize().to_vec())
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                for p in parts {
                    h.update(p);
                }
                Zeroizing::new(h.finalize().to_vec())
            }
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        match self {
            Self::Sha1 => {
                let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key)
                    .map_err(|_| "invalid HMAC key length")?;
                m.update(data);
                Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
            }
            Self::Sha256 => {
                let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key)
                    .map_err(|_| "invalid HMAC key length")?;
                m.update(data);
                Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
            }
            Self::Sha384 => {
                let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key)
                    .map_err(|_| "invalid HMAC key length")?;
                m.update(data);
                Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
            }
            Self::Sha512 => {
                let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key)
                    .map_err(|_| "invalid HMAC key length")?;
                m.update(data);
                Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
            }
        }
    }
}

struct KeyData {
    salt: Vec<u8>,
    key_len: usize,
    hash_alg: HashAlg,
    hash_size: usize,
}

struct DataIntegrity {
    encrypted_hmac_key: Vec<u8>,
    encrypted_hmac_value: Vec<u8>,
}

struct PasswordEncryptor {
    spin_count: u32,
    salt: Vec<u8>,
    key_len: usize,
    hash_alg: HashAlg,
    hash_size: usize,
    encrypted_verifier_hash_input: Vec<u8>,
    encrypted_verifier_hash_value: Vec<u8>,
    encrypted_key_value: Vec<u8>,
}

struct AgileDescriptor {
    key_data: KeyData,
    data_integrity: DataIntegrity,
    password_encryptor: PasswordEncryptor,
}

fn decode_b64_bounded(value: &str, max_decoded: usize) -> Result<Vec<u8>, &'static str> {
    if value.is_empty() || value.len() > max_decoded.saturating_mul(2).saturating_add(8) {
        return Err("invalid base64 parameter in EncryptionInfo");
    }
    let decoded = BASE64
        .decode(value)
        .map_err(|_| "invalid base64 parameter in EncryptionInfo")?;
    if decoded.is_empty() || decoded.len() > max_decoded {
        return Err("out-of-range base64 parameter in EncryptionInfo");
    }
    Ok(decoded)
}

fn attr<'a>(node: roxmltree::Node<'a, 'a>, name: &str) -> Result<&'a str, &'static str> {
    node.attribute(name)
        .ok_or("missing required EncryptionInfo attribute")
}

fn parse_usize_attr(node: roxmltree::Node<'_, '_>, name: &str) -> Result<usize, &'static str> {
    attr(node, name)?
        .parse::<usize>()
        .map_err(|_| "invalid integer attribute in EncryptionInfo")
}

fn parse_aes_key_len(key_bits: usize) -> Result<usize, &'static str> {
    match key_bits {
        128 => Ok(16),
        192 => Ok(24),
        256 => Ok(32),
        _ => Err("unsupported AES key size in EncryptionInfo"),
    }
}

fn parse_descriptor(encryption_info: &[u8]) -> Result<AgileDescriptor, &'static str> {
    if encryption_info.len() < 8 || encryption_info.len() > MAX_ENCRYPTION_INFO_BYTES {
        return Err("unsupported or malformed EncryptionInfo stream");
    }
    let version_major = u16::from_le_bytes([encryption_info[0], encryption_info[1]]);
    let version_minor = u16::from_le_bytes([encryption_info[2], encryption_info[3]]);
    let flags = u32::from_le_bytes([
        encryption_info[4],
        encryption_info[5],
        encryption_info[6],
        encryption_info[7],
    ]);
    if version_major != 4 || version_minor != 4 || flags != 0x0000_0040 {
        return Err("unsupported or unauthenticated document encryption");
    }

    let xml_bytes = &encryption_info[8..];
    let xml = std::str::from_utf8(xml_bytes)
        .map_err(|_| "EncryptionInfo XML is not valid UTF-8")?
        .trim_end_matches('\0');
    let without_decl = if xml.starts_with("<?xml ") {
        xml.split_once("?>")
            .map(|(_, rest)| rest)
            .ok_or("malformed EncryptionInfo XML declaration")?
    } else {
        xml
    };
    if xml.contains("<!") || without_decl.contains("<?") {
        return Err("disallowed XML construct in EncryptionInfo");
    }

    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            ..Default::default()
        },
    )
    .map_err(|_| "malformed EncryptionInfo XML")?;
    let root = doc.root_element();
    if root.tag_name().name() != "encryption" || root.tag_name().namespace() != Some(ENCRYPTION_NS)
    {
        return Err("unexpected EncryptionInfo root element");
    }

    let mut key_data_node = None;
    let mut integrity_node = None;
    let mut encryptors_node = None;
    for child in root.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace() != Some(ENCRYPTION_NS) {
            return Err("unexpected XML namespace in EncryptionInfo");
        }
        match child.tag_name().name() {
            "keyData" => {
                if key_data_node.replace(child).is_some() {
                    return Err("duplicate keyData in EncryptionInfo");
                }
            }
            "dataIntegrity" => {
                if integrity_node.replace(child).is_some() {
                    return Err("duplicate dataIntegrity in EncryptionInfo");
                }
            }
            "keyEncryptors" => {
                if encryptors_node.replace(child).is_some() {
                    return Err("duplicate keyEncryptors in EncryptionInfo");
                }
            }
            _ => return Err("unsupported EncryptionInfo section"),
        }
    }

    let kd = key_data_node.ok_or("missing keyData in EncryptionInfo")?;
    let di = integrity_node.ok_or("unsupported or unauthenticated document encryption")?;
    let kes = encryptors_node.ok_or("missing keyEncryptors in EncryptionInfo")?;

    if attr(kd, "cipherAlgorithm")? != "AES" || attr(kd, "cipherChaining")? != "ChainingModeCBC" {
        return Err("unsupported Agile cipher configuration");
    }
    if parse_usize_attr(kd, "blockSize")? != 16 {
        return Err("unsupported Agile block size");
    }
    let kd_key_len = parse_aes_key_len(parse_usize_attr(kd, "keyBits")?)?;
    let kd_hash_alg = HashAlg::parse(attr(kd, "hashAlgorithm")?)?;
    let kd_hash_size = parse_usize_attr(kd, "hashSize")?;
    if kd_hash_size != kd_hash_alg.digest_len() {
        return Err("inconsistent keyData hashSize");
    }
    let kd_salt_size = parse_usize_attr(kd, "saltSize")?;
    if !(16..=64).contains(&kd_salt_size) {
        return Err("unsupported keyData saltSize");
    }
    let kd_salt = decode_b64_bounded(attr(kd, "saltValue")?, 64)?;
    if kd_salt.len() != kd_salt_size {
        return Err("keyData saltValue length mismatch");
    }

    let encrypted_hmac_key = decode_b64_bounded(attr(di, "encryptedHmacKey")?, 256)?;
    let encrypted_hmac_value = decode_b64_bounded(attr(di, "encryptedHmacValue")?, 256)?;
    if encrypted_hmac_key.len() % 16 != 0
        || encrypted_hmac_key.len() < kd_hash_size
        || encrypted_hmac_value.len() % 16 != 0
        || encrypted_hmac_value.len() < kd_hash_size
    {
        return Err("invalid dataIntegrity ciphertext lengths");
    }

    let mut pw_node = None;
    for ke in kes.children().filter(|n| n.is_element()) {
        if ke.tag_name().namespace() != Some(ENCRYPTION_NS) || ke.tag_name().name() != "keyEncryptor"
        {
            return Err("unexpected element inside keyEncryptors");
        }
        if ke.attribute("uri") == Some(PASSWORD_KEY_NS) {
            let children: Vec<_> = ke.children().filter(|n| n.is_element()).collect();
            if children.len() != 1
                || children[0].tag_name().namespace() != Some(PASSWORD_KEY_NS)
                || children[0].tag_name().name() != "encryptedKey"
            {
                return Err("malformed password keyEncryptor");
            }
            if pw_node.replace(children[0]).is_some() {
                return Err("multiple password keyEncryptors are unsupported");
            }
        }
    }
    let pw = pw_node.ok_or("no password keyEncryptor in EncryptionInfo")?;

    if attr(pw, "cipherAlgorithm")? != "AES" || attr(pw, "cipherChaining")? != "ChainingModeCBC" {
        return Err("unsupported password encryptor cipher");
    }
    if parse_usize_attr(pw, "blockSize")? != 16 {
        return Err("unsupported password encryptor blockSize");
    }
    let spin_count = attr(pw, "spinCount")?
        .parse::<u32>()
        .map_err(|_| "invalid spinCount")?;
    if spin_count == 0 || spin_count > MAX_SPIN_COUNT {
        return Err("spinCount outside bounded limit");
    }
    let pw_key_len = parse_aes_key_len(parse_usize_attr(pw, "keyBits")?)?;
    let pw_hash_alg = HashAlg::parse(attr(pw, "hashAlgorithm")?)?;
    let pw_hash_size = parse_usize_attr(pw, "hashSize")?;
    if pw_hash_size != pw_hash_alg.digest_len() {
        return Err("inconsistent password encryptor hashSize");
    }
    let pw_salt_size = parse_usize_attr(pw, "saltSize")?;
    if !(16..=64).contains(&pw_salt_size) {
        return Err("unsupported password encryptor saltSize");
    }
    let pw_salt = decode_b64_bounded(attr(pw, "saltValue")?, 64)?;
    if pw_salt.len() != pw_salt_size {
        return Err("password encryptor saltValue length mismatch");
    }
    let enc_vh_input = decode_b64_bounded(attr(pw, "encryptedVerifierHashInput")?, 256)?;
    let enc_vh_value = decode_b64_bounded(attr(pw, "encryptedVerifierHashValue")?, 256)?;
    let enc_key_value = decode_b64_bounded(attr(pw, "encryptedKeyValue")?, 256)?;
    if enc_vh_input.len() % 16 != 0
        || enc_vh_input.len() < pw_salt_size
        || enc_vh_value.len() % 16 != 0
        || enc_vh_value.len() < pw_hash_size
        || enc_key_value.len() % 16 != 0
        || enc_key_value.len() < kd_key_len
    {
        return Err("invalid password encryptor ciphertext lengths");
    }

    Ok(AgileDescriptor {
        key_data: KeyData {
            salt: kd_salt,
            key_len: kd_key_len,
            hash_alg: kd_hash_alg,
            hash_size: kd_hash_size,
        },
        data_integrity: DataIntegrity {
            encrypted_hmac_key,
            encrypted_hmac_value,
        },
        password_encryptor: PasswordEncryptor {
            spin_count,
            salt: pw_salt,
            key_len: pw_key_len,
            hash_alg: pw_hash_alg,
            hash_size: pw_hash_size,
            encrypted_verifier_hash_input: enc_vh_input,
            encrypted_verifier_hash_value: enc_vh_value,
            encrypted_key_value: enc_key_value,
        },
    })
}

fn adjust_len(bytes: &[u8], target: usize, pad: u8) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![pad; target]);
    let copy_len = bytes.len().min(target);
    out[..copy_len].copy_from_slice(&bytes[..copy_len]);
    out
}

fn adjust_iv(bytes: &[u8]) -> [u8; 16] {
    let mut iv = [0x36u8; 16];
    let copy_len = bytes.len().min(16);
    iv[..copy_len].copy_from_slice(&bytes[..copy_len]);
    iv
}

fn aes_cbc_decrypt(
    key: &[u8],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err("ciphertext is not block-aligned");
    }
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    match key.len() {
        16 => {
            cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
                .map_err(|_| "invalid AES-128 key")?
                .decrypt_padded_mut::<NoPadding>(&mut buf)
                .map_err(|_| "AES-128 decryption failed")?;
        }
        24 => {
            cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
                .map_err(|_| "invalid AES-192 key")?
                .decrypt_padded_mut::<NoPadding>(&mut buf)
                .map_err(|_| "AES-192 decryption failed")?;
        }
        32 => {
            cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|_| "invalid AES-256 key")?
                .decrypt_padded_mut::<NoPadding>(&mut buf)
                .map_err(|_| "AES-256 decryption failed")?;
        }
        _ => return Err("unsupported AES key length"),
    }
    Ok(buf)
}

fn derive_password_hash(
    password: &str,
    salt: &[u8],
    spin_count: u32,
    alg: HashAlg,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut utf16_bytes = Zeroizing::new(Vec::with_capacity(password.len() * 2));
    for unit in password.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut h = alg.hash(&[salt, &utf16_bytes]);
    for i in 0..spin_count {
        if i & 0x0fff == 0 && cancelled.load(Ordering::Relaxed) {
            return Err("cancelled");
        }
        let iter = i.to_le_bytes();
        h = alg.hash(&[&iter, &h]);
    }
    Ok(h)
}

fn read_cfb_stream<R: Read + std::io::Seek>(
    comp: &mut cfb::CompoundFile<R>,
    name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let stream = comp
        .open_stream(name)
        .map_err(|_| "unsupported or unauthenticated document encryption")?;
    let declared = stream.len();
    if declared > max_bytes as u64 {
        return Err("embedded stream exceeds bounded limit");
    }
    let mut buf = Vec::with_capacity(declared as usize);
    stream
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "cannot read encrypted document stream")?;
    if buf.len() > max_bytes {
        return Err("embedded stream exceeds bounded limit");
    }
    Ok(buf)
}

/// Decrypt an ECMA-376 Agile OOXML container, requiring valid password verification
/// and a verified HMAC over the full `/EncryptedPackage` stream before returning plaintext.
pub(crate) fn decrypt_authenticated_agile_ooxml(
    container_bytes: &[u8],
    password: &str,
    max_output: usize,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if cancelled.load(Ordering::Relaxed) {
        return Err("cancelled");
    }
    let mut comp = cfb::CompoundFile::open(Cursor::new(container_bytes))
        .map_err(|_| "unsupported or unauthenticated document encryption")?;

    let info_bytes = read_cfb_stream(&mut comp, "/EncryptionInfo", MAX_ENCRYPTION_INFO_BYTES)?;
    let desc = parse_descriptor(&info_bytes)?;

    let max_pkg_bytes = max_output.saturating_add(SEGMENT_BYTES).saturating_add(8);
    let encrypted_package = read_cfb_stream(&mut comp, "/EncryptedPackage", max_pkg_bytes)?;
    if encrypted_package.len() < 8 {
        return Err("malformed EncryptedPackage stream");
    }
    let unencrypted_size = u64::from_le_bytes(
        encrypted_package[0..8]
            .try_into()
            .map_err(|_| "malformed EncryptedPackage size header")?,
    );
    let payload = &encrypted_package[8..];
    if unencrypted_size < 4
        || unencrypted_size > max_output as u64
        || payload.len() % 16 != 0
        || (payload.len() as u64) < unencrypted_size
        || (payload.len() as u64) > unencrypted_size.saturating_add(SEGMENT_BYTES as u64)
    {
        return Err("decrypted OOXML package is outside output limit or malformed");
    }

    let pw = &desc.password_encryptor;
    let h = derive_password_hash(password, &pw.salt, pw.spin_count, pw.hash_alg, cancelled)?;
    let pw_iv = adjust_iv(&pw.salt);

    let k_vh_input = adjust_len(
        &pw.hash_alg.hash(&[&h, &VERIFIER_HASH_INPUT_BLOCK_KEY]),
        pw.key_len,
        0x36,
    );
    let k_vh_value = adjust_len(
        &pw.hash_alg.hash(&[&h, &VERIFIER_HASH_VALUE_BLOCK_KEY]),
        pw.key_len,
        0x36,
    );
    let vh_input_raw = aes_cbc_decrypt(&k_vh_input, &pw_iv, &pw.encrypted_verifier_hash_input)?;
    let vh_value_raw = aes_cbc_decrypt(&k_vh_value, &pw_iv, &pw.encrypted_verifier_hash_value)?;
    let computed_vh = pw.hash_alg.hash(&[&vh_input_raw[..pw.salt.len()]]);
    if !constant_time_eq(&computed_vh, &vh_value_raw[..pw.hash_size]) {
        return Err("password, integrity, or document format verification failed");
    }

    let k_ekv = adjust_len(
        &pw.hash_alg.hash(&[&h, &ENCRYPTED_KEY_VALUE_BLOCK_KEY]),
        pw.key_len,
        0x36,
    );
    let secret_key_raw = aes_cbc_decrypt(&k_ekv, &pw_iv, &pw.encrypted_key_value)?;
    let secret_key = Zeroizing::new(secret_key_raw[..desc.key_data.key_len].to_vec());

    // Mandatory data integrity check BEFORE decrypting the OOXML package.
    let kd = &desc.key_data;
    let iv_hmac_key = adjust_iv(&kd.hash_alg.hash(&[&kd.salt, &HMAC_KEY_BLOCK_KEY]));
    let hmac_key_raw = aes_cbc_decrypt(
        &secret_key,
        &iv_hmac_key,
        &desc.data_integrity.encrypted_hmac_key,
    )?;
    let hmac_key = Zeroizing::new(hmac_key_raw[..kd.hash_size].to_vec());

    let iv_hmac_val = adjust_iv(&kd.hash_alg.hash(&[&kd.salt, &HMAC_VALUE_BLOCK_KEY]));
    let expected_hmac_raw = aes_cbc_decrypt(
        &secret_key,
        &iv_hmac_val,
        &desc.data_integrity.encrypted_hmac_value,
    )?;
    let expected_hmac = &expected_hmac_raw[..kd.hash_size];

    let computed_hmac = kd.hash_alg.hmac(&hmac_key, &encrypted_package)?;
    if !constant_time_eq(&computed_hmac, expected_hmac) {
        return Err("document payload integrity not authenticated");
    }

    let mut plaintext = Zeroizing::new(Vec::with_capacity(payload.len()));
    for (seg_idx, segment) in payload.chunks(SEGMENT_BYTES).enumerate() {
        if cancelled.load(Ordering::Relaxed) {
            return Err("cancelled");
        }
        let seg_u32 = u32::try_from(seg_idx).map_err(|_| "package exceeds segment limit")?;
        let seg_bytes = seg_u32.to_le_bytes();
        let iv_seg = adjust_iv(&kd.hash_alg.hash(&[&kd.salt, &seg_bytes]));
        let decrypted_segment = aes_cbc_decrypt(&secret_key, &iv_seg, segment)?;
        plaintext.extend_from_slice(&decrypted_segment);
    }
    plaintext.truncate(unencrypted_size as usize);
    Ok(plaintext)
}
