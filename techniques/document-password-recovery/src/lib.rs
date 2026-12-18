//! Offline, bounded, opt-in ECMA-376 Agile OOXML recovery. Never accepts an unauthenticated payload.
mod agile;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::{Zeroize, Zeroizing};

pub const ID: &str = "org.martyrdom.document.password-recovery";
pub const MAX_INPUT: u64 = 32 * 1024 * 1024;
pub const MAX_OUTPUT: usize = 64 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    pub password: String,
    pub output_directory: PathBuf,
    #[serde(default)]
    pub max_input_bytes: Option<u64>,
}

impl Drop for Config {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl Config {
    pub fn from_json(value: Value) -> Result<Self, &'static str> {
        // Never leak deserialization details that might reflect secret text.
        let config: Self =
            serde_json::from_value(value).map_err(|_| "invalid document recovery configuration")?;
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> Result<(), &'static str> {
        if self.password.len() > 1024 || self.password.contains('\0') {
            return Err("invalid bounded password");
        }
        if self.max_input_bytes.is_some_and(|n| n < 1024 || n > MAX_INPUT) {
            return Err("invalid input limit");
        }
        if !self.output_directory.is_absolute() {
            return Err("controlled output directory must be absolute");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub input_id: String,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: serde_json::Map<String, Value>,
    #[serde(default)]
    pub object_id: Option<Value>,
}

pub struct Recovered {
    pub frame: Value,
    pub artifact: Value,
    pub input_bytes: u64,
    pub size: u64,
}

fn source(input: &Input) -> Result<&str, &'static str> {
    input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty() && p.len() < 4096 && !p.chars().any(char::is_control))
        .ok_or("source_path metadata required")
}

fn document_extension(src: &str) -> Result<&'static str, &'static str> {
    let extension = src
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .ok_or("unsupported document extension")?;
    match extension.as_str() {
        "docx" => Ok("docx"),
        "xlsx" => Ok("xlsx"),
        "pptx" => Ok("pptx"),
        "docm" => Ok("docm"),
        "xlsm" => Ok("xlsm"),
        "pptm" => Ok("pptm"),
        "xlsb" => Ok("xlsb"),
        _ => Err("only encrypted OOXML document extensions are supported"),
    }
}

fn open_input(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        let _ = (path, maximum);
        return Err("secure file admission requires Unix");
    }
    let file = options
        .open(path)
        .map_err(|_| "cannot open staged regular file")?;
    let meta = file.metadata().map_err(|_| "cannot inspect staged file")?;
    if !meta.is_file() || meta.len() < 1024 || meta.len() > maximum {
        return Err("staged document is outside input limit");
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read staged document")?;
    if bytes.len() as u64 != meta.len() {
        return Err("staged file changed while reading");
    }
    Ok(bytes)
}

pub fn recover(
    input: &Input,
    config: &Config,
    cancelled: &AtomicBool,
) -> Result<Recovered, &'static str> {
    config.check()?;
    if cancelled.load(Ordering::Relaxed) {
        return Err("cancelled");
    }
    if !input.companions.is_empty() {
        return Err("document recovery accepts no companion files");
    }
    if input.input_id.is_empty() || input.input_id.len() > 256 {
        return Err("invalid input ID");
    }
    let parent = source(input)?.to_owned();
    let extension = document_extension(&parent)?;
    let bytes = open_input(&input.staged_path, config.max_input_bytes.unwrap_or(MAX_INPUT))?;
    let input_bytes = bytes.len() as u64;
    if cancelled.load(Ordering::Relaxed) {
        return Err("cancelled");
    }

    let package =
        agile::decrypt_authenticated_agile_ooxml(&bytes, &config.password, MAX_OUTPUT, cancelled)?;
    if package.len() < 4 || package.len() > MAX_OUTPUT || !package.starts_with(b"PK\x03\x04") {
        return Err("decrypted OOXML package is outside output limit or malformed");
    }
    if cancelled.load(Ordering::Relaxed) {
        return Err("cancelled");
    }

    let root_meta = fs::symlink_metadata(&config.output_directory)
        .map_err(|_| "controlled output directory missing")?;
    if !root_meta.file_type().is_dir() || root_meta.file_type().is_symlink() {
        return Err("controlled output directory must be a real directory");
    }
    let root = config
        .output_directory
        .canonicalize()
        .map_err(|_| "cannot resolve controlled output directory")?;
    let dir = root.join(format!(
        "input-{}",
        hex::encode(&Sha256::digest(input.input_id.as_bytes())[..12])
    ));
    fs::create_dir(&dir).map_err(|_| "cannot create fresh output directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).is_err() {
            let _ = fs::remove_dir_all(&dir);
            return Err("cannot set permissions on output directory");
        }
    }

    let name = format!("recovered.{extension}");
    let partial = dir.join(format!(".{name}.partial"));
    let final_path = dir.join(&name);
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match options.open(&partial) {
        Ok(f) => f,
        Err(_) => {
            let _ = fs::remove_dir_all(&dir);
            return Err("cannot create fresh output file");
        }
    };
    let result = (|| {
        file.write_all(&package)
            .map_err(|_| "cannot write derived document")?;
        file.sync_all()
            .map_err(|_| "cannot sync derived document")?;
        Ok::<(), &'static str>(())
    })();
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&dir);
        return Err(error);
    }
    if cancelled.load(Ordering::Relaxed) {
        let _ = fs::remove_dir_all(&dir);
        return Err("cancelled");
    }
    if fs::rename(&partial, &final_path).is_err() {
        let _ = fs::remove_dir_all(&dir);
        return Err("cannot commit derived document");
    }
    let mut perms = match fs::metadata(&final_path) {
        Ok(m) => m.permissions(),
        Err(_) => {
            let _ = fs::remove_dir_all(&dir);
            return Err("cannot finalize derived document permissions");
        }
    };
    perms.set_readonly(true);
    if fs::set_permissions(&final_path, perms).is_err() {
        let _ = fs::remove_dir_all(&dir);
        return Err("cannot set read-only permissions on derived document");
    }

    let digest = hex::encode(Sha256::digest(&*package));
    let size = package.len() as u64;
    let relative_path = format!("{}/{}", dir.file_name().unwrap().to_string_lossy(), name);
    let frame = json!({
        "type": "derived_file",
        "input_id": input.input_id,
        "path": final_path,
        "relative_path": relative_path,
        "name": name,
        "relationship": "decrypted_copy",
        "parent_container": parent,
        "size": size,
        "sha256": digest
    });
    let artifact = json!({
        "type": "file.decrypted",
        "category": "file",
        "attributes": {
            "format": "OOXML Agile",
            "integrity": "verified HMAC over encrypted package",
            "plaintext_sha256": digest,
            "materialized": true
        },
        "provenance": {
            "source": parent,
            "input_id": input.input_id,
            "operation": "agile_ooxml_password_recovery",
            "parser": ID,
            "parser_version": env!("CARGO_PKG_VERSION")
        },
        "sensitivity": "restricted"
    });
    Ok(Recovered {
        frame,
        artifact,
        input_bytes,
        size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::{
        Aes256,
        cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use hmac::{Hmac, Mac};
    use sha2::Sha512;
    use std::io::Cursor;

    fn sha512(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = Sha512::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }

    fn adjust(bytes: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0x36u8; len];
        let n = bytes.len().min(len);
        out[..n].copy_from_slice(&bytes[..n]);
        out
    }

    fn aes256_cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut buf = plaintext.to_vec();
        while buf.len() % 16 != 0 {
            buf.push(0);
        }
        let len = buf.len();
        cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
            .unwrap()
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .unwrap();
        buf
    }

    fn synthetic_agile_ooxml(password: &str, plaintext: &[u8], spin_count: u32, tamper_hmac: bool) -> Vec<u8> {
        let kd_salt = [0x11u8; 16];
        let pw_salt = [0x22u8; 16];
        let secret_key = [0x33u8; 32];
        let verifier_input = [0x44u8; 16];
        let hmac_key = [0x55u8; 64];

        let mut enc_pkg = Vec::new();
        enc_pkg.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
        for (idx, chunk) in plaintext.chunks(4096).enumerate() {
            let iv = adjust(&sha512(&[&kd_salt, &(idx as u32).to_le_bytes()]), 16);
            enc_pkg.extend_from_slice(&aes256_cbc_encrypt(&secret_key, &iv, chunk));
        }

        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&hmac_key).unwrap();
        mac.update(&enc_pkg);
        let mut hmac_value = mac.finalize().into_bytes().to_vec();
        if tamper_hmac {
            hmac_value[0] ^= 0xff;
        }

        let iv_hk = adjust(&sha512(&[&kd_salt, &[0x5f, 0xb2, 0xad, 0x01, 0x0c, 0xb9, 0xe1, 0xf6]]), 16);
        let enc_hmac_key = aes256_cbc_encrypt(&secret_key, &iv_hk, &hmac_key);
        let iv_hv = adjust(&sha512(&[&kd_salt, &[0xa0, 0x67, 0x7f, 0x02, 0xb2, 0x2c, 0x84, 0x33]]), 16);
        let enc_hmac_value = aes256_cbc_encrypt(&secret_key, &iv_hv, &hmac_value);

        let mut utf16 = Vec::new();
        for u in password.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        let mut h = sha512(&[&pw_salt, &utf16]);
        for i in 0..spin_count {
            h = sha512(&[&i.to_le_bytes(), &h]);
        }
        let k_vhi = adjust(&sha512(&[&h, &[0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79]]), 32);
        let k_vhv = adjust(&sha512(&[&h, &[0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e]]), 32);
        let k_ekv = adjust(&sha512(&[&h, &[0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6]]), 32);
        let enc_vhi = aes256_cbc_encrypt(&k_vhi, &pw_salt, &verifier_input);
        let enc_vhv = aes256_cbc_encrypt(&k_vhv, &pw_salt, &sha512(&[&verifier_input]));
        let enc_ekv = aes256_cbc_encrypt(&k_ekv, &pw_salt, &secret_key);

        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{}"/><dataIntegrity encryptedHmacKey="{}" encryptedHmacValue="{}"/><keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><p:encryptedKey spinCount="{}" saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{}" encryptedVerifierHashInput="{}" encryptedVerifierHashValue="{}" encryptedKeyValue="{}"/></keyEncryptor></keyEncryptors></encryption>"#,
            BASE64.encode(kd_salt),
            BASE64.encode(enc_hmac_key),
            BASE64.encode(enc_hmac_value),
            spin_count,
            BASE64.encode(pw_salt),
            BASE64.encode(enc_vhi),
            BASE64.encode(enc_vhv),
            BASE64.encode(enc_ekv),
        );
        let mut info = Vec::new();
        info.extend_from_slice(&4u16.to_le_bytes());
        info.extend_from_slice(&4u16.to_le_bytes());
        info.extend_from_slice(&0x0000_0040u32.to_le_bytes());
        info.extend_from_slice(xml.as_bytes());

        let mut comp = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        comp.create_stream("/EncryptionInfo")
            .unwrap()
            .write_all(&info)
            .unwrap();
        comp.create_stream("/EncryptedPackage")
            .unwrap()
            .write_all(&enc_pkg)
            .unwrap();
        comp.into_inner().into_inner()
    }

    #[test]
    fn config_rejects_unknown_and_unbounded() {
        assert!(Config::from_json(json!({"password":"ok","outputDirectory":"/tmp","evil":true})).is_err());
        assert!(Config::from_json(json!({"password":"x".repeat(1025),"outputDirectory":"/tmp"})).is_err());
        assert!(Config::from_json(json!({"password":"ok","outputDirectory":"relative/path"})).is_err());
    }

    #[test]
    fn unsupported_formats_fail_closed() {
        assert!(document_extension("example.pdf").is_err());
        assert!(document_extension("example.docx").is_ok());
        assert!(document_extension("example.xlsx").is_ok());
        assert!(document_extension("example.xls").is_err());
    }

    #[test]
    fn agile_roundtrip_wrong_password_and_tampered_hmac() {
        let mut payload = b"PK\x03\x04".to_vec();
        payload.extend_from_slice(&[0x5a; 5000]);
        let doc = synthetic_agile_ooxml("correct-pass", &payload, 100, false);

        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("secret.docx");
        let out = dir.path().join("out");
        fs::write(&staged, &doc).unwrap();
        fs::create_dir(&out).unwrap();

        let cfg = Config::from_json(json!({"password":"correct-pass","outputDirectory":out})).unwrap();
        let input = Input {
            input_id: "doc-1".into(),
            staged_path: staged.clone(),
            companions: vec![],
            metadata: serde_json::Map::from_iter([("source_path".into(), json!("evidence/report.docx"))]),
            object_id: None,
        };
        let recovered = recover(&input, &cfg, &AtomicBool::new(false)).unwrap();
        assert_eq!(recovered.size, payload.len() as u64);
        assert_eq!(
            fs::read(recovered.frame["path"].as_str().unwrap()).unwrap(),
            payload
        );
        assert_eq!(recovered.artifact["sensitivity"], "restricted");
        assert_eq!(recovered.frame["relationship"], "decrypted_copy");

        // Wrong password leaves no output files.
        let out_bad = dir.path().join("out-bad");
        fs::create_dir(&out_bad).unwrap();
        let bad_cfg = Config::from_json(json!({"password":"wrong-pass","outputDirectory":out_bad})).unwrap();
        assert!(recover(&input, &bad_cfg, &AtomicBool::new(false)).is_err());
        assert_eq!(fs::read_dir(&out_bad).unwrap().count(), 0);

        // Tampered HMAC fails closed before returning plaintext.
        let tampered_doc = synthetic_agile_ooxml("correct-pass", &payload, 100, true);
        let staged_tampered = dir.path().join("tampered.docx");
        fs::write(&staged_tampered, &tampered_doc).unwrap();
        let out_tampered = dir.path().join("out-tampered");
        fs::create_dir(&out_tampered).unwrap();
        let cfg_t = Config::from_json(json!({"password":"correct-pass","outputDirectory":out_tampered})).unwrap();
        let input_t = Input {
            input_id: "doc-tampered".into(),
            staged_path: staged_tampered,
            companions: vec![],
            metadata: serde_json::Map::from_iter([("source_path".into(), json!("evidence/report.docx"))]),
            object_id: None,
        };
        assert!(recover(&input_t, &cfg_t, &AtomicBool::new(false)).is_err());
        assert_eq!(fs::read_dir(&out_tampered).unwrap().count(), 0);
    }
}
