//! Opt-in, bounded offline recovery of authenticated WinZip AES members.
use std::{fs::{self, File, OpenOptions}, io::{Read, Write}, path::{Path, PathBuf}, sync::atomic::{AtomicBool, Ordering}};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_INPUT: u64 = 512 * 1024 * 1024;
const MAX_MEMBER: u64 = (i64::MAX - 1) as u64;
const MAX_TOTAL: u64 = 256 * 1024 * 1024;
const MAX_MEMBERS: usize = (isize::MAX - 1) as usize;
const MAX_RATIO: u64 = 200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all="camelCase")]
struct RequestedConfig {
    password: String,
    output_directory: PathBuf,
    max_input_bytes: Option<u64>,
    max_member_bytes: Option<u64>,
    max_total_extracted_bytes: Option<u64>,
    max_members: Option<usize>,
    max_compression_ratio: Option<u64>,
}

pub struct Config {
    password: Zeroizing<String>,
    output_directory: PathBuf,
    max_input_bytes: u64,
    max_member_bytes: u64,
    max_total_bytes: u64,
    max_members: usize,
    max_ratio: u64,
}
impl Config {
    pub fn from_json(value: Value) -> Result<Self, Error> {
        // The caller must not log `value` or deserialize errors containing secret text.
        let raw: RequestedConfig = serde_json::from_value(value).map_err(|_| Error::Config)?;
        if raw.password.len() > 1024 || raw.password.contains('\0') || !raw.output_directory.is_absolute() {
            return Err(Error::Config);
        }
        fn bounded(requested: Option<u64>, default: u64, hard: u64) -> Result<u64, Error> {
            let value = requested.unwrap_or(default);
            if value == 0 || value > hard { return Err(Error::Config); }
            Ok(value)
        }
        let max_members = raw.max_members.unwrap_or(1000);
        if max_members == 0 || max_members > MAX_MEMBERS { return Err(Error::Config); }
        Ok(Self {
            password: Zeroizing::new(raw.password), output_directory: raw.output_directory,
            max_input_bytes: bounded(raw.max_input_bytes, MAX_INPUT, MAX_INPUT)?,
            max_member_bytes: bounded(raw.max_member_bytes, MAX_MEMBER, MAX_MEMBER)?,
            max_total_bytes: bounded(raw.max_total_extracted_bytes, MAX_TOTAL, MAX_TOTAL)?,
            max_members, max_ratio: bounded(raw.max_compression_ratio, MAX_RATIO, MAX_RATIO)?,
        })
    }
}

#[derive(Deserialize)]
pub struct Input {
    pub input_id: String,
    #[serde(default)] pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)] pub companions: Vec<PathBuf>,
    #[serde(default)] pub metadata: Map<String, Value>,
}

#[derive(Serialize)]
pub struct Recovered {
    pub artifact: Value,
    pub derived_file: Value,
}
#[derive(Serialize)]
pub struct Stats {
    pub artifacts: usize,
    pub derived_files: usize,
    pub warnings: usize,
    pub bytes_extracted: u64,
}

#[derive(Debug)]
pub enum Error { Config, Input, Output, Limit, Unsupported, Authentication, Cancelled }
impl Error {
    pub fn code(&self) -> &'static str { match self {
        Self::Config => "INVALID_CONFIG", Self::Input => "INVALID_INPUT", Self::Output => "INVALID_OUTPUT_DIRECTORY",
        Self::Limit => "RECOVERY_LIMIT", Self::Unsupported => "UNSUPPORTED_ENCRYPTION",
        Self::Authentication => "AUTHENTICATION_FAILED", Self::Cancelled => "CANCELLED",
    }}
    pub fn message(&self) -> &'static str { match self {
        Self::Config => "invalid ephemeral recovery configuration", Self::Input => "input is not a supported regular ZIP archive",
        Self::Output => "coordinator-controlled output directory is invalid", Self::Limit => "archive recovery exceeded a configured limit",
        Self::Unsupported => "only authenticated WinZip AES encrypted regular files are supported",
        Self::Authentication => "ZIP member authentication or integrity check failed", Self::Cancelled => "recovery cancelled",
    }}
}

fn check(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) { Err(Error::Cancelled) } else { Ok(()) }
}
fn member_path(raw: &[u8]) -> Result<String, Error> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::Input)?;
    if text.is_empty() || text.len() > 4096 || text.starts_with('/') || text.starts_with('\\') || text.contains('\0')
        || text.as_bytes().get(1) == Some(&b':') { return Err(Error::Input); }
    let mut parts = Vec::new();
    for component in text.replace('\\', "/").split('/') {
        if matches!(component, "" | ".") { continue; }
        if component == ".." || component.chars().any(char::is_control) { return Err(Error::Input); }
        parts.push(component.to_string());
    }
    if parts.is_empty() { return Err(Error::Input); }
    Ok(parts.join("/"))
}
fn leaf_name(path: &str) -> String {
    let mut name = path.rsplit('/').next().unwrap_or("member").chars().take(80).map(|c|
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }
    ).collect::<String>();
    while name.starts_with('.') { name.remove(0); }
    if name.is_empty() { "member.bin".into() } else { name }
}
fn open_regular(path: &Path, max_bytes: u64) -> Result<File, Error> {
    let m = fs::symlink_metadata(path).map_err(|_| Error::Input)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() == 0 { return Err(Error::Input); }
    if m.len() > max_bytes { return Err(Error::Limit); }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|_| Error::Input)?;
    let fm = file.metadata().map_err(|_| Error::Input)?;
    if !fm.is_file() || fm.len() == 0 { return Err(Error::Input); }
    if fm.len() > max_bytes { return Err(Error::Limit); }
    Ok(file)
}

/// No plaintext is reported until *all* selected encrypted entries authenticate.
/// The per-input output directory is deleted on any failed recovery.
pub fn recover(input: &Input, config: &Config, cancel: &AtomicBool) -> Result<(Vec<Recovered>, Stats), Error> {
    check(cancel)?;
    if !input.companions.is_empty() { return Err(Error::Input); }
    let file = open_regular(&input.staged_path, config.max_input_bytes)?;
    let output_meta = fs::symlink_metadata(&config.output_directory).map_err(|_| Error::Output)?;
    if !output_meta.is_dir() || output_meta.file_type().is_symlink() { return Err(Error::Output); }
    let root = config.output_directory.canonicalize().map_err(|_| Error::Output)?;
    let id = hex::encode(&Sha256::digest(input.input_id.as_bytes())[..12]);
    let input_root = root.join(format!("input-{id}"));
    fs::create_dir(&input_root).map_err(|_| Error::Output)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::set_permissions(&input_root, fs::Permissions::from_mode(0o700)).is_err() {
            let _ = fs::remove_dir(&input_root);
            return Err(Error::Output);
        }
    }
    let result = recover_into(file, input, config, cancel, &root, &input_root);
    if result.is_err() { let _ = fs::remove_dir_all(&input_root); }
    result
}

fn recover_into(file: File, input: &Input, config: &Config, cancel: &AtomicBool, root: &Path, input_root: &Path) -> Result<(Vec<Recovered>, Stats), Error> {
    let mut archive = zip::ZipArchive::new(file).map_err(|_| Error::Input)?;
    if archive.len() > config.max_members { return Err(Error::Limit); }
    archive.validate_header_consistency().map_err(|_| Error::Input)?;
    let source = input.metadata.get("source_path").and_then(Value::as_str).unwrap_or("<unknown archive>").replace('\\', "/");
    let mut total = 0u64;
    let mut recovered = Vec::new();
    for index in 0..archive.len() {
        check(cancel)?;
        let raw = archive.by_index_raw(index).map_err(|_| Error::Input)?;
        let encrypted = raw.encrypted();
        if raw.is_dir() { continue; }
        if !encrypted { continue; } // Unencrypted members belong to embedded-extraction.
        if raw.is_symlink() || raw.unix_mode().is_some_and(|mode| mode & 0o170000 != 0o100000) {
            return Err(Error::Unsupported);
        }
        let path = member_path(raw.name_raw())?;
        let compressed = raw.compressed_size();
        let declared = raw.size();
        drop(raw);
        // Disallow unauthenticated legacy ZipCrypto and unsupported encryption methods.
        if archive.get_aes_verification_key_and_salt(index).map_err(|_| Error::Input)?.is_none() { return Err(Error::Unsupported); }
        if declared > config.max_member_bytes || total.checked_add(declared).filter(|n| *n <= config.max_total_bytes).is_none() {
            return Err(Error::Limit);
        }
        if compressed == 0 || (declared > 1024 * 1024 && declared / compressed > config.max_ratio) { return Err(Error::Limit); }
        // A unique flat leaf prevents traversal and cross-member overwrite.
        let filename = format!("{index:08}-{}", leaf_name(&path));
        let target = input_root.join(&filename);
        let mut member = archive.by_index_decrypt(index, config.password.as_bytes()).map_err(|_| Error::Authentication)?;
        let mut out_opts = OpenOptions::new();
        out_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            out_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut out = out_opts.open(&target).map_err(|_| Error::Output)?;
        let mut hash = Sha256::new();
        let mut written = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            check(cancel)?;
            let n = member.read(&mut buffer).map_err(|_| Error::Authentication)?;
            if n == 0 { break; } // zip reader verifies AES authentication and CRC at EOF.
            written = written.checked_add(n as u64).ok_or(Error::Limit)?;
            if written > declared || written > config.max_member_bytes || total.checked_add(written).filter(|n| *n <= config.max_total_bytes).is_none() {
                return Err(Error::Limit);
            }
            out.write_all(&buffer[..n]).map_err(|_| Error::Output)?;
            hash.update(&buffer[..n]);
        }
        if written != declared { return Err(Error::Authentication); }
        out.flush().map_err(|_| Error::Output)?;
        drop(out);
        let mut permissions = fs::metadata(&target).map_err(|_| Error::Output)?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&target, permissions).map_err(|_| Error::Output)?;
        let relative = target.strip_prefix(root).map_err(|_| Error::Output)?.to_string_lossy().replace('\\', "/");
        let digest = hex::encode(hash.finalize());
        let name = leaf_name(&path);
        recovered.push(Recovered {
            artifact: json!({"type":"file.embedded","category":"data","attributes":{
                "name":name,"member_path":path,"parent_container":source,"size":written,
                "compressed_size":compressed,"sha256":digest,"archive_format":"zip",
                "container_depth":0,"materialized":true,"output_relative_path":relative,
                "encryption":"winzip-aes","authentication":"verified",
                "relationship":"decrypted_archive_member"},
                "provenance":{"source":source,"container":source,"entry_index":index,
                    "member_path":path,"archive_format":"zip","container_depth":0,
                    "parser":"org.martyrdom.archive.password-recovery","parser_version":env!("CARGO_PKG_VERSION")},
                "sensitivity":"restricted"}),
            derived_file: json!({"path":target,"relative_path":relative,"name":name,
                "relationship":"decrypted_archive_member","parent_container":source,"size":written,"sha256":digest}),
        });
        total += written;
    }
    if recovered.is_empty() { return Err(Error::Unsupported); }
    let stats = Stats { artifacts: recovered.len(), derived_files: recovered.len(), warnings: 0, bytes_extracted: total };
    Ok((recovered, stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_paths() {
        for path in [b"../escape".as_slice(), b"/abs", b"C:\\windows", b"x/../../bad", b"a\0z"] {
            assert!(member_path(path).is_err());
        }
        assert_eq!(member_path(b"a\\b/file.txt").unwrap(), "a/b/file.txt");
    }
    fn fixture(name: &str, pass: &str, mode: Option<zip::AesMode>) -> (tempfile::TempDir, Input, Config) {
        let d = tempfile::tempdir().unwrap();
        let archive_path = d.path().join("archive.zip");
        let output = d.path().join("out");
        fs::create_dir(&output).unwrap();
        let mut writer = zip::ZipWriter::new(File::create(&archive_path).unwrap());
        let mut opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        if let Some(mode) = mode { opts = opts.with_aes_encryption(mode, pass); }
        writer.start_file(name, opts).unwrap();
        writer.write_all(b"sensitive account data").unwrap();
        writer.finish().unwrap();
        let config = Config::from_json(json!({"password":pass,"outputDirectory":output})).unwrap();
        let input = Input { input_id:"one".into(), object_id:None, staged_path:archive_path,
            companions:vec![], metadata:Map::from_iter([("source_path".into(), json!("evidence.zip"))]) };
        (d, input, config)
    }
    #[test]
    fn authenticated_aes_recovery() {
        let (_d, input, config) = fixture("a/b.txt", "password", Some(zip::AesMode::Aes256));
        let (files, stats) = recover(&input, &config, &AtomicBool::new(false)).unwrap();
        assert_eq!(stats.derived_files, 1);
        assert_eq!(fs::read(files[0].derived_file["path"].as_str().unwrap()).unwrap(), b"sensitive account data");
        assert_eq!(files[0].artifact["attributes"]["authentication"], "verified");
    }
    #[test]
    fn wrong_password_leaves_no_derived_files() {
        let (d, input, mut config) = fixture("account.txt", "correct", Some(zip::AesMode::Aes128));
        config.password = Zeroizing::new("wrong".into());
        assert!(matches!(recover(&input, &config, &AtomicBool::new(false)), Err(Error::Authentication)));
        assert!(fs::read_dir(d.path().join("out")).unwrap().next().is_none());
    }
    #[test]
    fn rejects_unsafe_path_and_unencrypted_archive() {
        let (d, input, config) = fixture("../escape", "correct", Some(zip::AesMode::Aes128));
        assert!(matches!(recover(&input, &config, &AtomicBool::new(false)), Err(Error::Input)));
        assert!(fs::read_dir(d.path().join("out")).unwrap().next().is_none());
        let (_d, input, config) = fixture("clear.txt", "password", None);
        assert!(matches!(recover(&input, &config, &AtomicBool::new(false)), Err(Error::Unsupported)));
    }
    #[test]
    fn rejects_member_limit_and_malformed_archive() {
        let (_d, input, mut config) = fixture("hello.txt", "pass", Some(zip::AesMode::Aes256));
        config.max_members = 0;
        assert!(matches!(recover(&input, &config, &AtomicBool::new(false)), Err(Error::Limit)));
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("bad.zip"); fs::write(&p, b"not zip").unwrap();
        let out = d.path().join("out"); fs::create_dir(&out).unwrap();
        let cfg = Config::from_json(json!({"password":"p","outputDirectory":out})).unwrap();
        let input = Input { input_id:"bad".into(), object_id:None, staged_path:p, companions:vec![], metadata:Map::new() };
        assert!(matches!(recover(&input, &cfg, &AtomicBool::new(false)), Err(Error::Input)));
    }
}
