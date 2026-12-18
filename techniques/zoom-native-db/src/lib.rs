//! Offline, opt-in recovery of two legacy Windows Zoom SQLCipher database families.
//! Cryptographic material and SQLCipher errors never cross the worker protocol boundary.
use std::{collections::BTreeMap, fs::{self, File, OpenOptions}, io::{Read, Write}, path::{Path, PathBuf}, sync::atomic::{AtomicBool, Ordering}};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use martyrdom_windows_dpapi::{decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file, derive_dpapi_prekeys_from_password, parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use zeroize::{Zeroize, Zeroizing};

pub const ID: &str = "org.martyrdom.chat.zoom-native-db";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROFILE: &str = "crewcrow-legacy-4000-1024";
const MAX_DB: u64 = 2 * 1024 * 1024 * 1024;
const MAX_INI: u64 = 1024 * 1024;
const MAX_KEY: u64 = 1024 * 1024;
const MAX_GROUP: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Default, Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)] pub zoom_decrypt: bool,
    pub max_input_bytes: Option<u64>,
    pub zoom_format_profile: Option<String>,
    pub zoom_passphrase: Option<String>,
    pub dpapi_password: Option<String>,
    pub dpapi_prekey_hex: Option<String>,
    pub output_directory: Option<PathBuf>,
}
impl Drop for Config {
    fn drop(&mut self) {
        if let Some(v) = &mut self.zoom_passphrase {v.zeroize();}
        if let Some(v) = &mut self.dpapi_password {v.zeroize();}
        if let Some(v) = &mut self.dpapi_prekey_hex {v.zeroize();}
    }
}
#[derive(Deserialize)]
pub struct Input {
    pub input_id: String,
    #[serde(default)] pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)] pub companions: Vec<PathBuf>,
    #[serde(default)] pub metadata: Map<String,Value>,
}
#[derive(Serialize)]
pub struct Artifact {
    #[serde(rename="type")] pub kind: &'static str,
    pub category: &'static str,
    pub attributes: Map<String, Value>,
    pub provenance: Value,
    pub sensitivity: &'static str,
}
#[derive(Serialize)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: &'static str,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}
#[derive(Default, Serialize)]
pub struct Stats { pub bytes_read: u64, pub records_seen: u64, pub artifacts: u64, pub derived_files: u64, pub warnings: u64, pub cancelled: bool }
pub struct ResultFrames {pub artifact: Artifact, pub derived: Option<DerivedFile>, pub stats: Stats}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure { InvalidConfig, UnsupportedInput, UnsafeCompanions, InputTooLarge, InvalidIni, MissingKey, RecoveryFailed, VerificationFailed, UnsupportedSchema, ExportFailed, Cancelled }
impl Failure {
    pub fn code(self) -> &'static str {match self { Self::InvalidConfig=>"INVALID_CONFIG",Self::UnsupportedInput=>"UNSUPPORTED_INPUT",Self::UnsafeCompanions=>"UNSAFE_COMPANIONS",Self::InputTooLarge=>"INPUT_TOO_LARGE",Self::InvalidIni=>"INVALID_INI",Self::MissingKey=>"MISSING_KEY",Self::RecoveryFailed=>"RECOVERY_FAILED",Self::VerificationFailed=>"VERIFICATION_FAILED",Self::UnsupportedSchema=>"UNSUPPORTED_SCHEMA",Self::ExportFailed=>"EXPORT_FAILED",Self::Cancelled=>"CANCELLED"}}
    pub fn message(self) -> &'static str {match self { Self::InvalidConfig=>"Invalid Zoom recovery configuration",Self::UnsupportedInput=>"Unsupported Zoom database family or source path",Self::UnsafeCompanions=>"Companion provenance or staging failed validation",Self::InputTooLarge=>"Staged input exceeds the bounded size",Self::InvalidIni=>"Zoom key envelope is missing or invalid",Self::MissingKey=>"No Zoom SQLCipher key recovery material supplied",Self::RecoveryFailed=>"DPAPI key could not be authenticated",Self::VerificationFailed=>"SQLCipher verification did not succeed",Self::UnsupportedSchema=>"Decrypted database does not match the supported Zoom schema",Self::ExportFailed=>"Verified database could not be exported safely",Self::Cancelled=>"Input cancelled"}}
}
#[derive(Clone,Copy,PartialEq,Eq,Debug)] enum Family{Main,Meeting}
impl Family {
    fn filename(self)-> &'static str { match self {Self::Main=>"zoomus.enc.db",Self::Meeting=>"zoommeeting.enc.db"} }
    fn schema(self)-> Option<&'static str> {match self {Self::Main=>Some("zoom_kv"),Self::Meeting=>None}}
}
struct Validated {family:Family, source:String, ini:Option<PathBuf>, wal:Option<PathBuf>, master:Option<(PathBuf,String)>, bytes:u64}

fn guid(s:&str)->bool { s.len()==36 && s.bytes().enumerate().all(|(i,b)| if [8,13,18,23].contains(&i) {b==b'-'} else {b.is_ascii_hexdigit()}) }
fn source_parts(path:&str)->Vec<String> {path.replace('\\',"/").split('/').filter(|s|!s.is_empty()).map(str::to_owned).collect()}
fn same_user_zoom(primary:&str, companion:&str, basename:&str)->bool {
    let p=source_parts(primary); let c=source_parts(companion);
    if p.len()!=7 || c.len()!=7 || !p[0].eq_ignore_ascii_case("Users") || p[1]=="." || p[1]==".."
        || !p.last().is_some_and(|s|s.eq_ignore_ascii_case("zoomus.enc.db")||s.eq_ignore_ascii_case("zoommeeting.enc.db"))
        || !c.last().is_some_and(|s|s.eq_ignore_ascii_case(basename)) {return false;}
    if !["AppData","Roaming","Zoom","data"].iter().zip(&p[2..6]).all(|(a,b)|a.eq_ignore_ascii_case(b)) {return false;}
    // Require the INI and any sidecars from the exact database directory.
    p[..6].iter().zip(&c[..6]).all(|(a,b)|a.eq_ignore_ascii_case(b))
}
pub fn validate_config(config:&Config)->Result<(),Failure>{
    if config.max_input_bytes==Some(0) {return Err(Failure::InvalidConfig)}
    let direct=config.zoom_passphrase.is_some();let password=config.dpapi_password.is_some();let prekey=config.dpapi_prekey_hex.is_some();
    if !config.zoom_decrypt {
        // Inventory-only runs never accept or touch examiner secrets.
        if direct || password || prekey || config.zoom_format_profile.as_deref().is_some_and(|v|v!=PROFILE){return Err(Failure::InvalidConfig)}
        return Ok(())
    }
    if config.zoom_format_profile.as_deref()!=Some(PROFILE){return Err(Failure::InvalidConfig)}
    if (direct as u8 + password as u8 + prekey as u8)!=1 {return Err(Failure::InvalidConfig)}
    if let Some(s)=&config.zoom_passphrase {if !valid_passphrase(s.as_bytes()){return Err(Failure::InvalidConfig)}}
    if let Some(s)=&config.dpapi_password {if s.is_empty()||s.len()>1024||s.contains('\0'){return Err(Failure::InvalidConfig)}}
    if let Some(s)=&config.dpapi_prekey_hex {if s.len()!=40||!s.bytes().all(|b|b.is_ascii_hexdigit()){return Err(Failure::InvalidConfig)}}
    let root=config.output_directory.as_ref().ok_or(Failure::InvalidConfig)?;
    if !root.is_absolute() || !fs::symlink_metadata(root).is_ok_and(|m|m.file_type().is_dir() && !m.file_type().is_symlink()) {return Err(Failure::InvalidConfig)}
    Ok(())
}
fn valid_passphrase(bytes:&[u8])->bool { bytes.len()==44 && bytes[43]==b'=' && bytes[..43].iter().all(|b|b.is_ascii_alphanumeric()||*b==b'+'||*b==b'/') && STANDARD.decode(bytes).is_ok_and(|v|v.len()==32) }
fn regular(path:&Path, bound:u64)->Result<u64,Failure>{let m=fs::symlink_metadata(path).map_err(|_|Failure::UnsafeCompanions)?;if !m.file_type().is_file()||m.file_type().is_symlink(){return Err(Failure::UnsafeCompanions)}if m.len()>bound{return Err(Failure::InputTooLarge)}Ok(m.len())}
fn validate(input:&Input, allow_missing_ini:bool)->Result<Validated,Failure>{
    let basename=input.staged_path.file_name().and_then(|s|s.to_str()).ok_or(Failure::UnsupportedInput)?;
    let family=if basename.eq_ignore_ascii_case("zoomus.enc.db") {Family::Main} else if basename.eq_ignore_ascii_case("zoommeeting.enc.db") {Family::Meeting} else{return Err(Failure::UnsupportedInput)};
    let source=input.metadata.get("source_path").or_else(||input.metadata.get("sourcePath")).and_then(Value::as_str).ok_or(Failure::UnsupportedInput)?;
    if !source_parts(source).last().is_some_and(|name|name.eq_ignore_ascii_case(basename)) || !same_user_zoom(source,source,basename) {return Err(Failure::UnsupportedInput)}
    let sources=input.metadata.get("companion_source_paths").and_then(Value::as_object).ok_or(Failure::UnsafeCompanions)?;
    let mut bytes=regular(&input.staged_path,MAX_DB)?;
    let parent=input.staged_path.parent().ok_or(Failure::UnsafeCompanions)?;
    let mut names=BTreeMap::new();
    for companion in &input.companions {
        if companion.parent()!=Some(parent){return Err(Failure::UnsafeCompanions)}
        let name=companion.file_name().and_then(|s|s.to_str()).ok_or(Failure::UnsafeCompanions)?;
        if name==basename || names.insert(name.to_ascii_lowercase(),companion.clone()).is_some(){return Err(Failure::UnsafeCompanions)}
        let bound=if name.eq_ignore_ascii_case("Zoom.us.ini") || guid(name.trim_matches(['{','}'])) {MAX_KEY} else if name.eq_ignore_ascii_case(&format!("{basename}-wal")) {MAX_DB} else if name.eq_ignore_ascii_case(&format!("{basename}-shm")) {MAX_INI} else{return Err(Failure::UnsafeCompanions)};
        bytes=bytes.checked_add(regular(companion,bound)?).filter(|v|*v<=MAX_GROUP).ok_or(Failure::InputTooLarge)?;
    }
    let ini=names.get("zoom.us.ini").cloned();
    match ini.as_ref() {
        Some(_) => {
            let ini_source=sources.iter().find(|(n,_)|n.eq_ignore_ascii_case("Zoom.us.ini")).and_then(|(_,v)|v.as_str()).ok_or(Failure::UnsafeCompanions)?;
            if !same_user_zoom(source,ini_source,"Zoom.us.ini") {return Err(Failure::UnsafeCompanions)}
        }
        None if !allow_missing_ini => return Err(Failure::UnsafeCompanions),
        None if sources.keys().any(|name|name.eq_ignore_ascii_case("Zoom.us.ini")) => return Err(Failure::UnsafeCompanions),
        None => {},
    }
    let wal=names.get(&format!("{basename}-wal").to_ascii_lowercase()).cloned();
    let shm=names.get(&format!("{basename}-shm").to_ascii_lowercase()).cloned();
    if shm.is_some() && wal.is_none(){return Err(Failure::UnsafeCompanions)}
    for (name,expected) in [(format!("{basename}-wal"),wal.as_ref()),(format!("{basename}-shm"),shm.as_ref())] {if expected.is_some(){let v=sources.iter().find(|(k,_)|k.eq_ignore_ascii_case(&name)).and_then(|(_,v)|v.as_str()).ok_or(Failure::UnsafeCompanions)?;let p=source_parts(source);let s=source_parts(v);if p.len()!=s.len()||!p[..p.len()-1].iter().zip(&s[..s.len()-1]).all(|(a,b)|a.eq_ignore_ascii_case(b))||!s.last().is_some_and(|last|last.eq_ignore_ascii_case(&name)){return Err(Failure::UnsafeCompanions)}}}
    let masters=names.iter().filter(|(n,_)|guid(n.trim_matches(['{','}']))).collect::<Vec<_>>();
    if masters.len()>1 {return Err(Failure::UnsafeCompanions)}
    let master=if let Some((name,path))=masters.first(){let original=sources.iter().find(|(k,_)|k.eq_ignore_ascii_case(name)).and_then(|(_,v)|v.as_str()).ok_or(Failure::UnsafeCompanions)?;let sid=master_source_sid(source,original,name).ok_or(Failure::UnsafeCompanions)?;Some(((*path).clone(),sid))}else{None};
    Ok(Validated{family,source:source.replace('\\',"/"),ini,wal,master,bytes})
}
fn master_source_sid(primary:&str, master:&str, filename:&str)->Option<String> {
    let p=source_parts(primary);let m=source_parts(master);let root=&p[..p.len().checked_sub(5)?];
    if m.len()!=root.len()+6 || !root.iter().zip(m.iter()).all(|(a,b)|a.eq_ignore_ascii_case(b)) {return None}
    let t=&m[root.len()..];
    if !["AppData","Roaming","Microsoft","Protect"].iter().zip(&t[..4]).all(|(a,b)|a.eq_ignore_ascii_case(b)){return None}
    if !t[4].starts_with("S-1-") || !t[4].bytes().all(|b|b.is_ascii_digit()||b==b'-'||b==b'S') || !guid(t[5].trim_matches(['{','}'])) || !t[5].trim_matches(['{','}']).eq_ignore_ascii_case(filename.trim_matches(['{','}'])) {return None}
    Some(t[4].clone())
}
fn read_ini(path:&Path)->Result<Zeroizing<Vec<u8>>,Failure>{if regular(path,MAX_INI).is_err(){return Err(Failure::InvalidIni)}let bytes=Zeroizing::new(fs::read(path).map_err(|_|Failure::InvalidIni)?);if bytes.len()>MAX_INI as usize{return Err(Failure::InvalidIni)}Ok(bytes)}
fn parse_ini(bytes:&[u8])->Result<Zeroizing<Vec<u8>>,Failure>{
    let text=std::str::from_utf8(bytes).map_err(|_|Failure::InvalidIni)?;
    let mut zoom_chat=false;let mut value=None;
    for line in text.lines(){let line=line.trim();if line.starts_with('[')&&line.ends_with(']'){zoom_chat=line.eq_ignore_ascii_case("[ZoomChat]");continue}
        if zoom_chat && line.split_once('=').is_some_and(|(k,_)|k.trim().eq_ignore_ascii_case("win_osencrypt_key")) {
            if value.is_some(){return Err(Failure::InvalidIni)}
            let (_,v)=line.split_once('=').ok_or(Failure::InvalidIni)?;let v=v.trim();
            let encoded=v.strip_prefix("ZWOSKEY").ok_or(Failure::InvalidIni)?;
            if encoded.len()>256*1024 {return Err(Failure::InvalidIni)}
            value=Some(Zeroizing::new(STANDARD.decode(encoded).map_err(|_|Failure::InvalidIni)?));
        }
    }
    let blob=value.ok_or(Failure::InvalidIni)?;
    parse_classic_dpapi_blob_metadata(&blob).map_err(|_|Failure::InvalidIni)?;
    Ok(blob)
}
fn recover_passphrase(input:&Validated,config:&Config,blob:Option<&[u8]>)->Result<Zeroizing<String>,Failure>{
    if let Some(value)=&config.zoom_passphrase {if input.master.is_some() {return Err(Failure::UnsafeCompanions)}return Ok(Zeroizing::new(value.clone()))}
    let blob=blob.ok_or(Failure::InvalidIni)?;
    let (path,sid)=input.master.as_ref().ok_or(Failure::MissingKey)?;
    let key_bytes=Zeroizing::new(fs::read(path).map_err(|_|Failure::UnsafeCompanions)?);
    if key_bytes.len()>MAX_KEY as usize{return Err(Failure::InputTooLarge)}
    let blob_meta=parse_classic_dpapi_blob_metadata(blob).map_err(|_|Failure::InvalidIni)?;
    let key_meta=parse_dpapi_masterkey_file(&key_bytes).map_err(|_|Failure::UnsafeCompanions)?;
    let filename=path.file_name().and_then(|s|s.to_str()).ok_or(Failure::UnsafeCompanions)?.trim_matches(['{','}']);
    if !key_meta.guid.eq_ignore_ascii_case(&blob_meta.masterkey_guid)||!key_meta.guid.eq_ignore_ascii_case(filename) {return Err(Failure::UnsafeCompanions)}
    let candidates:Vec<Zeroizing<[u8;20]>>=if let Some(password)=&config.dpapi_password {let v=derive_dpapi_prekeys_from_password(password,sid).map_err(|_|Failure::RecoveryFailed)?;vec![v.local,v.domain,v.protected_user]} else if let Some(prekey)=&config.dpapi_prekey_hex {let decoded=Zeroizing::new(hex::decode(prekey).map_err(|_|Failure::InvalidConfig)?);vec![Zeroizing::new(decoded.as_slice().try_into().map_err(|_|Failure::InvalidConfig)?)]} else {return Err(Failure::MissingKey)};
    for candidate in candidates {if let Ok(master)=decrypt_dpapi_masterkey_file(&key_bytes,&candidate) {if let Ok(clear)=decrypt_classic_dpapi_blob(blob,&master.key,None) {if valid_passphrase(&clear){return Ok(Zeroizing::new(String::from_utf8(clear.to_vec()).map_err(|_|Failure::RecoveryFailed)?))}}}}
    Err(Failure::RecoveryFailed)
}
fn check_cancelled(cancelled:&AtomicBool)->Result<(),Failure>{if cancelled.load(Ordering::Relaxed){Err(Failure::Cancelled)}else{Ok(())}}
fn copy_file(from:&Path,to:&Path,limit:u64,cancelled:&AtomicBool)->Result<(),Failure>{
    regular(from,limit)?;let mut reader=File::open(from).map_err(|_|Failure::UnsafeCompanions)?;let mut writer=OpenOptions::new().write(true).create_new(true).open(to).map_err(|_|Failure::ExportFailed)?;
    let mut b=vec![0u8;128*1024];let mut count=0u64;
    loop {check_cancelled(cancelled)?;let n=reader.read(&mut b).map_err(|_|Failure::ExportFailed)?;if n==0{break}count=count.checked_add(n as u64).filter(|c|*c<=limit).ok_or(Failure::InputTooLarge)?;writer.write_all(&b[..n]).map_err(|_|Failure::ExportFailed)?;}writer.sync_all().map_err(|_|Failure::ExportFailed)?;Ok(())
}
fn private_copy(input:&Input, validated:&Validated,cancelled:&AtomicBool)->Result<(TempDir,PathBuf),Failure>{
    let temp=tempfile::Builder::new().prefix("martyrdom-zoom-").tempdir().map_err(|_|Failure::ExportFailed)?;
    let db=temp.path().join(validated.family.filename());copy_file(&input.staged_path,&db,MAX_DB,cancelled)?;
    if let Some(wal)=&validated.wal {copy_file(wal,&temp.path().join(format!("{}-wal",validated.family.filename())),MAX_DB,cancelled)?}
    // SQLite recreates its SHM for the private copy; original SHM cannot safely be reused.
    Ok((temp,db))
}
fn verify(conn:&Connection,family:Family)->Result<bool,Failure>{
    let okay=conn.query_row("PRAGMA quick_check",[],|r|r.get::<_,String>(0)).map_err(|_|Failure::VerificationFailed)?;
    if okay!="ok"{return Err(Failure::VerificationFailed)}
    let count=if let Some(name)=family.schema(){
        conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",[name],|r|r.get::<_,i64>(0))
    }else{conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",[],|r|r.get::<_,i64>(0))}.map_err(|_|Failure::VerificationFailed)?;
    Ok(count>=1)
}
fn exported_path(root:&Path,input_id:&str,family:Family)->Result<(String,PathBuf),Failure>{
    let hash=hex::encode(Sha256::digest(input_id.as_bytes()));let component=format!("zoom-{}",&hash[..24]);
    let dir=root.join(&component);fs::create_dir(&dir).map_err(|_|Failure::ExportFailed)?;
    if !fs::symlink_metadata(&dir).is_ok_and(|m|m.file_type().is_dir()&&!m.file_type().is_symlink()) {return Err(Failure::ExportFailed)}
    #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;fs::set_permissions(&dir,fs::Permissions::from_mode(0o700)).map_err(|_|Failure::ExportFailed)?;}
    let name=format!("{}.sqlite",family.filename());Ok((format!("{component}/{name}"),dir.join(name)))
}
fn export(conn:&Connection,root:&Path,input_id:&str,family:Family,source:&str,cancelled:&AtomicBool)->Result<DerivedFile,Failure>{
    check_cancelled(cancelled)?;let (relative,target)=exported_path(root,input_id,family)?;
    let f=OpenOptions::new().write(true).create_new(true).open(&target).map_err(|_|Failure::ExportFailed)?;
    #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;f.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|_|Failure::ExportFailed)?;}drop(f);
    let result=(||{
        let escaped=target.to_string_lossy().replace('\'', "''");
        let command=format!("ATTACH DATABASE '{escaped}' AS martyrdom_plaintext KEY ''; SELECT sqlcipher_export('martyrdom_plaintext'); DETACH DATABASE martyrdom_plaintext;");
        conn.execute_batch(&command).map_err(|_|Failure::ExportFailed)?;
        check_cancelled(cancelled)?;
        regular(&target,MAX_DB)?;
        let mut file=File::open(&target).map_err(|_|Failure::ExportFailed)?;let mut header=[0u8;16];file.read_exact(&mut header).map_err(|_|Failure::ExportFailed)?;
        if header!=*b"SQLite format 3\0"{return Err(Failure::ExportFailed)}
        let plain=Connection::open_with_flags(&target,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|_|Failure::ExportFailed)?;
        plain.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;").map_err(|_|Failure::ExportFailed)?;
        if !verify(&plain,family).map_err(|_|Failure::ExportFailed)? {return Err(Failure::ExportFailed)}drop(plain);
        let mut hash=Sha256::new();let mut buf=vec![0u8;128*1024];let mut total=0u64;
        loop{check_cancelled(cancelled)?;let n=file.read(&mut buf).map_err(|_|Failure::ExportFailed)?;if n==0{break};total=total.checked_add(n as u64).filter(|n|*n<=MAX_DB).ok_or(Failure::InputTooLarge)?;hash.update(&buf[..n]);}
        File::options().write(true).open(&target).and_then(|f|f.sync_all()).map_err(|_|Failure::ExportFailed)?;
        Ok(DerivedFile{path:target.clone(),relative_path:relative,name:target.file_name().unwrap().to_string_lossy().into_owned(),relationship:"decrypted_copy",parent_container:source.to_owned(),size:total,sha256:hex::encode(hash.finalize())})
    })();if result.is_err(){let _=fs::remove_file(&target);}result
}
fn open_verified(db:&Path, passphrase:&str, family:Family, cancelled:&AtomicBool)->Result<(Connection,i32),Failure>{
    let mut header=[0u8;16];File::open(db).and_then(|mut f|f.read_exact(&mut header)).map_err(|_|Failure::VerificationFailed)?;
    if header==*b"SQLite format 3\0" {return Err(Failure::VerificationFailed)}
    for compatibility in [3,4] {
        check_cancelled(cancelled)?;
        let Ok(conn)=Connection::open_with_flags(db,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX) else {continue};
        let command=Zeroizing::new(format!("PRAGMA cipher_log_level=NONE; PRAGMA cipher_log_source=NONE; PRAGMA key='{}'; PRAGMA cipher_compatibility={compatibility}; PRAGMA kdf_iter=4000; PRAGMA cipher_page_size=1024; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;",passphrase));
        if conn.execute_batch(&command).is_err(){continue}
        match conn.query_row("PRAGMA cipher_status",[],|r|r.get::<_,i64>(0)) {
            Ok(1)=>{},
            Err(rusqlite::Error::QueryReturnedNoRows)=>{
                // Bundled SQLCipher 4.10 predates cipher_status (introduced 4.12).
                // Pin the known provider; plaintext headers and keyed HMAC reads
                // are separately checked below. Refuse unknown providers.
                if conn.query_row("PRAGMA cipher_version",[],|r|r.get::<_,String>(0)).ok().as_deref()!=Some("4.10.0 community"){continue}
            },
            _=>continue,
        }
        if conn.query_row("SELECT count(*) FROM sqlite_master",[],|r|r.get::<_,i64>(0)).is_err(){continue}
        match verify(&conn,family) {Ok(true)=>return Ok((conn,compatibility)),Ok(false)=>return Err(Failure::UnsupportedSchema),Err(_)=>continue}
    }
    Err(Failure::VerificationFailed)
}

pub fn process(input:&Input,config:&Config,cancelled:&AtomicBool)->Result<ResultFrames,Failure>{
    validate_config(config)?;check_cancelled(cancelled)?;
    let validated=validate(input,config.zoom_decrypt && config.zoom_passphrase.is_some())?;
    if validated.bytes>config.max_input_bytes.unwrap_or(MAX_GROUP).min(MAX_GROUP){return Err(Failure::InputTooLarge)}
    // A supplied INI is always authenticated as a Zoom DPAPI envelope, even when
    // the examiner supplies a direct SQLCipher passphrase. Only its absence is
    // permitted in direct-key mode; DPAPI and inventory remain companion-bound.
    let ini=validated.ini.as_ref().map(|path|read_ini(path)).transpose()?;
    let blob=ini.as_ref().map(|bytes|parse_ini(bytes)).transpose()?;
    if !config.zoom_decrypt {
        let artifact=Artifact{kind:"file.decrypted",category:"file",attributes:Map::from_iter([
            ("application".into(),json!("Zoom")),("database_family".into(),json!(validated.family.filename())),
            ("state".into(),json!("decryption_disabled")),("materialized".into(),json!(false)),
        ]),provenance:json!({"source":validated.source,"parser":ID,"parserVersion":VERSION,"locator":"zoom_native_sqlcipher_database"}),sensitivity:"restricted"};
        return Ok(ResultFrames{artifact,derived:None,stats:Stats{bytes_read:validated.bytes,records_seen:1,artifacts:1,..Stats::default()}})
    }
    let passphrase=recover_passphrase(&validated,config,blob.as_deref().map(|value|value.as_slice()))?;
    let (_temp,db)=private_copy(input,&validated,cancelled)?;
    let (conn,compatibility)=open_verified(&db,&passphrase,validated.family,cancelled)?;
    let output=config.output_directory.as_ref().ok_or(Failure::InvalidConfig)?;
        let derived=export(&conn,output,&input.input_id,validated.family,&validated.source,cancelled)?;
        let mut attrs=Map::new();
        attrs.insert("application".into(),json!("Zoom"));attrs.insert("format".into(),json!("sqlite"));attrs.insert("source_encryption".into(),json!("sqlcipher"));attrs.insert("decryption_authenticated".into(),json!(true));
        attrs.insert("validation".into(),json!(if validated.family==Family::Meeting {"sqlcipher_key_quick_check_unclassified_schema"} else {"sqlcipher_key_quick_check_and_zoom_kv"}));attrs.insert("profile".into(),json!(PROFILE));attrs.insert("sqlcipher_compatibility".into(),json!(compatibility));
        attrs.insert("database_family".into(),json!(validated.family.filename()));attrs.insert("schema_classification".into(),json!(if validated.family==Family::Meeting {"unclassified_meeting_schema"} else {"zoom_kv_gate"}));attrs.insert("derived_name".into(),json!(derived.name));attrs.insert("plaintext_bytes".into(),json!(derived.size));attrs.insert("plaintext_sha256".into(),json!(derived.sha256));attrs.insert("materialized".into(),json!(true));
        let artifact=Artifact {kind:"file.decrypted",category:"file",attributes:attrs,provenance:json!({"source":validated.source,"parser":ID,"parserVersion":VERSION,"locator":"zoom_native_sqlcipher_database"}),sensitivity:"restricted"};
    Ok(ResultFrames{artifact,derived:Some(derived),stats:Stats{bytes_read:validated.bytes,records_seen:1,artifacts:1,derived_files:1,..Stats::default()}})
}

#[cfg(test)]
mod real_fixture_tests {
    use super::*;

    // Opt-in: the fixture contains real case data and cannot be redistributed with this crate.
    // This exercises the same SQLCipher verification path used by process(), without claiming
    // that the missing original Zoom.us.ini or offline DPAPI recovery has been tested.
    #[test]
    fn published_marsha_database_opens_with_bundled_sqlcipher() {
        let (Ok(path), Ok(passphrase))=(std::env::var("MARTYRDOM_ZOOM_TEST_DB"),std::env::var("MARTYRDOM_ZOOM_TEST_PASSPHRASE")) else {return};
        let path=Path::new(&path);
        let data=fs::read(path).expect("read optional, examiner-supplied Zoom fixture");
        assert_eq!(data.len(),87040);
        assert_eq!(hex::encode(Sha256::digest(&data)),"3ba5d6503ed65dc100f9f858c54b67d3eb814299cec0a05d323d0b7092049bde");
        assert!(valid_passphrase(passphrase.as_bytes()));
        let scratch=tempfile::tempdir().expect("private test copy");
        let db=scratch.path().join("zoomus.enc.db");
        fs::write(&db,&data).expect("write private test copy");
        let (conn,profile)=open_verified(&db,&passphrase,Family::Main,&AtomicBool::new(false)).expect("bundled SQLCipher must authenticate real Zoom database");
        assert_eq!(profile,4);
        assert_eq!(conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table'",[],|r|r.get::<_,i64>(0)).unwrap(),21);
        assert_eq!(open_verified(&db,"0000000000000000000000000000000000000000000=",Family::Main,&AtomicBool::new(false)).err(),Some(Failure::VerificationFailed));
        // The public GitHub subset omits its original INI and directory metadata.
        // Reconstructed source_path is a protocol fixture, not original E01 provenance.
        let output=scratch.path().join("output");fs::create_dir(&output).unwrap();
        let input=Input{input_id:"marsha-public-db-subset".into(),object_id:None,staged_path:db,
            companions:vec![],metadata:Map::from_iter([
                ("source_path".into(),json!("Users/Examined/AppData/Roaming/Zoom/data/zoomus.enc.db")),
                ("companion_source_paths".into(),json!({})),
            ])};
        let config=Config{zoom_decrypt:true,max_input_bytes:None,zoom_format_profile:Some(PROFILE.into()),
            zoom_passphrase:Some(passphrase.clone()),dpapi_password:None,dpapi_prekey_hex:None,output_directory:Some(output)};
        let result=process(&input,&config,&AtomicBool::new(false)).expect("worker exports real Zoom database without inventing an INI");
        assert_eq!(result.artifact.attributes["sqlcipher_compatibility"],4);
        assert_eq!(result.artifact.sensitivity,"restricted");
        assert!(!serde_json::to_string(&result.artifact).unwrap().contains(&passphrase));
        let exported=result.derived.unwrap();
        assert!(fs::read(&exported.path).unwrap().starts_with(b"SQLite format 3\0"));
        let plain=Connection::open_with_flags(&exported.path,OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(plain.query_row("SELECT count(*) FROM sqlite_master WHERE name='zoom_kv'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }
}
