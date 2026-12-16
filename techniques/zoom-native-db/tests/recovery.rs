use std::{fs, path::Path, sync::atomic::AtomicBool};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use martyrdom_zoom_native_db::{Config, Failure, Input, PROFILE, process};
use rusqlite::Connection;
use serde_json::{Map, json};
use tempfile::TempDir;

// Independently documented Windows-format test blob from martyrdom-windows-dpapi
// known-answer tests. Its plaintext is NOT a Zoom passphrase; direct test only.
const BLOB_HEX: &str="01000000d08c9ddf0115d1118c7a00c04fc297eb0100000033f19f5ee340be4a8a2e2b4e62bd0cc6000000000200000000001066000000010000200000000d1af96e5e102266fd36d96ac7d1595552e5a4e972463f77e6e227f22d5fc8df000000000e8000000002000020000000834f3c5710c8a7474f7dbcea8ba28ab8e4d4443f50a0c63ff4eba1cce485295f20000000b61d7576c0c6caf3690edb247bde3f7edaa59580e3b4be1265ea78e8c1b8a61d400000001c03ab807147742649b6bdfd1c1344d178bb163842d70abacfd51233af909cb81a677ec05d8db996f587ef5ac410dc189beda756eb0d1b6ee376823e80968538";
const GUID:&str="5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
fn source(name:&str)->String{format!("Users/Examined/AppData/Roaming/Zoom/data/{name}")}
fn setup(name:&str, schema:&str,wal:bool)->(TempDir,Input,Config,String,Option<Connection>){ 
    let dir=tempfile::tempdir().unwrap();let db=dir.path().join(name);let ini=dir.path().join("Zoom.us.ini");let output=dir.path().join("output");fs::create_dir(&output).unwrap();
    let secret=STANDARD.encode([0x4du8;32]);
    let c=Connection::open(&db).unwrap();
    c.execute_batch(&format!("PRAGMA key='{secret}'; PRAGMA cipher_compatibility=4; PRAGMA kdf_iter=4000; PRAGMA cipher_page_size=1024; CREATE TABLE {schema}(id INTEGER, body TEXT); INSERT INTO {schema} VALUES(1,'private fixture body');")).unwrap();
    if wal {c.execute_batch(&format!("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO {schema} VALUES(2,'wal-only body');")).unwrap();}
    let blob=hex::decode(BLOB_HEX).unwrap();fs::write(&ini,format!("[ZoomChat]\nwin_osencrypt_key=ZWOSKEY{}\n",STANDARD.encode(blob))).unwrap();
    let mut names=Map::from_iter([("Zoom.us.ini".into(),json!(source("Zoom.us.ini")))]);
    let mut companions=vec![ini];
    if wal {for suffix in ["-wal","-shm"] {let sidecar=dir.path().join(format!("{name}{suffix}"));assert!(sidecar.exists());names.insert(format!("{name}{suffix}"),json!(source(&format!("{name}{suffix}"))));companions.push(sidecar);}}
    let input=Input{input_id:"zoom-synthetic".into(),object_id:None,staged_path:db,companions,metadata:Map::from_iter([("source_path".into(),json!(source(name))),("companion_source_paths".into(),json!(names))])};
    let config=Config{zoom_decrypt:true,max_input_bytes:None,zoom_format_profile:Some(PROFILE.into()),zoom_passphrase:Some(secret.clone()),dpapi_password:None,dpapi_prekey_hex:None,output_directory:Some(output)};
    let held=if wal {Some(c)} else {drop(c);None};
    (dir,input,config,secret,held)
}
fn run(input:&Input, config:&Config)->Result<martyrdom_zoom_native_db::ResultFrames,Failure>{process(input,config,&AtomicBool::new(false))}
#[test] fn main_db_exports_verified_restricted_plaintext(){
    let (_dir,input,config,secret,_held)=setup("zoomus.enc.db","zoom_kv",false);
    let result=run(&input,&config).unwrap();let derived=result.derived.unwrap();let payload=serde_json::to_string(&result.artifact).unwrap();
    assert_eq!(result.artifact.sensitivity,"restricted");assert_eq!(result.artifact.attributes["sqlcipher_compatibility"],4);assert_eq!(derived.relationship,"decrypted_copy");assert!(!payload.contains(&secret));assert!(!derived.relative_path.contains("Examined"));
    assert!(fs::read(&derived.path).unwrap().starts_with(b"SQLite format 3\0"));
    let plain=Connection::open(&derived.path).unwrap();assert_eq!(plain.query_row("SELECT body FROM zoom_kv",[],|r|r.get::<_,String>(0)).unwrap(),"private fixture body");
}
#[test] fn upper_case_evidence_basename_is_accepted(){
    let (_dir,input,config,_,_held)=setup("ZOOMUS.ENC.DB","zoom_kv",false);
    let result=run(&input,&config).unwrap();
    assert_eq!(result.artifact.attributes["database_family"],"zoomus.enc.db");
}
#[test] fn meeting_wal_rows_are_exported_from_private_snapshot(){
    let (_dir,input,config,_,_held)=setup("zoommeeting.enc.db","unclassified_meeting_table",true);
    let result=run(&input,&config).unwrap();assert_eq!(result.artifact.attributes["sqlcipher_compatibility"],4);assert_eq!(result.artifact.attributes["schema_classification"],"unclassified_meeting_schema");let plain=Connection::open(result.derived.unwrap().path).unwrap();
    assert_eq!(plain.query_row("SELECT body FROM unclassified_meeting_table WHERE id=2",[],|r|r.get::<_,String>(0)).unwrap(),"wal-only body");
}
#[test] fn wrong_key_and_mismatched_schema_refuse_plaintext(){
    let (_dir,input,mut config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);config.zoom_passphrase=Some(STANDARD.encode([0x5au8;32]));
    assert!(matches!(run(&input,&config),Err(Failure::VerificationFailed)));assert!(fs::read_dir(config.output_directory.as_ref().unwrap()).unwrap().next().is_none());
    let (_dir,input,config,_,_held)=setup("zoomus.enc.db","unknown_schema",false);
    assert!(matches!(run(&input,&config),Err(Failure::UnsupportedSchema)));
}
#[test] fn source_and_companion_provenance_fail_closed(){
    let (_dir,mut input,config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    input.metadata.insert("source_path".into(),json!("Users/Other/AppData/Roaming/Zoom/data/zoomus.enc.db"));
    assert!(matches!(run(&input,&config),Err(Failure::UnsafeCompanions)));
    let (_dir,mut input,config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    input.companions.push(input.companions[0].clone());assert!(matches!(run(&input,&config),Err(Failure::UnsafeCompanions)));
}
#[test] fn malformed_ini_and_missing_dpapi_context_are_safe(){
    let (_dir,input,config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    fs::write(&input.companions[0],b"[ZoomChat]\nwin_osencrypt_key=ZWOSKEYnot-base64").unwrap();
    assert!(matches!(run(&input,&config),Err(Failure::InvalidIni)));
    let (_dir,input,mut config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    config.zoom_passphrase=None;config.dpapi_password=Some("wrong-password".into());
    assert!(matches!(run(&input,&config),Err(Failure::MissingKey)));
}
#[test] fn only_direct_passphrase_can_open_a_partial_acquisition_without_ini(){
    let (_dir,mut input,mut config,secret,_held)=setup("zoomus.enc.db","zoom_kv",false);
    fs::remove_file(&input.companions[0]).unwrap();
    input.companions.clear();
    input.metadata.insert("companion_source_paths".into(),json!({}));
    let result=run(&input,&config).unwrap();
    assert_eq!(result.artifact.sensitivity,"restricted");
    assert_eq!(result.artifact.attributes["sqlcipher_compatibility"],4);
    assert!(!serde_json::to_string(&result.artifact).unwrap().contains(&secret));
    assert!(fs::read(result.derived.unwrap().path).unwrap().starts_with(b"SQLite format 3\0"));
    let output=config.output_directory.take();
    config.zoom_decrypt=false;config.zoom_passphrase=None;
    assert!(matches!(run(&input,&config),Err(Failure::UnsafeCompanions)));
    config.zoom_decrypt=true;config.dpapi_password=Some("password".into());config.output_directory=output;
    assert!(matches!(run(&input,&config),Err(Failure::UnsafeCompanions)));
}
#[test] fn inventory_without_secret_emits_no_derived_file(){
    let (_dir,input,mut config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    config.zoom_decrypt=false;config.zoom_passphrase=None;config.zoom_format_profile=None;config.output_directory=None;
    let result=run(&input,&config).unwrap();
    assert!(result.derived.is_none());assert_eq!(result.artifact.attributes["state"],"decryption_disabled");
    assert_eq!(result.artifact.sensitivity,"restricted");
    fs::write(&input.companions[0],b"[ZoomChat]\nwin_osencrypt_key=ZWOSKEYinvalid").unwrap();
    assert!(matches!(run(&input,&config),Err(Failure::InvalidIni)));
}
#[test] fn invalid_config_and_plaintext_do_not_decrypt(){
    let (_dir,input,mut config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    config.zoom_decrypt=false;assert!(matches!(run(&input,&config),Err(Failure::InvalidConfig)));config.zoom_decrypt=true;
    config.zoom_format_profile=Some("unknown".into());assert!(matches!(run(&input,&config),Err(Failure::InvalidConfig)));config.zoom_format_profile=Some(PROFILE.into());
    config.dpapi_password=Some("another-secret".into());assert!(matches!(run(&input,&config),Err(Failure::InvalidConfig)));config.dpapi_password=None;
    config.output_directory=Some(Path::new("relative").to_owned());assert!(matches!(run(&input,&config),Err(Failure::InvalidConfig)));
}
#[test] fn unencrypted_sqlite_and_existing_output_refuse_decryption(){
    let (_dir,input,config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    fs::remove_file(&input.staged_path).unwrap();
    let plain=Connection::open(&input.staged_path).unwrap();
    plain.execute_batch("CREATE TABLE zoom_kv(id INTEGER);").unwrap();drop(plain);
    assert!(matches!(run(&input,&config),Err(Failure::VerificationFailed)));
    let (_dir,input,config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    let first=run(&input,&config).unwrap().derived.unwrap();let before=fs::read(&first.path).unwrap();
    assert!(matches!(run(&input,&config),Err(Failure::ExportFailed)));
    assert_eq!(fs::read(&first.path).unwrap(),before);
}
#[test] fn windows_dpapi_fixture_is_real_and_authenticated(){
    let blob=hex::decode(BLOB_HEX).unwrap();
    let meta=martyrdom_windows_dpapi::parse_classic_dpapi_blob_metadata(&blob).unwrap();
    assert_eq!(meta.masterkey_guid,GUID);
    let master=hex::decode("9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3").unwrap();
    let master: [u8;64]=master.try_into().unwrap();
    assert_eq!(martyrdom_windows_dpapi::decrypt_classic_dpapi_blob(&blob,&master,None).unwrap().as_slice(),b"Some test string");
    assert!(martyrdom_windows_dpapi::decrypt_classic_dpapi_blob(&blob,&[0u8;64],None).is_err());
}
#[test] fn malformed_dpapi_masterkey_context_rejected(){
    let (_dir,mut input,mut config,_,_held)=setup("zoomus.enc.db","zoom_kv",false);
    config.zoom_passphrase=None;config.dpapi_password=Some("not-real".into());
    let key=input.staged_path.parent().unwrap().join(GUID);fs::write(&key,b"invalid-masterkey").unwrap();input.companions.push(key);
    input.metadata.get_mut("companion_source_paths").unwrap().as_object_mut().unwrap().insert(GUID.into(),json!(format!("Users/Different/AppData/Roaming/Microsoft/Protect/S-1-5-21-100/{GUID}")));
    assert!(matches!(run(&input,&config),Err(Failure::UnsafeCompanions)));
}
