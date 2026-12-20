use std::{fs, path::Path, sync::atomic::AtomicBool};
use martyrdom_skype_classic::{admissible_source, parse, Config, Error, Input, Observation};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const SOURCE: &str = "C:\\Users\\Researcher\\AppData\\Roaming\\Skype\\legacy-profile\\main.db";
fn fixture(sql: &str) -> (TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("staged.bin");
    let db = Connection::open(&file).unwrap();
    db.execute_batch("CREATE TABLE Messages (id INTEGER PRIMARY KEY, timestamp INTEGER, author TEXT, from_dispname TEXT, chatname TEXT, body_xml TEXT, access_token TEXT); CREATE TABLE Chats (id INTEGER, passwordhint TEXT); CREATE TABLE Conversations (id INTEGER, opt_access_token TEXT);").unwrap();
    db.execute_batch(sql).unwrap(); drop(db);
    (dir, file)
}
fn input(path: &Path) -> Input {
    let mut meta=Map::new(); meta.insert("source_path".into(), json!(SOURCE));
    Input { input_id:"one".into(), staged_path:path.into(), object_id:None, companions:vec![], metadata:meta }
}
fn run(input: &Input) -> Result<(martyrdom_skype_classic::Stats,Vec<Observation>), Error> {
    parse(input, Config::default(), &AtomicBool::new(false))
}
fn artifacts(observations:&[Observation])->Vec<Value> {
    observations.iter().filter_map(|o| match o {Observation::Artifact(a)=>Some(serde_json::to_value(a).unwrap()), _=>None}).collect()
}
#[test]
fn strict_original_paths() {
    assert!(admissible_source(SOURCE));
    assert!(admissible_source("/Users/R/AppData/Roaming/Skype/profile/main.db"));
    assert!(admissible_source("Users/R/AppData/Roaming/Skype/profile/main.db"));
    for bad in ["relative/Users/R/AppData/Roaming/Skype/p/main.db", "//server/Users/R/AppData/Roaming/Skype/p/main.db",
        "C:/Users/R/AppData/Local/Skype/p/main.db", "C:/Users/R/AppData/Roaming/Skype/p/main.db-wal",
        "C:/Users/R/AppData/Roaming/Skype/p/other/main.db", "C:/Users/R/AppData/Roaming/Skype/../main.db",
        "C:/Users/R/AppData/Roaming/Skype/p%2Fother/main.db", "C:/Users/R/AppData/Roaming/Skype/p/main.db:evil",
        "C:/Users/R/AppData/Roaming/Microsoft.SkypeApp/p/main.db", "\\\\host\\Users\\R\\AppData\\Roaming\\Skype\\p\\main.db"] {
        assert!(!admissible_source(bad),"unexpected accepted path");
    }
}
#[test]
fn schema_metadata_and_no_secret_leakage() {
    let (_dir,path)=fixture("INSERT INTO Messages VALUES (1, 1375219588, 'alice', 'Display', 'chat:1', 'plain hello', 'hidden-token-4'); INSERT INTO Chats VALUES (1,'hint-5'); INSERT INTO Conversations VALUES (1,'secret-6'); INSERT INTO Messages VALUES (2, 1375219589, 'bob','Bob','chat:1','password=secret-7', 'token-8'); INSERT INTO Messages VALUES (3, 1375219590, 'bob','Bob','chat:1','<a href=\"token-9\">link</a>',NULL);");
    let (stats,observations)=run(&input(&path)).unwrap();
    assert_eq!(stats.messages,3);
    let records=artifacts(&observations);
    assert_eq!(records.len(),3);
    let mut image_relative = input(&path);
    image_relative.metadata.insert("source_path".into(), json!("Users/Researcher/AppData/Roaming/Skype/legacy-profile/main.db"));
    let (relative_stats, relative_observations) = run(&image_relative).unwrap();
    assert_eq!(relative_stats.messages, 3, "directory indexing must admit image-relative sources");
    assert_eq!(artifacts(&relative_observations)[0]["attributes"]["source_file"],
        "Users/Researcher/AppData/Roaming/Skype/legacy-profile/main.db");
    assert_eq!(records[0]["type"],"chat.message");
    assert_eq!(records[0]["attributes"]["body"],"plain hello");
    assert_eq!(records[0]["attributes"]["content_format"],"plain_text");
    assert_eq!(records[0]["timestamp"],"2013-07-30T21:26:28Z");
    assert!(records[1]["attributes"].get("body").is_none());
    assert!(records[2]["attributes"].get("body").is_none());
    assert!(observations.iter().any(|o|matches!(o,Observation::Warning("SNAPSHOT_ONLY",_))));
    let serialized=serde_json::to_string(&records).unwrap();
    for secret in ["hidden-token-4","hint-5","secret-6","secret-7","token-8","token-9","Display"] {
        assert!(!serialized.contains(secret),"sensitive column leaked");
    }
}
#[test]
fn malformed_schema_and_wal_rejected() {
    let (_dir,path)=fixture("INSERT INTO Messages VALUES (1, 1375219588,'a','d','c','hello',NULL);");
    let mut bytes=fs::read(&path).unwrap();
    bytes[18]=2; bytes[19]=2; fs::write(&path,&bytes).unwrap();
    assert!(matches!(run(&input(&path)), Err(Error::Malformed)));
    bytes[18]=1;bytes[19]=1;fs::write(&path,&bytes).unwrap();
    let mut corrupted=bytes.clone(); corrupted[0]=0; fs::write(&path,&corrupted).unwrap();
    assert!(matches!(run(&input(&path)), Err(Error::Malformed)));
    let (_dir,other)=fixture("INSERT INTO Messages VALUES (1, 1375219588,'a','d','c','hello',NULL);");
    let mut inp=input(&other);inp.metadata.insert("source_path".into(),json!("C:/Users/R/AppData/Local/Skype/p/main.db"));
    assert!(matches!(run(&inp),Err(Error::Unsafe)));
    let dir=tempfile::tempdir().unwrap(); let wrong=dir.path().join("staged");
    let db=Connection::open(&wrong).unwrap(); db.execute_batch("CREATE TABLE Messages(id, timestamp, author, chatname, body_xml); CREATE TABLE Chats(id); CREATE TABLE Conversations(id);").unwrap(); drop(db);
    assert!(matches!(run(&input(&wrong)),Err(Error::Malformed)));
}
#[test]
fn oversize_partial_and_companions_rejected() {
    let (_dir,path)=fixture("");
    let mut inp=input(&path);inp.companions.push(path.with_extension("db-wal"));
    assert!(matches!(run(&inp),Err(Error::Unsafe)));
    inp.companions.clear(); inp.metadata.insert("partial".into(),json!(false));
    assert!(matches!(run(&inp),Err(Error::Unsafe)));
    inp.metadata.remove("partial");inp.metadata.insert("size".into(),json!(1));
    assert!(matches!(run(&inp),Err(Error::Changed)));
    inp.metadata.insert("size".into(),json!(33554433u64));
    assert!(matches!(parse(&inp, Config {max_input_bytes: 33_554_432}, &AtomicBool::new(false)),Err(Error::Limit)));
    inp.metadata.remove("size");
    assert!(matches!(parse(&inp, Config {max_input_bytes:1}, &AtomicBool::new(false)),Err(Error::Limit)));
    #[cfg(unix)] {
        let link=path.with_extension("link"); std::os::unix::fs::symlink(&path,&link).unwrap();
        assert!(matches!(run(&input(&link)),Err(Error::Unsafe)));
    }
}
#[test]
fn future_dates_and_blob_bodies_not_emitted() {
    let (_dir,path)=fixture("INSERT INTO Messages VALUES(1,13727168620,'a','d','c','plain',NULL); INSERT INTO Messages VALUES(2,1375219588,'a','d','c',X'0011223344',NULL);");
    let (stats,obs)=run(&input(&path)).unwrap(); assert_eq!(stats.records_seen,2); assert_eq!(stats.messages,1);
    assert!(obs.iter().any(|o|matches!(o,Observation::Warning("INVALID_TIMESTAMP",_))));
    assert!(artifacts(&obs)[0]["attributes"].get("body").is_none());
}
#[test]
fn bounded_rows_and_text() {
    let (dir,path)=fixture("");
    let db=Connection::open(&path).unwrap();
    let body="z".repeat(2049);
    db.execute("INSERT INTO Messages(id,timestamp,author,from_dispname,chatname,body_xml) VALUES(1,1375219588,'sender','display','chat',?1)",[body]).unwrap();
    let tx=db.unchecked_transaction().unwrap();
    for id in 2..=1002 {
        tx.execute("INSERT INTO Messages(id,timestamp,author,from_dispname,chatname,body_xml) VALUES(?1,1375219588,'sender','display','chat','hello')",[id]).unwrap();
    }
    tx.commit().unwrap(); drop(db);
    let (stats,obs)=run(&input(&path)).unwrap();
    assert_eq!(stats.records_seen,1002);
    assert_eq!(stats.messages,1002);
    assert!(artifacts(&obs)[0]["attributes"].get("body").is_none());
    assert!(!obs.iter().any(|o|matches!(o,Observation::Warning("ROW_LIMIT",_))));
    drop(dir);
}
#[test]
fn optional_pinned_public_plaso_fixture() {
    let Ok(path)=std::env::var("SKYPE_CLASSIC_FIXTURE_PATH") else {return;};
    let bytes=fs::read(path).unwrap();
    assert_eq!(bytes.len(),344064,"unexpected public fixture length");
    assert_eq!(format!("{:x}",Sha256::digest(&bytes)),"fb52eae51d359b2ed060416dcf9725442fa0b495db32972529e9e75b34c533bb","unexpected public fixture hash");
    let dir=tempfile::tempdir().unwrap();let file=dir.path().join("staged"); fs::write(&file,bytes).unwrap();
    let (stats,obs)=run(&input(&file)).unwrap();
    assert_eq!(stats.records_seen,15);
    assert!((1..=15).contains(&stats.messages));
    assert_eq!(artifacts(&obs).len(),stats.messages as usize);
    // Deliberately never print or snapshot fixture message bodies or identities.
}
