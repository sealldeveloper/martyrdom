use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use martyrdom_android_analyzer::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use rusqlite::Connection;
use serde_json::{Map, Value};
use tempfile::TempDir;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn input(path: &std::path::Path, source: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source.into()));
    metadata.insert(
        "basename".into(),
        Value::String(path.file_name().unwrap().to_string_lossy().into_owned()),
    );
    InputMessage {
        input_id: "test".into(),
        object_id: Some(7.into()),
        staged_path: path.into(),
        companions: Vec::new(),
        metadata,
    }
}
fn parse(path: &std::path::Path, source: &str) -> CollectingSink {
    let mut sink = CollectingSink::default();
    parse_input(
        &input(path, source),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    sink
}

#[test]
fn parses_accounts_preserving_credentials_and_extras() {
    let temp = TempDir::new().unwrap();
    let path = temp.path().join("accounts.db");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE accounts (_id INTEGER PRIMARY KEY,name TEXT,type TEXT,password TEXT,previous_name TEXT,last_password_entry_time_millis_epoch INTEGER);CREATE TABLE authtokens(accounts_id INTEGER,type TEXT,authtoken TEXT);CREATE TABLE extras(accounts_id INTEGER,key TEXT,value TEXT);INSERT INTO accounts VALUES(1,'alice@example.test','com.example','super-secret','old@example.test',1700000000123);INSERT INTO authtokens VALUES(1,'full','token-secret');INSERT INTO extras VALUES(1,'oauth_scope','read-mail');").unwrap();
    drop(db);
    let sink = parse(&path, "data/system/users/0/accounts.db");
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "mobile.account");
    assert_eq!(artifact.attributes["account_name"], "alice@example.test");
    assert_eq!(artifact.attributes["password"], "super-secret");
    assert_eq!(artifact.attributes["authtokens"][0]["type"], "full");
    assert_eq!(
        artifact.attributes["authtokens"][0]["authtoken"],
        "token-secret"
    );
    assert_eq!(artifact.attributes["extras"]["oauth_scope"], "read-mail");
    assert_eq!(artifact.attributes["credential_material_redacted"], false);
    assert_eq!(
        artifact.timestamp.as_deref(),
        Some("2023-11-14T22:13:20.123Z")
    );
}

#[test]
fn parses_sms_mms_calls_and_contacts_with_schema_discovery() {
    let temp = TempDir::new().unwrap();
    let sms = temp.path().join("mmssms.db");
    let db = Connection::open(&sms).unwrap();
    db.execute_batch("CREATE TABLE sms (_id INTEGER PRIMARY KEY,address TEXT,date INTEGER,date_sent INTEGER,type INTEGER,body TEXT,read INTEGER,status INTEGER,thread_id INTEGER,sub_id INTEGER,service_center TEXT,creator TEXT);INSERT INTO sms VALUES(1,'+15550001',1700000000123,1699999999000,1,'hello',1,0,9,1,'+15550000','com.android.messaging');CREATE TABLE pdu (_id INTEGER PRIMARY KEY,date INTEGER,date_sent INTEGER,msg_box INTEGER,read INTEGER,m_type INTEGER,sub TEXT,thread_id INTEGER,ct_t TEXT);INSERT INTO pdu VALUES(2,1700000100,1700000099,1,1,132,'photo',9,'application/vnd.wap.multipart.related');CREATE TABLE addr (_id INTEGER PRIMARY KEY,msg_id INTEGER,address TEXT,type INTEGER);INSERT INTO addr VALUES(1,2,'+15550002',137);INSERT INTO addr VALUES(2,2,'+15550003',151);CREATE TABLE part (_id INTEGER PRIMARY KEY,mid INTEGER,ct TEXT,name TEXT,text TEXT,_data TEXT,seq INTEGER);INSERT INTO part VALUES(1,2,'text/plain',NULL,'caption',NULL,0);INSERT INTO part VALUES(2,2,'image/jpeg','photo.jpg',NULL,'/data/user/0/app/parts/2',1);").unwrap();
    drop(db);
    let sink = parse(
        &sms,
        "data/user_de/0/com.android.providers.telephony/databases/mmssms.db",
    );
    assert_eq!(sink.artifacts.len(), 2);
    assert!(
        sink.artifacts
            .iter()
            .any(|a| a.attributes["message_kind"] == "sms" && a.attributes["body"] == "hello")
    );
    let mms = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["message_kind"] == "mms")
        .unwrap();
    assert_eq!(mms.attributes["attachment_count"], 1);
    assert_eq!(mms.attributes["from"][0], "+15550002");

    let contacts = temp.path().join("contacts2.db");
    let db = Connection::open(&contacts).unwrap();
    db.execute_batch("CREATE TABLE contacts (_id INTEGER PRIMARY KEY,display_name TEXT,times_contacted INTEGER,last_time_contacted INTEGER,starred INTEGER,deleted INTEGER);INSERT INTO contacts VALUES(1,'Alice',4,1700000000123,1,0);CREATE TABLE mimetypes (_id INTEGER PRIMARY KEY,mimetype TEXT);INSERT INTO mimetypes VALUES(1,'vnd.android.cursor.item/phone_v2');INSERT INTO mimetypes VALUES(2,'vnd.android.cursor.item/email_v2');CREATE TABLE data (_id INTEGER PRIMARY KEY,contact_id INTEGER,mimetype_id INTEGER,data1 TEXT,data2 TEXT,data3 TEXT,data4 TEXT);INSERT INTO data VALUES(1,1,1,'+15550001',NULL,NULL,NULL);INSERT INTO data VALUES(2,1,2,'alice@example.test',NULL,NULL,NULL);CREATE TABLE calls (_id INTEGER PRIMARY KEY,number TEXT,date INTEGER,duration INTEGER,type INTEGER,name TEXT,countryiso TEXT,geocoded_location TEXT,phone_account_id TEXT,via_number TEXT,features INTEGER);INSERT INTO calls VALUES(1,'+15550001',1700000200123,42,2,'Alice','US','Sydney','SIM1',NULL,0);").unwrap();
    drop(db);
    let sink = parse(
        &contacts,
        "data/user/0/com.android.providers.contacts/databases/contacts2.db",
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|a| a.artifact_type == "communications.contact"
                && a.attributes["phone_numbers"][0] == "+15550001")
    );
    assert!(sink.artifacts.iter().any(
        |a| a.artifact_type == "communications.call" && a.attributes["direction"] == "outgoing"
    ));
}

#[test]
fn wifi_xml_spans_cover_only_complete_network_elements() {
    let temp = TempDir::new().unwrap();
    let wifi = temp.path().join("WifiConfigStore.xml");
    let first = r#"<Network SSID="Café" Password="hidden-one"><string name="PreSharedKey">hidden-two</string></Network>"#;
    let second = r#"<w:Network ><string name="SSID">Lab</string><string name="WEPKey" value="hidden-three"/></w:Network>"#;
    let xml = format!(
        "\u{feff}<NetworkList xmlns:w='urn:test'><!-- α -->\r\n  {first}\n  {second}\n</NetworkList>"
    );
    fs::write(&wifi, &xml).unwrap();
    let sink = parse(&wifi, "data/misc/wifi/WifiConfigStore.xml");
    assert_eq!(sink.artifacts.len(), 2);
    for (artifact, expected) in sink.artifacts.iter().zip([first, second]) {
        let source = &artifact.provenance;
        assert_eq!(source.byte_offset, Some(xml.find(expected).unwrap() as u64));
        assert_eq!(source.byte_length, Some(expected.len() as u64));
        assert_eq!(artifact.attributes["credential_material_redacted"], false);
    }
    assert_eq!(sink.artifacts[0].attributes["password"], "hidden-one");
    assert_eq!(sink.artifacts[0].attributes["pre_shared_key"], "hidden-two");
    assert_eq!(sink.artifacts[1].attributes["wep_key"], "hidden-three");
}

#[test]
fn parses_wifi_and_packages_preserving_credentials() {
    let temp = TempDir::new().unwrap();
    let wifi = temp.path().join("WifiConfigStore.xml");
    fs::copy(fixture("WifiConfigStore.xml"), &wifi).unwrap();
    let sink = parse(&wifi, "data/misc/wifi/WifiConfigStore.xml");
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["ssid"], "Lab WiFi");
    assert_eq!(artifact.attributes["credential_material_redacted"], false);
    assert_eq!(
        artifact.attributes["pre_shared_key"],
        "fixture-secret-must-not-emit"
    );
    assert_eq!(
        artifact.timestamp.as_deref(),
        Some("2023-11-14T22:13:20.123Z")
    );

    let supplicant = temp.path().join("wpa_supplicant.conf");
    fs::copy(fixture("wpa_supplicant.conf"), &supplicant).unwrap();
    let sink = parse(&supplicant, "data/misc/wifi/wpa_supplicant.conf");
    assert_eq!(sink.artifacts[0].attributes["ssid"], "Fixture Network");
    assert_eq!(sink.artifacts[0].provenance.byte_offset, None);
    assert_eq!(sink.artifacts[0].provenance.byte_length, None);
    assert_eq!(
        sink.artifacts[0].attributes["credential_material_redacted"],
        false
    );
    assert_eq!(
        sink.artifacts[0].attributes["pre_shared_key"],
        "fixture-secret-must-not-emit"
    );

    let packages = temp.path().join("packages.xml");
    fs::copy(fixture("packages.xml"), &packages).unwrap();
    let sink = parse(&packages, "data/system/packages.xml");
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].artifact_type, "software.package");
    assert_eq!(
        sink.artifacts[0].attributes["package_name"],
        "com.example.app"
    );
    assert_eq!(
        sink.artifacts[0].timestamp.as_deref(),
        Some("2023-11-14T22:13:20.000Z")
    );
}

#[test]
fn parses_browser_maps_and_legacy_location_cache() {
    let temp = TempDir::new().unwrap();
    let browser = temp.path().join("browser2.db");
    let db = Connection::open(&browser).unwrap();
    db.execute_batch("CREATE TABLE bookmarks (_id INTEGER PRIMARY KEY,title TEXT,url TEXT,folder INTEGER,deleted INTEGER,created INTEGER,modified INTEGER);INSERT INTO bookmarks VALUES(1,'Docs','https://example.test',0,0,1700000000000,1700000001000);CREATE TABLE history (_id INTEGER PRIMARY KEY,title TEXT,url TEXT,created INTEGER,date INTEGER,visits INTEGER);INSERT INTO history VALUES(2,'Search','https://search.test',1690000000000,1700000002000,3);").unwrap();
    drop(db);
    let sink = parse(
        &browser,
        "data/user/0/com.android.browser/databases/browser2.db",
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|a| a.artifact_type == "web.bookmark")
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|a| a.artifact_type == "web.history")
    );

    let maps = temp.path().join("da_destination_history");
    let db = Connection::open(&maps).unwrap();
    db.execute_batch("CREATE TABLE destination_history (time INTEGER,dest_lat INTEGER,dest_lng INTEGER,dest_title TEXT,dest_address TEXT,dest_token TEXT,source_lat INTEGER,source_lng INTEGER);INSERT INTO destination_history VALUES(1700000000123,-33850000,151200000,'Harbour','Sydney','tok',-33860000,151210000);").unwrap();
    drop(db);
    let sink = parse(
        &maps,
        "data/user/0/com.google.android.apps.maps/databases/da_destination_history",
    );
    assert_eq!(sink.artifacts.len(), 2);
    assert!(
        sink.artifacts
            .iter()
            .all(|a| a.artifact_type == "geo.location")
    );
    assert!((sink.artifacts[0].attributes["latitude"].as_f64().unwrap() + 33.85).abs() < 1e-9);

    let cache = temp.path().join("cache.wifi");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    let key = b"00:11:22:33:44:55";
    bytes.extend_from_slice(&(key.len() as u16).to_be_bytes());
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(&25i32.to_be_bytes());
    bytes.extend_from_slice(&90i32.to_be_bytes());
    bytes.extend_from_slice(&(-33.85f64).to_bits().to_be_bytes());
    bytes.extend_from_slice(&(151.2f64).to_bits().to_be_bytes());
    bytes.extend_from_slice(&1_700_000_000_123i64.to_be_bytes());
    fs::write(&cache, bytes).unwrap();
    let sink = parse(
        &cache,
        "data/data/com.google.android.location/files/cache.wifi",
    );
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["bssid"], "00:11:22:33:44:55");
}

#[test]
fn directory_mode_is_bounded_and_ignores_unknown_files() {
    let temp = TempDir::new().unwrap();
    fs::write(
        temp.path().join("packages.list"),
        "com.example 10123 0 /data/user/0/com.example default 3003\n",
    )
    .unwrap();
    fs::write(temp.path().join("random.db"), b"not sqlite").unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(temp.path(), "android-root"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.inputs, 1);
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["package_name"], "com.example");
}

#[test]
fn cancellation_and_byte_limits_fail_closed() {
    let temp = TempDir::new().unwrap();
    let path = temp.path().join("packages.list");
    fs::write(
        &path,
        "com.example 10123 0 /data/user/0/com.example default 3003\n",
    )
    .unwrap();
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input(&path, "data/system/packages.list"),
        ParseConfig::default(),
        cancelled.clone(),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
    cancelled.store(false, Ordering::Relaxed);
    let error = parse_input(
        &input(&path, "data/system/packages.list"),
        ParseConfig {
            max_input_bytes: 1,
            ..ParseConfig::default()
        },
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::InputTooLarge { .. }));
}
