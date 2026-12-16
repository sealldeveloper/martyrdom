use martyrdom_macos_pim::{CollectingSink, InputMessage, ParseConfig, PluginError, parse_input};
use rusqlite::Connection;
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;

fn run(sql: &str, config: ParseConfig) -> Result<CollectingSink, PluginError> {
    let temp = tempfile::tempdir()?;
    let staged_path = temp.path().join("opaque");
    Connection::open(&staged_path)?.execute_batch(sql)?;
    let input = InputMessage {
        input_id: "synthetic".into(),
        object_id: Some(json!(42)),
        staged_path,
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!("/example/db"))]),
    };
    let mut sink = CollectingSink::default();
    parse_input(&input, config, &AtomicBool::new(false), &mut sink)?;
    Ok(sink)
}

const CHAT: &str = "CREATE TABLE message(guid,date,date_read,is_from_me,handle_id,text,attributedBody);
    INSERT INTO message VALUES ('A',700000000000000123,0,1,2,'omit',X'CAFE'),('B',700000000,700000001,0,2,'omit',NULL);";

#[test]
fn message_units_precision_and_provenance() {
    let rows = run(CHAT, ParseConfig::default()).unwrap().artifacts;
    assert_eq!(rows.len(), 2);
    let a = &rows[0];
    assert_eq!(a.artifact_type, "macos.message");
    assert_eq!(a.attributes["fields"]["date"], 700000000000000123_i64);
    assert_eq!(a.attributes["times"]["date"]["unit"], "apple_ns");
    assert!(a.timestamp.as_ref().unwrap().ends_with(".000000123+00:00"));
    assert!(a.attributes["times"].get("date_read").is_none());
    assert_eq!(rows[1].attributes["times"]["date"]["unit"], "apple_s");
    assert_eq!(a.provenance.locator, "message.ROWID=1");
    assert_eq!(a.provenance.source, "/example/db");
    assert_eq!(a.provenance.source_object_id, Some(json!(42)));
    assert!(!serde_json::to_string(&rows).unwrap().contains("omit"));
}

#[test]
fn mixed_stores_filter_non_targets_and_omit_payloads() {
    for (kind, sql, field, value) in [
        ("facetime_call", "CREATE TABLE ZCALLRECORD(Z_PK,ZDATE,ZDURATION,ZCALLTYPE,ZADDRESS);
            INSERT INTO ZCALLRECORD VALUES(1,10,5,1,'omit'),(2,10,3,16,'example');", "ZADDRESS", json!("example")),
        ("note", "CREATE TABLE ZICCLOUDSYNCINGOBJECT(Z_PK,ZIDENTIFIER,ZNOTEDATA,ZMODIFICATIONDATE1,ZTITLE1);
            INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES(1,'folder',NULL,10,'omit'),(2,'note',4,10,'omit');", "ZNOTEDATA", json!(4)),
        ("airdrop_quarantine", "CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp,LSQuarantineEventIdentifier,LSQuarantineAgentName,LSQuarantineDataURLString);
            INSERT INTO LSQuarantineEvent VALUES(10,'a','Safari','omit'),(10,'b','AirDrop','omit');", "LSQuarantineEventIdentifier", json!("b")),
        ("mail_message", "CREATE TABLE messages(mailbox,date_received,sender,subject,summary);
            INSERT INTO messages VALUES(1,978307210,42,'omit','omit');", "sender", json!(42)),
        ("note", "CREATE TABLE ZNOTE(Z_PK,ZBODY,ZCREATIONDATE,ZMODIFICATIONDATE,ZTITLE);
            INSERT INTO ZNOTE VALUES(1,2,1,10,'omit');", "ZBODY", json!(2)),
        ("reminder", "CREATE TABLE ZREMCDREMINDER(Z_PK,ZCOMPLETED,ZLIST,ZCREATIONDATE,ZTITLE);
            INSERT INTO ZREMCDREMINDER VALUES(1,1,9,10,'omit');", "ZLIST", json!(9)),
        ("voice_memo", "CREATE TABLE ZCLOUDRECORDING(Z_PK,ZDATE,ZDURATION,ZPATH);
            INSERT INTO ZCLOUDRECORDING VALUES(1,10,12.5,'omit');", "ZDURATION", json!(12.5)),
        ("maps_history", "CREATE TABLE ZHISTORYITEM(Z_PK,ZCREATETIME,ZMODIFICATIONTIME,ZQUERY,Z_ENT);
            INSERT INTO ZHISTORYITEM VALUES(1,10,20,'omit',5);", "Z_ENT", json!(5)),
    ] {
        let rows = run(sql, ParseConfig::default()).unwrap().artifacts;
        assert_eq!(rows.len(), 1, "{kind}");
        assert_eq!(rows[0].artifact_type, format!("macos.{kind}"));
        assert_eq!(rows[0].timestamp.as_deref(), Some("2001-01-01T00:00:10+00:00"));
        assert_eq!(rows[0].attributes["fields"][field], value);
        assert!(!serde_json::to_string(&rows).unwrap().contains("omit"));
    }
}

#[test]
fn photos_variants_text_bounds_and_blobs() {
    for table in ["ZASSET", "ZGENERICASSET"] {
        let sql = format!(
            "CREATE TABLE {table}(Z_PK,ZDATECREATED,ZFILENAME,ZUUID,ZWIDTH);
            INSERT INTO {table} VALUES(32,10,hex(zeroblob(200)),X'1122',1200);"
        );
        let rows = run(
            &sql,
            ParseConfig {
                max_text_bytes: 256,
                ..Default::default()
            },
        )
        .unwrap()
        .artifacts;
        assert_eq!(rows[0].artifact_type, "macos.photo_asset");
        assert_eq!(rows[0].provenance.locator, format!("{table}.Z_PK=32"));
        assert_eq!(
            rows[0].attributes["fields"],
            json!({"Z_PK":32,"ZDATECREATED":10,"ZWIDTH":1200})
        );
    }
}

#[test]
fn rejects_lookalikes_and_enforces_limits() {
    assert!(matches!(
        run("CREATE TABLE message(date,guid,text)", Default::default()),
        Err(PluginError::UnsupportedInput(_))
    ));
    assert!(matches!(
        run(
            CHAT,
            ParseConfig {
                max_artifacts: 1,
                ..Default::default()
            }
        ),
        Err(PluginError::ArtifactLimit(1))
    ));
    assert!(matches!(
        run(
            CHAT,
            ParseConfig {
                max_records: 1,
                ..Default::default()
            }
        ),
        Err(PluginError::RecordLimit(1))
    ));
}
