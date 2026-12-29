use std::{
    collections::BTreeMap,
    io::Write,
    process::{Command, Stdio},
};

use plist::Value as PlistValue;
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::tempdir;

#[test]
fn protocol_accepts_mixed_case_manifest_basenames() {
    let directory = tempdir().unwrap();
    let sites_path = directory.path().join("fReQuEnTlYvIsItEdSiTeS.pLiSt");
    let site = PlistValue::Dictionary(
        BTreeMap::<String, PlistValue>::from([
            (
                "URL".into(),
                PlistValue::String("https://protocol-frequent.test/".into()),
            ),
            (
                "Title".into(),
                PlistValue::String("Protocol Frequent".into()),
            ),
        ])
        .into_iter()
        .collect(),
    );
    PlistValue::Dictionary(
        BTreeMap::<String, PlistValue>::from([(
            "FrequentlyVisitedSitesCache".into(),
            PlistValue::Array(vec![site]),
        )])
        .into_iter()
        .collect(),
    )
    .to_file_binary(&sites_path)
    .unwrap();

    let preferences_path = directory.path().join("cOm.ApPlE.sAfArI.pLiSt");
    PlistValue::Dictionary(
        BTreeMap::<String, PlistValue>::from([(
            "HomePage".into(),
            PlistValue::String("https://protocol-home.test/".into()),
        )])
        .into_iter()
        .collect(),
    )
    .to_file_binary(&preferences_path)
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-safari"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for message in [
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "mixed-case-smoke",
            "config": {"maxArtifacts": 100}
        }),
        json!({
            "type": "input",
            "input_id": "sites",
            "staged_path": sites_path,
            "companions": [],
            "metadata": {"profile_name": "Default"}
        }),
        json!({
            "type": "input",
            "input_id": "preferences",
            "staged_path": preferences_path,
            "companions": [],
            "metadata": {"profile_name": "Default"}
        }),
        json!({"type": "finish"}),
    ] {
        serde_json::to_writer(&mut stdin, &message).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .map(|frame| &frame["artifact"])
        .collect::<Vec<_>>();
    assert!(artifacts.iter().any(|artifact| {
        artifact["type"] == "web.top_site"
            && artifact["attributes"]["url"] == "https://protocol-frequent.test/"
    }));
    assert!(artifacts.iter().any(|artifact| {
        artifact["type"] == "web.preference"
            && artifact["attributes"]["value"] == "https://protocol-home.test/"
    }));
    assert!(
        frames
            .iter()
            .any(|frame| { frame["type"] == "complete" && frame["input_id"] == "sites" })
    );
    assert!(
        frames
            .iter()
            .any(|frame| { frame["type"] == "complete" && frame["input_id"] == "preferences" })
    );
}

#[test]
fn protocol_preserves_timestamp_and_profile_contract() {
    let directory = tempdir().unwrap();
    let history_path = directory.path().join("History.db");
    let database = Connection::open(&history_path).unwrap();
    database
        .execute_batch(
            "CREATE TABLE history_items(id INTEGER PRIMARY KEY,url TEXT,title TEXT,visit_count INTEGER,status_code INTEGER);
             CREATE TABLE history_visits(id INTEGER PRIMARY KEY,history_item INTEGER,visit_time INTEGER);
             INSERT INTO history_items VALUES(1,'https://large-time.test/','Large',2,200);
             INSERT INTO history_visits VALUES(9,1,9007199254740993);",
        )
        .unwrap();
    drop(database);

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-safari"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for message in [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"timestamp","config":{}}),
        json!({
            "type":"input",
            "input_id":"history",
            "staged_path":history_path,
            "companions":[],
            "metadata":{
                "source_path":"/Users/Alice/Library/Safari/Profiles/Research Profile/History.db"
            }
        }),
        json!({"type":"finish"}),
    ] {
        serde_json::to_writer(&mut stdin, &message).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let artifact = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|frame| frame["type"] == "artifact")
        .unwrap()["artifact"]
        .clone();
    let attributes = artifact["attributes"].as_object().unwrap();
    assert_eq!(attributes["raw_cfabsolute_time"], "9007199254740993");
    assert_eq!(attributes["timestamps"]["visit"]["raw"], "9007199254740993");
    assert_eq!(attributes["browser"], "Safari");
    assert_eq!(attributes["browser_family"], "safari");
    assert_eq!(attributes["profile"], "Research Profile");
    assert_eq!(attributes["profile_name"], "Research Profile");
    assert_eq!(
        attributes["profile_path"],
        "/Users/Alice/Library/Safari/Profiles/Research Profile"
    );
}

#[test]
fn protocol_parses_webkit_observations_database() {
    let directory = tempdir().unwrap();
    let obs_path = directory.path().join("observations.db");
    let database = Connection::open(&obs_path).unwrap();
    database
        .execute_batch(
            "CREATE TABLE ObservedDomains(
                domainID INTEGER PRIMARY KEY,
                registrableDomain TEXT NOT NULL,
                lastSeen REAL NOT NULL,
                hadUserInteraction INTEGER NOT NULL,
                mostRecentUserInteractionTime REAL NOT NULL,
                grandfathered INTEGER NOT NULL,
                isPrevalent INTEGER NOT NULL,
                isVeryPrevalent INTEGER NOT NULL,
                dataRecordsRemoved INTEGER NOT NULL
             );
             INSERT INTO ObservedDomains VALUES(1,'webkit.example',1672663385.0,1,1672663380.0,0,1,0,2);",
        )
        .unwrap();
    drop(database);

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-safari"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for message in [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"obs","config":{}}),
        json!({
            "type":"input",
            "input_id":"obs-1",
            "staged_path":obs_path,
            "companions":[],
            "metadata":{
                "source_path":"/private/var/mobile/Containers/Data/Application/UUID/Library/WebKit/WebsiteData/ResourceLoadStatistics/observations.db"
            }
        }),
        json!({"type":"finish"}),
    ] {
        serde_json::to_writer(&mut stdin, &message).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let artifact = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|frame| frame["type"] == "artifact")
        .unwrap()["artifact"]
        .clone();
    assert_eq!(artifact["type"], "web.history");
    assert_eq!(artifact["timestamp"], "2023-01-02T12:43:05.000000Z");
    assert_eq!(artifact["attributes"]["registrable_domain"], "webkit.example");
    assert_eq!(artifact["attributes"]["had_user_interaction"], true);
    assert_eq!(artifact["attributes"]["is_prevalent"], true);
    assert_eq!(artifact["attributes"]["data_records_removed"], 2);
}
