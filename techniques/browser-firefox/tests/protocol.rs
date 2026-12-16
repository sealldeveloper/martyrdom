use std::{
    io::Write,
    process::{Command, Stdio},
};

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::tempdir;

#[test]
fn fork_profiles_are_labeled_from_source_not_spoofed_metadata() {
    let temp = tempdir().unwrap();
    let mut frames = vec![json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"forks"})];
    let profiles = [
        ("C:/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/prefs.js", "Tor Browser", "profile.default"),
        ("C:/Users/Me/AppData/Roaming/Mullvad/MullvadBrowser/Profiles/54czqam8.default-release/prefs.js", "Mullvad Browser", "54czqam8.default-release"),
        ("/opt/mullvad-browser/Browser/MullvadBrowser/Data/Browser/profile.default/prefs.js", "Firefox-family (unattributed)", ""),
        ("C:/Users/A/AppData/Roaming/LibreWolf/Profiles/abc.default/prefs.js", "LibreWolf", "abc.default"),
        ("/home/a/.waterfox/w.default/prefs.js", "Waterfox", "w.default"),
        ("/home/a/.floorp/f.default/prefs.js", "Floorp", "f.default"),
        ("/home/a/.zen/z.default/prefs.js", "Zen Browser", "z.default"),
        ("/home/a/Downloads/prefs.js", "Firefox-family (unattributed)", ""),
    ];
    for (index, (source, _, _)) in profiles.iter().enumerate() {
        let directory = temp.path().join(index.to_string());
        std::fs::create_dir(&directory).unwrap();
        let staged = directory.join("prefs.js");
        std::fs::write(&staged, "user_pref(\"browser.startup.page\", 1);\n").unwrap();
        let metadata = if profiles[index].1 == "Firefox-family (unattributed)" {
            json!({"source_path":source})
        } else {
            json!({"source_path":source,"browser":"Mozilla Firefox"})
        };
        frames.push(json!({"type":"input","input_id":index.to_string(),"staged_path":staged,
            "metadata":metadata}));
    }
    frames.push(json!({"type":"finish"}));
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in frames { writeln!(stdin, "{frame}").unwrap(); }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let mut found = vec![false; profiles.len()];
    for line in std::str::from_utf8(&output.stdout).unwrap().lines() {
        let frame: Value = serde_json::from_str(line).unwrap();
        if frame["type"] != "artifact" { continue }
        let index: usize = frame["input_id"].as_str().unwrap().parse().unwrap();
        let (_, expected_browser, expected_profile) = profiles[index];
        assert_eq!(frame["artifact"]["attributes"]["browser"], expected_browser);
        if !expected_profile.is_empty() {
            assert_eq!(frame["artifact"]["attributes"]["profile"], expected_profile);
        }
        found[index] = true;
    }
    assert!(found.iter().all(|value| *value), "missing outputs: {found:?}");
}

#[test]
fn malformed_databases_do_not_interrupt_later_inputs() {
    let temp = tempdir().unwrap();
    let mut frames =
        vec![json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"mixed"})];
    for i in 0..6 {
        let dir = temp.path().join(i.to_string());
        std::fs::create_dir(&dir).unwrap();
        let (name, content) = if matches!(i, 1 | 4) {
            ("places.sqlite", "not a database")
        } else {
            ("prefs.js", "user_pref(\"browser.startup.page\", 1);\n")
        };
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        frames.push(
            json!({"type":"input","input_id":i.to_string(),"staged_path":path,
                           "metadata":{"source_path":name}}),
        );
    }
    frames.push(json!({"type":"finish"}));
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in frames {
        writeln!(stdin, "{frame}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let mut terminal = vec![0; 6];
    for line in std::str::from_utf8(&output.stdout).unwrap().lines() {
        let frame: Value = serde_json::from_str(line).unwrap();
        if frame["type"] == "ready" {
            continue;
        }
        let i: usize = frame["input_id"].as_str().unwrap().parse().unwrap();
        if matches!(i, 1 | 4) {
            assert_ne!(frame["type"], "artifact");
        }
        if frame["type"] == "error" || frame["type"] == "complete" {
            terminal[i] += 1;
            if matches!(i, 1 | 4) {
                assert_eq!(frame["type"], "error");
                assert_eq!(frame["recoverable"], true);
            } else {
                assert_eq!(frame["type"], "complete");
            }
        }
    }
    assert_eq!(terminal, [1; 6]);
}

#[test]
fn protocol_dispatches_places_and_favicons_and_enriches_profile_context() {
    let temp = tempdir().unwrap();
    let profile = temp.path().join("profile");
    std::fs::create_dir(&profile).unwrap();

    let places_path = profile.join("places.sqlite");
    let places = Connection::open(&places_path).unwrap();
    places
        .execute_batch(
            "PRAGMA user_version=23;
             CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT NOT NULL,favicon_id INTEGER);
             CREATE TABLE moz_favicons(
               id INTEGER PRIMARY KEY,url TEXT NOT NULL,data BLOB,mime_type TEXT,
               expiration INTEGER,guid TEXT
             );
             INSERT INTO moz_favicons VALUES(
               8,'https://legacy.test/favicon.ico',X'010203','image/png',
               1700000000123456,'legacy-guid'
             );
             INSERT INTO moz_places VALUES(4,'https://legacy.test/private',8);",
        )
        .unwrap();
    drop(places);

    let favicons_path = profile.join("favicons.sqlite");
    let favicons = Connection::open(&favicons_path).unwrap();
    favicons
        .execute_batch(
            "PRAGMA user_version=65;
             CREATE TABLE moz_icons(
               id INTEGER PRIMARY KEY,icon_url TEXT NOT NULL,fixed_icon_url_hash INTEGER,
               width INTEGER,root INTEGER,color INTEGER,expire_ms INTEGER,flags INTEGER,data BLOB
             );
             CREATE TABLE moz_pages_w_icons(id INTEGER PRIMARY KEY,page_url TEXT NOT NULL,page_url_hash INTEGER);
             CREATE TABLE moz_icons_to_pages(
               page_id INTEGER NOT NULL,icon_id INTEGER NOT NULL,expire_ms INTEGER,
               PRIMARY KEY(page_id,icon_id)
             ) WITHOUT ROWID;
             INSERT INTO moz_icons VALUES(
               7,'https://modern.test/favicon.ico',123,32,1,1122867,
               1700000000123,5,X'89504E47'
             );
             INSERT INTO moz_pages_w_icons VALUES(3,'https://modern.test/account',456);
             INSERT INTO moz_icons_to_pages VALUES(3,7,1700000000456);",
        )
        .unwrap();
    drop(favicons);

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let frames = [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"protocol-test","config":{"maxArtifacts":100}}),
        json!({
            "type":"input",
            "input_id":"places-1",
            "object_id":"file-places",
            "staged_path":places_path,
            "companions":[],
            "metadata":{"source_path":"USERS/Jimmy Wilson/AppData/Roaming/Mozilla/Firefox/Profiles/8pp14cbi.default/places.sqlite"}
        }),
        json!({
            "type":"input",
            "input_id":"favicons-1",
            "object_id":"file-favicons",
            "staged_path":favicons_path,
            "companions":["favicons.sqlite-wal"],
            "metadata":{"source_path":"USERS/Jimmy Wilson/AppData/Roaming/Mozilla/Firefox/Profiles/8pp14cbi.default/favicons.sqlite"}
        }),
        json!({"type":"finish"}),
    ];
    for frame in frames {
        serde_json::to_writer(&mut stdin, &frame).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let parsed = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let artifacts = parsed
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2, "protocol output: {stdout}");
    assert!(artifacts.iter().all(|frame| {
        frame["artifact"]["type"] == "web.favicon"
            && frame["artifact"]["attributes"]["browser_family"] == "firefox"
            && frame["artifact"]["attributes"]["browser"] == "Mozilla Firefox"
            && frame["artifact"]["attributes"]["profile"] == "8pp14cbi.default"
            && frame["artifact"]["attributes"]["profile_name"] == "8pp14cbi.default"
            && frame["artifact"]["attributes"]["profile_path"]
                == "USERS/Jimmy Wilson/AppData/Roaming/Mozilla/Firefox/Profiles/8pp14cbi.default"
    }));
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["staged_companion_count"],
        0
    );
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["staged_companion_count"],
        1
    );
    assert!(!stdout.contains("89504E47"));
    assert!(!stdout.contains("010203"));
    assert_eq!(
        parsed
            .iter()
            .filter(|frame| frame["type"] == "complete")
            .count(),
        2
    );
}
