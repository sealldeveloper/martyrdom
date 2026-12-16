use std::{
    collections::BTreeSet,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::tempdir;

fn sqlite(path: &Path, sql: &str) {
    let connection = Connection::open(path).unwrap();
    connection.execute_batch(sql).unwrap();
}

fn assert_timestamp_contract(artifact: &Value) {
    let attributes = artifact["attributes"].as_object().unwrap();
    for (key, value) in attributes {
        if key.starts_with("raw_") {
            assert!(value.is_string(), "{key} was not a string in {artifact}");
        }
    }
    if !artifact["timestamp"].is_null() {
        let timestamps = attributes
            .get("timestamps")
            .and_then(Value::as_object)
            .expect("normalized timestamp requires structured timestamps");
        for timestamp in timestamps.values() {
            for key in [
                "raw",
                "sourceField",
                "epoch",
                "unit",
                "precision",
                "timezone",
            ] {
                assert!(timestamp[key].is_string(), "missing {key} in {timestamp}");
            }
        }
    }
}

fn moz_lz4(payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::new();
    framed.extend_from_slice(b"mozLz40\0");
    framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    framed.extend_from_slice(&lz4_flex::block::compress(payload));
    framed
}

#[test]
fn manifest_selects_primary_and_backup_login_json() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    let selectors = manifest["selectors"].as_array().unwrap();
    for basename in ["logins.json", "logins-backup.json"] {
        assert!(selectors.iter().any(|selector| {
            selector["basename"] == basename && selector["sourceRootOnly"] != true
        }));
        assert!(selectors.iter().any(|selector| {
            selector["basename"] == basename && selector["sourceRootOnly"] == true
        }));
    }
}

#[test]
fn fork_selectors_cover_artifacts_without_generic_browser_or_download_roots() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    ).unwrap();
    let selectors = manifest["selectors"].as_array().unwrap();
    let fork_roots = [
        "/TorBrowser/Data/Browser/profile.default/",
        "/AppData/Roaming/Mullvad/MullvadBrowser/Profiles/",
        "/AppData/Roaming/LibreWolf/Profiles/",
        "/.config/librewolf/librewolf/",
        "/AppData/Roaming/Waterfox/Profiles/",
        "/AppData/Roaming/Floorp/Profiles/",
        "/AppData/Roaming/zen/Profiles/",
    ];
    for basename in ["places.sqlite", "cookies.sqlite", "logins.json", "prefs.js", "extensions.json"] {
        for root in fork_roots {
            assert!(selectors.iter().any(|selector| selector["basename"] == basename
                && selector["pathContainsAny"].as_array().is_some_and(|paths| paths.iter().any(|path| path == root))),
                "missing {basename} under {root}");
        }
    }
    for selector in selectors {
        if let Some(paths) = selector["pathContainsAny"].as_array() {
            assert!(paths.iter().all(|path| path != "/Browser/" && path != "/Profiles/" && path != "/Downloads/" && path != "/MullvadBrowser/Data/Browser/profile.default/"));
            assert!(paths.len() <= 32);
        }
    }
}

#[test]
fn seamonkey_and_pale_moon_select_only_documented_places_roots() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    ).unwrap();
    let selectors = manifest["selectors"].as_array().unwrap();
    let roots = [
        "/AppData/Roaming/Mozilla/SeaMonkey/Profiles/",
        "/.mozilla/seamonkey/",
        "/Library/Application Support/SeaMonkey/Profiles/",
        "/AppData/Roaming/Moonchild Productions/Pale Moon/Profiles/",
        "/.moonchild productions/pale moon/",
    ];
    for root in roots {
        let matching: Vec<_> = selectors.iter().filter(|selector| {
            selector["pathContainsAny"].as_array().is_some_and(|paths| paths.iter().any(|path| path == root))
        }).collect();
        assert_eq!(matching.len(), 1, "{root}");
        assert_eq!(matching[0]["basename"], "places.sqlite", "{root}");
        assert_eq!(matching[0]["caseSensitive"], false, "{root}");
    }
    assert!(!selectors.iter().any(|selector| selector["pathContainsAny"].as_array()
        .is_some_and(|paths| paths.iter().any(|path| path == "/Library/Application Support/Pale Moon/Profiles/"))));
}

#[test]
fn seamonkey_and_pale_moon_places_emit_attributed_schema_gated_history() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("places.sqlite");
    sqlite(&path, "CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
        INSERT INTO moz_places VALUES(1,'https://example.test/sea','Sea',2,1700000000000000);");
    let sources = [
        ("SeaMonkey", "C:/Users/A/AppData/Roaming/Mozilla/SeaMonkey/Profiles/abc.default/places.sqlite"),
        ("Pale Moon", "/home/a/.moonchild productions/pale moon/abc.default/places.sqlite"),
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in std::iter::once(json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"fork-places","config":{"maxArtifacts":100}}))
        .chain(sources.iter().enumerate().map(|(i, (_, source))| json!({
            "type":"input","input_id":format!("fork-{i}"),"staged_path":path,"companions":[],
            "metadata":{"source_path":source}
        })))
        .chain(std::iter::once(json!({"type":"finish"}))) {
        serde_json::to_writer(&mut stdin, &frame).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames: Vec<Value> = stdout.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert!(!frames.iter().any(|frame| frame["type"] == "error"), "{stdout}");
    for (i, (browser, source)) in sources.iter().enumerate() {
        let artifact = frames.iter().find(|frame| frame["type"] == "artifact" && frame["input_id"] == format!("fork-{i}"))
            .unwrap_or_else(|| panic!("missing fork {i} artifact: {stdout}"));
        assert_eq!(artifact["artifact"]["type"], "web.history");
        assert_eq!(artifact["artifact"]["attributes"]["browser"], *browser);
        assert_eq!(artifact["artifact"]["attributes"]["browser_family"],
            if *browser == "SeaMonkey" { "mozilla-suite" } else { "goanna" });
        assert_eq!(artifact["artifact"]["attributes"]["profile_name"], "abc.default");
        assert_eq!(artifact["artifact"]["attributes"]["source_path"], *source);
        assert_timestamp_contract(&artifact["artifact"]);
    }
}

#[test]
fn protocol_dispatches_dedicated_profile_artifacts_without_secret_leaks() {
    let temp = tempdir().unwrap();
    let profile = temp.path().join("Profiles").join("test.default");
    std::fs::create_dir_all(&profile).unwrap();

    sqlite(
        &profile.join("downloads.sqlite"),
        "CREATE TABLE moz_downloads(
           id INTEGER PRIMARY KEY,name TEXT,source TEXT,target TEXT,startTime INTEGER,endTime INTEGER,
           state INTEGER,referrer TEXT,currBytes INTEGER,maxBytes INTEGER,mimeType TEXT
         );
         INSERT INTO moz_downloads VALUES(
           1,'download.bin','https://download.test/file','file:///tmp/download.bin',
           1700000000000000,1700000001000000,1,'https://download.test/',42,42,
           'application/octet-stream'
         );",
    );
    sqlite(
        &profile.join("cookies.sqlite"),
        "CREATE TABLE moz_cookies(
           id INTEGER PRIMARY KEY,baseDomain TEXT,name TEXT,value TEXT,host TEXT,path TEXT,
           expiry INTEGER,lastAccessed INTEGER,creationTime INTEGER,isSecure INTEGER,isHttpOnly INTEGER
         );
         INSERT INTO moz_cookies VALUES(
           1,'example.test','sid','cookie-value','.example.test','/',
           1700003600,1700000001000000,1700000000000000,1,1
         );",
    );
    sqlite(
        &profile.join("signons.sqlite"),
        "CREATE TABLE moz_logins(
           id INTEGER PRIMARY KEY,hostname TEXT,httpRealm TEXT,formSubmitURL TEXT,
           usernameField TEXT,passwordField TEXT,encryptedUsername TEXT,encryptedPassword TEXT,
           guid TEXT,encType INTEGER,timeCreated INTEGER,timeLastUsed INTEGER,
           timePasswordChanged INTEGER,timesUsed INTEGER
         );
         INSERT INTO moz_logins VALUES(
           1,'https://legacy-login.test',NULL,'https://legacy-login.test/auth','email','password',
           'LEGACY_ENCRYPTED_USER','LEGACY_ENCRYPTED_PASSWORD','guid',1,
           1700000000000,1700000001000,1700000002000,3
         );",
    );
    std::fs::write(
        profile.join("logins.json"),
        json!({
            "version":3,
            "logins":[{
                "id":2,
                "hostname":"https://modern-login.test",
                "encryptedUsername":"MODERN_ENCRYPTED_USER",
                "encryptedPassword":"MODERN_ENCRYPTED_PASSWORD",
                "timeCreated":1700000000000_i64
            }]
        })
        .to_string(),
    )
    .unwrap();
    sqlite(
        &profile.join("formhistory.sqlite"),
        "CREATE TABLE moz_formhistory(
           id INTEGER PRIMARY KEY,fieldname TEXT,value TEXT,timesUsed INTEGER,
           firstUsed INTEGER,lastUsed INTEGER
         );
         INSERT INTO moz_formhistory VALUES(
           1,'email','person@example.test',2,1700000000000000,1700000001000000
         );",
    );
    std::fs::write(
        profile.join("sessionstore.js"),
        json!({
            "windows":[{"tabs":[{
                "index":1,
                "lastAccessed":1700000000000_i64,
                "entries":[{"url":"https://session.test","title":"Session"}],
                "formdata":{"password":"SESSION_SECRET"}
            }]}]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        profile.join("prefs.js"),
        "user_pref(\"browser.startup.homepage\", \"https://home.test\");\n\
         user_pref(\"service.api_token\", \"PREFERENCE_SECRET\");\n",
    )
    .unwrap();
    sqlite(
        &profile.join("content-prefs.sqlite"),
        "CREATE TABLE groups(id INTEGER PRIMARY KEY,name TEXT);
         CREATE TABLE settings(id INTEGER PRIMARY KEY,name TEXT);
         CREATE TABLE prefs(id INTEGER PRIMARY KEY,groupID INTEGER,settingID INTEGER,value BLOB);
         INSERT INTO groups VALUES(1,'example.test');
         INSERT INTO settings VALUES(1,'browser.content.full-zoom');
         INSERT INTO prefs VALUES(1,1,1,1.25);",
    );
    sqlite(
        &profile.join("webappsstore.sqlite"),
        "CREATE TABLE webappsstore2(scope TEXT,key TEXT,value TEXT,secure INTEGER,owner TEXT);
         INSERT INTO webappsstore2 VALUES('tset.elpmaxe.:https:443','theme','dark',1,NULL);",
    );
    let modern_storage = profile
        .join("storage")
        .join("default")
        .join("https+++modern.test")
        .join("ls");
    std::fs::create_dir_all(&modern_storage).unwrap();
    sqlite(
        &modern_storage.join("data.sqlite"),
        "CREATE TABLE database(origin TEXT,usage INTEGER);
         CREATE TABLE data(
           key TEXT PRIMARY KEY,utf16_length INTEGER,conversion_type INTEGER,
           compression_type INTEGER,last_access_time INTEGER,value BLOB
         );
         INSERT INTO database VALUES('https://modern.test',4);
         INSERT INTO data VALUES('color',4,0,0,0,CAST('blue' AS BLOB));",
    );
    std::fs::write(
        profile.join("extensions.json"),
        json!({
            "schemaVersion":32,
            "addons":[{
                "id":"installed@example.test",
                "defaultLocale":{"name":"Installed Extension"},
                "version":"1.0",
                "type":"extension",
                "active":true,
                "syncGUID":"EXTENSION_SECRET"
            }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        profile.join("addons.json"),
        json!({
            "schema":6,
            "addons":[{
                "id":"cached@example.test",
                "name":"Cached Add-on",
                "version":"2.0",
                "type":"extension"
            }]
        })
        .to_string(),
    )
    .unwrap();
    sqlite(
        &profile.join("permissions.sqlite"),
        "CREATE TABLE moz_hosts(
           id INTEGER PRIMARY KEY,host TEXT,type TEXT,permission INTEGER,
           expireType INTEGER,expireTime INTEGER,appId INTEGER,isInBrowserElement INTEGER
         );
         INSERT INTO moz_hosts VALUES(1,'permission.test','geo',1,0,0,0,0);",
    );

    let inputs = [
        profile.join("downloads.sqlite"),
        profile.join("cookies.sqlite"),
        profile.join("signons.sqlite"),
        profile.join("logins.json"),
        profile.join("formhistory.sqlite"),
        profile.join("sessionstore.js"),
        profile.join("prefs.js"),
        profile.join("content-prefs.sqlite"),
        profile.join("webappsstore.sqlite"),
        modern_storage.join("data.sqlite"),
        profile.join("extensions.json"),
        profile.join("addons.json"),
        profile.join("permissions.sqlite"),
    ];

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    serde_json::to_writer(
        &mut stdin,
        &json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"profile-protocol","config":{"maxArtifacts":1000}}),
    )
    .unwrap();
    stdin.write_all(b"\n").unwrap();
    for (index, path) in inputs.iter().enumerate() {
        let relative = path.strip_prefix(temp.path()).unwrap().to_string_lossy();
        serde_json::to_writer(
            &mut stdin,
            &json!({
                "type":"input",
                "input_id":format!("input-{index}"),
                "staged_path":path,
                "companions":[],
                "metadata":{"source_path":format!("USERS/Alice/AppData/Roaming/Mozilla/Firefox/{relative}")}
            }),
        )
        .unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    serde_json::to_writer(&mut stdin, &json!({"type":"finish"})).unwrap();
    stdin.write_all(b"\n").unwrap();
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    for secret in [
        "LEGACY_ENCRYPTED_USER",
        "LEGACY_ENCRYPTED_PASSWORD",
        "MODERN_ENCRYPTED_USER",
        "MODERN_ENCRYPTED_PASSWORD",
        "SESSION_SECRET",
        "PREFERENCE_SECRET",
        "EXTENSION_SECRET",
    ] {
        assert!(
            !stdout.contains(secret),
            "secret leaked into protocol output"
        );
    }

    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(
        frames.iter().all(|frame| frame["type"] != "error"),
        "protocol output: {stdout}"
    );
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    for frame in &artifacts {
        assert_timestamp_contract(&frame["artifact"]);
    }
    let kinds = artifacts
        .iter()
        .filter_map(|frame| frame["artifact"]["type"].as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        kinds,
        BTreeSet::from([
            "web.addon",
            "web.autofill",
            "web.cookie",
            "web.download",
            "web.extension",
            "web.login",
            "web.permission",
            "web.preference",
            "web.session",
            "web.site_setting",
            "web.storage",
            "web.tab",
        ])
    );
    assert!(artifacts.iter().all(|frame| {
        frame["artifact"]["attributes"]["profile"] == "test.default"
            && frame["artifact"]["attributes"]["profile_path"]
                == "USERS/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/test.default"
    }));
    assert_eq!(
        frames
            .iter()
            .filter(|frame| frame["type"] == "complete")
            .count(),
        inputs.len()
    );
}

#[test]
fn protocol_decrypts_staged_key4_login_without_emitting_ciphertext() {
    let temp = tempdir().unwrap();
    let profile = temp.path().join("Profiles").join("crypto.default");
    std::fs::create_dir_all(&profile).unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
    std::fs::copy(fixtures.join("key4.db"), profile.join("key4.db")).unwrap();
    std::fs::copy(fixtures.join("logins.json"), profile.join("logins.json")).unwrap();
    let source_path =
        "USERS/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/crypto.default/logins.json";
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"login-decrypt","config":{"firefoxDecryptLogins":true}}),
        json!({
            "type":"input","input_id":"login","staged_path":profile.join("logins.json"),
            "companions":[profile.join("key4.db")],
            "metadata":{
                "source_path":source_path,
                "companion_source_paths":{"key4.db":"USERS/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/crypto.default/key4.db"}
            }
        }),
        json!({"type":"finish"}),
    ] {
        serde_json::to_writer(&mut stdin, &frame).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let fixture: Value =
        serde_json::from_slice(&std::fs::read(fixtures.join("logins.json")).unwrap()).unwrap();
    assert!(!stdout.contains(fixture["logins"][0]["encryptedUsername"].as_str().unwrap()));
    assert!(!stdout.contains(fixture["logins"][0]["encryptedPassword"].as_str().unwrap()));
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "web.login");
    assert_eq!(artifact["artifact"]["sensitivity"], "highly_sensitive");
    assert_eq!(
        artifact["artifact"]["attributes"]["username"],
        "alice@example.com"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["password"],
        "S3cr3t-Passw0rd!"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_state"],
        "decrypted"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["profile"],
        "crypto.default"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["profile_name"],
        "crypto.default"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["profile_path"],
        "USERS/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/crypto.default"
    );
}

#[test]
fn protocol_routes_logins_backup_json_with_same_decryption_contract() {
    let temp = tempdir().unwrap();
    let profile = temp.path().join("Profiles").join("backup.default");
    std::fs::create_dir_all(&profile).unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
    std::fs::copy(fixtures.join("key4.db"), profile.join("key4.db")).unwrap();
    std::fs::copy(
        fixtures.join("logins.json"),
        profile.join("logins-backup.json"),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"backup-login",
            "config":{"firefoxDecryptLogins":true}
        }),
        json!({
            "type":"input","input_id":"login","staged_path":profile.join("logins-backup.json"),
            "companions":[profile.join("key4.db")],
            "metadata":{"source_path":"Users/alice/.mozilla/firefox/backup.default/logins-backup.json"}
        }),
        json!({"type":"finish"}),
    ] {
        writeln!(stdin, "{frame}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["username"],
        "alice@example.com"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["password"],
        "S3cr3t-Passw0rd!"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["profile"],
        "backup.default"
    );
}

#[test]
fn protocol_rejects_unsafe_primary_password_before_ready_without_echo() {
    for password in ["X".repeat(1025), "secret\0value".to_owned()] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type":"start",
                "protocol":"martyrdom.plugin/v1",
                "run_id":"invalid-secret",
                "config":{"firefoxPrimaryPassword":password}
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(!stdout.contains(&password));
        let frames = stdout
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(frames.iter().all(|frame| frame["type"] != "ready"));
        assert_eq!(frames[0]["type"], "error");
        assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    }
}

#[test]
fn protocol_accepts_primary_password_only_in_start_config() {
    let temp = tempdir().unwrap();
    let profile = temp.path().join("Profiles").join("protected.default");
    std::fs::create_dir_all(&profile).unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key3-primary");
    std::fs::copy(fixtures.join("key3.db"), profile.join("key3.db")).unwrap();
    std::fs::copy(fixtures.join("logins.json"), profile.join("logins.json")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"primary-password","config":{"firefoxDecryptLogins":true,"firefoxPrimaryPassword":"examiner-secret"}}),
        json!({
            "type":"input","input_id":"login","staged_path":profile.join("logins.json"),
            "companions":[profile.join("key3.db")],
            "metadata":{"source_path":"USERS/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/protected.default/logins.json"}
        }),
        json!({"type":"finish"}),
    ] {
        serde_json::to_writer(&mut stdin, &frame).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("examiner-secret"));
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["attributes"]["decryption_state"],
        "decrypted"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["username"],
        "alice@example.com"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["password"],
        "S3cr3t-Passw0rd!"
    );
}

#[test]
fn icc_macos_sessionstore_emits_session_tab_and_secret_cookies() {
    let temp = tempdir().unwrap();
    let profile = temp.path().join("z0x1xlp2.default-release");
    std::fs::create_dir_all(&profile).unwrap();
    let session_path = profile.join("sessionstore.jsonlz4");
    let payload = json!({
        "version":["sessionrestore",1],
        "cookies":[{
            "host":"session.example.test",
            "name":"session_id",
            "value":"ICC_SESSION_COOKIE_SENTINEL",
            "path":"/",
            "secure":true,
            "httponly":true,
            "expiry":1900000000_i64,
            "originAttributes":{},
            "sameSite":2,
            "schemeMap":2
        }],
        "windows":[{"selected":1,"tabs":[{
            "index":1,
            "lastAccessed":1700000000000_i64,
            "formdata":{"id":{"password":"IGNORED_FORMDATA_SENTINEL"}},
            "entries":[{"url":"https://session.example.test/account","title":"Account"}]
        }]}]
    })
    .to_string();
    std::fs::write(&session_path, moz_lz4(payload.as_bytes())).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"icc-macos-session","config":{"maxArtifacts":100}}),
        json!({
            "type":"input",
            "input_id":"icc-session",
            "staged_path":session_path,
            "companions":[],
            "metadata":{"source_path":"Users/student/Library/Application Support/Firefox/Profiles/z0x1xlp2.default-release/sessionstore.jsonlz4"}
        }),
        json!({"type":"finish"}),
    ] {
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
    assert!(!stdout.contains("IGNORED_FORMDATA_SENTINEL"));
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(!frames.iter().any(|frame| frame["type"] == "error"));
    assert!(!frames.iter().any(|frame| frame["type"] == "warning"));
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 3);
    assert_eq!(
        artifacts
            .iter()
            .filter(|frame| frame["artifact"]["type"] == "web.session")
            .count(),
        1
    );
    assert_eq!(
        artifacts
            .iter()
            .filter(|frame| frame["artifact"]["type"] == "web.tab")
            .count(),
        1
    );
    let cookie = artifacts
        .iter()
        .find(|frame| frame["artifact"]["type"] == "web.cookie")
        .unwrap();
    assert_eq!(
        cookie["artifact"]["attributes"]["value"],
        "ICC_SESSION_COOKIE_SENTINEL"
    );
    assert_eq!(
        cookie["artifact"]["attributes"]["secret_fields"],
        json!(["value"])
    );
    assert_eq!(
        cookie["artifact"]["attributes"]["source_store"],
        "sessionstore"
    );
    assert_eq!(
        cookie["artifact"]["attributes"]["session_decryption_required"],
        false
    );
    assert_eq!(
        cookie["artifact"]["attributes"]["profile"],
        "z0x1xlp2.default-release"
    );
    assert_eq!(
        cookie["artifact"]["provenance"]["rowid"]["json_pointer"],
        "/cookies/0"
    );
}

#[test]
fn session_backup_dispatch_is_case_insensitive_and_path_guarded() {
    let temp = tempdir().unwrap();
    let profile = temp.path().join("Profiles").join("mixed.default");
    let backups = profile.join("SeSsIoNsToRe-BaCkUpS");
    std::fs::create_dir_all(&backups).unwrap();
    let payload = json!({
        "windows":[{"tabs":[{
            "index":1,
            "lastAccessed":1700000000000_i64,
            "entries":[{"url":"https://backup-session.test","title":"Backup"}]
        }]}]
    })
    .to_string();
    let framed = moz_lz4(payload.as_bytes());
    let valid_names = [
        "ReCoVeRy.JsOnLz4",
        "RECOVERY.BAKLZ4",
        "Previous.JSONLZ4",
        "Upgrade.JSONLZ4-20260101010101",
    ];
    let mut inputs = Vec::new();
    for name in valid_names {
        let path = backups.join(name);
        std::fs::write(&path, &framed).unwrap();
        inputs.push((
            path,
            format!(
                "USERS/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/mixed.default/SeSsIoNsToRe-BaCkUpS/{name}"
            ),
            true,
        ));
    }

    let outside = profile.join("Recovery.JSONLZ4");
    std::fs::write(&outside, &framed).unwrap();
    inputs.push((
        outside,
        "USERS/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/mixed.default/Recovery.JSONLZ4"
            .into(),
        false,
    ));
    let empty_upgrade = backups.join("upgrade.jsonlz4-");
    std::fs::write(&empty_upgrade, &framed).unwrap();
    inputs.push((
        empty_upgrade,
        "USERS/Alice/AppData/Roaming/Mozilla/Firefox/Profiles/mixed.default/sessionstore-backups/upgrade.jsonlz4-"
            .into(),
        false,
    ));

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-firefox"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    serde_json::to_writer(
        &mut stdin,
        &json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"backup-dispatch","config":{"maxArtifacts":100}}),
    )
    .unwrap();
    stdin.write_all(b"\n").unwrap();
    for (index, (path, source_path, _valid)) in inputs.iter().enumerate() {
        serde_json::to_writer(
            &mut stdin,
            &json!({
                "type":"input",
                "input_id":format!("backup-{index}"),
                "staged_path":path,
                "companions":[],
                "metadata":{"source_path":source_path}
            }),
        )
        .unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    serde_json::to_writer(&mut stdin, &json!({"type":"finish"})).unwrap();
    stdin.write_all(b"\n").unwrap();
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
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), valid_names.len() * 2);
    assert!(
        artifacts
            .iter()
            .all(|frame| { frame["artifact"]["attributes"]["profile"] == "mixed.default" })
    );
    assert_eq!(
        artifacts
            .iter()
            .filter(|frame| frame["artifact"]["type"] == "web.session")
            .count(),
        valid_names.len()
    );
    assert_eq!(
        artifacts
            .iter()
            .filter(|frame| {
                frame["artifact"]["type"] == "web.tab"
                    && frame["artifact"]["attributes"]["url"] == "https://backup-session.test"
            })
            .count(),
        valid_names.len()
    );
    assert_eq!(
        frames
            .iter()
            .filter(|frame| frame["type"] == "complete")
            .count(),
        valid_names.len()
    );
    let errors = frames
        .iter()
        .filter(|frame| frame["type"] == "error")
        .collect::<Vec<_>>();
    assert_eq!(errors.len(), 2);
    assert!(
        errors
            .iter()
            .all(|frame| frame["code"] == "UNSUPPORTED_INPUT")
    );
}
