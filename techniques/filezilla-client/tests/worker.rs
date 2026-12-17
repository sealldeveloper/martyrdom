use std::{fs, io::Cursor, path::Path, sync::atomic::AtomicBool};
use martyrdom_filezilla_client::{Input, parse, protocol};
use serde_json::{Value, json};
use tempfile::tempdir;

const RECENT: &str = "C:/Users/Alice/AppData/Roaming/FileZilla/recentservers.xml";
const SITES: &str = "C:/Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml";
fn input(path: &Path, bytes: &[u8], source: &str) -> Input {
    let file = path.join("staged.bin");
    fs::write(&file, bytes).unwrap();
    Input { input_id: "i1".into(), staged_path: file, object_id: None, companions: vec![],
        metadata: serde_json::from_value(json!({"source_path":source,"size":bytes.len()})).unwrap() }
}
fn run(bytes: &[u8], source: &str) -> (String, bool) {
    let dir = tempdir().unwrap();
    let i = input(dir.path(), bytes, source);
    let commands = format!("{}\n{}\n{{\"type\":\"finish\"}}\n",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{}}),
        json!({"type":"input","input_id":i.input_id,"staged_path":i.staged_path,"metadata":i.metadata}));
    let mut output = Vec::new();
    let ok = protocol::run_protocol(Cursor::new(commands), &mut output).is_ok();
    (String::from_utf8(output).unwrap(), ok)
}
fn frames(text: &str) -> Vec<Value> { text.lines().map(|s| serde_json::from_str(s).unwrap()).collect() }
#[test]
fn recent_servers_only_noncredential_settings_and_provenance() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?><FileZilla3 version="3.71.1" platform="windows"><RecentServers>
    <Server><Host>ftp.example.test</Host><Port>21</Port><Protocol>0</Protocol><Type>0</Type><User>SECRET_USER</User>
    <Pass encoding="base64">SECRET_BASE64</Pass><Account>SECRET_ACCOUNT</Account><Keyfile>SECRET_KEY</Keyfile>
    <Parameter Name="token">SECRET_TOKEN</Parameter><Name>SECRET_SITE</Name><Bookmark>SECRET_BOOKMARK</Bookmark>
    <Logontype>1</Logontype></Server></RecentServers></FileZilla3>"#;
    let (text, ok) = run(xml, RECENT);
    assert!(ok, "valid FileZilla-shaped XML must parse: {text}");
    assert!(!text.contains("SECRET_") && !text.contains("base64"));
    let frames = frames(&text);
    assert_eq!(frames.iter().map(|v| v["type"].as_str().unwrap()).collect::<Vec<_>>(), ["ready", "artifact", "complete"]);
    let artifact = &frames[1]["artifact"];
    assert_eq!(artifact["type"], "app.filezilla_server_config");
    assert_eq!(artifact["sensitivity"], "sensitive");
    assert_eq!(artifact["attributes"]["assessment"], "stored_settings_not_proof_of_connection");
    assert_eq!(artifact["attributes"]["source_kind"], "recent_servers");
    assert_eq!(artifact["attributes"]["host"], "ftp.example.test");
    assert_eq!(artifact["attributes"]["port"], 21);
    assert_eq!(artifact["attributes"]["protocol"], "ftp");
    assert_eq!(artifact["provenance"]["source"], RECENT);
    assert_eq!(artifact["provenance"]["record_index"], 1);
    assert_eq!(frames[2]["stats"]["artifacts"], 1);
}
#[test]
fn site_manager_nested_folders_only_and_empty_recent() {
    let xml = br#"<FileZilla3><Servers><Folder expanded="1"><Name>SECRET_FOLDER</Name><Folder>
    <Server><Host>10.0.0.15</Host><Port>22</Port><Protocol>1</Protocol><User>SECRET_USER</User>
    <Name>SECRET_SITE</Name></Server></Folder></Folder></Servers></FileZilla3>"#;
    let (text, ok) = run(xml, SITES);
    assert!(ok && !text.contains("SECRET_"), "site-folder parser must be private: {text}");
    let artifact = &frames(&text)[1]["artifact"];
    assert_eq!(artifact["attributes"]["source_kind"], "site_manager");
    assert_eq!(artifact["attributes"]["protocol"], "sftp");
    assert_eq!(artifact["attributes"]["port"], 22);
    assert_eq!(artifact["attributes"]["host"], "10.0.0.15");
    let (empty, ok) = run(b"<FileZilla3><RecentServers/></FileZilla3>", RECENT);
    assert!(ok && empty.contains("NO_SUPPORTED_SERVERS") && !empty.contains("\"type\":\"artifact\""));
}
#[test]
fn nativecore_image_relative_source_paths_are_accepted_exactly() {
    let sites = b"<FileZilla3><Servers><Server><Host>site.example.test</Host><Port>22</Port><Protocol>1</Protocol></Server></Servers></FileZilla3>";
    let recent = b"<FileZilla3><RecentServers><Server><Host>recent.example.test</Host><Port>21</Port><Protocol>0</Protocol></Server></RecentServers></FileZilla3>";
    for (xml, source, host, kind) in [
        (sites.as_slice(), "Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml", "site.example.test", "site_manager"),
        (recent.as_slice(), r"Users\Alice\AppData\Roaming\FileZilla\recentservers.xml", "recent.example.test", "recent_servers"),
        (sites.as_slice(), "/Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml", "site.example.test", "site_manager"),
    ] {
        let (out, ok) = run(xml, source);
        assert!(ok, "image-relative path must parse: {source}: {out}");
        let artifact = &frames(&out)[1]["artifact"];
        assert_eq!(artifact["attributes"]["host"], host);
        assert_eq!(artifact["attributes"]["source_kind"], kind);
        assert_eq!(artifact["provenance"]["source"], source.replace('\\', "/"));
    }
}
#[test]
fn all_unsupported_paths_fail_before_opening_staged_file() {
    let xml = b"<FileZilla3><Servers/></FileZilla3>";
    for source in [
        "C:/Users/Alice/AppData/Roaming/FileZilla/filezilla.xml", "C:/Users/Alice/AppData/Roaming/FileZilla/knownhosts.xml",
        "C:/Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml~", "C:/Users/Alice/AppData/Roaming/FileZilla/logs.sqlite3",
        "C:/Users/Alice/AppData/Roaming/FileZilla/other/sitemanager.xml",
        "C:/Users/Alice/AppData/Local/FileZilla/sitemanager.xml", "C:/Users/Alice/../Bob/AppData/Roaming/FileZilla/sitemanager.xml",
        "//server/Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml", "D:/Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml",
        "Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml/extra", "other/Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml",
        "./Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml", "Users/../Alice/AppData/Roaming/FileZilla/sitemanager.xml",
        "Users/Alice/../AppData/Roaming/FileZilla/sitemanager.xml", "Users/Alice/AppData/Roaming/FileZilla/other/sitemanager.xml",
        "Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml~", "Users/Alice/AppData/Roaming/FileZilla/logs.sqlite3",
        "Users/Alice/AppData/Roaming/Else/sitemanager.xml", "C:/Users//AppData/Roaming/FileZilla/sitemanager.xml",
        "C:/Users/Alice/AppData/Roaming/FileZilla/sitemanager.xml/extra", r"\\?\C:\Users\Alice\AppData\Roaming\FileZilla\sitemanager.xml",
    ] {
        let (out, ok) = run(xml, source);
        assert!(!ok && out.contains("UNSUPPORTED_INPUT") && !out.contains("\"type\":\"artifact\""), "bad path: {source}");
    }
    let dir = tempdir().unwrap();
    let mut i = input(dir.path(), xml, SITES);
    i.companions.push(dir.path().join("credentials.xml"));
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
    i.companions.clear();
    i.metadata.insert("materialization".into(), json!({"kind":"prefix","length":xml.len()}));
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
    i.metadata.remove("materialization");
    i.metadata.insert("basename".into(), json!("recentservers.xml"));
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
}
#[test]
fn unsafe_xml_and_invalid_hosts_never_emit_partial_artifacts() {
    let prefix = "<FileZilla3><Servers><Server><Host>valid.test</Host><Port>21</Port><Protocol>0</Protocol></Server>";
    let deep = format!("<FileZilla3><Servers>{}{}</Servers></FileZilla3>", "<Folder>".repeat(25), "</Folder>".repeat(25));
    let overflow = format!("<FileZilla3><Servers>{}</Servers></FileZilla3>", "<Other/>".repeat(50_001));
    let too_many = format!("<FileZilla3><Servers>{}</Servers></FileZilla3>", "<Server><Host>example.test</Host><Port>21</Port><Protocol>0</Protocol></Server>".repeat(129));
    let cases = [
        format!("{prefix}<Server><Host>SECRET_PARTIAL</Host>"),
        format!("<!DOCTYPE FileZilla3 [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>{prefix}&x;</Servers></FileZilla3>"),
        format!("{prefix}<Name>&external;</Name></Servers></FileZilla3>"),
        format!("{prefix}<Host>bad</Host></Servers></FileZilla3>"),
        format!("{prefix}<Server/></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>host:pass@target.test</Host><Port>21</Port><Protocol>0</Protocol></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>http://target.test/x</Host><Port>21</Port><Protocol>0</Protocol></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>target.test</Host><Port>0</Port><Protocol>0</Protocol></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>256.2.3.4</Host><Port>21</Port><Protocol>0</Protocol></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>user@target.test</Host><Port>21</Port><Protocol>0</Protocol></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>target.test</Host><Port>21</Port><Protocol>7</Protocol></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>target.test</Host><Host>SECRET_DUPLICATE</Host><Port>21</Port><Protocol>0</Protocol></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>target.test</Host><Port>21</Port><Protocol>0</Protocol><Pass encoding=\"base64\" encoding=\"crypt\">SECRET_PASS</Pass></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>target.test</Host><Port>21</Port><Protocol>0</Protocol><Pass><![CDATA[SECRET_PASS]]></Pass></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>target.test</Host><Port>21</Port><Protocol>0</Protocol><Pass><Server><Host>SECRET_HOST</Host></Server></Pass></Server></Servers></FileZilla3>"),
        format!("{prefix}<Server><Host>target.test</Host><Port>21</Port><Protocol>0</Protocol><Host><Pass>SECRET_PASS</Pass></Host></Server></Servers></FileZilla3>"),
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><FileZilla3><Servers/></FileZilla3>".into(),
        deep, overflow, too_many,
    ];
    for xml in cases {
        let (out, ok) = run(xml.as_bytes(), SITES);
        assert!(!ok && !out.contains("\"type\":\"artifact\"") && !out.contains("SECRET_"), "must fail atomically: {out}");
    }
}
#[test]
fn stage_size_symlink_cancellation_and_protocol_caps() {
    let dir = tempdir().unwrap();
    let document = b"<FileZilla3><Servers/></FileZilla3>";
    let mut i = input(dir.path(), document, SITES);
    i.metadata.insert("size".into(), json!(document.len() - 1));
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
    i.metadata.insert("size".into(), json!(document.len()));
    assert!(parse(&i, &AtomicBool::new(true)).is_err());
    fs::write(&i.staged_path, vec![b'x'; 1_048_577]).unwrap();
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
    #[cfg(unix)] {
        use std::os::unix::fs::symlink;
        let link = dir.path().join("linked.xml");
        symlink(&i.staged_path, &link).unwrap();
        i.staged_path = link;
        assert!(parse(&i, &AtomicBool::new(false)).is_err());
    }
    let i = input(dir.path(), document, SITES);
    let commands = format!("{}\n{}\n", json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r1","config":{"maxInputBytes":8}}),
        json!({"type":"input","input_id":"i1","staged_path":i.staged_path,"metadata":i.metadata}));
    let mut out = Vec::new();
    assert!(protocol::run_protocol(Cursor::new(commands), &mut out).is_err());
    assert!(String::from_utf8(out).unwrap().contains("INPUT_LIMIT"));
    let duplicate = concat!("{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"r1\"}\n",
        "{\"type\":\"input\",\"input_id\":\"i1\",\"staged_path\":\"/tmp/staged\",\"metadata\":{\"source_path\":\"x\",\"source_path\":\"y\"}}\n");
    let mut out = Vec::new();
    assert!(protocol::run_protocol(Cursor::new(duplicate), &mut out).is_err());
    assert!(String::from_utf8(out).unwrap().contains("PROTOCOL_ERROR"));
    let mut out = Vec::new();
    assert!(protocol::run_protocol_with_limit(Cursor::new("{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"r1\"}\n"), &mut out, 1).is_err());
    assert!(out.is_empty());
}
#[cfg(windows)]
#[test]
fn windows_staged_file_and_unc_rejection() {
    let dir = tempdir().unwrap();
    let mut i = input(dir.path(), b"<FileZilla3><Servers/></FileZilla3>", SITES);
    assert!(parse(&i, &AtomicBool::new(false)).is_ok());
    i.staged_path = r"\\server\share\staged.xml".into();
    assert!(parse(&i, &AtomicBool::new(false)).is_err());
}
