use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

fn run(label: &str, files: &[(&str, &[u8])], success: bool) -> Vec<Value> {
    let dir = std::path::PathBuf::from(format!("target/synthetic-{}-{label}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-slack-artifacts"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"})
    )
    .unwrap();
    for (i, (name, data)) in files.iter().enumerate() {
        let path = dir.join(i.to_string());
        fs::write(&path, data).unwrap();
        writeln!(stdin,"{}",json!({"type":"input","input_id":i.to_string(),"staged_path":path,"metadata":{"source_path":name}})).unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    fs::remove_dir_all(dir).unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.success(), success, "{text}");
    assert!(!text.contains("IGNORED"));
    let frames: Vec<Value> = text
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(
        frames.iter().filter(|v| v["type"] == "complete").count(),
        if success { files.len() } else { 0 }
    );
    frames
}
#[test]
fn mixed_batch() {
    let desktop = b"[Desktop Entry]\nName=Slack\nType=Application\nVersion=1.0\nExec=IGNORED";
    let hash = "a".repeat(40);
    let releases = format!("{hash} slack-4.10.1-full.nupkg 100\n{hash} Slack-4.9.1-delta.nupkg 20");
    let mac = "/Applications/Slack.app/Contents/Info.plist";
    let xml=b"<plist version='1.0'><dict><key>CFBundleName</key><string>Slack</string><key>CFBundleShortVersionString</key><string>4.10.1</string></dict></plist>";
    let mut binary = Vec::new();
    plist::Value::from_reader_xml(xml.as_slice())
        .unwrap()
        .to_writer_binary(&mut binary)
        .unwrap();
    let frames=run("mixed",&[("com.slack.Slack.metainfo.xml",b"<component><id>com.slack.Slack</id><releases><release version='4.53.280'/><release version='4.1.0'/></releases></component>"),("com.slack.Slack.desktop",desktop),("slack.desktop",desktop),(r"C:\Slack\packages\RELEASES",releases.as_bytes()),(mac,xml),(mac,&binary),("general/2025-01-01.json",br#"[{"type":"message","text":"sample","ts":"1700000000.000000"}]"#)],true);
    let artifacts: Vec<_> = frames.iter().filter_map(|v| v.get("artifact")).collect();
    for (i, (platform, kind, version)) in [
        ("linux", "flatpak_metainfo", "4.53.280"),
        ("linux", "flatpak_desktop", ""),
        ("linux", "desktop", ""),
        ("windows", "squirrel_releases", "4.10.1"),
        ("macos", "info_plist", "4.10.1"),
        ("macos", "info_plist", "4.10.1"),
    ]
    .iter()
    .enumerate()
    {
        let mut expected = json!({"platform":platform,"kind":kind,"name":"Slack"});
        if !version.is_empty() {
            expected["version"] = json!(version);
        }
        assert_eq!(artifacts[i]["type"], "app.slack_installation");
        assert_eq!(artifacts[i]["attributes"], expected);
    }
    assert_eq!(artifacts[6]["type"], "chat.message");
}
#[test]
fn bounded_and_identified() {
    for (label, data, code) in [
        ("oversize", vec![0; 524289], "LIMIT_EXCEEDED"),
        (
            "other",
            b"[Desktop Entry]\nName=Other".to_vec(),
            "MALFORMED_EVIDENCE",
        ),
    ] {
        let frames = run(label, &[("slack.desktop", &data)], false);
        assert_eq!(frames.last().unwrap()["code"], code);
    }
}
