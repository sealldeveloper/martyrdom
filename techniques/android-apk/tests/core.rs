use std::{
    collections::BTreeMap,
    fs::File,
    io::Write,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_android_apk::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, Value};
use tempfile::TempDir;
use zip::{ZipWriter, write::SimpleFileOptions};

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend(v.to_le_bytes())
}
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend(v.to_le_bytes())
}
fn string_pool(strings: &[&str]) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        assert!(s.len() < 128);
        data.push(s.chars().count() as u8);
        data.push(s.len() as u8);
        data.extend(s.as_bytes());
        data.push(0);
    }
    while data.len() % 4 != 0 {
        data.push(0)
    }
    let size = 28 + strings.len() * 4 + data.len();
    let mut out = Vec::new();
    push_u16(&mut out, 1);
    push_u16(&mut out, 28);
    push_u32(&mut out, size as u32);
    push_u32(&mut out, strings.len() as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, 0x100);
    push_u32(&mut out, (28 + strings.len() * 4) as u32);
    push_u32(&mut out, 0);
    for o in offsets {
        push_u32(&mut out, o)
    }
    out.extend(data);
    out
}
fn start(strings: &BTreeMap<&str, u32>, name: &str, attrs: &[(&str, &str, u8, u32)]) -> Vec<u8> {
    let size = 36 + attrs.len() * 20;
    let mut o = Vec::new();
    push_u16(&mut o, 0x102);
    push_u16(&mut o, 16);
    push_u32(&mut o, size as u32);
    push_u32(&mut o, 1);
    push_u32(&mut o, u32::MAX);
    push_u32(&mut o, u32::MAX);
    push_u32(&mut o, strings[name]);
    push_u16(&mut o, 20);
    push_u16(&mut o, 20);
    push_u16(&mut o, attrs.len() as u16);
    push_u16(&mut o, 0);
    push_u16(&mut o, 0);
    push_u16(&mut o, 0);
    for (n, raw, t, v) in attrs {
        push_u32(&mut o, u32::MAX);
        push_u32(&mut o, strings[n]);
        push_u32(
            &mut o,
            if raw.is_empty() {
                u32::MAX
            } else {
                strings[raw]
            },
        );
        push_u16(&mut o, 8);
        o.push(0);
        o.push(*t);
        push_u32(&mut o, *v);
    }
    o
}
fn end(strings: &BTreeMap<&str, u32>, name: &str) -> Vec<u8> {
    let mut o = Vec::new();
    push_u16(&mut o, 0x103);
    push_u16(&mut o, 16);
    push_u32(&mut o, 24);
    push_u32(&mut o, 1);
    push_u32(&mut o, u32::MAX);
    push_u32(&mut o, u32::MAX);
    push_u32(&mut o, strings[name]);
    o
}
fn fixture_manifest() -> Vec<u8> {
    let values = [
        "manifest",
        "package",
        "com.example.test",
        "versionCode",
        "7",
        "versionName",
        "1.2",
        "uses-sdk",
        "minSdkVersion",
        "23",
        "targetSdkVersion",
        "34",
        "uses-permission",
        "name",
        "android.permission.CAMERA",
        "application",
        "debuggable",
        "allowBackup",
        "usesCleartextTraffic",
        "activity",
        ".MainActivity",
        "exported",
        "intent-filter",
        "action",
        "android.intent.action.MAIN",
        "category",
        "android.intent.category.LAUNCHER",
    ];
    let map = values
        .iter()
        .enumerate()
        .map(|(i, s)| (*s, i as u32))
        .collect::<BTreeMap<_, _>>();
    let pool = string_pool(&values);
    let mut body = Vec::new();
    body.extend(start(
        &map,
        "manifest",
        &[
            ("package", "com.example.test", 3, map["com.example.test"]),
            ("versionCode", "7", 3, map["7"]),
            ("versionName", "1.2", 3, map["1.2"]),
        ],
    ));
    body.extend(start(
        &map,
        "uses-sdk",
        &[
            ("minSdkVersion", "23", 3, map["23"]),
            ("targetSdkVersion", "34", 3, map["34"]),
        ],
    ));
    body.extend(end(&map, "uses-sdk"));
    body.extend(start(
        &map,
        "uses-permission",
        &[(
            "name",
            "android.permission.CAMERA",
            3,
            map["android.permission.CAMERA"],
        )],
    ));
    body.extend(end(&map, "uses-permission"));
    body.extend(start(
        &map,
        "application",
        &[
            ("debuggable", "", 0x12, 1),
            ("allowBackup", "", 0x12, 1),
            ("usesCleartextTraffic", "", 0x12, 1),
        ],
    ));
    body.extend(start(
        &map,
        "activity",
        &[
            ("name", ".MainActivity", 3, map[".MainActivity"]),
            ("exported", "", 0x12, 1),
        ],
    ));
    body.extend(start(&map, "intent-filter", &[]));
    body.extend(start(
        &map,
        "action",
        &[(
            "name",
            "android.intent.action.MAIN",
            3,
            map["android.intent.action.MAIN"],
        )],
    ));
    body.extend(end(&map, "action"));
    body.extend(start(
        &map,
        "category",
        &[(
            "name",
            "android.intent.category.LAUNCHER",
            3,
            map["android.intent.category.LAUNCHER"],
        )],
    ));
    body.extend(end(&map, "category"));
    body.extend(end(&map, "intent-filter"));
    body.extend(end(&map, "activity"));
    body.extend(end(&map, "application"));
    body.extend(end(&map, "manifest"));
    let mut out = Vec::new();
    push_u16(&mut out, 3);
    push_u16(&mut out, 8);
    push_u32(&mut out, (8 + pool.len() + body.len()) as u32);
    out.extend(pool);
    out.extend(body);
    out
}
fn make_apk(path: &std::path::Path) {
    let f = File::create(path).unwrap();
    let mut z = ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    z.start_file("AndroidManifest.xml", opts).unwrap();
    z.write_all(&fixture_manifest()).unwrap();
    z.start_file("classes.dex", opts).unwrap();
    z.write_all(b"dex\n035\0").unwrap();
    z.start_file("assets/payload.sh", opts).unwrap();
    z.write_all(b"#!/bin/sh").unwrap();
    z.finish().unwrap();
}
#[test]
fn parses_binary_manifest_and_inventory() {
    let t = TempDir::new().unwrap();
    let p = t.path().join("sample.apk");
    make_apk(&p);
    let input = InputMessage {
        input_id: "x".into(),
        object_id: None,
        staged_path: p,
        companions: vec![],
        metadata: Map::from_iter([(
            "source_path".into(),
            Value::String("data/app/sample/base.apk".into()),
        )]),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert!(stats.artifacts >= 7);
    let manifest = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "mobile.application_manifest")
        .unwrap();
    assert_eq!(manifest.attributes["package_name"], "com.example.test");
    assert_eq!(manifest.attributes["debuggable"], true);
    assert_eq!(
        manifest.attributes["dex_files"].as_array().unwrap().len(),
        1
    );
    let component = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "mobile.application_component")
        .unwrap();
    assert_eq!(
        component.attributes["component_name"],
        "com.example.test.MainActivity"
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|a| a.artifact_type == "analysis.mobile_finding"
                && a.attributes["finding_code"] == "ANDROID_UNUSUAL_ARCHIVE_CONTENT")
    );
}
#[test]
fn rejects_non_apk() {
    let t = TempDir::new().unwrap();
    let p = t.path().join("bad.apk");
    std::fs::write(&p, b"not zip").unwrap();
    let input = InputMessage {
        input_id: "x".into(),
        object_id: None,
        staged_path: p,
        companions: vec![],
        metadata: Map::new(),
    };
    let error = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, martyrdom_android_apk::PluginError::Zip(_)));
}
