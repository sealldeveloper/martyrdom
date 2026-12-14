use martyrdom_android_apk::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};
fn collect(root: &Path, out: &mut Vec<PathBuf>) {
    if out.len() >= 8 {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out)
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
        {
            out.push(path);
            if out.len() >= 8 {
                return;
            }
        }
    }
}
#[test]
#[ignore = "set MARTYRDOM_ANDROID_APK_CORPUS for read-only live validation"]
fn parses_real_apks_read_only() {
    let root = PathBuf::from(
        std::env::var_os("MARTYRDOM_ANDROID_APK_CORPUS")
            .expect("MARTYRDOM_ANDROID_APK_CORPUS is not set"),
    );
    let mut paths = Vec::new();
    collect(&root, &mut paths);
    assert!(!paths.is_empty(), "no APKs found under {}", root.display());
    for path in paths {
        let before = fs::metadata(&path).unwrap().len();
        let input = InputMessage {
            input_id: "live".into(),
            object_id: None,
            staged_path: path.clone(),
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                Value::String(path.display().to_string()),
            )]),
        };
        let mut sink = CollectingSink::default();
        let stats = parse_input(
            &input,
            ParseConfig {
                max_artifacts: 50_000,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert!(stats.artifacts > 0);
        assert!(
            sink.artifacts
                .iter()
                .any(|a| a.artifact_type == "mobile.application_manifest")
        );
        assert_eq!(before, fs::metadata(&path).unwrap().len());
        println!("{}: {} artifacts", path.display(), stats.artifacts);
    }
}
