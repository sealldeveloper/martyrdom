use std::{
    collections::BTreeSet,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_linux_logs::{CollectingSink, InputMessage, LinuxLogsRun, ParseConfig};
use serde_json::{Map, json};

#[test]
fn optional_live_corpus_is_read_only_and_bounded() {
    let Some(root) = std::env::var_os("MARTYRDOM_LINUX_LOGS_CORPUS") else {
        eprintln!("MARTYRDOM_LINUX_LOGS_CORPUS unset; live-corpus test skipped");
        return;
    };
    let root = Path::new(&root);
    let mut paths = Vec::new();
    collect(root, &mut paths, 0);
    let mut run = LinuxLogsRun::new(
        ParseConfig {
            max_artifacts: 100_000,
            max_records: 200_000,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    for (index, path) in paths.iter().enumerate() {
        let basename = path.file_name().unwrap().to_string_lossy().into_owned();
        run.ingest(InputMessage {
            input_id: format!("live-{index}"),
            object_id: None,
            staged_path: path.clone(),
            companions: vec![],
            metadata: Map::from_iter([
                ("basename".into(), json!(basename)),
                ("source_path".into(), json!(path.to_string_lossy())),
            ]),
        })
        .unwrap();
    }
    let mut sink = CollectingSink::default();
    let stats = run.finish(&mut sink).unwrap();
    let kinds = sink
        .artifacts
        .iter()
        .map(|(_, a)| a.artifact_type.clone())
        .collect::<BTreeSet<_>>();
    eprintln!(
        "live corpus: {} inputs, {} artifacts, kinds={kinds:?}",
        stats.len(),
        sink.artifacts.len()
    );
    assert_eq!(stats.len(), paths.len());
}

fn collect(root: &Path, out: &mut Vec<std::path::PathBuf>, depth: usize) {
    if depth > 8 || out.len() >= 64 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out, depth + 1);
            continue;
        }
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let base = name.strip_suffix(".gz").unwrap_or(&name);
        let base = base
            .rsplit_once('.')
            .filter(|(_, s)| s.bytes().all(|b| b.is_ascii_digit()))
            .map(|(b, _)| b)
            .unwrap_or(base);
        if matches!(
            base,
            "auth.log"
                | "secure"
                | "syslog"
                | "messages"
                | "audit.log"
                | "dpkg.log"
                | "wtmp"
                | "btmp"
                | "utmp"
        ) {
            out.push(path);
        }
        if out.len() >= 64 {
            break;
        }
    }
}
