use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_execution::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, Value, json};

fn corpus_root() -> PathBuf {
    std::env::var_os("MARTYRDOM_WINDOWS_TASK_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/martyrdom-windows-corpus"))
}

fn files_under(root: &Path, output: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, output);
        } else if path.is_file() {
            output.push(path);
        }
    }
}

fn task_files(root: &Path) -> Vec<(PathBuf, String)> {
    let manifest = root.join("manifest.json");
    if let Ok(data) = std::fs::read(&manifest) {
        if let Ok(entries) = serde_json::from_slice::<Vec<Value>>(&data) {
            return entries
                .into_iter()
                .filter_map(|entry| {
                    let source = entry.get("path")?.as_str()?.to_owned();
                    if !source
                        .replace('\\', "/")
                        .to_ascii_lowercase()
                        .contains("windows/system32/tasks/")
                    {
                        return None;
                    }
                    let staged = root.join(entry.get("file")?.as_str()?);
                    staged.is_file().then_some((staged, source))
                })
                .collect();
        }
    }

    let mut files = Vec::new();
    files_under(root, &mut files);
    files
        .into_iter()
        .map(|path| {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            let source = format!(
                "Windows/System32/Tasks/{}",
                relative.to_string_lossy().replace('/', "\\")
            );
            (path, source)
        })
        .collect()
}

#[test]
fn optional_live_task_corpus_has_commands_and_schedules() {
    let root = corpus_root();
    if !root.is_dir() {
        eprintln!(
            "skipping: no staged Windows task corpus at {}",
            root.display()
        );
        return;
    }
    let files = task_files(&root);
    if files.is_empty() {
        eprintln!("skipping: staged Windows task corpus contains no task files");
        return;
    }

    let mut parsed = 0usize;
    let mut saw_weekly_antimalware = false;
    for (path, source_path) in files {
        let mut metadata = Map::new();
        metadata.insert(
            "basename".into(),
            json!(
                source_path
                    .replace('\\', "/")
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
            ),
        );
        metadata.insert("source_path".into(), json!(source_path));
        let input = InputMessage {
            input_id: format!("task-{parsed}"),
            object_id: None,
            staged_path: path,
            companions: Vec::new(),
            metadata,
        };
        let mut sink = CollectingSink::default();
        parse_input(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        let artifact = sink
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_type == "os.scheduled_task")
            .expect("live task did not emit os.scheduled_task");
        assert_eq!(artifact.category, "data");
        assert!(artifact.attributes["task_path"].as_str().is_some());
        assert!(
            artifact.attributes["actions"]
                .as_array()
                .is_some_and(|actions| actions.iter().any(|action| {
                    action["command"]
                        .as_str()
                        .is_some_and(|command| !command.is_empty())
                        || action["class_id"]
                            .as_str()
                            .is_some_and(|class_id| !class_id.is_empty())
                }))
        );
        if artifact.attributes["task_path"]
            .as_str()
            .is_some_and(|path| path.contains("Microsoft Antimalware Scheduled Scan"))
        {
            saw_weekly_antimalware = artifact.attributes["triggers"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|trigger| {
                    trigger["schedule"]["schedule_type"] == Value::String("weekly".into())
                        && trigger["schedule"]["days_of_week"]
                            .as_array()
                            .is_some_and(|days| days.iter().any(|day| day == "Sunday"))
                });
        }
        parsed += 1;
    }
    assert!(parsed > 0);
    if root == Path::new("/tmp/martyrdom-windows-corpus") {
        assert_eq!(parsed, 3);
        assert!(saw_weekly_antimalware);
    }
}
