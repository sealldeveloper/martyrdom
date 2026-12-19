use martyrdom_macos_system::{
    Artifact, CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;

fn run(path: &str, content: &str, config: ParseConfig) -> Result<Vec<Artifact>, PluginError> {
    let staged = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(staged.path(), content).unwrap();
    let input = InputMessage {
        input_id: "synthetic".into(),
        object_id: Some(json!(9)),
        staged_path: staged.path().into(),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(path))]),
    };
    let mut sink = CollectingSink::default();
    let result = parse_input(&input, config, &AtomicBool::new(false), &mut sink);
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("CANARY")
    );
    assert!(!format!("{:?} {:?}", sink.warnings, result).contains("CANARY"));
    result?;
    Ok(sink
        .artifacts
        .into_iter()
        .filter(|a| a.artifact_type == "os.developer_activity")
        .collect())
}

fn one(path: &str, data: &str, kind: &str, item: &str, dated: bool) {
    let rows = run(path, data, ParseConfig::default()).unwrap();
    assert_eq!(rows.len(), 1, "{path}");
    let row = &rows[0];
    assert_eq!(row.attributes["evidence_kind"], kind);
    assert_eq!(row.attributes["item"], item);
    assert!(row.attributes["application_name"].is_string());
    assert_eq!(row.provenance.source, path);
    assert!(!row.provenance.locator.is_empty());
    assert_eq!(
        row.timestamp.as_deref(),
        dated.then_some("2024-03-09T16:00:00+00:00")
    );
}

const HISTORY: &str = "/Library/Application Support/Code/User/History/aa/entries.json";
const PROJECTS: &str = "/Library/Application Support/JetBrains/Idea/options/recentProjects.xml";

#[test]
fn ide_paths_and_history_only() {
    one(
        "/Library/Application Support/Code/User/workspaceStorage/aa/workspace.json",
        r#"{"folder":"file:///work/My%20Repo","settings":"CANARY"}"#,
        "workspace",
        "/work/My Repo",
        false,
    );
    one(
        "/Users/test/dev.code-workspace",
        r#"{"folders":[{"path":"./app"}],"tasks":"CANARY"}"#,
        "workspace_folder",
        "./app",
        false,
    );
    one(
        HISTORY,
        r#"{"resource":"file:///work/a.rs","entries":[{"id":"CANARY","timestamp":1710000000000}]}"#,
        "history_entry",
        "/work/a.rs",
        true,
    );
    one(
        PROJECTS,
        r#"<application><entry key="$USER_HOME$/work"><option name="projectOpenTimestamp" value="1710000000000"/><option name="command" value="CANARY"/></entry></application>"#,
        "recent_project",
        "~/work",
        true,
    );
}

#[test]
fn logs_never_copy_messages_or_identity() {
    let oid = "a".repeat(40);
    one(
        "/work/.git/logs/HEAD",
        &format!(
            "{} {oid} CANARY <CANARY@example.invalid> 1710000000 +0200\tcommit: CANARY\n",
            "0".repeat(40)
        ),
        "reflog_target",
        &oid,
        true,
    );
    one(
        "/Library/Application Support/GitHub Desktop/logs/desktop.log",
        "2024-03-09T16:00:00Z info command CANARY",
        "log_timestamp",
        "application log",
        true,
    );
    one(
        "/Library/Application Support/GitHub Desktop/repositories.json",
        r#"[{"path":"/work/demo","remote":"CANARY"}]"#,
        "repository",
        "/work/demo",
        false,
    );
    for file in ["com.apple.terminal.plist", "com.googlecode.iterm2.plist"] {
        one(
            &format!("/Library/Preferences/{file}"),
            "CANARY",
            "preferences",
            file,
            false,
        );
    }
}

#[test]
fn inventory_excludes_unextracted_settings_and_preserves_metadata_verbatim() {
    let staged = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        staged.path(),
        r#"{"time":1710000000,"source":{"tap":"https://user:pass@host/tap","path":"/opt/homebrew/Library/Taps/token=abc/example.rb"}}"#,
    )
    .unwrap();
    let input = InputMessage {
        input_id: "synthetic".into(),
        object_id: Some(json!(9)),
        staged_path: staged.path().into(),
        companions: vec![],
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("/opt/homebrew/Cellar/example/1/INSTALL_RECEIPT.json"),
        )]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    let installed = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "os.installed_application")
        .unwrap();
    assert_eq!(
        installed.attributes["package_source"],
        "https://user:pass@host/tap"
    );
    assert_eq!(
        installed.attributes["formula_source_path"],
        "/opt/homebrew/Library/Taps/token=abc/example.rb"
    );
    let dev = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "os.developer_activity")
        .unwrap();
    assert_eq!(dev.attributes["evidence_kind"], "install_receipt");
    assert_eq!(dev.attributes["item"], "example");

    one(
        "/Users/test/.docker/contexts/meta/ab/meta.json",
        r#"{"Name":"local","Endpoints":"CANARY"}"#,
        "docker_context",
        "local",
        false,
    );
    one(
        "/var/lib/docker/containers/aa/config.v2.json",
        r#"{"Name":"/demo","Created":"2024-03-09T16:00:00Z","Config":{"Cmd":["CANARY"],"Env":["CANARY"]}}"#,
        "docker_container",
        "demo",
        true,
    );
    one(
        "/Library/Application Support/VMware Fusion/inventory.vmls",
        "vmlist0.config = \"/work/demo.vmx\"\nvmlist0.displayName = CANARY",
        "vm_inventory",
        "/work/demo.vmx",
        false,
    );
    one(
        "/Users/test/demo.vmwarevm/demo.vmx",
        "CANARY",
        "vm_configuration",
        "demo.vmx",
        false,
    );
}

#[test]
fn limits_and_verbatim_metadata_with_control_char_rejection() {
    let data = r#"{"resource":"file:///work/a","entries":[{"timestamp":1},{"timestamp":2}]}"#;
    assert!(matches!(
        run(
            HISTORY,
            data,
            ParseConfig {
                max_records: 1,
                ..Default::default()
            }
        ),
        Err(PluginError::RecordLimit(1))
    ));
    assert!(matches!(
        run(
            HISTORY,
            data,
            ParseConfig {
                max_artifacts: 1,
                ..Default::default()
            }
        ),
        Err(PluginError::ArtifactLimit(1))
    ));
    assert!(matches!(
        run(
            HISTORY,
            data,
            ParseConfig {
                max_input_bytes: 2,
                ..Default::default()
            }
        ),
        Err(PluginError::InputTooLarge { .. })
    ));
    let url = "https://user:secret@host/work?token=ghp_12345";
    let rows = run(
        HISTORY,
        &data.replace("file:///work/a", url),
        Default::default(),
    )
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].attributes["item"], url);
    assert!(
        run(
            HISTORY,
            &data.replace("file:///work/a", "file:///work/bad\\npath"),
            Default::default()
        )
        .unwrap()
        .is_empty()
    );
    assert!(run(PROJECTS, "<!DOCTYPE CANARY><entry/>", Default::default()).is_err());
    assert!(run(HISTORY, "{CANARY", Default::default()).is_err());
}
