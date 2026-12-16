use martyrdom_windows_group_policy::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

#[test]
fn validates_downunderctf_bad_policies_read_only_when_available() {
    let root = std::env::var_os("MARTYRDOM_GROUP_POLICY_CORPUS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(
                "/home/n/Documents/CTFs/24-DownUnderCTF/bad-policies/badpolicies",
            )
        });
    if !root.is_dir() {
        eprintln!("skipping: Group Policy live corpus is unavailable");
        return;
    }
    let mut files = Vec::new();
    collect(&root, &mut files);
    let mut totals = std::collections::BTreeMap::<String, u64>::new();
    let mut recovered_cpassword = false;
    for path in files {
        let basename = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            basename.as_str(),
            "gpt.ini"
                | "registry.pol"
                | "gpttmpl.inf"
                | "groups.xml"
                | "scripts.ini"
                | "psscripts.ini"
        ) {
            continue;
        }
        let input = InputMessage {
            input_id: basename.clone(),
            object_id: None,
            staged_path: path.clone(),
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!(path.strip_prefix(&root).unwrap().to_string_lossy()),
            )]),
        };
        let mut sink = CollectingSink::default();
        let stats = parse_input(
            &input,
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        for (kind, count) in stats.artifact_types {
            *totals.entry(kind).or_default() += count;
        }
        recovered_cpassword |= sink.artifacts.iter().any(|artifact| {
            artifact.artifact_type == "os.group_policy_preference_account"
                && artifact.attributes["cpassword_valid"] == true
        });
    }
    assert!(totals.get("os.group_policy_policy").copied().unwrap_or(0) >= 5);
    assert!(
        totals
            .get("os.group_policy_registry_setting")
            .copied()
            .unwrap_or(0)
            >= 10
    );
    assert!(
        totals
            .get("os.group_policy_security_setting")
            .copied()
            .unwrap_or(0)
            >= 20
    );
    assert!(totals.get("security.finding").copied().unwrap_or(0) >= 4);
    assert!(recovered_cpassword);
}

fn collect(root: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect(&path, out);
            } else if path.is_file() {
                out.push(path);
            }
        }
    }
}
