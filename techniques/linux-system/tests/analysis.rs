use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_linux_system::{CollectingSink, InputMessage, LinuxRun, ParseConfig};
use serde_json::{Map, Value};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn input(id: &str, fixture_name: &str, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    metadata.insert(
        "basename".into(),
        Value::String(source_path.rsplit('/').next().unwrap().into()),
    );
    InputMessage {
        input_id: id.into(),
        object_id: Some(Value::String(format!("object-{id}"))),
        staged_path: fixture(fixture_name),
        companions: Vec::new(),
        metadata,
    }
}

fn run(inputs: Vec<InputMessage>) -> CollectingSink {
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut run = LinuxRun::new(ParseConfig::default(), cancelled);
    for input in inputs {
        run.ingest(input).unwrap();
    }
    let mut sink = CollectingSink::default();
    let stats = run.finish(&mut sink).unwrap();
    assert!(stats.values().any(|stats| stats.artifacts > 0));
    sink
}

#[test]
fn correlates_accounts_without_emitting_shadow_hashes() {
    let sink = run(vec![
        input("host", "hostname", "/etc/hostname"),
        input("machine", "machine-id", "/etc/machine-id"),
        input("passwd", "passwd", "/etc/passwd"),
        input("group", "group", "/etc/group"),
        input("shadow", "shadow", "/etc/shadow"),
    ]);
    let alice = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact)
        .find(|artifact| {
            artifact.artifact_type == "os.account"
                && artifact.attributes.get("username").and_then(Value::as_str) == Some("alice")
        })
        .unwrap();
    assert_eq!(alice.attributes["uid"], "1000");
    assert_eq!(alice.attributes["home_directory"], "/home/alice");
    assert_eq!(alice.attributes["password_state"], "password-set");
    assert!(
        sink.artifacts
            .iter()
            .any(|(_, artifact)| artifact.artifact_type == "os.user_profile")
    );
    assert!(
        sink.artifacts
            .iter()
            .any(|(_, artifact)| artifact.artifact_type == "os.account_membership")
    );
    let serialized = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!serialized.contains("THIS_HASH_MUST_NEVER_BE_EMITTED"));
    assert!(!serialized.contains("$6$"));
}

#[test]
fn emits_installed_packages_with_evidence_backed_paths() {
    let sink = run(vec![
        input(
            "dpkg-list",
            "fixture-app.list",
            "/var/lib/dpkg/info/fixture-app:amd64.list",
        ),
        input("dpkg", "dpkg-status", "/var/lib/dpkg/status"),
        input(
            "pacman-files",
            "pacman-files",
            "/var/lib/pacman/local/fixture-pacman-2.0-1/files",
        ),
        input(
            "pacman-desc",
            "pacman-desc",
            "/var/lib/pacman/local/fixture-pacman-2.0-1/desc",
        ),
        input("apk", "apk-installed", "/lib/apk/db/installed"),
        input("snap", "snap.yaml", "/snap/fixture-snap/17/meta/snap.yaml"),
        input(
            "flatpak",
            "flatpak-metadata",
            "/var/lib/flatpak/app/org.example.Fixture/x86_64/stable/commit/metadata",
        ),
    ]);
    let packages = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact)
        .filter(|artifact| artifact.artifact_type == "os.installed_application")
        .collect::<Vec<_>>();
    assert_eq!(packages.len(), 5);
    let by_name = packages
        .iter()
        .map(|artifact| (artifact.attributes["name"].as_str().unwrap(), *artifact))
        .collect::<BTreeMap<_, _>>();
    assert!(
        by_name["fixture-app"].attributes["installation_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "/usr/bin/fixture-app")
    );
    assert_eq!(
        by_name["fixture-app"].attributes["executable_path"],
        "/usr/bin/fixture-app"
    );
    assert_eq!(
        by_name["fixture-app"].attributes["installation_path"],
        "/usr/bin/fixture-app"
    );
    assert_eq!(
        by_name["fixture-pacman"].attributes["executable_path"],
        "/usr/bin/fixture-pacman"
    );
    assert_eq!(
        by_name["fixture-apk"].attributes["executable_path"],
        "/usr/bin/fixture-apk"
    );
    assert_eq!(
        by_name["fixture-snap"].attributes["installation_path"],
        "/snap/fixture-snap/17"
    );
    assert_eq!(
        by_name["org.example.Fixture"].attributes["installation_path"],
        "/var/lib/flatpak/app/org.example.Fixture/x86_64/stable/commit"
    );
    for artifact in packages {
        assert!(artifact.attributes.get("evidence_path").is_some());
        assert!(artifact.attributes.get("installation_paths").is_some());
        assert!(artifact.attributes.get("executable_paths").is_some());
        assert!(artifact.attributes.get("path_evidence_sources").is_some());
        assert!(artifact.attributes.get("path_resolution").is_some());
    }
}

#[test]
fn emits_startup_mount_network_and_history_with_neutral_review_signal() {
    let sink = run(vec![
        input(
            "service",
            "fixture.service",
            "/etc/systemd/system/fixture.service",
        ),
        input(
            "timer",
            "fixture.timer",
            "/etc/systemd/system/fixture.timer",
        ),
        input("sysv", "fixture-init", "/etc/init.d/fixture-init"),
        input("cron", "crontab", "/etc/crontab"),
        input("anacron", "anacrontab", "/etc/anacrontab"),
        input("fstab", "fstab", "/etc/fstab"),
        input("interfaces", "interfaces", "/etc/network/interfaces"),
        input(
            "nm",
            "networkmanager.nmconnection",
            "/etc/NetworkManager/system-connections/fixture.nmconnection",
        ),
        input("history", "bash_history", "/home/alice/.bash_history"),
        input(
            "docker",
            "docker-config.json",
            "/var/lib/docker/containers/abc/config.v2.json",
        ),
    ]);
    let types = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact.artifact_type.as_str())
        .collect::<Vec<_>>();
    for expected in [
        "os.service",
        "os.scheduled_task",
        "analysis.unusual_startup_location",
        "os.volume_mount",
        "network.interface",
        "os.shell_history",
        "os.autorun_entry",
    ] {
        assert!(types.contains(&expected), "missing {expected}");
    }
    assert!(sink.artifacts.iter().any(|(_, artifact)| {
        artifact.artifact_type == "os.service"
            && artifact.attributes.get("service_manager")
                == Some(&Value::String("sysv-init".into()))
    }));
    assert!(sink.artifacts.iter().any(|(_, artifact)| {
        artifact.artifact_type == "os.scheduled_task"
            && artifact.attributes.get("scheduler") == Some(&Value::String("anacron".into()))
    }));
    let review = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact)
        .find(|artifact| artifact.artifact_type == "analysis.unusual_startup_location")
        .unwrap();
    assert_eq!(review.attributes["maliciousness_asserted"], false);
    assert_eq!(
        review.attributes["assessment"],
        "location-only-review-signal"
    );
    let serialized = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!serialized.contains("THIS_SECRET_MUST_NEVER_BE_EMITTED"));
    let history_commands = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact)
        .filter(|artifact| artifact.artifact_type == "os.shell_history")
        .collect::<Vec<_>>();
    assert_eq!(history_commands.len(), 4);
    assert!(
        history_commands
            .iter()
            .all(|artifact| artifact.attributes["command_redacted"] == false)
    );
    let emitted = history_commands
        .iter()
        .map(|artifact| artifact.attributes["command"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        emitted,
        vec![
            "echo fixture",
            "cat /etc/passwd",
            "curl --password hunter2 https://example.test/login",
            "curl --token SUPERSECRET https://example.test/",
        ]
    );
}

#[test]
fn emits_aggregated_linux_identity_with_exact_sources() {
    let sink = run(vec![
        input("os", "os-release", "/etc/os-release"),
        input("host", "hostname", "/etc/hostname"),
        input("machine", "machine-id", "/etc/machine-id"),
    ]);
    let system = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact)
        .find(|artifact| artifact.artifact_type == "os.system_info")
        .unwrap();
    assert_eq!(system.attributes["product_name_pretty"], "Fixture Linux 42");
    assert_eq!(system.attributes["hostname"], "fixture-host");
    assert!(system.attributes["field_provenance"]["pretty_name"]["source"] == "/etc/os-release");
    let host = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact)
        .find(|artifact| artifact.artifact_type == "os.host_identity")
        .unwrap();
    assert_eq!(
        host.attributes["machine_id"],
        "0123456789abcdef0123456789abcdef"
    );
}
