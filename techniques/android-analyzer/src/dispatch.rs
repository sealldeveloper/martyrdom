//! Explicit file-only routing into the existing Android parser. This does not
//! repair, skip or downgrade failed selected inputs.
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, Warning,
    parse_input,
};
use serde_json::Value;
use std::{
    fs,
    sync::{Arc, atomic::AtomicBool},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AndroidDispatch {
    Core,
    Packages,
    NotificationPolicy,
}
impl AndroidDispatch {
    pub fn technique_id(self) -> &'static str {
        match self {
            Self::Core => "org.martyrdom.android.core",
            Self::Packages => "org.martyrdom.android.packages",
            Self::NotificationPolicy => "org.martyrdom.android.notification-policy",
        }
    }
    pub fn maximum_input_bytes(self) -> u64 {
        match self {
            Self::Core => crate::HARD_MAX_INPUT_BYTES,
            Self::Packages => 128 * 1024 * 1024,
            Self::NotificationPolicy => 8 * 1024 * 1024,
        }
    }
    fn accepts_name(self, name: &str) -> bool {
        match self {
            Self::Core => true,
            Self::Packages => {
                name.eq_ignore_ascii_case("packages.xml")
                    || name.eq_ignore_ascii_case("packages.list")
            }
            Self::NotificationPolicy => name.eq_ignore_ascii_case("notification_policy.xml"),
        }
    }
    fn accepts_type(self, name: &str) -> bool {
        match self {
            Self::Core => true,
            Self::Packages => name == "software.package",
            Self::NotificationPolicy => name == "mobile.notification_policy",
        }
    }
}

/// The metadata basename is authoritative for UUID-renamed coordinator staging.
/// A supplied malformed/wrong basename never falls back to a convenient staged
/// filename. Restrict routing, not arbitrary source_path provenance strings.
pub fn parse_dispatch_input(
    mode: AndroidDispatch,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if mode == AndroidDispatch::Core {
        return parse_input(input, config, cancelled, sink);
    }
    let config = admit_dispatch_input(mode, input, config, &cancelled)?;
    parse_admitted_dispatch_input(mode, input, config, cancelled, sink)
}

fn admit_dispatch_input(
    mode: AndroidDispatch,
    input: &InputMessage,
    mut config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParseConfig, PluginError> {
    crate::parser::check_cancelled(cancelled)?;
    // Core retains its existing platform behavior. Explicit dispatchers must
    // not claim strict no-atime/no-follow admission on unsupported hosts.
    if !cfg!(target_os = "linux") {
        return Err(PluginError::UnsupportedInput(
            "strict dispatch evidence access requires Linux".into(),
        ));
    }
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || !input.companions.is_empty() {
        return Err(PluginError::UnsupportedInput(
            "dispatch requires a regular file without companions".into(),
        ));
    }
    let name = match input.metadata.get("basename") {
        Some(Value::String(name)) => name.as_str(),
        Some(_) => {
            return Err(PluginError::UnsupportedInput(
                "dispatch basename must be a string".into(),
            ));
        }
        None => input
            .staged_path
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or_default(),
    };
    if !mode.accepts_name(name) {
        return Err(PluginError::UnsupportedInput(
            "basename is not selected by this dispatch".into(),
        ));
    }
    config.max_input_bytes = config.max_input_bytes.min(mode.maximum_input_bytes());
    Ok(config)
}

// Keeping admission and delegation separate lets unit tests deterministically
// replace the path between them; no test-only production callback or global
// hook is present. The delegate must NEVER use the core auto-directory route.
fn parse_admitted_dispatch_input(
    mode: AndroidDispatch,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut guarded = TypeGuard { mode, sink };
    crate::parser::parse_file_only_input(input, config, cancelled, &mut guarded)
}

struct TypeGuard<'a> {
    mode: AndroidDispatch,
    sink: &'a mut dyn ArtifactSink,
}
impl ArtifactSink for TypeGuard<'_> {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        if !self.mode.accepts_type(&artifact.artifact_type) {
            return Err(PluginError::Protocol(
                "dispatch produced an undeclared artifact type".into(),
            ));
        }
        self.sink.artifact(artifact)
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.sink.warning(warning)
    }
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.sink.progress(completed, total, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    fn assert_admitted_file_swapped_to_directory_is_never_scanned(
        mode: AndroidDispatch,
        basename: &str,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("synthetic-uuid.bin");
        fs::write(&path, b"regular file at admission").unwrap();
        let input = InputMessage {
            input_id: "synthetic-race".into(),
            object_id: None,
            staged_path: path.clone(),
            companions: vec![],
            metadata: serde_json::Map::from_iter([(
                "basename".into(),
                Value::String(basename.into()),
            )]),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let config = admit_dispatch_input(mode, &input, ParseConfig::default(), &cancel).unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        // A reachable unrelated selected child makes the previous auto-directory
        // delegate fail CORRUPT_DATABASE, rather than this required admission
        // error. The type guard alone cannot prevent that unintended DB read.
        fs::write(path.join("accounts.db"), b"synthetic invalid sqlite bytes").unwrap();
        let mut sink = crate::CollectingSink::default();
        let error = parse_admitted_dispatch_input(mode, &input, config, cancel.clone(), &mut sink)
            .unwrap_err();
        assert!(matches!(&error, PluginError::UnsupportedInput(_)));
        assert!(!error.recoverable());
        assert!(
            sink.artifacts.is_empty()
                && sink.warnings.is_empty()
                && sink.progress_messages.is_empty()
        );
        // Core's pre-existing automatic directory semantics remain intact:
        // the same synthetic directory still reaches the corrupt selected DB.
        let mut core = crate::CollectingSink::default();
        assert!(matches!(
            parse_input(&input, config, cancel, &mut core),
            Err(PluginError::CorruptDatabase(_))
        ));
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn packages_regular_to_directory_swap_cannot_reach_unrelated_database() {
        assert_admitted_file_swapped_to_directory_is_never_scanned(
            AndroidDispatch::Packages,
            "packages.xml",
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn policy_regular_to_directory_swap_cannot_reach_unrelated_database() {
        assert_admitted_file_swapped_to_directory_is_never_scanned(
            AndroidDispatch::NotificationPolicy,
            "notification_policy.xml",
        );
    }
    #[test]
    fn output_guard_rejects_cross_dispatch_types_before_forwarding() {
        for (mode, name) in [
            (AndroidDispatch::Packages, "mobile.notification_policy"),
            (AndroidDispatch::NotificationPolicy, "software.package"),
        ] {
            let input = InputMessage {
                input_id: "synthetic".into(),
                object_id: None,
                staged_path: "synthetic".into(),
                companions: vec![],
                metadata: serde_json::Map::new(),
            };
            let artifact = Artifact {
                artifact_type: name.into(),
                category: "synthetic".into(),
                timestamp: None,
                attributes: serde_json::Map::new(),
                provenance: crate::provenance(&input, None, None, None, None),
                sensitivity: "normal".into(),
            };
            let mut sink = crate::CollectingSink::default();
            let mut guard = TypeGuard {
                mode,
                sink: &mut sink,
            };
            assert!(matches!(
                guard.artifact(artifact),
                Err(PluginError::Protocol(_))
            ));
            assert!(sink.artifacts.is_empty());
        }
        assert!(AndroidDispatch::Packages.accepts_type("software.package"));
        assert!(AndroidDispatch::NotificationPolicy.accepts_type("mobile.notification_policy"));
    }
}
