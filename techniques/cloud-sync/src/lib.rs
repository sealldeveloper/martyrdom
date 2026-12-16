//! Bounded offline cloud-client configuration and index metadata. No inferred transfers.
mod model;
mod parser;
mod onedrive;
mod google_drive;

use std::sync::{Arc, atomic::AtomicBool};

pub use model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning};
pub use parser::{ArtifactSink, CollectingSink};

pub fn parse_input(input: &InputMessage, config: ParseConfig, cancelled: Arc<AtomicBool>, sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    let source = input.metadata.get("source_path").or_else(|| input.metadata.get("sourcePath"))
        .and_then(serde_json::Value::as_str).ok_or_else(|| PluginError::UnsupportedInput("source path required".into()))?;
    let name = source.replace('\\', "/");
    let basename = name.rsplit('/').next().unwrap_or("");
    if basename.eq_ignore_ascii_case("SyncDiagnostics.log") {
        onedrive::parse(input, config, &cancelled, sink)
    } else if basename.eq_ignore_ascii_case("metadata_sqlite_db") {
        google_drive::parse(input, config, &cancelled, sink)
    } else {
        parser::parse_input(input, config, cancelled, sink)
    }
}
