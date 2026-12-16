//! Bounded, read-only password-protection classification for ZIP, RAR, and 7-Zip.

mod model;
mod parser;

use std::{
    fs::{self, File},
    sync::atomic::AtomicBool,
};

use serde_json::{Map, Value, json};

pub use model::{
    Artifact, ByteRange, InputMessage, PARSER_VERSION, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
    ParseStats, PluginError, ProtectionStatus, Provenance, Warning,
};
pub use parser::parse_archive;

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

pub fn analyze_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(
            "staged path is a symlink".into(),
        ));
    }
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged path is not a regular file".into(),
        ));
    }
    let size = metadata.len();
    if size > config.max_input_bytes {
        return Err(PluginError::Limit(format!(
            "input is {size} bytes; maximum is {}",
            config.max_input_bytes
        )));
    }
    sink.progress(0, Some(size), "Inspecting archive protection metadata")?;
    let mut file = File::open(&input.staged_path)?;
    let analysis = parse_archive(&mut file, size, config, cancelled)?;

    let mut attributes = Map::new();
    attributes.insert("status".into(), json!(analysis.status.as_str()));
    attributes.insert(
        "passwordProtected".into(),
        match analysis.status {
            ProtectionStatus::Encrypted => Value::Bool(true),
            ProtectionStatus::NotEncrypted => Value::Bool(false),
            ProtectionStatus::Indeterminate => Value::Null,
        },
    );
    attributes.insert("archiveFormat".into(), json!(analysis.format));
    attributes.insert("formatVersion".into(), json!(analysis.format_version));
    attributes.insert("complete".into(), json!(analysis.complete));
    attributes.insert(
        "headerEncrypted".into(),
        analysis
            .header_encrypted
            .map(Value::Bool)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "entryCount".into(),
        analysis.entry_count.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert(
        "encryptedEntryCount".into(),
        analysis
            .encrypted_entry_count
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "clearEntryCount".into(),
        analysis
            .clear_entry_count
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "encryptedStreamCount".into(),
        analysis
            .encrypted_stream_count
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "encryptionMethods".into(),
        json!(analysis.encryption_methods),
    );
    attributes.insert("partialReasons".into(), json!(analysis.partial_reasons));
    attributes.insert(
        "classificationBasis".into(),
        json!("archive structural metadata only; no password guessing, decryption, or extraction"),
    );

    let source = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("staged archive")
        .to_owned();
    sink.artifact(Artifact {
        artifact_type: "analysis.archive_protection".into(),
        category: "analysis".into(),
        attributes,
        provenance: Provenance {
            source,
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PARSER_VERSION.into(),
            bytes_examined: analysis.bytes_examined,
            file_size: size,
            byte_ranges: analysis.evidence,
        },
        sensitivity: "private".into(),
    })?;
    sink.progress(
        size,
        Some(size),
        "Archive protection classification complete",
    )?;
    let mut stats = ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_examined: analysis.bytes_examined,
        ..Default::default()
    };
    match analysis.status {
        ProtectionStatus::Encrypted => stats.encrypted = 1,
        ProtectionStatus::NotEncrypted => stats.not_encrypted = 1,
        ProtectionStatus::Indeterminate => stats.indeterminate = 1,
    }
    Ok(stats)
}
