use crate::{
    Artifact, DerivedFile, InputMessage, PluginError, Provenance, RecoveryConfig, RecoveryStats,
    Warning, safety::OutputTarget,
};
use martyrdom_ios_backup::{BackupError, RecoveryOptions, recover_zip_backup};
use serde_json::{Map, json};
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    sync::{Arc, atomic::AtomicBool},
};

pub trait ArtifactSink {
    fn artifact(&mut self, v: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, v: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, v: Warning) -> Result<(), PluginError>;
    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError>;
}
#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub derived_files: Vec<DerivedFile>,
    pub warnings: Vec<Warning>,
}
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, v: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(v);
        Ok(())
    }
    fn derived_file(&mut self, v: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(v);
        Ok(())
    }
    fn warning(&mut self, v: Warning) -> Result<(), PluginError> {
        self.warnings.push(v);
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<RecoveryStats, PluginError> {
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged_path must be a regular non-symlink ZIP".into(),
        ));
    }
    if meta.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge);
    }
    let mut target = OutputTarget::prepare(
        &config.output_directory,
        &input.input_id,
        config.output_name.as_deref(),
    )?;
    let mut writer = BufWriter::with_capacity(128 * 1024, &mut target.file);
    let result = recover_zip_backup(
        BufReader::with_capacity(128 * 1024, File::open(&input.staged_path)?),
        meta.len(),
        &mut writer,
        RecoveryOptions {
            password: config.password.as_deref().map(String::as_str),
            max_input_bytes: config.max_input_bytes,
            max_output_bytes: config.max_output_bytes,
            max_records: config.max_records,
            cancelled: &cancelled,
        },
    );
    let recovered = match result {
        Ok(v) => {
            if let Err(e) = writer.flush() {
                drop(writer);
                target.discard();
                return Err(e.into());
            }
            drop(writer);
            v
        }
        Err(e) => {
            drop(writer);
            target.discard();
            return Err(map_error(e));
        }
    };
    let source = input
        .metadata
        .get("source_path")
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| input.staged_path.to_str().unwrap_or("staged iOS backup"))
        .to_owned();
    let sha256 = hex::encode(recovered.output_sha256);
    let relative_path = target.relative_path.clone();
    let name = target.name.clone();
    let final_path = target.commit()?;
    let mut attributes = Map::new();
    attributes.insert("format".into(), json!("ios-itunes-manifest-db"));
    attributes.insert("encryption".into(), json!("software-backup-keybag"));
    attributes.insert(
        "authentication".into(),
        json!("rfc3394-key-wrap-and-sqlite-header"),
    );
    attributes.insert("product_version".into(), json!(recovered.product_version));
    attributes.insert("recovered_files".into(), json!(recovered.recovered_files));
    attributes.insert("skipped_files".into(), json!(recovered.skipped_files));
    attributes.insert("plaintext_bytes".into(), json!(recovered.output_bytes));
    attributes.insert("plaintext_sha256".into(), json!(sha256.clone()));
    attributes.insert("materialized".into(), json!(true));
    attributes.insert("derived_name".into(), json!(name));
    sink.artifact(Artifact {
        artifact_type: "file.decrypted".into(),
        category: "file".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.clone(),
            input_id: input.input_id.clone(),
            operation: "ios_backup_logical_recovery".into(),
            parser: crate::PLUGIN_ID.into(),
            parser_version: crate::PLUGIN_VERSION.into(),
        },
        sensitivity: "restricted".into(),
    })?;
    sink.derived_file(DerivedFile {
        path: final_path,
        relative_path,
        name,
        relationship: "ios_logical_backup_tar".into(),
        parent_container: source,
        size: recovered.output_bytes,
        sha256,
    })?;
    Ok(RecoveryStats {
        artifacts: 1,
        derived_files: 1,
        warnings: 0,
        input_bytes: recovered.input_bytes,
        output_bytes: recovered.output_bytes,
        cancelled: false,
    })
}
fn map_error(e: BackupError) -> PluginError {
    match e {
        BackupError::Cancelled => PluginError::Cancelled,
        BackupError::PasswordRequired => PluginError::BackupLocked,
        BackupError::AuthenticationFailed => PluginError::AuthenticationFailed,
        BackupError::ResourceLimit => PluginError::InputTooLarge,
        BackupError::Io(e) if e.kind() == std::io::ErrorKind::FileTooLarge => {
            PluginError::OutputTooLarge
        }
        BackupError::Io(e) => PluginError::Io(e),
        BackupError::UnsafeArchive => PluginError::UnsupportedInput("unsafe archive member".into()),
        BackupError::Zip(_)
        | BackupError::Plist(_)
        | BackupError::Sqlite(_)
        | BackupError::InvalidManifest
        | BackupError::UnsupportedKeybag => PluginError::InvalidBackup,
    }
}
